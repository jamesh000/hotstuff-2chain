package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/jamesh000/hotstuff-2chain/client"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	"github.com/urfave/cli/v3"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Layout of a committee directory produced by createFullCommittee and
// consumed by massRun:
//
//	<dir>/bootstrap.key    libp2p key for the committee's bootstrapper
//	<dir>/committee.cmt    the committee file (shared by every node)
//	<dir>/root_issuer.key  user key of the committee's root issuer (the only user
//	                       allowed to register devices)
//	<dir>/secrets/secret_N.sc   per-node secret/key files
//	<dir>/stores/store_N        per-node data stores (created at run time)
const (
	bootstrapKeyName  = "bootstrap.key"
	rootIssuerKeyName = "root_issuer.key"
	committeeFileName = "committee.cmt"
	secretsDirName    = "secrets"
	storesDirName     = "stores"
)

// createFullCommittee generates everything needed to run a committee:
// a bootstrapper key, a secret file per node, and a committee file tying
// them together. The resulting directory can be copied as-is to run the
// bootstrapper and nodes on other machines, or run locally with massRun.
func createFullCommittee(ctx context.Context, cmd *cli.Command) error {
	dir := cmd.String("dir")
	count := cmd.Int("count")
	bootstrapHost := cmd.String("bootstrap-host")
	bootstrapPort := cmd.Int("bootstrap-port")

	if count <= 0 {
		return fmt.Errorf("count must be positive, got %d", count)
	}

	secretsDir := filepath.Join(dir, secretsDirName)
	if err := os.MkdirAll(secretsDir, 0o755); err != nil {
		return err
	}

	bootstrapKeyFile := filepath.Join(dir, bootstrapKeyName)
	bootstrapPriv, err := network.LoadOrCreatePeerKey(bootstrapKeyFile)
	if err != nil {
		return fmt.Errorf("creating bootstrapper key: %w", err)
	}

	bootstrapID, err := peer.IDFromPrivateKey(bootstrapPriv)
	if err != nil {
		return err
	}
	bootstrapAddr := fmt.Sprintf("/ip4/%s/tcp/%d/p2p/%s", bootstrapHost, bootstrapPort, bootstrapID)

	authorityInfos := make([]consensus.AuthorityInfo, 0, count)
	memAuthorityInfos := make([]mempool.AuthorityInfo, 0, count)

	for i := range int(count) {
		secret, name := crypto.GenerateKeypair()
		peerKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			return err
		}

		newSecret := node.Secret{
			Secret:  secret,
			Name:    name,
			PeerKey: node.SerializablePeerKey{Key: peerKey},
		}

		secretFileName := filepath.Join(secretsDir, fmt.Sprintf("secret_%d.sc", i))
		if err := node.WriteJSON(secretFileName, newSecret); err != nil {
			return err
		}

		address, err := peer.IDFromPrivateKey(peerKey)
		if err != nil {
			return err
		}

		authorityInfos = append(authorityInfos, consensus.AuthorityInfo{
			Author:  name,
			Stake:   1,
			Address: address,
		})
		memAuthorityInfos = append(memAuthorityInfos, mempool.AuthorityInfo{
			Author:  name,
			Stake:   1,
			Address: address,
		})
	}

	// Reuse an existing root issuer so rerunning in the same directory doesn't
	// strand the devices registered with the old one
	rootIssuerKeyFile := filepath.Join(dir, rootIssuerKeyName)
	rootIssuer, _, err := client.LoadOrCreateUserKey(rootIssuerKeyFile)
	if err != nil {
		return fmt.Errorf("creating root issuer key: %w", err)
	}

	newCommittee := node.Committee{
		Consensus:      consensus.NewCommittee(authorityInfos, 1),
		Mempool:        mempool.NewCommittee(memAuthorityInfos, 1),
		BootstrapPeers: []string{bootstrapAddr},
		RootIssuer:     rootIssuer.ID,
	}

	committeeFile := filepath.Join(dir, committeeFileName)
	if err := node.WriteJSON(committeeFile, newCommittee); err != nil {
		return err
	}

	fmt.Printf("Created a %d-node committee in %q\n", count, dir)
	fmt.Printf("  bootstrapper key: %s\n", bootstrapKeyFile)
	fmt.Printf("  bootstrap address: %s\n", bootstrapAddr)
	fmt.Printf("  committee file: %s\n", committeeFile)
	fmt.Printf("  root issuer key: %s (user %v)\n", rootIssuerKeyFile, rootIssuer.ID)
	fmt.Printf("  node secrets: %s/secret_0.sc .. secret_%d.sc\n", secretsDir, count-1)
	fmt.Println("Copy this directory to run the committee locally (massrun) or distribute its files across machines (bootstrapper + run).")

	return nil
}

// runNode runs a single node using a committee file, a secret file, and a
// data store path, printing out committed blocks as they arrive.
func runNode(ctx context.Context, cmd *cli.Command) error {
	committeeFile := cmd.Args().Get(0)
	secretFile := cmd.Args().Get(1)
	storePath := cmd.Args().Get(2)

	if committeeFile == "" || secretFile == "" || storePath == "" {
		return fmt.Errorf("usage: run <committee-file> <secret-file> <store-path>")
	}

	var parameterFile *string
	if p := cmd.String("params"); p != "" {
		parameterFile = &p
	}

	n, err := node.NewNode(committeeFile, secretFile, storePath, parameterFile)
	if err != nil {
		return err
	}

	fmt.Println(n)

	n.ProcessBlocks()

	return nil
}

// massRun starts the bootstrapper and every node of a committee produced by
// createFullCommittee, all on this machine. It's meant for locally testing a
// committee before distributing its files to run in production.
func massRun(ctx context.Context, cmd *cli.Command) error {
	dir := cmd.Args().Get(0)
	if dir == "" {
		return fmt.Errorf("usage: massrun <committee-dir>")
	}

	committeeFile := filepath.Join(dir, committeeFileName)
	bootstrapKeyFile := filepath.Join(dir, bootstrapKeyName)
	secretsDir := filepath.Join(dir, secretsDirName)
	storesDir := filepath.Join(dir, storesDirName)

	if err := os.MkdirAll(storesDir, 0o755); err != nil {
		return err
	}

	committee, err := node.ReadJSON[node.Committee](committeeFile)
	if err != nil {
		return err
	}
	if len(committee.BootstrapPeers) == 0 {
		return fmt.Errorf("committee file %q has no bootstrap peers", committeeFile)
	}

	port, err := network.TCPPortFromMultiaddr(committee.BootstrapPeers[0])
	if err != nil {
		return fmt.Errorf("parsing bootstrap address %q: %w", committee.BootstrapPeers[0], err)
	}

	bootstrapPriv, err := network.LoadOrCreatePeerKey(bootstrapKeyFile)
	if err != nil {
		return fmt.Errorf("loading bootstrapper key: %w", err)
	}

	bootstrapHost, err := network.NewRoutedHost(ctx, network.ListenAddr(port), bootstrapPriv, nil)
	if err != nil {
		return fmt.Errorf("starting bootstrapper: %w", err)
	}
	bootstrapHost.LogConnections("bootstrapper")

	fmt.Println("Bootstrapper running:")
	bootstrapHost.PrintAddrs()

	secretFiles, err := filepath.Glob(filepath.Join(secretsDir, "secret_*.sc"))
	if err != nil {
		return err
	}
	if len(secretFiles) == 0 {
		return fmt.Errorf("no secret files found in %q", secretsDir)
	}
	sort.Strings(secretFiles)

	for i, secretFile := range secretFiles {
		storePath := filepath.Join(storesDir, fmt.Sprintf("store_%d", i))

		n, err := node.NewNode(committeeFile, secretFile, storePath, nil)
		if err != nil {
			return fmt.Errorf("starting node %q: %w", secretFile, err)
		}

		fmt.Println(n)
		go n.ProcessBlocks()
	}

	fmt.Printf("All %d nodes running alongside the bootstrapper. Press Ctrl+C to stop.\n", len(secretFiles))

	select {}
}
