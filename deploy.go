package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/jamesh000/hotstuff-2chain/client"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/explorer"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	"github.com/urfave/cli/v3"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	multiaddr "github.com/multiformats/go-multiaddr"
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
	bootstrapAddrFlag := strings.TrimSpace(cmd.String("bootstrap-addr"))

	if count <= 0 {
		return fmt.Errorf("count must be positive, got %d", count)
	}

	if bootstrapAddrFlag != "" && (cmd.IsSet("bootstrap-host") || cmd.IsSet("bootstrap-port")) {
		return fmt.Errorf("--bootstrap-addr cannot be combined with --bootstrap-host or --bootstrap-port")
	}

	// A full bootstrap address that already names its peer ID refers to an
	// existing bootstrapper, so we don't need (or want) to generate a key
	var givenBootstrapID peer.ID
	if bootstrapAddrFlag != "" {
		ma, err := multiaddr.NewMultiaddr(bootstrapAddrFlag)
		if err != nil {
			return fmt.Errorf("invalid --bootstrap-addr %q: %w", bootstrapAddrFlag, err)
		}
		if idStr, err := ma.ValueForProtocol(multiaddr.P_P2P); err == nil {
			givenBootstrapID, err = peer.Decode(idStr)
			if err != nil {
				return fmt.Errorf("invalid peer ID in --bootstrap-addr %q: %w", bootstrapAddrFlag, err)
			}
		}
	}

	secretsDir := filepath.Join(dir, secretsDirName)
	if err := os.MkdirAll(secretsDir, 0o755); err != nil {
		return err
	}

	bootstrapKeyFile := filepath.Join(dir, bootstrapKeyName)
	var bootstrapAddr string

	if givenBootstrapID != "" {
		bootstrapAddr = bootstrapAddrFlag

		// Warn if a leftover key in this directory doesn't match, since
		// massrun --bootstrapper would run a bootstrapper nodes can't reach
		if _, err := os.Stat(bootstrapKeyFile); err == nil {
			if priv, err := network.LoadOrCreatePeerKey(bootstrapKeyFile); err == nil {
				if id, err := peer.IDFromPrivateKey(priv); err == nil && id != givenBootstrapID {
					fmt.Fprintf(os.Stderr, "warning: %s belongs to peer %s, not the bootstrapper %s given in --bootstrap-addr\n",
						bootstrapKeyFile, id, givenBootstrapID)
				}
			}
		}
	} else {
		bootstrapPriv, err := network.LoadOrCreatePeerKey(bootstrapKeyFile)
		if err != nil {
			return fmt.Errorf("creating bootstrapper key: %w", err)
		}

		bootstrapID, err := peer.IDFromPrivateKey(bootstrapPriv)
		if err != nil {
			return err
		}

		if bootstrapAddrFlag != "" {
			bootstrapAddr = fmt.Sprintf("%s/p2p/%s", strings.TrimSuffix(bootstrapAddrFlag, "/"), bootstrapID)
		} else {
			bootstrapAddr = fmt.Sprintf("/ip4/%s/tcp/%d/p2p/%s", bootstrapHost, bootstrapPort, bootstrapID)
		}
	}

	if _, err := peer.AddrInfoFromString(bootstrapAddr); err != nil {
		return fmt.Errorf("invalid bootstrap address %q: %w", bootstrapAddr, err)
	}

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
	if givenBootstrapID != "" {
		fmt.Printf("  bootstrapper key: (none; using existing bootstrapper %s)\n", givenBootstrapID)
	} else {
		fmt.Printf("  bootstrapper key: %s\n", bootstrapKeyFile)
	}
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

// massRun starts nodes of a committee produced by createFullCommittee, all on
// this machine. By default it runs every node and expects the bootstrapper to
// be running elsewhere (e.g. via the bootstrapper command); pass
// --bootstrapper to also run the bootstrapper in this process, and --nodes to
// run only a subset of the nodes. It's meant for locally testing a committee
// before distributing its files to run in production, or for running several
// of a committee's nodes on one machine.
func massRun(ctx context.Context, cmd *cli.Command) error {
	dir := cmd.Args().Get(0)
	if dir == "" {
		return fmt.Errorf("usage: massrun [--bootstrapper] [--nodes <selection>] <committee-dir>")
	}

	committeeFile := filepath.Join(dir, committeeFileName)
	bootstrapKeyFile := filepath.Join(dir, bootstrapKeyName)
	secretsDir := filepath.Join(dir, secretsDirName)
	storesDir := filepath.Join(dir, storesDirName)

	var parameterFile *string
	if p := cmd.String("params"); p != "" {
		parameterFile = &p
	}

	committee, err := node.ReadJSON[node.Committee](committeeFile)
	if err != nil {
		return err
	}

	available, err := findSecretFiles(secretsDir)
	if err != nil {
		return err
	}

	selected, err := selectNodes(cmd.String("nodes"), available)
	if err != nil {
		return err
	}

	if len(selected) == 0 && !cmd.Bool("bootstrapper") {
		return fmt.Errorf("nothing to run: no nodes selected and --bootstrapper not set")
	}

	if cmd.Bool("bootstrapper") {
		if err := startBootstrapper(ctx, committee, committeeFile, bootstrapKeyFile); err != nil {
			return err
		}
	} else if len(committee.BootstrapPeers) > 0 {
		fmt.Printf("Not running the bootstrapper; nodes will connect to %v\n", committee.BootstrapPeers)
	}

	if len(selected) > 0 {
		if err := os.MkdirAll(storesDir, 0o755); err != nil {
			return err
		}
	}

	for _, idx := range selected {
		secretFile := available[idx]
		storePath := filepath.Join(storesDir, fmt.Sprintf("store_%d", idx))

		n, err := node.NewNode(committeeFile, secretFile, storePath, parameterFile)
		if err != nil {
			return fmt.Errorf("starting node %d (%q): %w", idx, secretFile, err)
		}

		fmt.Printf("Node %d: %v\n", idx, n)
		go n.ProcessBlocks()
	}

	switch {
	case len(selected) == 0:
		fmt.Println("No nodes selected; running the bootstrapper only. Press Ctrl+C to stop.")
	case cmd.Bool("bootstrapper"):
		fmt.Printf("%d node(s) %v running alongside the bootstrapper. Press Ctrl+C to stop.\n", len(selected), selected)
	default:
		fmt.Printf("%d node(s) %v running. Press Ctrl+C to stop.\n", len(selected), selected)
	}

	select {}
}

// startBootstrapper runs the committee's bootstrapper in this process,
// listening on the port given in the committee's first bootstrap address.
func startBootstrapper(ctx context.Context, committee *node.Committee, committeeFile, bootstrapKeyFile string) error {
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

	return nil
}

// findSecretFiles returns the committee's secret files keyed by node index,
// as parsed from their secret_N.sc file names.
func findSecretFiles(secretsDir string) (map[int]string, error) {
	matches, err := filepath.Glob(filepath.Join(secretsDir, "secret_*.sc"))
	if err != nil {
		return nil, err
	}

	files := make(map[int]string, len(matches))
	for _, m := range matches {
		numStr := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), "secret_"), ".sc")
		idx, err := strconv.Atoi(numStr)
		if err != nil || idx < 0 {
			continue
		}
		files[idx] = m
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no secret files found in %q", secretsDir)
	}

	return files, nil
}

// selectNodes parses a node selection such as "0-3,5,7-8" into a sorted,
// de-duplicated list of node indices, checking each has a secret file. An
// empty selection selects every available node; "none" selects no nodes
// (useful to run only the bootstrapper).
func selectNodes(selection string, available map[int]string) ([]int, error) {
	selection = strings.TrimSpace(selection)

	if selection == "" || strings.EqualFold(selection, "all") {
		all := make([]int, 0, len(available))
		for idx := range available {
			all = append(all, idx)
		}
		sort.Ints(all)
		return all, nil
	}

	if strings.EqualFold(selection, "none") {
		return nil, nil
	}

	seen := make(map[int]bool)
	for part := range strings.SplitSeq(selection, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		lo, hi, isRange := strings.Cut(part, "-")
		start, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("invalid node selection %q: %q is not a node index or range", selection, part)
		}
		end := start
		if isRange {
			end, err = strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, fmt.Errorf("invalid node selection %q: %q is not a node index or range", selection, part)
			}
		}
		if start < 0 || end < start {
			return nil, fmt.Errorf("invalid node selection %q: bad range %q", selection, part)
		}

		for idx := start; idx <= end; idx++ {
			if _, ok := available[idx]; !ok {
				return nil, fmt.Errorf("node %d selected but has no secret file", idx)
			}
			seen[idx] = true
		}
	}

	if len(seen) == 0 {
		return nil, fmt.Errorf("invalid node selection %q: no nodes selected", selection)
	}

	nodes := make([]int, 0, len(seen))
	for idx := range seen {
		nodes = append(nodes, idx)
	}
	sort.Ints(nodes)

	return nodes, nil
}

// massClient runs client.RunMass against a committee, by default one
// created by createFullCommittee.
func massClient(ctx context.Context, cmd *cli.Command) error {
	dir := cmd.Args().Get(0)

	committeeFile := cmd.String("committee")
	rootKeyFile := cmd.String("root-key")
	if dir == "" && (committeeFile == "" || rootKeyFile == "") {
		return fmt.Errorf("usage: massclient [flags] <committee-dir> (or give both --committee and --root-key)")
	}
	if committeeFile == "" {
		committeeFile = filepath.Join(dir, committeeFileName)
	}
	if rootKeyFile == "" {
		rootKeyFile = filepath.Join(dir, rootIssuerKeyName)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal, restore the default handling so a second one
	// exits immediately (e.g. during the final commit check)
	context.AfterFunc(ctx, stop)

	return client.RunMass(ctx, client.MassConfig{
		CommitteeFile:     committeeFile,
		RootIssuerKeyFile: rootKeyFile,
		Clients:           int(cmd.Int("clients")),
		DevicesPerClient:  int(cmd.Int("devices")),
		Rate:              cmd.Float("rate"),
		Workers:           int(cmd.Int("workers")),
		Settle:            cmd.Duration("settle"),
		Duration:          cmd.Duration("duration"),
		StatsInterval:     cmd.Duration("stats"),
		KeysDir:           cmd.String("keys-dir"),
		ConnectTimeout:    cmd.Duration("connect-timeout"),
		Check:             cmd.Bool("check"),
		CheckNodes:        int(cmd.Int("check-nodes")),
		CheckWait:         cmd.Duration("check-wait"),
	})
}

// runExplorer starts the chain explorer against a committee, by default one
// created by createFullCommittee.
func runExplorer(ctx context.Context, cmd *cli.Command) error {
	committeeFile := cmd.String("committee")
	if committeeFile == "" {
		dir := cmd.Args().Get(0)
		if dir == "" {
			return fmt.Errorf("usage: explorer [flags] <committee-dir> (or give --committee)")
		}
		committeeFile = filepath.Join(dir, committeeFileName)
	}

	return explorer.Run(ctx, explorer.Config{
		CommitteeFile:  committeeFile,
		Nodes:          int(cmd.Int("nodes")),
		Timeout:        cmd.Duration("timeout"),
		RequestTimeout: cmd.Duration("request-timeout"),
		In:             os.Stdin,
		Out:            os.Stdout,
	})
}
