package node_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/client"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/explorer"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	"github.com/jamesh000/hotstuff-2chain/testutil"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
)

// TestCommitteeCommitsSubmittedTransactions spins up a whole committee
// (bootstrapper + every node), submits a handful of transactions through a
// plain client, and checks that every node of the committee eventually
// commits all of them.
func TestCommitteeCommitsSubmittedTransactions(t *testing.T) {
	const numNodes = 4

	bootstrapAddrs, err := testutil.CreateBootstrap(t)
	if err != nil {
		t.Fatalf("failed to create bootstrap node: %v", err)
	}

	committeeFile, secretFiles, err := testutil.CreateConfig(t, numNodes, bootstrapAddrs)
	if err != nil {
		t.Fatalf("failed to create committee config: %v", err)
	}

	nodes := make([]*node.Node, 0, len(secretFiles))
	for i, secretFile := range secretFiles {
		storePath := filepath.Join(t.TempDir(), fmt.Sprintf("store_%d", i))
		n, err := node.NewNode(committeeFile, secretFile, storePath, nil)
		if err != nil {
			t.Fatalf("failed to start node %d: %v", i, err)
		}
		nodes = append(nodes, n)
	}

	// The set of transactions we expect every node to eventually commit: the
	// root issuer registers a device to each user, who grants access to the
	// next user.
	rootIssuer, err := testutil.RootIssuerKey(committeeFile)
	if err != nil {
		t.Fatalf("failed to load root issuer key: %v", err)
	}

	users := make([]client.UserKey, numNodes)
	for i := range users {
		if users[i], err = client.GenerateUserKey(); err != nil {
			t.Fatal(err)
		}
	}

	// The grants are submitted once the registrations have committed: a
	// grant executed first would fail, using up its nonce for good
	registrations := make([]execution.Transaction, 0, numNodes)
	grants := make([]execution.Transaction, 0, numNodes)
	for i, user := range users {
		var device execution.DeviceID
		device[0] = byte(i + 1)
		next := users[(i+1)%len(users)].ID
		// The root issuer's registrations need distinct nonces; each user
		// issues only one transaction
		registrations = append(registrations, execution.NewDeviceRegistration(rootIssuer.Private, uint64(i), device, user.ID))
		grants = append(grants, execution.NewPermissionGrant(user.Private, 0, next, device, execution.PermAccess))
	}
	want := append(append([]execution.Transaction{}, registrations...), grants...)

	// A transaction with a bad signature, which the mempool must drop
	forged := execution.NewDeviceRegistration(users[0].Private, 0, execution.DeviceID{0xFF}, users[0].ID)
	forged.Issuer = rootIssuer.ID

	// Track, per node, which of the wanted transactions have been committed.
	seen := make([]map[execution.Transaction]bool, len(nodes))
	var mu sync.Mutex
	for i, n := range nodes {
		seen[i] = make(map[execution.Transaction]bool)
		go func(i int, n *node.Node) {
			for block := range n.Commits() {
				for _, digest := range block.Payload {
					txs, err := n.BatchTransactions(digest)
					if err != nil {
						t.Logf("node %d: %v", i, err)
						continue
					}
					mu.Lock()
					for _, tx := range txs {
						seen[i][tx] = true
					}
					mu.Unlock()
				}
			}
		}(i, n)
	}

	// Submit the transactions through a plain client host.
	committee, err := node.ReadJSON[node.Committee](committeeFile)
	if err != nil {
		t.Fatalf("failed to load committee: %v", err)
	}

	clientPriv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate client key: %v", err)
	}

	clientHost, err := network.NewRoutedHost(context.Background(), "/ip4/0.0.0.0/tcp/0", clientPriv, bootstrapAddrs)
	if err != nil {
		t.Fatalf("failed to start client host: %v", err)
	}

	sender := network.NewSimpleSender(*clientHost, "client")
	_, addresses := committee.Mempool.BroadcastAddresses(crypto.PublicKey{})

	// submit sends txs (and the forgery) and waits until every node has
	// committed them
	submit := func(txs []execution.Transaction) {
		broadcastAll := func() {
			for _, tx := range txs {
				sender.LuckyBroadcast(addresses, tx.Serialize(), uint(len(addresses)))
			}
			sender.LuckyBroadcast(addresses, forged.Serialize(), uint(len(addresses)))
		}

		broadcastAll()

		allCommitted := func() bool {
			mu.Lock()
			defer mu.Unlock()
			for i := range nodes {
				for _, tx := range txs {
					if !seen[i][tx] {
						return false
					}
				}
			}
			return true
		}

		deadline := time.Now().Add(60 * time.Second)
		resendTicker := time.NewTicker(3 * time.Second)
		defer resendTicker.Stop()

		for !allCommitted() {
			if time.Now().After(deadline) {
				mu.Lock()
				for i := range nodes {
					for _, tx := range txs {
						if !seen[i][tx] {
							t.Errorf("node %d never committed %v", i, tx)
						}
					}
				}
				mu.Unlock()
				t.Fatalf("timed out waiting for all transactions to be committed")
			}

			select {
			case <-resendTicker.C:
				// Resend in case a transaction never reached any node (e.g.
				// the client dialed a peer before it was reachable). Copies
				// committed after the first are rejected for reusing its
				// nonce.
				broadcastAll()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}

	submit(registrations)
	submit(grants)

	// Blocks reach Commits only once archived, so every node's archive now
	// holds the transactions. Download the chain from all of them and
	// rebuild the state.
	archiveClient := archive.NewClient(*clientHost)
	archiveClient.RequestTimeout = 10 * time.Second
	defer archiveClient.Close()

	syncer := &explorer.Syncer{Client: archiveClient, Nodes: addresses, Sample: len(addresses), Timeout: 20 * time.Second}
	chain := explorer.NewChain(committee.RootIssuer)
	result, err := syncer.Sync(context.Background(), chain)
	if err != nil {
		t.Fatalf("downloading the chain from the archives failed: %v", err)
	}
	if len(result.Tips) != len(addresses) {
		t.Errorf("%d of %d archives answered (warnings: %v)", len(result.Tips), len(addresses), result.Warnings)
	}
	if chain.RootMismatches != 0 {
		t.Errorf("%d blocks' state roots do not match the replayed state", chain.RootMismatches)
	}

	applied := make(map[execution.Transaction]int)
	for _, b := range chain.Blocks {
		for _, e := range b.Txs {
			if e.Tx != nil && e.Result.Applied() {
				applied[*e.Tx]++
			}
		}
	}
	for _, tx := range want {
		if applied[tx] != 1 {
			t.Errorf("the replayed chain applied %v %d times, want once", tx, applied[tx])
		}
	}

	index := chain.IndexAt(chain.Versions() - 1)
	for i, user := range users {
		var device execution.DeviceID
		device[0] = byte(i + 1)
		next := users[(i+1)%len(users)].ID
		if index.Owners[device] != user.ID {
			t.Errorf("device %v is not owned by user %d in the rebuilt state", device, i)
		}
		if got := index.UserPerms[next][device]; got != execution.FlagAccess {
			t.Errorf("user %d has %v on device %v in the rebuilt state, want access", (i+1)%len(users), got, device)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for i := range nodes {
		if seen[i][forged] {
			t.Errorf("node %d committed a transaction with a bad signature", i)
		}
	}
}
