package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
)

func testAuthorities(count int) []crypto.PublicKey {
	keys := make([]crypto.PublicKey, count)
	for i := range keys {
		keys[i][0] = byte(i + 1)
	}
	return keys
}

func testCommittee(keys []crypto.PublicKey) consensus.Committee {
	authorities := make(map[crypto.PublicKey]consensus.Authority, len(keys))
	for _, key := range keys {
		authorities[key] = consensus.Authority{Stake: 1}
	}
	return consensus.Committee{Authorities: authorities, Epoch: 1}
}

func TestSortedAuthorities(t *testing.T) {
	keys := testAuthorities(5)
	authorities := sortedAuthorities(testCommittee(keys))

	if len(authorities) != len(keys) {
		t.Fatalf("got %d authorities, want %d", len(authorities), len(keys))
	}
	for i := 1; i < len(authorities); i++ {
		if bytes.Compare(authorities[i-1][:], authorities[i][:]) >= 0 {
			t.Fatalf("authorities are not sorted: %v before %v", authorities[i-1], authorities[i])
		}
	}
}

func TestBroadcastsForRound(t *testing.T) {
	const rounds = 12

	keys := testAuthorities(5)
	authorities := sortedAuthorities(testCommittee(keys))

	for round := uint64(0); round < rounds; round++ {
		broadcasters := make(map[crypto.PublicKey]bool)
		for _, key := range authorities {
			if broadcastsForRound(authorities, key, round) {
				broadcasters[key] = true
			}
		}

		if len(broadcasters) != commitBroadcasters {
			t.Fatalf("round %d: got %d broadcasters, want %d", round, len(broadcasters), commitBroadcasters)
		}

		start := int(round % uint64(len(authorities)))
		for i := range commitBroadcasters {
			want := authorities[(start+i)%len(authorities)]
			if !broadcasters[want] {
				t.Fatalf("round %d: authority %v is not a broadcaster", round, want)
			}
		}
	}

	for _, count := range []int{1, 2, 3} {
		smallKeys := testAuthorities(count)
		smallAuthorities := sortedAuthorities(testCommittee(smallKeys))
		for round := uint64(0); round < rounds; round++ {
			for _, key := range smallAuthorities {
				if !broadcastsForRound(smallAuthorities, key, round) {
					t.Fatalf("%d authorities, round %d: authority %v should broadcast", count, round, key)
				}
			}
		}
	}

	if broadcastsForRound(nil, keys[0], 0) {
		t.Fatal("no authority should broadcast without a committee")
	}
	if broadcastsForRound(authorities, crypto.PublicKey{0xff}, 0) {
		t.Fatal("an authority outside the committee should not broadcast")
	}
}

func TestProcessBlocksBroadcastsSelectedRounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	newHost := func(bootstrap []string) *network.RoutedHost {
		priv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		host, err := network.NewRoutedHost(ctx, "/ip4/127.0.0.1/tcp/0", priv, bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		return host
	}

	bootstrapHost := newHost(nil)
	publisher := newHost(bootstrapHost.Addrs())
	subscriber := newHost(bootstrapHost.Addrs())

	// Wait for the DHT to come up and locate the publisher.
	var connectErr error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		attemptCtx, cancel := context.WithTimeout(ctx, time.Second)
		connectErr = subscriber.Connect(attemptCtx, publisher.ID())
		cancel()
		if connectErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if connectErr != nil {
		t.Fatalf("failed to connect subscriber to publisher: %v", connectErr)
	}

	pubsub, err := network.NewPubsub(ctx, publisher, CommittedBlocksTopic)
	if err != nil {
		t.Fatalf("failed to create publisher pubsub: %v", err)
	}
	sub, err := network.NewPubsub(ctx, subscriber, CommittedBlocksTopic)
	if err != nil {
		t.Fatalf("failed to create subscriber pubsub: %v", err)
	}

	// Wait for both hosts to see each other's subscription and form a mesh.
	deadline := time.Now().Add(5 * time.Second)
	for len(sub.ListPeers(CommittedBlocksTopic)) == 0 || len(pubsub.ListPeers(CommittedBlocksTopic)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("publisher and subscriber never saw each other on the topic")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)

	keys := testAuthorities(4)
	authorities := sortedAuthorities(testCommittee(keys))
	node := &Node{
		commit:        make(chan consensus.Block, 4),
		name:          authorities[0],
		authorities:   authorities,
		commitsPubsub: pubsub,
	}
	go node.ProcessBlocks()

	sendBlock := func(round consensus.Round) consensus.Block {
		block := consensus.Block{
			Author:    authorities[0],
			Round:     round,
			StateRoot: crypto.Digest{byte(round)},
			Signature: crypto.Signature{byte(round)},
		}
		node.commit <- block
		return block
	}

	receiveBlock := func(want consensus.Block) {
		t.Helper()
		nextCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		data, err := sub.Next(nextCtx)
		if err != nil {
			t.Fatalf("failed to receive block at round %d: %v", want.Round, err)
		}
		got, err := new(consensus.Block).Deserialize(data)
		if err != nil {
			t.Fatalf("failed to deserialize broadcast block: %v", err)
		}
		if got.Round != want.Round || got.Digest() != want.Digest() {
			t.Fatalf("got block %v, want %v", *got, want)
		}
	}

	// With four authorities, round 0 includes authorities[0] and round 1 does
	// not; round 2 includes it again.
	receiveBlock(sendBlock(0))

	notBroadcast := sendBlock(1)
	quietCtx, cancelQuiet := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelQuiet()
	if data, err := sub.Next(quietCtx); err == nil {
		got, err := new(consensus.Block).Deserialize(data)
		if err != nil {
			t.Fatalf("failed to deserialize unexpected block: %v", err)
		}
		t.Fatalf("received block %v, but round %d should not be broadcast", got, notBroadcast.Round)
	}

	receiveBlock(sendBlock(2))
}
