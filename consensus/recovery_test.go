package consensus

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution/testexec"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/state"
	"github.com/jamesh000/hotstuff-2chain/store"
)

func newRecoveryCore(s store.Store, client state.Client, commitCh chan Block) *Core {
	return &Core{
		store:       s,
		stateDriver: NewStateDriver(client),
		synchronizer: Synchronizer{
			store:        s,
			innerChannel: make(chan Block, CHANNEL_CAPACITY),
		},
		mempoolDriver: MempoolDriver{
			store:           s,
			txMempool:       make(chan mempool.ConsensusMessage, CHANNEL_CAPACITY),
			txPayloadWaiter: make(chan PayloadWaiterMessage, CHANNEL_CAPACITY),
		},
		txCommit:     commitCh,
		round:        1,
		highQC:       GenesisQC(),
		timer:        NewTimer(60_000),
		aggregator:   NewAggregator(Committee{}),
		pendingVotes: make(map[crypto.Digest][]pendingVote),
		executed:     make(map[crypto.Digest]Round),
	}
}

func mustRoot(t *testing.T, client state.Client, b Block) crypto.Digest {
	t.Helper()
	select {
	case r := <-client.Root(b.Digest(), b.Round):
		if r.Err != nil {
			t.Fatalf("root of round %v: %v", b.Round, r.Err)
		}
		return r.Root
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for the root of round %v", b.Round)
		return crypto.Digest{}
	}
}

func waitTip(t *testing.T, client state.Client, round Round) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for client.Tip().Round != round {
		if time.Now().After(deadline) {
			t.Fatalf("state tip is at round %v, want %v", client.Tip().Round, round)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func drainCommits(ch chan Block) []Round {
	rounds := make([]Round, 0)
	for {
		select {
		case b := <-ch:
			rounds = append(rounds, b.Round)
		default:
			return rounds
		}
	}
}

// TestRestore runs a node until it has committed part of a chain, restarts
// it, and checks that it resumes with its consensus state, re-executes the
// uncommitted blocks and finishes the commit it was in the middle of.
func TestRestore(t *testing.T) {
	dir := t.TempDir()
	s, err := store.NewStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	statePath := filepath.Join(dir, "state")
	client, err := state.Spawn(statePath, *s, testexec.TestExecutor{})
	if err != nil {
		t.Fatal(err)
	}

	// Chain of rounds 1..4, each block incrementing an account
	var account crypto.PublicKey
	account[0] = 1
	batch := mempool.SerializeBatch(mempool.Batch{testexec.NewIncrementTransaction(account).Serialize()})
	batchDigest := crypto.NewDigest(batch)
	s.Write(batchDigest[:], batch)

	chain := make([]Block, 0, 4)
	qc := GenesisQC()
	for r := Round(1); r <= 4; r++ {
		b := Block{Qc: qc, Round: r, Payload: []crypto.Digest{batchDigest}}
		data, err := b.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		d := b.Digest()
		s.Write(d[:], data)
		chain = append(chain, b)
		qc = QC{Hash: d, Round: r}
	}

	// Before the restart: everything executed, only round 1 committed (as if
	// the node stopped before the commits of rounds 2 and 3 reached the
	// state), voted in round 5 with a QC for round 4.
	commits := make(chan Block, CHANNEL_CAPACITY)
	c := newRecoveryCore(*s, *client, commits)
	if err := c.restore(); err != nil {
		t.Fatal(err)
	}
	for i := range chain {
		if err := c.execute(&chain[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.commit(chain[0]); err != nil {
		t.Fatal(err)
	}
	c.processQC(&QC{Hash: chain[3].Digest(), Round: 4})
	c.increaseLastVotedRound(5)
	if err := c.persist(true); err != nil {
		t.Fatal(err)
	}

	roots := make([]crypto.Digest, len(chain))
	for i, b := range chain {
		roots[i] = mustRoot(t, *client, b)
	}
	waitTip(t, *client, 1)
	client.Close()

	// Restart
	client, err = state.Spawn(statePath, *s, testexec.TestExecutor{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	commits = make(chan Block, CHANNEL_CAPACITY)
	c = newRecoveryCore(*s, *client, commits)
	if err := c.restore(); err != nil {
		t.Fatal(err)
	}

	if c.round != 5 || c.lastVotedRound != 5 || c.highQC.Round != 4 || c.highQC.Hash != chain[3].Digest() {
		t.Fatalf("restored round %v, last voted round %v, high QC %v", c.round, c.lastVotedRound, c.highQC)
	}

	// Rounds 2 and 3 are committed again
	waitTip(t, *client, 3)
	if got := drainCommits(commits); len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("committed rounds %v after restart, want [2 3]", got)
	}

	// Round 4 was re-executed to the same state
	if root := mustRoot(t, *client, chain[3]); root != roots[3] {
		t.Fatalf("root of round 4 is %v after restart, want %v", root, roots[3])
	}

	// We must not vote again in round 5
	if vote := c.make_vote(&Block{Qc: QC{Hash: chain[3].Digest(), Round: 4}, Round: 5}); vote != nil {
		t.Fatal("voted twice in round 5")
	}

	// New blocks extend the restored chain
	next := Block{Qc: QC{Hash: chain[3].Digest(), Round: 4}, Round: 6, Payload: []crypto.Digest{batchDigest}}
	if err := c.execute(&next); err != nil {
		t.Fatal(err)
	}
	mustRoot(t, *client, next)
}

// TestRestoreExecutesAncestors checks that after a restart a block whose
// ancestors have not been executed yet (e.g. they were certified by a QC the
// node never saw before stopping) gets its ancestors executed first.
func TestRestoreExecutesAncestors(t *testing.T) {
	dir := t.TempDir()
	s, err := store.NewStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	client, err := state.Spawn(filepath.Join(dir, "state"), *s, testexec.TestExecutor{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	chain := make([]Block, 0, 3)
	qc := GenesisQC()
	for r := Round(1); r <= 3; r++ {
		b := Block{Qc: qc, Round: r}
		data, err := b.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		d := b.Digest()
		s.Write(d[:], data)
		chain = append(chain, b)
		qc = QC{Hash: d, Round: r}
	}

	c := newRecoveryCore(*s, *client, make(chan Block, CHANNEL_CAPACITY))
	if err := c.restore(); err != nil {
		t.Fatal(err)
	}

	if err := c.execute(&chain[2]); err != nil {
		t.Fatal(err)
	}
	for _, b := range chain {
		mustRoot(t, *client, b)
	}
}

func TestPersistentStateRoundTrip(t *testing.T) {
	var voter crypto.PublicKey
	voter[0] = 7

	states := []persistentState{
		{round: 1, highQC: GenesisQC()},
		{
			round:          12,
			lastVotedRound: 11,
			highQC:         QC{Hash: crypto.NewDigest([]byte("b")), Round: 9, Voters: []crypto.PublicKey{voter}},
			lastTC:         &TC{Round: 11, Votes: []authorityTimeoutRound{{voter, 9}}},
		},
	}

	for _, want := range states {
		data, err := want.serialize()
		if err != nil {
			t.Fatal(err)
		}
		got, err := deserializePersistentState(data)
		if err != nil {
			t.Fatal(err)
		}

		if got.round != want.round || got.lastVotedRound != want.lastVotedRound ||
			got.highQC.Hash != want.highQC.Hash || got.highQC.Round != want.highQC.Round ||
			len(got.highQC.Voters) != len(want.highQC.Voters) {
			t.Fatalf("round trip of %+v gave %+v", want, *got)
		}
		if want.highQC.IsGenesisQC() != got.highQC.IsGenesisQC() {
			t.Fatalf("genesis QC not preserved")
		}
		if (want.lastTC == nil) != (got.lastTC == nil) ||
			(want.lastTC != nil && (got.lastTC.Round != want.lastTC.Round || len(got.lastTC.Votes) != 1 || got.lastTC.Votes[0] != want.lastTC.Votes[0])) {
			t.Fatalf("round trip of TC %v gave %v", want.lastTC, got.lastTC)
		}
	}
}
