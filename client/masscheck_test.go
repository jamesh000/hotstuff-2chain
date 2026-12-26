package client

import (
	"testing"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/mempool"
)

func newTestTracker(base archive.Tip) *commitTracker {
	return &commitTracker{
		base:      base,
		pending:   make(map[crypto.Digest]*pendingTx),
		seenBatch: make(map[crypto.Digest]bool),
	}
}

// block makes a block extending parent with one batch per entry of txs,
// adding the batches to batches.
func block(parent crypto.Digest, round consensus.Round, batches map[crypto.Digest][]byte, txs ...[][]byte) consensus.Block {
	b := consensus.Block{Qc: consensus.QC{Hash: parent}, Round: round}
	for _, batchTxs := range txs {
		var batch mempool.Batch
		for _, tx := range batchTxs {
			batch = append(batch, mempool.Transaction(tx))
		}
		data := mempool.SerializeBatch(batch)
		d := crypto.NewDigest(data)
		batches[d] = data
		b.Payload = append(b.Payload, d)
	}
	return b
}

func TestCommitTrackerCountsSentTransactions(t *testing.T) {
	base := archive.Tip{Height: 41, Digest: crypto.NewDigest([]byte("base"))}
	tr := newTestTracker(base)

	reg := []byte("registration")
	a, b, dup := []byte("tx a"), []byte("tx b"), []byte("sent twice")
	lost := []byte("never committed")
	failed := []byte("send failed")

	tr.record(kindRegistration, reg)
	tr.record(kindTransaction, a)
	tr.record(kindTransaction, b)
	tr.record(kindTransaction, dup)
	tr.record(kindTransaction, dup)
	tr.record(kindTransaction, lost)
	tr.unrecord(tr.record(kindTransaction, failed))

	batches := make(map[crypto.Digest][]byte)
	b1 := block(base.Digest, 50, batches, [][]byte{reg, a, []byte("someone else's")})
	// The same batch committed again must not count its transactions twice
	b2 := block(b1.Digest(), 51, batches, [][]byte{dup}, [][]byte{reg, a, []byte("someone else's")})
	empty := block(b2.Digest(), 52, batches)
	if err := tr.Append([]consensus.Block{b1, b2, empty}, batches); err != nil {
		t.Fatal(err)
	}

	s := tr.status()
	if s.height != base.Height+3 {
		t.Errorf("height %d, want %d", s.height, base.Height+3)
	}
	if s.sent != [numKinds]uint64{1, 5} || s.committed != [numKinds]uint64{1, 2} {
		t.Errorf("sent %v committed %v, want [1 5] and [1 2]", s.sent, s.committed)
	}
	if s.oldest.IsZero() {
		t.Error("no pending transaction reported")
	}

	// The second copy and b commit later; the failed send was never sent
	b3 := block(empty.Digest(), 53, batches, [][]byte{b, dup, dup, failed})
	if err := tr.Append([]consensus.Block{b3}, batches); err != nil {
		t.Fatal(err)
	}
	s = tr.status()
	if s.committed != [numKinds]uint64{1, 4} {
		t.Errorf("committed %v, want [1 4]", s.committed)
	}
	if len(tr.pending) != 1 || tr.pending[crypto.NewDigest(lost)] == nil {
		t.Errorf("pending %v, want only the lost transaction", tr.pending)
	}

	if d, ok := tr.DigestAt(base.Height); !ok || d != base.Digest {
		t.Error("base digest not known")
	}
	if d, ok := tr.DigestAt(base.Height + 4); !ok || d != b3.Digest() {
		t.Error("tip digest wrong")
	}
	if _, ok := tr.DigestAt(base.Height - 1); ok {
		t.Error("digest below the base reported as known")
	}
}

func TestCommitTrackerRejectsBadAppend(t *testing.T) {
	base := archive.Tip{Height: 7, Digest: crypto.NewDigest([]byte("base"))}
	tr := newTestTracker(base)
	tr.record(kindTransaction, []byte("tx"))

	batches := make(map[crypto.Digest][]byte)
	good := block(base.Digest, 9, batches, [][]byte{[]byte("tx")})
	unlinked := block(crypto.NewDigest([]byte("elsewhere")), 10, batches)
	if err := tr.Append([]consensus.Block{good, unlinked}, batches); err == nil {
		t.Fatal("accepted a block that does not extend the chain")
	}

	missing := block(base.Digest, 9, map[crypto.Digest][]byte{}, [][]byte{[]byte("tx")})
	if err := tr.Append([]consensus.Block{missing}, map[crypto.Digest][]byte{}); err == nil {
		t.Fatal("accepted a block with a missing batch")
	}

	// Failed appends change nothing
	if tr.Height() != base.Height || tr.status().committed[kindTransaction] != 0 || len(tr.seenBatch) != 0 {
		t.Fatal("a failed append changed the tracker")
	}
}
