package client

import (
	"testing"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/mempool"
)

func newTestTracker(base archive.Tip) *commitTracker {
	return &commitTracker{
		base:    base,
		pending: make(map[txID]pendingTx),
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

func mustKey(t *testing.T) UserKey {
	t.Helper()
	k, err := GenerateUserKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCommitTrackerMatchesByNonce(t *testing.T) {
	root, alice, bob := mustKey(t), mustKey(t), mustKey(t)
	d := execution.DeviceID{1}

	base := archive.Tip{Height: 41, Digest: crypto.NewDigest([]byte("base"))}
	tr := newTestTracker(base)

	reg := execution.NewDeviceRegistration(root.Private, 5, d, alice.ID)
	// Identical but for the nonce, so they are distinct transactions
	grant1 := execution.NewPermissionGrant(alice.Private, 5, bob.ID, d, execution.PermAccess)
	grant2 := execution.NewPermissionGrant(alice.Private, 6, bob.ID, d, execution.PermAccess)
	lost := execution.NewPermissionRevocation(alice.Private, 7, bob.ID, d, execution.PermAccess)
	failed := execution.NewPermissionRevocation(alice.Private, 8, bob.ID, d, execution.PermAccess)
	// Uses the same nonce as one of alice's, but is bob's
	other := execution.NewPermissionGrant(bob.Private, 6, alice.ID, d, execution.PermAccess)

	tr.record(kindRegistration, reg)
	for _, tx := range []execution.Transaction{grant1, grant2, lost, failed} {
		tr.record(kindTransaction, tx)
	}
	tr.unrecord(failed)

	batches := make(map[crypto.Digest][]byte)
	b1 := block(base.Digest, 50, batches, [][]byte{reg.Serialize(), grant1.Serialize(), other.Serialize(), {0xFF}})
	// The same batch committed again, and a resent copy, don't count twice
	b2 := block(b1.Digest(), 51, batches,
		[][]byte{reg.Serialize(), grant1.Serialize(), other.Serialize(), {0xFF}},
		[][]byte{grant1.Serialize()})
	empty := block(b2.Digest(), 52, batches)
	if err := tr.Append([]consensus.Block{b1, b2, empty}, batches); err != nil {
		t.Fatal(err)
	}

	s := tr.status()
	if s.height != base.Height+3 {
		t.Errorf("height %d, want %d", s.height, base.Height+3)
	}
	if s.sent != [numKinds]uint64{1, 3} || s.committed != [numKinds]uint64{1, 1} {
		t.Errorf("sent %v committed %v, want [1 3] and [1 1]", s.sent, s.committed)
	}
	if s.oldest.IsZero() {
		t.Error("no pending transaction reported")
	}

	// grant2 commits later; the failed send was never sent
	b3 := block(empty.Digest(), 53, batches, [][]byte{grant2.Serialize(), failed.Serialize()})
	if err := tr.Append([]consensus.Block{b3}, batches); err != nil {
		t.Fatal(err)
	}
	s = tr.status()
	if s.committed != [numKinds]uint64{1, 2} {
		t.Errorf("committed %v, want [1 2]", s.committed)
	}
	if len(tr.pending) != 1 {
		t.Errorf("%d pending, want only the lost transaction", len(tr.pending))
	} else if _, ok := tr.pending[idOf(lost)]; !ok {
		t.Error("the lost transaction is not pending")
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

func TestCommitTrackerNonceConflicts(t *testing.T) {
	alice, bob := mustKey(t), mustKey(t)
	d := execution.DeviceID{1}
	base := archive.Tip{Height: 3}
	tr := newTestTracker(base)

	sent := execution.NewPermissionGrant(alice.Private, 9, bob.ID, d, execution.PermAccess)
	tr.record(kindTransaction, sent)

	// A forgery with alice's nonce doesn't use it, so hers still can commit
	forged := sent
	forged.Permission = execution.PermChperm
	// Another transaction alice signed with the same nonce (say, by a second
	// client using her key) uses it first, so hers never commits
	rival := execution.NewPermissionGrant(alice.Private, 9, bob.ID, d, execution.PermChperm)

	batches := make(map[crypto.Digest][]byte)
	b1 := block(base.Digest, 4, batches, [][]byte{forged.Serialize()})
	b2 := block(b1.Digest(), 5, batches, [][]byte{rival.Serialize(), sent.Serialize()})
	if err := tr.Append([]consensus.Block{b1}, batches); err != nil {
		t.Fatal(err)
	}
	if s := tr.status(); s.committed[kindTransaction] != 0 || s.conflicts[kindTransaction] != 0 || len(tr.pending) != 1 {
		t.Fatalf("after a forgery: committed %v conflicts %v", s.committed, s.conflicts)
	}
	if err := tr.Append([]consensus.Block{b2}, batches); err != nil {
		t.Fatal(err)
	}
	if s := tr.status(); s.committed[kindTransaction] != 0 || s.conflicts[kindTransaction] != 1 || len(tr.pending) != 0 {
		t.Fatalf("after a conflict: committed %v conflicts %v", s.committed, s.conflicts)
	}
}

func TestCommitTrackerRejectsBadAppend(t *testing.T) {
	alice := mustKey(t)
	tx := execution.NewPermissionGrant(alice.Private, 1, mustKey(t).ID, execution.DeviceID{1}, execution.PermAccess)

	base := archive.Tip{Height: 7, Digest: crypto.NewDigest([]byte("base"))}
	tr := newTestTracker(base)
	tr.record(kindTransaction, tx)

	batches := make(map[crypto.Digest][]byte)
	good := block(base.Digest, 9, batches, [][]byte{tx.Serialize()})
	unlinked := block(crypto.NewDigest([]byte("elsewhere")), 10, batches)
	if err := tr.Append([]consensus.Block{good, unlinked}, batches); err == nil {
		t.Fatal("accepted a block that does not extend the chain")
	}

	missing := block(base.Digest, 9, map[crypto.Digest][]byte{}, [][]byte{tx.Serialize()})
	if err := tr.Append([]consensus.Block{missing}, map[crypto.Digest][]byte{}); err == nil {
		t.Fatal("accepted a block with a missing batch")
	}

	// Failed appends change nothing
	if tr.Height() != base.Height || tr.status().committed[kindTransaction] != 0 || len(tr.pending) != 1 {
		t.Fatal("a failed append changed the tracker")
	}
}
