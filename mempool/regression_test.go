package mempool

import (
	"testing"
	"time"

	"github.com/jamesh000/hotstuff-2chain/crypto"
)

func TestBatchMakerResetsSizeOnSeal(t *testing.T) {
	bm := batchMaker{
		batchSize:        10,
		currentBatch:     Batch{[]byte("abc")},
		currentBatchSize: 3,
		txMessage:        make(chan quorumWaiterMessage, 1),
	}

	bm.seal()

	if bm.currentBatchSize != 0 {
		t.Fatalf("currentBatchSize after seal = %d, want 0", bm.currentBatchSize)
	}
	if len(bm.currentBatch) != 0 {
		t.Fatalf("currentBatch after seal has %d entries, want 0", len(bm.currentBatch))
	}
}

func TestQuorumWaiterDoesNotBlockOnMissingQuorum(t *testing.T) {
	var pks [4]crypto.PublicKey
	committee := Committee{Authorities: make(map[crypto.PublicKey]Authority)}
	for i := range pks {
		pks[i][0] = byte(i + 1)
		committee.Authorities[pks[i]] = Authority{Stake: 1}
	}

	rx := make(chan quorumWaiterMessage, 4)
	tx := make(chan sealedBatch, 4)
	spawnQuorumWaiter(committee, 1, rx, tx)

	// This batch gathers no replies at all, so it must be abandoned after the
	// dissemination deadline instead of blocking the waiter forever.
	noReply := make([]handler, 3)
	for i := range noReply {
		noReply[i] = handler{name: pks[i+1], h: make(chan []byte)}
	}
	rx <- quorumWaiterMessage{Batch: sealedBatch("first"), Handlers: noReply, cancel: func() {}}

	acks := make([]handler, 3)
	for i := range acks {
		ch := make(chan []byte, 1)
		ch <- ackReply
		acks[i] = handler{name: pks[i+1], h: ch}
	}
	rx <- quorumWaiterMessage{Batch: sealedBatch("second"), Handlers: acks, cancel: func() {}}

	select {
	case b := <-tx:
		if string(b) != "second" {
			t.Fatalf("got batch %q, want second", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("quorum waiter blocked on a batch that did not gather a quorum")
	}
}
