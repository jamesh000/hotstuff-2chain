package mempool

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jamesh000/hotstuff-2chain/crypto"
)

// replyRecorder is a msgio.WriteCloser that records replies.
type replyRecorder struct {
	replies [][]byte
}

func (r *replyRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (r *replyRecorder) Close() error                { return nil }
func (r *replyRecorder) WriteMsg(p []byte) error {
	r.replies = append(r.replies, append([]byte{}, p...))
	return nil
}

// testValidator accepts transactions starting with 'v'.
func testValidator(tx []byte) error {
	if len(tx) == 0 || tx[0] != 'v' {
		return errors.New("invalid")
	}
	return nil
}

func batchMsg(t *testing.T, txs ...string) []byte {
	t.Helper()
	batch := make(Batch, 0, len(txs))
	for _, tx := range txs {
		batch = append(batch, []byte(tx))
	}
	data, err := batchMessage{SerializeBatch(batch)}.serializeMempoolMessage()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBatchValidation(t *testing.T) {
	processor := make(chan sealedBatch, 10)
	helper := make(chan helperRequest, 10)
	h := mempoolReceiverHandler{helper, processor, testValidator}
	w := &replyRecorder{}

	// valid batch: acked and stored
	if err := h.Dispatch(w, batchMsg(t, "v1", "v2")); err != nil {
		t.Fatal(err)
	}
	// one invalid transaction rejects the whole batch
	if err := h.Dispatch(w, batchMsg(t, "v1", "x", "v3")); err != nil {
		t.Fatal(err)
	}
	// requests are still acked
	req, err := requestMessage{missing: []crypto.Digest{{1}}, origin: crypto.PublicKey{}}.serializeMempoolMessage()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Dispatch(w, req); err != nil {
		t.Fatal(err)
	}

	want := [][]byte{ackReply, nackReply, ackReply}
	if len(w.replies) != len(want) {
		t.Fatalf("got %d replies, want %d", len(w.replies), len(want))
	}
	for i := range want {
		if !bytes.Equal(w.replies[i], want[i]) {
			t.Fatalf("reply %d = %q, want %q", i, w.replies[i], want[i])
		}
	}

	if len(processor) != 1 {
		t.Fatalf("%d batches processed, want 1", len(processor))
	}
	if batch, _ := DeserializeBatch(<-processor); len(batch) != 2 {
		t.Fatal("wrong batch processed")
	}
	if len(helper) != 1 {
		t.Fatal("request not forwarded to the helper")
	}

	// malformed messages get exactly one reply and an error
	w.replies = nil
	if err := h.Dispatch(w, []byte{0xFF, 0xFF}); err == nil {
		t.Fatal("malformed message accepted")
	}
	if len(w.replies) != 1 || isAck(w.replies[0]) {
		t.Fatal("malformed message not nacked")
	}
}

func TestClientTransactionValidation(t *testing.T) {
	batchMaker := make(chan Transaction, 10)
	h := txReceiverHandler{batchMaker, testValidator}
	w := &replyRecorder{}

	for _, tx := range []string{"v1", "x", "", "v2"} {
		if err := h.Dispatch(w, []byte(tx)); err != nil {
			t.Fatal(err)
		}
	}

	if len(batchMaker) != 2 {
		t.Fatalf("%d transactions batched, want 2", len(batchMaker))
	}
}
