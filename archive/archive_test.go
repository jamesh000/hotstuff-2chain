package archive

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/store"
	"google.golang.org/protobuf/proto"

	pb "github.com/jamesh000/hotstuff-2chain/archivepb"
)

type fixture struct {
	t     *testing.T
	store *store.Store
	sig   crypto.SignatureService
	name  crypto.PublicKey
}

func newFixture(t *testing.T) *fixture {
	s, err := store.NewStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)

	sk, pk := crypto.GenerateKeypair()
	return &fixture{t, s, crypto.NewSignatureService(sk), pk}
}

// chain builds n blocks extending parent, each with one batch, and writes
// the blocks and batches to the store like consensus and the mempool do.
func (f *fixture) chain(parent *consensus.Block, n int) []consensus.Block {
	f.t.Helper()

	blocks := make([]consensus.Block, 0, n)
	for i := range n {
		qc := consensus.GenesisQC()
		round := consensus.Round(1)
		if parent != nil {
			qc = consensus.QC{Hash: parent.Digest(), Round: parent.Round}
			round = parent.Round + 1
		}

		batch := mempool.SerializeBatch(mempool.Batch{[]byte(fmt.Sprintf("tx %d of block %d", i, round))})
		batchDigest := crypto.NewDigest(batch)
		f.store.Write(batchDigest[:], batch)

		b := consensus.NewBlock(qc, nil, f.name, round, []crypto.Digest{batchDigest}, crypto.Digest{}, f.sig)
		data, err := b.Serialize()
		if err != nil {
			f.t.Fatal(err)
		}
		digest := b.Digest()
		f.store.Write(digest[:], data)

		blocks = append(blocks, b)
		parent = &blocks[len(blocks)-1]
	}
	return blocks
}

func (f *fixture) open() *Archive {
	f.t.Helper()
	a, err := open(filepath.Join(f.t.TempDir(), "archive"), *f.store)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { a.Close() })
	return a
}

func (f *fixture) wantTip(a *Archive, height uint64, b *consensus.Block) {
	f.t.Helper()
	want := Tip{Height: height}
	if b != nil {
		want.Digest = b.Digest()
	}
	if got := a.Tip(); got != want {
		f.t.Fatalf("tip = %+v, want %+v", got, want)
	}
}

func request(t *testing.T, a *Archive, req *pb.ArchiveRequest) *pb.ArchiveResponse {
	t.Helper()
	data, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp := &pb.ArchiveResponse{}
	if err := proto.Unmarshal(a.handleRequest(data), resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRunCatchesUpAndForwards(t *testing.T) {
	f := newFixture(t)
	blocks := f.chain(nil, 6)
	a := f.open()

	commits := make(chan consensus.Block, 10)
	out := make(chan consensus.Block, 10)

	// Catch up to block 3, then archive 4, skip 5 (filled from the store
	// when 6 arrives), and ignore a duplicate of 2
	commits <- blocks[3]
	commits <- blocks[5]
	commits <- blocks[1]
	close(commits)

	a.run(blocks[2].Digest(), commits, out)

	f.wantTip(a, 6, &blocks[5])

	var forwarded []crypto.Digest
	for b := range out {
		forwarded = append(forwarded, b.Digest())
	}
	want := []crypto.Digest{blocks[3].Digest(), blocks[5].Digest(), blocks[1].Digest()}
	if fmt.Sprint(forwarded) != fmt.Sprint(want) {
		t.Fatalf("forwarded %v, want %v", forwarded, want)
	}

	for i, b := range blocks {
		height, ok, err := a.db.blockHeight(b.Digest())
		if err != nil || !ok || height != uint64(i+1) {
			t.Fatalf("block %d: height %d, archived %v, err %v", i, height, ok, err)
		}
		batch, err := a.db.batch(b.Payload[0])
		if err != nil || batch == nil {
			t.Fatalf("batch of block %d not archived (err %v)", i, err)
		}
	}
}

func TestCatchUpInChunks(t *testing.T) {
	f := newFixture(t)
	blocks := f.chain(nil, catchUpChunk+10)
	a := f.open()

	if err := a.archive(blocks[len(blocks)-1]); err != nil {
		t.Fatal(err)
	}
	f.wantTip(a, uint64(len(blocks)), &blocks[len(blocks)-1])

	for _, i := range []int{0, catchUpChunk - 1, catchUpChunk, len(blocks) - 1} {
		data, err := a.db.blockAt(uint64(i + 1))
		if err != nil || data == nil {
			t.Fatalf("height %d: missing (err %v)", i+1, err)
		}
		b, err := new(consensus.Block).Deserialize(data)
		if err != nil {
			t.Fatal(err)
		}
		if b.Digest() != blocks[i].Digest() {
			t.Fatalf("height %d holds the wrong block", i+1)
		}
	}
}

func TestArchiveRejectsFork(t *testing.T) {
	f := newFixture(t)
	main := f.chain(nil, 3)
	fork := f.chain(&main[0], 2)
	a := f.open()

	if err := a.archive(main[2]); err != nil {
		t.Fatal(err)
	}
	if err := a.archive(fork[1]); err == nil {
		t.Fatal("a fork of the archived chain was accepted")
	}
	f.wantTip(a, 3, &main[2])
}

func TestTipSurvivesReopen(t *testing.T) {
	f := newFixture(t)
	blocks := f.chain(nil, 2)

	path := filepath.Join(t.TempDir(), "archive")
	a, err := open(path, *f.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.archive(blocks[1]); err != nil {
		t.Fatal(err)
	}
	a.Close()

	a, err = open(path, *f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	f.wantTip(a, 2, &blocks[1])
}

func TestRequests(t *testing.T) {
	f := newFixture(t)
	blocks := f.chain(nil, 5)
	a := f.open()
	if err := a.archive(blocks[4]); err != nil {
		t.Fatal(err)
	}

	tip := request(t, a, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Tip_{Tip: &pb.ArchiveRequest_Tip{}}}).GetTip()
	if tip.GetHeight() != 5 {
		t.Fatalf("tip height %d, want 5", tip.GetHeight())
	}

	resp := request(t, a, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Blocks_{
		Blocks: &pb.ArchiveRequest_Blocks{Start: 2, MaxCount: 2},
	}}).GetBlocks()
	if resp.GetStart() != 2 || len(resp.GetBlocks()) != 2 {
		t.Fatalf("got %d blocks from %d, want 2 from 2", len(resp.GetBlocks()), resp.GetStart())
	}
	for i, data := range resp.GetBlocks() {
		b, err := new(consensus.Block).Deserialize(data)
		if err != nil {
			t.Fatal(err)
		}
		if b.Digest() != blocks[1+i].Digest() {
			t.Fatalf("block at height %d has the wrong digest", 2+i)
		}
	}

	past := request(t, a, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Blocks_{
		Blocks: &pb.ArchiveRequest_Blocks{Start: 6, MaxCount: 10},
	}}).GetBlocks()
	if len(past.GetBlocks()) != 0 {
		t.Fatalf("got %d blocks past the tip", len(past.GetBlocks()))
	}

	unknown := crypto.NewDigest([]byte("unknown"))
	batches := request(t, a, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Batches_{
		Batches: &pb.ArchiveRequest_Batches{Digests: [][]byte{blocks[0].Payload[0][:], unknown[:], blocks[3].Payload[0][:]}},
	}}).GetBatches()
	if len(batches.GetBatches()) != 2 || len(batches.GetMissing()) != 1 {
		t.Fatalf("got %d batches and %d missing, want 2 and 1", len(batches.GetBatches()), len(batches.GetMissing()))
	}
	for _, b := range batches.GetBatches() {
		if crypto.NewDigest(b.GetData()) != crypto.Digest(b.GetDigest()) {
			t.Fatal("batch data does not match its digest")
		}
	}

	errResp := request(t, a, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Blocks_{
		Blocks: &pb.ArchiveRequest_Blocks{Start: 0},
	}})
	if errResp.GetError() == "" {
		t.Fatal("height 0 did not return an error")
	}
}
