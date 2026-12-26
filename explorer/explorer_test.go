package explorer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/mempool"
)

type user struct {
	key ed25519.PrivateKey
	id  execution.UserID
}

func newUser(t *testing.T) user {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := execution.UserIDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return user{priv, id}
}

var testNonce atomic.Uint64

// nextNonce returns a nonce no other test transaction uses.
func nextNonce() uint64 {
	return testNonce.Add(1)
}

func device(i byte) execution.DeviceID {
	var d execution.DeviceID
	d[0] = i
	return d
}

// builder appends blocks to a chain the way nodes would build them: each
// block's state root is the state after its parent.
type builder struct {
	t     *testing.T
	chain *Chain
	sig   crypto.SignatureService
	name  crypto.PublicKey
	round consensus.Round
}

func newBuilder(t *testing.T, root user) *builder {
	sk, pk := crypto.GenerateKeypair()
	return &builder{t: t, chain: NewChain(root.id), sig: crypto.NewSignatureService(sk), name: pk}
}

func (b *builder) block(txs ...execution.Transaction) *BlockEntry {
	b.t.Helper()

	batches := make(map[crypto.Digest][]byte)
	var payload []crypto.Digest
	if len(txs) > 0 {
		raw := make(mempool.Batch, len(txs))
		for i, tx := range txs {
			raw[i] = tx.Serialize()
		}
		data := mempool.SerializeBatch(raw)
		d := crypto.NewDigest(data)
		batches[d] = data
		payload = []crypto.Digest{d}
	}

	qc := consensus.GenesisQC()
	stateRoot := crypto.Digest(b.chain.root)
	if tip := b.chain.Block(b.chain.Height()); tip != nil {
		qc = consensus.QC{Hash: tip.Digest, Round: tip.Block.Round}
		stateRoot = tip.PostRoot
	}
	b.round++

	block := consensus.NewBlock(qc, nil, b.name, b.round, payload, stateRoot, b.sig)
	if err := b.chain.Append([]consensus.Block{block}, batches); err != nil {
		b.t.Fatal(err)
	}
	return b.chain.Block(b.chain.Height())
}

func wantFlags(t *testing.T, ix *Index, u user, d execution.DeviceID, want execution.Flags) {
	t.Helper()
	if got := ix.UserPerms[u.id][d]; got != want {
		t.Fatalf("flags of user on %v = %v, want %v", d, got, want)
	}
	if got := ix.DevicePerms[d][u.id]; got != want {
		t.Fatalf("device view of user on %v = %v, want %v", d, got, want)
	}
}

func TestReplayAndIndexVersions(t *testing.T) {
	root, alice, bob, carol := newUser(t), newUser(t), newUser(t), newUser(t)
	b := newBuilder(t, root)

	b1 := b.block(
		execution.NewDeviceRegistration(root.key, nextNonce(), device(1), alice.id),
		execution.NewDeviceRegistration(root.key, nextNonce(), device(2), bob.id),
		execution.NewDeviceRegistration(alice.key, nextNonce(), device(3), alice.id), // not the root issuer
	)
	b2 := b.block()
	b3 := b.block(
		execution.NewPermissionGrant(alice.key, nextNonce(), carol.id, device(1), execution.PermAccess),
		execution.NewPermissionGrant(alice.key, nextNonce(), carol.id, device(1), execution.PermChperm),
		execution.NewPermissionGrant(alice.key, nextNonce(), carol.id, device(1), execution.PermAccess), // already held
	)
	b4 := b.block(
		execution.NewPermissionRevocation(alice.key, nextNonce(), carol.id, device(1), execution.PermAccess),
		execution.NewPermissionRevocation(alice.key, nextNonce(), carol.id, device(1), execution.PermChperm),
	)
	b5 := b.block(
		execution.NewPermissionGrant(bob.key, nextNonce(), bob.id, device(2), execution.PermAccess), // own record
	)
	b.block()

	if b.chain.RootMismatches != 0 {
		t.Fatalf("%d root mismatches", b.chain.RootMismatches)
	}
	for _, e := range b.chain.Blocks {
		if !e.PreRootOK {
			t.Fatalf("block %d: state root does not match", e.Height)
		}
	}

	if b1.Applied != 2 || b1.Skipped() != 1 || b1.Txs[2].Result.Applied() {
		t.Fatalf("block 1: %d applied, %d skipped", b1.Applied, b1.Skipped())
	}
	if b3.Applied != 2 || b3.Txs[2].Result.Err == nil {
		t.Fatalf("block 3: %d applied", b3.Applied)
	}

	// Only blocks with applied transactions create versions
	wantVersions := map[uint64]int{1: 1, 2: 1, 3: 2, 4: 3, 5: 3, 6: 3}
	for h, v := range wantVersions {
		if got := b.chain.Block(h).Version; got != v {
			t.Errorf("block %d: version %d, want %d", h, got, v)
		}
	}
	if b.chain.Versions() != 4 {
		t.Fatalf("versions = %d, want 4", b.chain.Versions())
	}

	// State after block 3: carol holds access|chperm on device 1
	ix := b.chain.IndexAt(b3.Version)
	wantFlags(t, ix, carol, device(1), execution.FlagAccess|execution.FlagChperm)
	wantFlags(t, ix, alice, device(1), execution.FlagOwner)
	if len(ix.Users()) != 4 || ix.Users()[0] != root.id {
		t.Fatalf("users after block 3 = %d (root first: %v), want 4", len(ix.Users()), ix.Users()[0] == root.id)
	}
	if len(ix.Devices()) != 2 {
		t.Fatalf("devices = %d, want 2", len(ix.Devices()))
	}

	// After block 4 every permission of carol's is revoked, so she's gone
	ix = b.chain.IndexAt(b4.Version)
	if _, ok := ix.UserPerms[carol.id]; ok {
		t.Fatal("carol is still in the index after losing every permission")
	}
	if len(ix.Users()) != 3 {
		t.Fatalf("users after block 4 = %d, want 3", len(ix.Users()))
	}

	// Going back rebuilds the older version
	ix = b.chain.IndexAt(b2.Version)
	if len(ix.Users()) != 3 || ix.Owners[device(2)] != bob.id {
		t.Fatalf("users after block 2 = %d, want 3", len(ix.Users()))
	}
	if _, ok := ix.UserPerms[carol.id]; ok {
		t.Fatal("carol is in the index before being granted anything")
	}

	if b5.Applied != 0 {
		t.Fatal("changing one's own record was applied")
	}
}

func TestAppendRejectsBrokenChain(t *testing.T) {
	root := newUser(t)
	b := newBuilder(t, root)
	b.block()

	orphan := consensus.NewBlock(consensus.QC{Hash: crypto.NewDigest([]byte("elsewhere")), Round: 7}, nil, b.name, 8, nil, crypto.Digest{}, b.sig)
	if err := b.chain.Append([]consensus.Block{orphan}, nil); err == nil {
		t.Fatal("a block that does not extend the tip was appended")
	}

	missing := consensus.NewBlock(consensus.QC{Hash: b.chain.TipDigest(), Round: 1}, nil, b.name, 2,
		[]crypto.Digest{crypto.NewDigest([]byte("batch"))}, b.chain.Blocks[0].PostRoot, b.sig)
	if err := b.chain.Append([]consensus.Block{missing}, nil); err == nil {
		t.Fatal("a block with a missing batch was appended")
	}
}

func TestCLISession(t *testing.T) {
	root, alice, bob := newUser(t), newUser(t), newUser(t)
	b := newBuilder(t, root)
	b.block(
		execution.NewDeviceRegistration(root.key, nextNonce(), device(0xAB), alice.id),
	)
	b.block()
	b.block(
		execution.NewPermissionGrant(alice.key, nextNonce(), bob.id, device(0xAB), execution.PermAccess),
		execution.NewPermissionRevocation(alice.key, nextNonce(), bob.id, device(0xAB), execution.PermChperm),
	)

	var out bytes.Buffer
	c := &cli{chain: b.chain, out: &out}
	script := strings.Join([]string{
		"blocks",
		"blocks all",
		"block 3",
		"txs",
		"state",
		"users",
		"devices",
		"perms 3",
		"perms root",
		"device ab",
		"device 1",
		"back",
		"prev",
		"prev",
		"block tip",
		"back",
		"bogus",
		"info",
		"quit",
	}, "\n")
	if err := c.run(strings.NewReader(script)); err != nil {
		t.Fatal(err)
	}
	got := out.String()

	for _, want := range []string{
		"HEIGHT", // block list
		"Block 3 (round 3)",
		"confirmed by the next block",     // block 1's post state, via prev
		"unconfirmed: no later block yet", // tip
		"skipped: user does not have chperm",
		"State after block 3: 1 devices, 3 users",
		"root issuer",
		"access",
		"no permissions on any device", // root
		"ab000000000000000000000000000000",
		"state@3> ",
		"no previous block with transactions",
		"unknown command",
		"all match the replay",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output is missing %q", want)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
}
