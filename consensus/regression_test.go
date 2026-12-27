package consensus

import (
	"testing"

	"github.com/jamesh000/hotstuff-2chain/crypto"
)

func TestBlockDigestBindsAllFields(t *testing.T) {
	sk, pk := crypto.GenerateKeypair()
	sig := crypto.NewSignatureService(sk)

	a := NewBlock(GenesisQC(), nil, pk, 1, nil, crypto.Digest{}, sig)

	b := a
	var h crypto.Digest
	h[0] = 1
	b.Tc = &TC{Round: 0, Votes: []authorityTimeoutRound{{name: pk, round: 0}}, HighQCs: []crypto.Digest{h}}
	if a.Digest() == b.Digest() {
		t.Fatal("block digest does not bind the TC")
	}

	c := a
	c.Qc.Round = 5
	if a.Digest() == c.Digest() {
		t.Fatal("block digest does not bind the QC round")
	}

	d := a
	d.Qc.Voters = []crypto.PublicKey{pk}
	if a.Digest() == d.Digest() {
		t.Fatal("block digest does not bind the QC voters")
	}

	e := a
	e.Tc = &TC{Round: 0, Votes: []authorityTimeoutRound{{name: pk, round: 0}}, HighQCs: []crypto.Digest{{}}}
	if b.Digest() == e.Digest() {
		t.Fatal("block digest does not bind the TC high QC hashes")
	}
}

func TestTimeoutDigestBindsHighQCHash(t *testing.T) {
	h1 := crypto.NewDigest([]byte("one"))
	h2 := crypto.NewDigest([]byte("two"))
	a := timeout{highQC: QC{Hash: h1, Round: 3}, round: 4}
	b := timeout{highQC: QC{Hash: h2, Round: 3}, round: 4}
	if a.Digest() == b.Digest() {
		t.Fatal("timeout digest does not bind the high QC hash")
	}
}

func TestMalformedConsensusMessageDoesNotPanic(t *testing.T) {
	h := ConsensusReceiverHandler{make(chan consensusMessage, 1), make(chan helperMessage, 1)}
	if err := h.Dispatch(nil, []byte{0xff, 0xff}); err == nil {
		t.Fatal("malformed message accepted")
	}
}

func TestMakeVoteWithEmptyTCVotesDoesNotPanic(t *testing.T) {
	var pk crypto.PublicKey
	pk[0] = 1
	committee := NewCommittee([]AuthorityInfo{{Author: pk, Stake: 1}}, 1)
	c := &Core{committee: committee}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("make_vote panicked on a TC with no votes: %v", r)
		}
	}()
	if vote := c.make_vote(&Block{Qc: GenesisQC(), Tc: &TC{Round: 1}, Round: 2}); vote != nil {
		t.Fatal("voted for a block with an invalid TC")
	}
}

func TestTimeoutAggregationAndRoundTrip(t *testing.T) {
	sk, pk := crypto.GenerateKeypair()
	sig := crypto.NewSignatureService(sk)
	var h crypto.Digest
	h[0] = 42

	committee := NewCommittee([]AuthorityInfo{{Author: pk, Stake: 1}}, 1)
	highQC := QC{Hash: h, Round: 2, Voters: []crypto.PublicKey{pk}}
	highQC.Signature = sig.RequestSignature(highQC.Digest())
	if err := highQC.Verify(committee); err != nil {
		t.Fatalf("high QC failed verification: %v", err)
	}

	ag := NewAggregator(committee)
	timeout := NewTimeout(highQC, 3, pk, sig)
	if err := timeout.Verify(committee); err != nil {
		t.Fatalf("timeout failed verification: %v", err)
	}

	tc, err := ag.AddTimeout(timeout)
	if err != nil {
		t.Fatal(err)
	}
	if tc == nil {
		t.Fatal("no TC after quorum")
	}
	if err := tc.Verify(committee); err != nil {
		t.Fatalf("TC failed verification: %v", err)
	}

	roundTripped, err := tcFromProto(tc.toProto())
	if err != nil {
		t.Fatal(err)
	}
	if err := roundTripped.Verify(committee); err != nil {
		t.Fatalf("round-tripped TC failed verification: %v", err)
	}
	if len(roundTripped.HighQCs) != 1 || roundTripped.HighQCs[0] != highQC.Hash {
		t.Fatalf("round-tripped TC high QCs = %v, want %v", roundTripped.HighQCs, highQC.Hash)
	}
}

func TestAggregatorInvalidSignatureDoesNotPoisonState(t *testing.T) {
	sk, pk := crypto.GenerateKeypair()
	sig := crypto.NewSignatureService(sk)
	committee := NewCommittee([]AuthorityInfo{{Author: pk, Stake: 1}}, 1)
	ag := NewAggregator(committee)
	block := GenesisBlock()
	valid := NewVote(block, pk, sig)
	invalid := valid
	invalid.signature = crypto.Signature{}

	if _, err := ag.AddVote(invalid); err == nil {
		t.Fatal("invalid vote signature accepted")
	}
	qc, err := ag.AddVote(valid)
	if err != nil {
		t.Fatal(err)
	}
	if qc == nil {
		t.Fatal("valid vote rejected after an invalid one from the same authority")
	}
	if err := qc.Verify(committee); err != nil {
		t.Fatal(err)
	}
}
