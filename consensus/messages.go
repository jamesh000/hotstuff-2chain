package consensus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"

	jmt "github.com/jamesh000/SimpleJMT"
	pb "github.com/jamesh000/hotstuff-2chain/consensuspb"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"google.golang.org/protobuf/proto"
)

type Block struct {
	Qc      QC
	Tc      *TC
	Author  crypto.PublicKey
	Round   Round
	Payload []crypto.Digest
	// JMT root hash of the state at the end of the parent block (the block
	// certified by Qc)
	StateRoot crypto.Digest
	Signature crypto.Signature
}

func NewBlock(qc QC, tc *TC, author crypto.PublicKey, round Round, payload []crypto.Digest, stateRoot crypto.Digest, sigservice crypto.SignatureService) Block {
	block := Block{
		Qc:        qc,
		Tc:        tc,
		Author:    author,
		Round:     round,
		Payload:   payload,
		StateRoot: stateRoot,
	}

	sig := sigservice.RequestSignature(block.Digest())

	block.Signature = sig

	return block
}

func GenesisBlock() Block {
	return Block{
		Qc:        GenesisQC(),
		Tc:        nil,
		Author:    crypto.PublicKey{},
		Round:     0,
		Payload:   nil,
		StateRoot: crypto.Digest(jmt.EmptyRootHash),
		Signature: crypto.Signature{},
	}
}

func (b Block) Parent() crypto.Digest {
	return b.Qc.Hash
}

func (b Block) Verify(committee Committee) error {
	if committee.Stake(b.Author) == 0 {
		return fmt.Errorf("Unknown authority %v", b.Author)
	}

	if !b.Signature.Verify(b.Digest(), b.Author) {
		return fmt.Errorf("%v is not correctly signed", b)
	}

	if !b.Qc.IsGenesisQC() {
		err := b.Qc.Verify(committee)
		if err != nil {
			return fmt.Errorf("%v is not valid: %w", b, err)
		}
	}

	if b.Tc != nil {
		err := b.Tc.Verify(committee)
		if err != nil {
			return fmt.Errorf("%v is not valid: %w", b, err)
		}
		if b.Tc.Round+1 != b.Round {
			return fmt.Errorf("%v has a TC for round %v", b, b.Tc.Round)
		}
		if b.Qc.Round < slices.Max(b.Tc.HighQCRounds()) {
			return fmt.Errorf("%v extends a QC lower than its TC's high QC", b)
		}
	}

	return nil
}

func (b Block) Digest() crypto.Digest {
	buf := bytes.Buffer{}

	encodeUint := func(v uint64) {
		binary.Write(&buf, binary.BigEndian, v)
	}

	buf.Write(b.Author[:])
	encodeUint(b.Round)
	encodeUint(uint64(len(b.Payload)))
	for _, p := range b.Payload {
		buf.Write(p[:])
	}

	buf.Write(b.Qc.Hash[:])
	encodeUint(b.Qc.Round)
	encodeUint(uint64(len(b.Qc.Voters)))
	for _, voter := range b.Qc.Voters {
		buf.Write(voter[:])
	}
	buf.Write(b.Qc.Signature[:])

	if b.Tc == nil {
		buf.WriteByte(0)
	} else {
		buf.WriteByte(1)
		encodeUint(b.Tc.Round)
		encodeUint(uint64(len(b.Tc.Votes)))
		for _, vote := range b.Tc.Votes {
			buf.Write(vote.name[:])
			encodeUint(vote.round)
		}
		encodeUint(uint64(len(b.Tc.HighQCs)))
		for _, hash := range b.Tc.HighQCs {
			buf.Write(hash[:])
		}
		buf.Write(b.Tc.Signature[:])
	}

	buf.Write(b.StateRoot[:])

	return crypto.NewDigest(buf.Bytes())
}

func (b Block) Serialize() ([]byte, error) {
	pblock := b.toProto()

	data, err := proto.Marshal(pblock)
	if err != nil {
		return nil, err
	}

	return data, nil
}

func (b *Block) Deserialize(data []byte) (*Block, error) {
	pblock := &pb.Block{}
	err := proto.Unmarshal(data, pblock)
	if err != nil {
		return nil, err
	}

	b, err = blockFromProto(pblock)
	if err != nil {
		return nil, err
	}

	return b, nil
}

func (b Block) String() string {
	return fmt.Sprintf("Block<%v>(%v, %v, %v, state %v)", b.Digest(), b.Author, b.Round, b.Payload, b.StateRoot)
}

type vote struct {
	hash      crypto.Digest
	round     Round
	author    crypto.PublicKey
	signature crypto.Signature
}

func NewVote(block Block, author crypto.PublicKey, sigService crypto.SignatureService) vote {
	vote := vote{
		hash:   block.Digest(),
		round:  block.Round,
		author: author,
	}

	sig := sigService.RequestSignature(vote.Digest())
	vote.signature = sig

	return vote
}

func (v vote) verify(committee Committee) error {
	if committee.Stake(v.author) == 0 {
		return fmt.Errorf("Unknown authority %v", v.author)
	}

	if !v.signature.Verify(v.Digest(), v.author) {
		return fmt.Errorf("Vote %v is not correctly signed", v)
	}

	return nil
}

func (v vote) Digest() crypto.Digest {
	buf := bytes.Buffer{}

	buf.Write(v.hash[:])
	binary.Write(&buf, binary.BigEndian, v.round)

	return crypto.NewDigest(buf.Bytes())
}

func (v vote) String() string {
	return fmt.Sprintf("Vote(author: %v, round: %v, block: %v", v.author, v.round, v.hash)
}

type QC struct {
	Hash      crypto.Digest
	Round     Round
	Voters    []crypto.PublicKey
	Signature crypto.Signature
}

func GenesisQC() QC {
	return QC{
		Hash:      crypto.Digest{},
		Round:     0,
		Voters:    nil,
		Signature: crypto.Signature{},
	}
}

func (qc QC) IsGenesisQC() bool {
	return qc.Hash == crypto.Digest{} && qc.Round == 0 && len(qc.Voters) == 0 && qc.Signature == crypto.Signature{}
}

func (qc QC) Timeout() bool {
	return qc.Hash == crypto.Digest{} && qc.Round != 0
}

func (qc QC) Verify(committee Committee) error {
	weight := Stake(0)
	used := make(map[crypto.PublicKey]struct{})
	for _, name := range qc.Voters {
		if _, ok := used[name]; ok {
			return fmt.Errorf("Authority %v appears multiple times", name)
		}

		votingRights := committee.Stake(name)
		if votingRights == 0 {
			return fmt.Errorf("Unknown authority %v", name)
		}

		used[name] = struct{}{}
		weight += votingRights
	}

	if weight < committee.QuorumThreshold() {
		return fmt.Errorf("%v does not have a quorum", qc)
	}

	if !(qc.Signature.FastAggregateVerify(qc.Digest(), qc.Voters)) {
		return fmt.Errorf("%v failed signature verification", qc)
	}

	return nil
}

func (qc QC) Digest() crypto.Digest {
	buf := bytes.Buffer{}

	buf.Write(qc.Hash[:])
	binary.Write(&buf, binary.BigEndian, qc.Round)

	return crypto.NewDigest(buf.Bytes())
}

func (qc QC) String() string {
	return fmt.Sprintf("QC(block: %v, round: %v)", qc.Hash, qc.Round)
}

type timeout struct {
	highQC    QC
	round     Round
	author    crypto.PublicKey
	signature crypto.Signature
}

func NewTimeout(highQC QC, round Round, author crypto.PublicKey, sigService crypto.SignatureService) timeout {
	timeout := timeout{
		highQC: highQC,
		round:  round,
		author: author,
	}

	sig := sigService.RequestSignature(timeout.Digest())
	timeout.signature = sig

	return timeout
}

func (t timeout) Verify(committee Committee) error {
	if committee.Stake(t.author) == 0 {
		return fmt.Errorf("Unknown authority %v", t.author)
	}

	if !t.signature.Verify(t.Digest(), t.author) {
		return fmt.Errorf("Timeout %v is not correctly signed", t)
	}

	if !t.highQC.IsGenesisQC() {
		err := t.highQC.Verify(committee)
		if err != nil {
			return fmt.Errorf("Timeout %v not valid: %w", t, err)
		}
	}

	if t.highQC.Round >= t.round {
		return fmt.Errorf("Timeout %v reports a high QC from round %v", t, t.highQC.Round)
	}

	return nil
}

func (t timeout) Digest() crypto.Digest {
	buf := bytes.Buffer{}

	binary.Write(&buf, binary.BigEndian, t.round)
	binary.Write(&buf, binary.BigEndian, t.highQC.Round)
	buf.Write(t.highQC.Hash[:])

	return crypto.NewDigest(buf.Bytes())
}

func (t timeout) String() string {
	return fmt.Sprintf("Timeout(author: %v, round: %v, highqcround: %v)", t.author, t.round, t.highQC.Round)
}

type authorityTimeoutRound struct {
	name  crypto.PublicKey
	round Round
}

type TC struct {
	Round Round
	Votes []authorityTimeoutRound
	// HighQCs are the high QC hashes of the voters, in the same order as Votes
	HighQCs   []crypto.Digest
	Signature crypto.Signature
}

func (tc TC) Verify(committee Committee) error {
	if len(tc.Votes) == 0 {
		return fmt.Errorf("%v has no votes", tc)
	}

	weight := Stake(0)
	used := make(map[crypto.PublicKey]struct{})
	for _, toVote := range tc.Votes {
		if _, ok := used[toVote.name]; ok {
			return fmt.Errorf("Authority %v appears multiple times", toVote.name)
		}

		votingRights := committee.Stake(toVote.name)
		if votingRights == 0 {
			return fmt.Errorf("Unknown authority %v", toVote.name)
		}

		if toVote.round >= tc.Round {
			return fmt.Errorf("%v has a high QC from round %v", tc, toVote.round)
		}

		used[toVote.name] = struct{}{}
		weight += votingRights
	}

	if weight < committee.QuorumThreshold() {
		return fmt.Errorf("%v does not have a quorum", tc)
	}

	authorities := make([]crypto.PublicKey, 0, len(tc.Votes))
	digests := make([]crypto.Digest, 0, len(tc.Votes))
	for i, vote := range tc.Votes {
		buf := bytes.Buffer{}
		binary.Write(&buf, binary.BigEndian, tc.Round)
		binary.Write(&buf, binary.BigEndian, vote.round)
		var highQCHash crypto.Digest
		if i < len(tc.HighQCs) {
			highQCHash = tc.HighQCs[i]
		}
		buf.Write(highQCHash[:])

		digests = append(digests, crypto.NewDigest(buf.Bytes()))
		authorities = append(authorities, vote.name)
	}

	if !tc.Signature.AggregateVerify(digests, authorities) {
		return fmt.Errorf("%v failed signature verification", tc)
	}

	return nil
}

func (tc TC) HighQCRounds() []Round {
	highQCRounds := make([]Round, 0, len(tc.Votes))
	for _, vote := range tc.Votes {
		highQCRounds = append(highQCRounds, vote.round)
	}

	return highQCRounds
}

func (tc TC) String() string {
	return fmt.Sprintf("TC(round: %v, highqcrounds: %v)", tc.Round, tc.HighQCRounds())
}
