package consensus

import (
	"errors"

	pb "github.com/jamesh000/hotstuff-2chain/consensuspb"
	"github.com/jamesh000/hotstuff-2chain/store"
	"google.golang.org/protobuf/proto"
)

// Store key of the persisted consensus state. Its length differs from a
// digest's, so it never collides with blocks or batches.
var consensusStateKey = []byte("consensus/state")

// persistentState is what consensus needs to resume safely after a restart.
//
//   - lastVotedRound must survive a restart or the node could vote twice in
//     the same round.
//   - highQC must survive a restart because timeouts report it: a TC whose
//     highest QC is too low could let a block conflict with a committed one.
//   - round and lastTC let the node rejoin the round it was in.
//
// The last committed round is not persisted: it is the committed tip of the
// state module, which commits atomically with the state itself.
type persistentState struct {
	round          Round
	lastVotedRound Round
	highQC         QC
	lastTC         *TC
}

func (s persistentState) serialize() ([]byte, error) {
	ps := &pb.ConsensusState{
		Round:          s.round,
		LastVotedRound: s.lastVotedRound,
		HighQC:         s.highQC.toProto(),
	}
	if s.lastTC != nil {
		ps.LastTC = s.lastTC.toProto()
	}

	return proto.Marshal(ps)
}

func deserializePersistentState(data []byte) (*persistentState, error) {
	ps := &pb.ConsensusState{}
	if err := proto.Unmarshal(data, ps); err != nil {
		return nil, err
	}
	if ps.HighQC == nil {
		return nil, errors.New("persisted consensus state has no high QC")
	}

	highQC, err := qcFromProto(ps.HighQC)
	if err != nil {
		return nil, err
	}

	var lastTC *TC
	if ps.LastTC != nil {
		if lastTC, err = tcFromProto(ps.LastTC); err != nil {
			return nil, err
		}
	}

	return &persistentState{
		round:          ps.Round,
		lastVotedRound: ps.LastVotedRound,
		highQC:         *highQC,
		lastTC:         lastTC,
	}, nil
}

// loadPersistentState reads the persisted consensus state, or returns nil if
// there is none (a fresh node).
func loadPersistentState(s store.Store) (*persistentState, error) {
	data, err := s.Read(consensusStateKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return deserializePersistentState(*data)
}
