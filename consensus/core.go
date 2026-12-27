package consensus

import (
	"fmt"
	"log"
	"slices"

	"github.com/gammazero/deque"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/store"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type Core struct {
	name               crypto.PublicKey
	committee          Committee
	store              store.Store
	signatureService   crypto.SignatureService
	leaderElector      leaderElector
	mempoolDriver      MempoolDriver
	stateDriver        StateDriver
	synchronizer       Synchronizer
	rxMessage          <-chan consensusMessage
	rxLoopback         <-chan Block
	rxState            <-chan stateRootResult
	rxVerified         <-chan verifyResult
	txProposer         chan<- proposerMessage
	txCommit           chan<- Block
	round              Round
	lastVotedRound     Round
	lastCommittedRound Round
	highQC             QC
	timer              *Timer
	aggregator         aggregator
	network            network.SimpleSender
	// the TC that moved us to the current round, if any
	lastTC *TC
	// votes waiting on the state root of the block they extend, keyed by the
	// parent block digest
	pendingVotes map[crypto.Digest][]pendingVote
	// uncommitted blocks sent to the state module for execution since the
	// node started, with their rounds
	executed map[crypto.Digest]Round
	// blocks whose payload is being checked in the store
	verifying map[crypto.Digest]struct{}
}

type pendingVote struct {
	block *Block
	vote  *vote
}

func SpawnCore(
	name crypto.PublicKey,
	committee Committee,
	host network.RoutedHost,
	signatureService crypto.SignatureService,
	store store.Store,
	leaderElector leaderElector,
	mempoolDriver MempoolDriver,
	stateDriver StateDriver,
	synchronizer Synchronizer,
	timeoutDelay uint64,
	rxMessage <-chan consensusMessage,
	rxLoopback <-chan Block,
	txProposer chan<- proposerMessage,
	txCommit chan<- Block,
) {
	newCore := Core{
		name:               name,
		committee:          committee,
		store:              store,
		signatureService:   signatureService,
		leaderElector:      leaderElector,
		mempoolDriver:      mempoolDriver,
		stateDriver:        stateDriver,
		synchronizer:       synchronizer,
		rxMessage:          rxMessage,
		rxLoopback:         rxLoopback,
		rxState:            stateDriver.rxResult,
		rxVerified:         mempoolDriver.verified,
		txProposer:         txProposer,
		txCommit:           txCommit,
		round:              1,
		lastVotedRound:     0,
		lastCommittedRound: 0,
		highQC:             GenesisQC(),
		timer:              NewTimer(timeoutDelay),
		aggregator:         NewAggregator(committee),
		network:            *network.NewSimpleSender(host, protocol.ID(CONSENSUS_PROTOCOL)),
		pendingVotes:       make(map[crypto.Digest][]pendingVote),
		executed:           make(map[crypto.Digest]Round),
		verifying:          make(map[crypto.Digest]struct{}),
	}

	go newCore.run()
}

func (c *Core) storeBlock(block *Block) error {
	key := block.Digest()
	value, err := block.Serialize()
	if err != nil {
		return err
	}

	c.store.Write(key[:], value)

	return nil
}

func (c *Core) readBlock(digest crypto.Digest) (*Block, error) {
	if digest == (crypto.Digest{}) {
		genesis := GenesisBlock()
		return &genesis, nil
	}

	data, err := c.store.Read(digest[:])
	if err != nil {
		return nil, err
	}

	return new(Block).Deserialize(*data)
}

// persist saves the consensus state to the store. With sync it waits until
// the state is on disk; this must be done before sending anything that
// depends on it (votes and timeouts).
func (c *Core) persist(sync bool) error {
	data, err := persistentState{
		round:          c.round,
		lastVotedRound: c.lastVotedRound,
		highQC:         c.highQC,
		lastTC:         c.lastTC,
	}.serialize()
	if err != nil {
		return err
	}

	if sync {
		return c.store.WriteSync(consensusStateKey, data)
	}
	c.store.Write(consensusStateKey, data)
	return nil
}

// restore resumes consensus from the store after a restart: it reloads the
// persisted consensus state, re-executes the uncommitted blocks the state
// module lost, and finishes any commit that was interrupted.
func (c *Core) restore() error {
	// The committed tip of the state module is the last block whose commit
	// fully completed. Blocks after it are committed again if needed.
	tip := c.stateDriver.Tip()
	c.lastCommittedRound = tip.Round

	saved, err := loadPersistentState(c.store)
	if err != nil {
		return fmt.Errorf("failed to load the consensus state: %w", err)
	}
	if saved == nil {
		if tip.Round != 0 {
			log.Printf("Found committed state at round %v but no consensus state\n", tip.Round)
		}
		return nil
	}

	c.lastVotedRound = saved.lastVotedRound
	c.highQC = saved.highQC
	c.lastTC = saved.lastTC
	c.round = max(saved.round, c.highQC.Round+1)
	if c.lastTC != nil {
		c.round = max(c.round, c.lastTC.Round+1)
	}

	log.Printf("Resuming consensus in round %v (last voted round %v, high QC round %v, last committed round %v)\n",
		c.round, c.lastVotedRound, c.highQC.Round, c.lastCommittedRound)

	if c.highQC.IsGenesisQC() {
		return nil
	}

	// Re-execute the chain certified by the high QC, so the state roots of
	// blocks extending it (including our own proposals) are available.
	b1, err := c.readBlock(c.highQC.Hash)
	if err != nil {
		log.Printf("Block %v certified by the high QC is not in the store: %v\n", c.highQC.Hash, err)
		return nil
	}
	if err := c.execute(b1); err != nil {
		return err
	}

	// Commit the head of the 2-chain, if any, in case the node stopped before
	// the commit reached the state.
	b0, err := c.readBlock(b1.Parent())
	if err != nil {
		return fmt.Errorf("parent of %v is not in the store: %w", b1.Digest(), err)
	}
	if b0.Round+1 == b1.Round && b0.Round > c.lastCommittedRound {
		c.mempoolDriver.cleanup(b0.Round)
		if err := c.commit(*b0); err != nil {
			return err
		}
	}

	return nil
}

// execute sends a block to the state module for speculative execution. The
// state module only keeps uncommitted blocks in memory, so after a restart it
// has none of them: any ancestors of the block that have not been executed
// since the node started are executed first, oldest first.
func (c *Core) execute(block *Block) error {
	chain := []*Block{block}
	for b := block; ; {
		// Blocks at or below the last committed round are committed (and
		// executed already) or on forks that can never be committed.
		if b.Qc.IsGenesisQC() || b.Qc.Round <= c.lastCommittedRound {
			break
		}
		if _, ok := c.executed[b.Parent()]; ok {
			break
		}

		parent, err := c.readBlock(b.Parent())
		if err != nil {
			return fmt.Errorf("ancestor %v of %v is not in the store: %w", b.Parent(), block.Digest(), err)
		}
		chain = append(chain, parent)
		b = parent
	}

	for i := len(chain) - 1; i >= 0; i-- {
		c.stateDriver.Execute(chain[i])
		c.executed[chain[i].Digest()] = chain[i].Round
	}

	return nil
}

func (c *Core) increaseLastVotedRound(target Round) {
	c.lastVotedRound = max(c.lastVotedRound, target)
}

func (c *Core) make_vote(block *Block) *vote {
	safetyRule1 := block.Round > c.lastVotedRound
	safetyRule2 := block.Qc.Round+1 == block.Round
	if tc := block.Tc; tc != nil {
		canExtend := tc.Round+1 == block.Round && len(tc.Votes) != 0
		if canExtend {
			canExtend = block.Qc.Round >= slices.Max(tc.HighQCRounds()[:])
		}
		safetyRule2 = safetyRule2 || canExtend
	}

	if !(safetyRule1 && safetyRule2) {
		return nil
	}

	c.increaseLastVotedRound(block.Round)
	if err := c.persist(true); err != nil {
		log.Printf("Failed to persist the consensus state, not voting: %v\n", err)
		return nil
	}
	vote := NewVote(*block, c.name, c.signatureService)
	return &vote
}

func (c *Core) commit(block Block) error {
	if c.lastCommittedRound >= block.Round {
		return nil
	}

	toCommit := new(deque.Deque[Block])
	parent := &block
	for parent.Round > c.lastCommittedRound {
		toCommit.PushFront(*parent)
		if parent.Qc.IsGenesisQC() {
			break
		}
		ancestor, err := c.synchronizer.getParentBlock(parent)
		if err != nil {
			return fmt.Errorf("missing ancestor %v of %v: %w", parent.Digest(), block.Digest(), err)
		}
		parent = ancestor
	}

	c.lastCommittedRound = block.Round

	for digest, round := range c.executed {
		if round <= c.lastCommittedRound {
			delete(c.executed, digest)
		}
	}

	for b := range toCommit.Iter() {
		// debug
		/*
			if len(b.Payload) != 0 {
				log.Printf("Committed %v\n", b)
			}
		*/

		c.stateDriver.Commit(b.Digest())
		c.txCommit <- b
	}

	return nil
}

func (c *Core) updateHighQc(qc *QC) {
	if qc.Round > c.highQC.Round {
		c.highQC = *qc
	}
}

func (c *Core) localTimeoutRound() error {
	log.Printf("Timeout reaqched for round %v\n", c.round)

	c.increaseLastVotedRound(c.round)

	c.timer.Reset()

	if err := c.persist(true); err != nil {
		return fmt.Errorf("failed to persist the consensus state, not timing out: %w", err)
	}

	timeout := NewTimeout(c.highQC, c.round, c.name, c.signatureService)

	_, addresses := c.committee.BroadcastAddresses(c.name)
	message, err := (timeoutMessage{timeout}).SerializeConsensusMessage()
	if err != nil {
		return err
	}
	c.network.Broadcast(addresses, message)

	// If we entered this round through a TC, resend it so nodes that missed
	// it (e.g. because they were restarting) can catch up.
	if tc := c.currentTC(); tc != nil {
		message, err := (tcMessage{*tc}).SerializeConsensusMessage()
		if err != nil {
			return err
		}
		c.network.Broadcast(addresses, message)
	}

	return c.handleTimeout(&timeout)
}

func (c *Core) handleVote(vote *vote) error {
	if vote.round < c.round {
		return nil
	}

	if err := vote.verify(c.committee); err != nil {
		return err
	}

	qc, err := c.aggregator.AddVote(*vote)
	if err != nil {
		return err
	}

	if qc != nil {
		// process the QC
		c.processQC(qc)

		// Make new block if we are the next leader
		if c.name == c.leaderElector.getLeader(c.round) {
			c.generateProposal(nil)
		}
	}
	return nil
}

func (c *Core) handleTimeout(timeout *timeout) error {
	if timeout.round < c.round {
		return nil
	}

	if err := timeout.Verify(c.committee); err != nil {
		return err
	}

	c.processQC(&timeout.highQC)

	tc, err := c.aggregator.AddTimeout(*timeout)
	if err != nil {
		return err
	}

	if tc != nil {
		c.advanceRoundTC(tc)

		_, addresses := c.committee.BroadcastAddresses(c.name)
		message, err := (tcMessage{*tc}).SerializeConsensusMessage()
		if err != nil {
			return err
		}
		c.network.Broadcast(addresses, message)

		if c.name == c.leaderElector.getLeader(c.round) {
			c.generateProposal(tc)
		}
	}
	return nil
}

func (c *Core) advanceRound(round Round) {
	if round < c.round {
		return
	}

	c.timer.Reset()

	c.round = round + 1
	//log.Printf("Moved to round %v\n", c.round)

	// cleanup the vote aggregator
	c.aggregator.cleanup(c.round)
}

// persistAsync saves the consensus state without waiting for it to reach the
// disk. Anything sent afterwards that depends on it calls persist(true).
func (c *Core) persistAsync() {
	if err := c.persist(false); err != nil {
		log.Printf("Failed to persist the consensus state: %v\n", err)
	}
}

// advanceRoundTC moves to the round after a TC, remembering the TC.
func (c *Core) advanceRoundTC(tc *TC) {
	if tc.Round < c.round {
		return
	}

	c.lastTC = tc
	c.advanceRound(tc.Round)
	c.persistAsync()
}

// currentTC returns the TC that moved us to the current round, if any.
func (c *Core) currentTC() *TC {
	if c.lastTC != nil && c.lastTC.Round+1 == c.round {
		return c.lastTC
	}
	return nil
}

func (c *Core) generateProposal(tc *TC) {
	c.txProposer <- proposerMakeMessage{
		round: c.round,
		qc:    c.highQC,
		tc:    tc,
	}
}

func (c *Core) cleanupProposer(b0 *Block, b1 *Block, block *Block) {
	digests := make([]crypto.Digest, 0, len(b0.Payload)+len(b1.Payload)+len(block.Payload))
	digests = append(digests, b0.Payload...)
	digests = append(digests, b1.Payload...)
	digests = append(digests, block.Payload...)

	c.txProposer <- proposerCleanupMessage{digests}
}

func (c *Core) processQC(qc *QC) {
	round, highQCRound := c.round, c.highQC.Round

	c.advanceRound(qc.Round)
	c.updateHighQc(qc)

	if c.round != round || c.highQC.Round != highQCRound {
		c.persistAsync()
	}
}

func (c *Core) processBlock(block *Block) error {
	// Make sure we have the block's payload before executing it; the check
	// reads the store in the background, so a slow store can't block the
	// core loop.
	digest := block.Digest()
	if c.verifying == nil {
		c.verifying = make(map[crypto.Digest]struct{})
	}
	if _, ok := c.verifying[digest]; ok {
		return nil
	}
	c.verifying[digest] = struct{}{}
	c.mempoolDriver.verify(*block)
	return nil
}

func (c *Core) processVerifiedBlock(block *Block) error {
	// check that we have block ancestors
	b0, b1, err := c.synchronizer.getAncestors(block)
	if err != nil {
		return err
	}

	if b0 == nil || b1 == nil {
		log.Printf("Processing of %v suspended due to missing parent\n", block.Digest())
		return nil
	}

	// Only store the block if all ancestors have been processed
	if err := c.storeBlock(block); err != nil {
		log.Printf("Storing of block failed: %v\n", err)
	}

	// Execute the block speculatively (along with any ancestors not executed
	// since a restart) so its state root is ready for the next block.
	if err := c.execute(block); err != nil {
		return err
	}

	c.cleanupProposer(b0, b1, block)

	// Check if we can commit the head of the 2-chain
	if b0.Round+1 == b1.Round {
		c.mempoolDriver.cleanup(b0.Round)
		if err := c.commit(*b0); err != nil {
			return err
		}
	}

	if vote := c.make_vote(block); vote != nil {
		// Before voting, make sure the state root in the block matches the
		// root we computed for its parent.
		c.requestStateCheck(block, vote)
	}

	return nil
}

// requestStateCheck waits for the computed state root of block.Parent() and
// then decides whether the vote may be delivered.
func (c *Core) requestStateCheck(block *Block, v *vote) {
	parent := block.Parent()
	c.pendingVotes[parent] = append(c.pendingVotes[parent], pendingVote{block: block, vote: v})
	c.stateDriver.RequestRoot(parent, block.Qc.Round)
}

// handleStateRoot resolves pending votes against a computed parent root.
func (c *Core) handleStateRoot(res stateRootResult) {
	pending := c.pendingVotes[res.digest]
	delete(c.pendingVotes, res.digest)

	if res.err != nil {
		log.Printf("State root unavailable for %v: %v\n", res.digest, res.err)
		return
	}

	for _, pv := range pending {
		if pv.block.StateRoot != res.root {
			log.Printf("Block %v has state root %v, expected %v; not voting\n",
				pv.block.Digest(), pv.block.StateRoot, res.root)
			continue
		}
		c.deliverVote(pv.vote, pv.block.Round)
	}
}

// deliverVote sends a validated vote to the leader of the round after the
// voted block (or handles it locally if we are that leader).
func (c *Core) deliverVote(vote *vote, blockRound Round) {
	nextLeader := c.leaderElector.getLeader(blockRound + 1)

	if nextLeader == c.name {
		c.handleVote(vote)
	} else {
		address, ok := c.committee.Address(nextLeader)
		if !ok {
			log.Printf("The next leader is not in the committee\n")
			return
		}
		message, err := (voteMessage{*vote}).SerializeConsensusMessage()
		if err != nil {
			log.Printf("Failed to serialize vote: %v\n", err)
			return
		}
		c.network.Send(address, message)
	}
}

func (c *Core) handleProposal(block *Block) error {
	digest := block.Digest()

	if block.Round < c.round {
		return nil
	}

	if block.Author != c.leaderElector.getLeader(block.Round) {
		return fmt.Errorf("Wrong leader %v for block %v in round %v", block.Author, digest, block.Round)
	}

	if err := block.Verify(c.committee); err != nil {
		return err
	}

	c.processQC(&block.Qc)

	if block.Tc != nil {
		c.advanceRoundTC(block.Tc)
	}

	return c.processBlock(block)
}

func (c *Core) handleTC(tc TC) error {
	if err := tc.Verify(c.committee); err != nil {
		return err
	}

	if tc.Round < c.round {
		return nil
	}
	c.advanceRoundTC(&tc)

	if c.name == c.leaderElector.getLeader(c.round) {
		c.generateProposal(&tc)
	}

	return nil
}

func (c *Core) run() {
	if err := c.restore(); err != nil {
		log.Fatalf("Failed to restore consensus: %v\n", err)
	}

	c.timer.Reset()

	// Propose if we lead the current round, unless we already voted in it:
	// then we may have proposed before a restart, and must not equivocate.
	if c.name == c.leaderElector.getLeader(c.round) && c.lastVotedRound < c.round {
		tc := c.currentTC()
		if tc != nil || c.highQC.Round+1 == c.round {
			log.Printf("Leading round %v, making block\n", c.round)
			c.generateProposal(tc)
		}
	}

	for {
		var result error

		select {
		case msg := <-c.rxMessage:
			switch m := msg.(type) {
			case *proposeMessage:
				result = c.handleProposal(&m.block)
			case *voteMessage:
				result = c.handleVote(&m.vote)
			case *timeoutMessage:
				result = c.handleTimeout(&m.timeout)
			case *tcMessage:
				result = c.handleTC(m.tc)
			default:
				panic(fmt.Errorf("Unexpected protocol message"))
			}
		case block := <-c.rxLoopback:
			result = c.processBlock(&block)
		case res := <-c.rxState:
			c.handleStateRoot(res)
		case res := <-c.rxVerified:
			delete(c.verifying, res.block.Digest())
			if res.ready {
				result = c.processVerifiedBlock(&res.block)
			} else {
				log.Printf("Processing of %v suspended: missing payload\n", res.block.Digest())
			}
		case <-c.timer.timer.C:
			result = c.localTimeoutRound()
		}

		if result != nil {
			log.Printf("Error during consensus: %v\n", result)
		}
	}
}
