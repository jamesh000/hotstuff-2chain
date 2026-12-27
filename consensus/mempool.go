package consensus

import (
	"log"

	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/store"
)

type pwCommandType = uint

// verifyResult is the outcome of checking a block's payload in the store.
type verifyResult struct {
	block Block
	// ready is false if batches had to be requested; the block will come
	// back through the loopback channel once they arrive.
	ready bool
}

type MempoolDriver struct {
	store           store.Store
	txMempool       chan<- mempool.ConsensusMessage
	txPayloadWaiter chan<- PayloadWaiterMessage
	verified        chan verifyResult
	verifyQueue     chan Block
}

func NewMempoolDriver(store store.Store, txMempool chan<- mempool.ConsensusMessage, txLoopback chan<- Block) MempoolDriver {
	payloadWaiterCh := make(chan PayloadWaiterMessage, CHANNEL_CAPACITY)

	SpawnPayloadWaiter(store, payloadWaiterCh, txLoopback)

	driver := MempoolDriver{
		store:           store,
		txMempool:       txMempool,
		txPayloadWaiter: payloadWaiterCh,
		verified:        make(chan verifyResult, CHANNEL_CAPACITY),
		verifyQueue:     make(chan Block, CHANNEL_CAPACITY),
	}
	go driver.verifyLoop()
	return driver
}

// verify queues a block to have its payload checked in the background, so a
// slow store never blocks the consensus loop (and with it the round timer).
// Checks run one at a time, in arrival order; outcomes are delivered on
// driver.verified. Missing batches are requested from the mempool and the
// block is delivered again through the loopback channel once they arrive.
func (driver MempoolDriver) verify(block Block) {
	driver.verifyQueue <- block
}

func (driver MempoolDriver) verifyLoop() {
	for block := range driver.verifyQueue {
		missing := make([]crypto.Digest, 0, len(block.Payload))
		for _, x := range block.Payload {
			if _, err := driver.store.Read(x[:]); err != nil {
				missing = append(missing, x)
			}
		}

		if len(missing) == 0 {
			driver.verified <- verifyResult{block: block, ready: true}
			continue
		}

		// Tell the core first, so it stops treating the block as being
		// verified before the payload waiter can deliver it again.
		driver.verified <- verifyResult{block: block}

		message := mempool.SynchronizeMessage{Missing: missing, Target: block.Author}
		driver.txMempool <- message

		deliver := block
		driver.txPayloadWaiter <- PayloadWaiterMessage{msgType: waitCommand, missing: missing, block: &deliver}
	}
}

func (driver MempoolDriver) cleanup(round Round) {
	driver.txMempool <- mempool.CleanupMessage{Round: round}

	driver.txPayloadWaiter <- PayloadWaiterMessage{cleanupCommand, nil, nil, round}
}

const (
	waitCommand pwCommandType = iota
	cleanupCommand
)

type PayloadWaiterMessage struct {
	msgType pwCommandType
	missing []crypto.Digest
	block   *Block
	round   Round
}

type PayloadWaiter struct {
	store      store.Store
	rxMessage  <-chan PayloadWaiterMessage
	txLoopback chan<- Block
}

func SpawnPayloadWaiter(store store.Store, rxMessage <-chan PayloadWaiterMessage, txLoopback chan<- Block) {
	newWaiter := PayloadWaiter{
		store:      store,
		rxMessage:  rxMessage,
		txLoopback: txLoopback,
	}

	go newWaiter.run()
}

type waiterResult struct {
	block  *Block
	digest crypto.Digest
	err    error
}

func spawnWaiter(missing []crypto.Digest, store store.Store, deliver *Block, handler chan struct{}, result chan<- waiterResult) {
	go func() {
		remaining := len(missing)
		if remaining == 0 {
			result <- waiterResult{block: deliver}
			return
		}

		errCh := make(chan error, remaining)
		for _, d := range missing {
			go func(d crypto.Digest) {
				_, err := store.NotifyRead(d[:])
				errCh <- err
			}(d)
		}

		for remaining > 0 {
			select {
			case err := <-errCh:
				if err != nil {
					result <- waiterResult{digest: deliver.Digest(), err: err}
					return
				}
				remaining--
			case <-handler:
				return
			}
		}

		result <- waiterResult{block: deliver}
	}()
}

type pendingInfo struct {
	round   Round
	handler chan struct{}
}

func (pw PayloadWaiter) run() {
	resultCh := make(chan waiterResult, CHANNEL_CAPACITY)
	pending := make(map[crypto.Digest]pendingInfo)

	for {
		select {
		case msg := <-pw.rxMessage:
			switch msg.msgType {
			case waitCommand:
				blockDigest := msg.block.Digest()

				if _, ok := pending[blockDigest]; ok {
					continue
				}

				cancelCh := make(chan struct{}, 1)
				pending[blockDigest] = pendingInfo{msg.block.Round, cancelCh}
				spawnWaiter(msg.missing, pw.store, msg.block, cancelCh, resultCh)
			case cleanupCommand:
				for blockDigest, pi := range pending {
					if pi.round <= msg.round {
						pi.handler <- struct{}{}
						delete(pending, blockDigest)
					}
				}
			}
		case result := <-resultCh:
			if result.err != nil {
				log.Println(result.err)
				delete(pending, result.digest)
			} else {
				delete(pending, result.block.Digest())
				pw.txLoopback <- *result.block
			}
		}
	}
}
