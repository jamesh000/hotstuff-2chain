package mempool

import (
	"context"
	"time"

	"github.com/jamesh000/hotstuff-2chain/crypto"
)

const disseminationDeadline = 500
const disseminationQueueMax = 10_000

type handler struct {
	name crypto.PublicKey
	h    <-chan []byte
}

type quorumWaiterMessage struct {
	Batch    sealedBatch
	Handlers []handler
	cancel   context.CancelFunc
}

type quorumWaiter struct {
	committee Committee
	stake     Stake
	rxMessage <-chan quorumWaiterMessage
	txBatch   chan<- sealedBatch
}

func spawnQuorumWaiter(committee Committee, stake Stake, rxMessage <-chan quorumWaiterMessage, txBatch chan<- sealedBatch) {
	newQW := quorumWaiter{
		committee: committee,
		stake:     stake,
		rxMessage: rxMessage,
		txBatch:   txBatch,
	}

	go newQW.run()
}

func (qw *quorumWaiter) run() {
	pending := make(chan struct{}, channelCapacity)
	pendingCounter := 0

	for {
		select {
		case qwMsg, ok := <-qw.rxMessage:
			if !ok {
				return
			}

			ctx, cancel := context.WithCancel(context.Background())
			cancelPeerSend := func() {
				if qwMsg.cancel != nil {
					qwMsg.cancel()
				}
			}

			// Buffered so handler goroutines can always finish even after the
			// waiter has moved on to the next batch.
			waitForQuorum := make(chan Stake, len(qwMsg.Handlers)+1)
			for _, handler := range qwMsg.Handlers {
				stake := qw.committee.Stake(handler.name)
				go func(h <-chan []byte, stake Stake) {
					select {
					case reply := <-h:
						// peers that rejected the batch don't count
						if !isAck(reply) {
							return
						}
						select {
						case waitForQuorum <- stake:
						case <-ctx.Done():
						}
					case <-ctx.Done():
					}
				}(handler.h, stake)
			}

			// this makes it so progress is possible when the whole quorum is just this node
			go func() {
				select {
				case waitForQuorum <- qw.stake:
				case <-ctx.Done():
				}
			}()

			// Get a quorum to acknowledge the batch before processing it
			// further. A batch that cannot gather a quorum within the
			// dissemination deadline is dropped, so an unreachable peer cannot
			// block every later batch forever.
			timer := time.NewTimer(disseminationDeadline * time.Millisecond)
			totalStake := Stake(0)
			reached := false
		wait:
			for {
				select {
				case s := <-waitForQuorum:
					totalStake += s
					if totalStake >= qw.committee.QuorumThreshold() {
						reached = true
						break wait
					}
				case <-timer.C:
					break wait
				}
			}

			if !reached {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				cancel()
				cancelPeerSend()
				continue
			}

			qw.txBatch <- qwMsg.Batch

			// Let outstanding sends finish for up to the dissemination
			// deadline before cancelling them, while bounding how many
			// batches are waiting to be cancelled at once.
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if pendingCounter <= disseminationQueueMax {
				pendingCounter += 1
				go func() {
					t := time.NewTimer(disseminationDeadline * time.Millisecond)
					defer t.Stop()

					defer func() { pending <- struct{}{} }()

					<-t.C
					cancel()
					cancelPeerSend()
				}()
			} else {
				cancel()
				cancelPeerSend()
			}
		case <-pending:
			if pendingCounter > 0 {
				pendingCounter -= 1
			}
		}
	}
}
