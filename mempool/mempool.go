package mempool

import (
	"bytes"
	"fmt"
	"log"

	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/store"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-msgio"
)

const channelCapacity = 1_000

const mempoolProtocol string = "mempool"
const clientProtocol string = "client"

type Round = uint64

type ConsensusMessage interface {
	consensusMempoolMessageMember()
}

type SynchronizeMessage struct {
	Missing []crypto.Digest
	Target  crypto.PublicKey
}

func (msg SynchronizeMessage) consensusMempoolMessageMember() {}

type CleanupMessage struct {
	Round Round
}

func (msg CleanupMessage) consensusMempoolMessageMember() {}

// Validator performs the stateless checks on a client transaction (format,
// signature). Transactions failing it are dropped on arrival, and batches
// containing one are rejected.
type Validator func(tx []byte) error

// AcceptAll is a Validator that accepts every transaction.
func AcceptAll([]byte) error { return nil }

type Mempool struct {
	name        crypto.PublicKey
	committee   Committee
	parameters  Parameters
	store       store.Store
	txConsensus chan<- crypto.Digest
	validate    Validator
}

func SpawnMempool(
	name crypto.PublicKey,
	host *network.RoutedHost,
	committee Committee,
	parameters Parameters,
	store store.Store,
	rxConsensus <-chan ConsensusMessage,
	txConsensus chan<- crypto.Digest,
	validate Validator,
) {
	if validate == nil {
		validate = AcceptAll
	}

	newMempool := Mempool{
		name:        name,
		committee:   committee,
		parameters:  parameters,
		store:       store,
		txConsensus: txConsensus,
		validate:    validate,
	}

	newMempool.handleConsensusMessages(rxConsensus, host)
	newMempool.handleClientsTransactions(host)
	newMempool.handleMempoolMessages(host)

	addr, ok := newMempool.committee.MempoolAddress(newMempool.name)
	if !ok {
		log.Fatalf("Our publickey is not in the committee\n")
	}

	log.Printf("Mempool booted on %v", addr)
}

func (mp *Mempool) handleConsensusMessages(rxConsensus <-chan ConsensusMessage, host *network.RoutedHost) {
	spawnSynchronizer(
		mp.name,
		mp.committee,
		mp.store,
		mp.parameters.GcDepth,
		mp.parameters.SyncRetryDelay,
		mp.parameters.SyncRetryNodes,
		rxConsensus,
		host,
	)
}

func (mp *Mempool) handleClientsTransactions(host *network.RoutedHost) {
	batchMakerCh := make(chan Transaction, channelCapacity)
	quorumWaiterCh := make(chan quorumWaiterMessage, channelCapacity)
	processorCh := make(chan sealedBatch, channelCapacity)

	network.SpawnReceiver(*host, txReceiverHandler{batchMakerCh, mp.validate}, protocol.ID(clientProtocol))

	names, addresses := mp.committee.BroadcastAddresses(mp.name)
	spawnBatchMaker(
		uint64(mp.parameters.BatchSize),
		uint64(mp.parameters.MaxBatchDelay),
		batchMakerCh,
		quorumWaiterCh,
		names,
		addresses,
		*host,
	)

	spawnQuorumWaiter(
		mp.committee,
		mp.committee.Stake(mp.name),
		quorumWaiterCh,
		processorCh,
	)

	spawnProcessor(
		mp.store,
		processorCh,
		mp.txConsensus,
	)

	address, _ := mp.committee.MempoolAddress(mp.name)
	log.Printf("Mempool listening for client transactions on %v\n", address)
}

func (mp *Mempool) handleMempoolMessages(host *network.RoutedHost) {
	helperCh := make(chan helperRequest, channelCapacity)
	processorCh := make(chan sealedBatch, channelCapacity)

	network.SpawnReceiver(
		*host,
		mempoolReceiverHandler{
			helperCh,
			processorCh,
			mp.validate,
		},
		protocol.ID(mempoolProtocol),
	)

	SpawnHelper(
		mp.committee,
		mp.store,
		helperCh,
		*host,
	)

	spawnProcessor(
		mp.store,
		processorCh,
		mp.txConsensus,
	)

	address, _ := mp.committee.MempoolAddress(mp.name)
	log.Printf("Mempool listening for client transactions on %v\n", address)
}

type txReceiverHandler struct {
	txBatchMaker chan<- Transaction
	validate     Validator
}

func (h txReceiverHandler) Dispatch(writer msgio.WriteCloser, msg []byte) error {
	// Filter client transactions before batching, so our own batches are
	// always accepted by honest peers
	if err := h.validate(msg); err != nil {
		log.Printf("Dropping invalid client transaction: %v\n", err)
		return nil
	}

	h.txBatchMaker <- msg

	return nil
}

type mempoolReceiverHandler struct {
	txHelper    chan<- helperRequest
	txProcessor chan<- sealedBatch
	validate    Validator
}

// Replies to mempool messages. Exactly one reply is sent per message, since
// the reliable sender matches replies to messages in order.
var (
	ackReply  = []byte("Ack")
	nackReply = []byte("Nack")
)

func isAck(reply []byte) bool {
	return bytes.Equal(reply, ackReply)
}

func (h mempoolReceiverHandler) Dispatch(writer msgio.WriteCloser, msg []byte) error {
	deserialized, err := DeserializeMempoolMessage(msg)
	if err != nil {
		writer.WriteMsg(nackReply)
		return err
	}

	switch m := deserialized.(type) {
	case *batchMessage:
		// A batch is accepted or rejected as a whole, since its digest
		// covers every transaction. Rejected batches are never stored, so
		// we never vote for a block that includes one. This path also
		// receives batches requested by the synchronizer.
		if err := validateBatch(m.batch, h.validate); err != nil {
			log.Printf("Rejecting batch %v: %v\n", crypto.NewDigest(m.batch), err)
			writer.WriteMsg(nackReply)
			return nil
		}
		writer.WriteMsg(ackReply)
		h.txProcessor <- m.batch
	case *requestMessage:
		writer.WriteMsg(ackReply)
		h.txHelper <- helperRequest{m.missing, m.origin}
	default:
		writer.WriteMsg(nackReply)
		return fmt.Errorf("Invalid mempool message type")
	}

	return nil
}

// validateBatch checks that a serialized batch is well formed and that every
// transaction in it is valid.
func validateBatch(data []byte, validate Validator) error {
	batch, err := DeserializeBatch(data)
	if err != nil {
		return err
	}

	for i, tx := range batch {
		if err := validate(tx); err != nil {
			return fmt.Errorf("transaction %d: %w", i, err)
		}
	}

	return nil
}
