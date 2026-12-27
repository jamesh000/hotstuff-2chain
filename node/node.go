package node

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"slices"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/state"
	"github.com/jamesh000/hotstuff-2chain/store"
)

const CHANNEL_CAPACITY = 1000

// CommittedBlocksTopic is the pubsub topic on which nodes broadcast
// committed blocks for clients that follow the chain.
const CommittedBlocksTopic = "committed-blocks"

// commitBroadcasters is the number of authorities that broadcast each
// committed block. If a committee has fewer authorities, all of them
// broadcast.
const commitBroadcasters = 3

type Node struct {
	// commit receives blocks once consensus has committed them and the
	// archive has stored them
	commit  chan consensus.Block
	store   store.Store
	archive *archive.Archive

	name          crypto.PublicKey
	authorities   []crypto.PublicKey
	commitsPubsub *network.Pubsub
}

func NewNode(committeeFile string, keyFile string, storePath string, parameterFile *string) (*Node, error) {
	// consensus -> archive -> commit
	consensusCommit := make(chan consensus.Block, CHANNEL_CAPACITY)
	commit := make(chan consensus.Block, CHANNEL_CAPACITY)
	consensusToMempoolCh := make(chan mempool.ConsensusMessage, CHANNEL_CAPACITY)
	mempoolToConsensusCh := make(chan crypto.Digest, CHANNEL_CAPACITY)

	committee, err := ReadJSON[Committee](committeeFile)
	if err != nil {
		return nil, err
	}

	secret, err := ReadJSON[Secret](keyFile)
	if err != nil {
		return nil, err
	}
	name := secret.Name
	secretKey := secret.Secret
	peerPriv := secret.PeerKey.Key

	var parameters *Parameters
	if parameterFile != nil {
		parameters, err = ReadJSON[Parameters](*parameterFile)
	} else {
		p := DefaultParameters()
		parameters = &p
	}

	store, err := store.NewStore(storePath)
	if err != nil {
		return nil, err
	}

	if committee.RootIssuer == (execution.UserID{}) {
		return nil, fmt.Errorf("committee file %q has no root issuer", committeeFile)
	}

	stateClient, err := state.Spawn(storePath+".state", *store, execution.NewDACExecutor(committee.RootIssuer))
	if err != nil {
		return nil, err
	}

	signatureService := crypto.NewSignatureService(secretKey)

	host, err := network.NewRoutedHost(context.Background(), "/ip4/0.0.0.0/tcp/0", peerPriv, committee.BootstrapPeers)
	if err != nil {
		return nil, err
	}

	commitsPubsub, err := network.NewPubsub(context.Background(), host, CommittedBlocksTopic)
	if err != nil {
		return nil, err
	}

	// Spawned before consensus so it catches up to the committed tip as it
	// was before consensus commits anything new
	arch, err := archive.Spawn(storePath+".archive", *store, stateClient.Tip().Digest, host, consensusCommit, commit)
	if err != nil {
		return nil, err
	}

	mempool.SpawnMempool(
		name,
		host,
		committee.Mempool,
		parameters.Mempool,
		*store,
		consensusToMempoolCh,
		mempoolToConsensusCh,
		execution.ValidateTransaction,
	)

	consensus.SpawnConsensus(
		name,
		*host,
		committee.Consensus,
		parameters.Consensus,
		signatureService,
		*store,
		*stateClient,
		mempoolToConsensusCh,
		consensusToMempoolCh,
		consensusCommit,
	)

	log.Printf("Node %v successfully booted\n", name)
	return &Node{
		commit:        commit,
		store:         *store,
		archive:       arch,
		name:          name,
		authorities:   sortedAuthorities(committee.Consensus),
		commitsPubsub: commitsPubsub,
	}, nil
}

// Commits returns the channel of blocks as they are committed. It is closed
// when the node shuts down.
func (n *Node) Commits() <-chan consensus.Block {
	return n.commit
}

// Archive returns the node's archive of the committed chain.
func (n *Node) Archive() *archive.Archive {
	return n.archive
}

// BatchTransactions reads a committed batch from the store and deserializes
// its transactions. It returns an error if the batch is missing from the
// store or any of its transactions fail to deserialize.
func (n *Node) BatchTransactions(digest crypto.Digest) ([]execution.Transaction, error) {
	batchBytes, err := n.store.Read(digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to read batch %v from store: %w", digest, err)
	}
	if batchBytes == nil {
		return nil, fmt.Errorf("batch %v is not in the store", digest)
	}

	batch, err := mempool.DeserializeBatch(*batchBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize batch %v: %w", digest, err)
	}

	txs := make([]execution.Transaction, 0, len(batch))
	for _, tx := range batch {
		parsed, err := execution.DeserializeTransaction(tx)
		if err != nil {
			return nil, fmt.Errorf("invalid transaction in batch %v: %w", digest, err)
		}
		txs = append(txs, parsed)
	}

	return txs, nil
}

func (n *Node) ProcessBlocks() {
	/*
		log.Println("STARTED PROCESSING BLOCKS")
		w := bufio.NewWriter(os.Stdout)
		for block := range n.Commits() {
			fmt.Fprintf(w, "%v HAS BEEN COMMITTED!\n", block)
			fmt.Fprintln(w, "It contains the following batches:")
			for _, digest := range block.Payload {
				fmt.Fprintf(w, "Batch %v:\n", digest)

				txs, err := n.BatchTransactions(digest)
				if err != nil {
					fmt.Fprintf(w, "  %v\n", err)
					continue
				}

				for _, parsed := range txs {
					fmt.Fprintf(w, "  %v\n", parsed)
				}
			}
			w.Flush()
	}*/

	for block := range n.Commits() {
		if block.Round%100 == 0 {
			fmt.Printf("Round %v reached\n", block.Round)
		}

		n.broadcastBlock(block)
	}
}

// broadcastBlock publishes block on the committed blocks topic if this node
// is one of the authorities selected to broadcast it.
func (n *Node) broadcastBlock(block consensus.Block) {
	if n.commitsPubsub == nil || !broadcastsForRound(n.authorities, n.name, block.Round) {
		return
	}

	data, err := block.Serialize()
	if err != nil {
		log.Printf("Node: failed to serialize committed block %v: %v\n", block.Digest(), err)
		return
	}

	if err := n.commitsPubsub.Publish(context.Background(), data); err != nil {
		log.Printf("Node: failed to broadcast committed block %v: %v\n", block.Digest(), err)
	}
}

// sortedAuthorities returns the committee's authorities ordered by public key.
func sortedAuthorities(committee consensus.Committee) []crypto.PublicKey {
	keys := make([]crypto.PublicKey, 0, committee.Size())
	for key := range committee.Authorities {
		keys = append(keys, key)
	}

	slices.SortFunc(keys, func(a, b crypto.PublicKey) int {
		return bytes.Compare(a[:], b[:])
	})

	return keys
}

// broadcastsForRound reports whether name is one of the authorities that
// broadcasts the committed block at round. The authorities must be sorted by
// public key. Up to three consecutive authorities are chosen, starting at
// round mod len(authorities), so the work rotates across the committee as
// rounds increase. If there are fewer than three authorities, all of them
// broadcast.
func broadcastsForRound(authorities []crypto.PublicKey, name crypto.PublicKey, round consensus.Round) bool {
	count := min(commitBroadcasters, len(authorities))
	if count == 0 {
		return false
	}

	start := int(round % uint64(len(authorities)))
	for i := range count {
		if authorities[(start+i)%len(authorities)] == name {
			return true
		}
	}

	return false
}
