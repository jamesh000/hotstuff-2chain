// Package archive keeps a node's committed chain (blocks and their batches)
// in its own database, indexed by height, and serves it to clients over the
// archive protocol so they can download the chain and rebuild its state.
package archive

import (
	"errors"
	"fmt"
	"log"
	"sync"

	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/store"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// Protocol is the libp2p protocol the archive is served on.
const Protocol = protocol.ID("archive")

// Archive stores committed blocks and batches. Blocks are written by a single
// goroutine; queries can run concurrently.
type Archive struct {
	db    *db
	store store.Store

	mu  sync.RWMutex
	tip Tip
}

// Spawn opens (or creates) the archive database at path and starts the
// archive.
//
// The archive first catches up to committedTip (the state module's committed
// tip), reading any blocks it is missing (e.g. committed before a crash) from
// the node's store. It then archives each block received on commits and
// forwards it to out, so the archive sits between consensus and whoever
// consumes committed blocks; out is closed when commits is. Every block sent
// to out has been archived.
//
// The archive is served on host under Protocol.
func Spawn(path string, s store.Store, committedTip crypto.Digest, host *network.RoutedHost,
	commits <-chan consensus.Block, out chan<- consensus.Block) (*Archive, error) {

	a, err := open(path, s)
	if err != nil {
		return nil, err
	}

	network.SpawnResponder(*host, Protocol, a.handleRequest)

	go a.run(committedTip, commits, out)

	return a, nil
}

// open opens the archive database without starting anything.
func open(path string, s store.Store) (*Archive, error) {
	d, err := openDB(path)
	if err != nil {
		return nil, err
	}

	tip, err := d.loadTip()
	if err != nil {
		d.close()
		return nil, err
	}

	return &Archive{db: d, store: s, tip: tip}, nil
}

// Tip returns the last archived block.
func (a *Archive) Tip() Tip {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.tip
}

func (a *Archive) run(committedTip crypto.Digest, commits <-chan consensus.Block, out chan<- consensus.Block) {
	defer close(out)

	if committedTip != (crypto.Digest{}) {
		block, err := a.readStoreBlock(committedTip)
		if err != nil {
			log.Printf("Archive: failed to read committed tip %v: %v\n", committedTip, err)
		} else if err := a.archive(*block); err != nil {
			log.Printf("Archive: failed to catch up to committed tip %v: %v\n", committedTip, err)
		}
	}

	tip := a.Tip()
	log.Printf("Archive: tip at height %d (block %v)\n", tip.Height, tip.Digest)

	for block := range commits {
		// A failure leaves a gap, which the next block fills since archive
		// walks back to the archived chain
		if err := a.archive(block); err != nil {
			log.Printf("Archive: failed to archive %v: %v\n", block.Digest(), err)
		}
		out <- block
	}
}

// archive appends a committed block to the archive, along with any of its
// ancestors that are missing. Blocks that are already archived are ignored.
func (a *Archive) archive(block consensus.Block) error {
	digest := block.Digest()
	if _, ok, err := a.db.blockHeight(digest); err != nil || ok {
		return err
	}

	// Walk back to the archived chain. Committed blocks are committed along
	// with all their ancestors, so every block on the way is committed.
	chain := []consensus.Block{block}
	for {
		parent := chain[len(chain)-1].Parent()
		_, ok, err := a.db.blockHeight(parent)
		if err != nil {
			return err
		}
		if ok {
			break
		}

		b, err := a.readStoreBlock(parent)
		if err != nil {
			return fmt.Errorf("reading ancestor %v: %w", parent, err)
		}
		chain = append(chain, *b)
	}

	tip := a.Tip()
	if oldest := chain[len(chain)-1]; oldest.Parent() != tip.Digest {
		return fmt.Errorf("%v does not extend the archived tip %v at height %d",
			oldest.Digest(), tip.Digest, tip.Height)
	}

	// Oldest first, in chunks so catching up on a long chain doesn't sync
	// the database once per block
	pending := make([]archivedBlock, 0, min(len(chain), catchUpChunk))
	pendingBytes := 0
	flush := func() error {
		height := tip.Height + 1
		if err := a.db.appendBlocks(height, pending); err != nil {
			return fmt.Errorf("writing %d block(s) from height %d: %w", len(pending), height, err)
		}

		tip = Tip{tip.Height + uint64(len(pending)), pending[len(pending)-1].digest}
		a.mu.Lock()
		a.tip = tip
		a.mu.Unlock()

		pending = pending[:0]
		pendingBytes = 0
		return nil
	}

	for i := len(chain) - 1; i >= 0; i-- {
		b, err := a.prepare(chain[i])
		if err != nil {
			return err
		}
		pending = append(pending, *b)
		pendingBytes += b.size()

		if len(pending) == catchUpChunk || pendingBytes >= catchUpChunkBytes || i == 0 {
			if err := flush(); err != nil {
				return err
			}
		}
	}

	return nil
}

// catchUpChunk is the number of blocks written per database sync when
// archiving several blocks at once.
const (
	catchUpChunk      = 256
	catchUpChunkBytes = 32 << 20
)

// prepare serializes a block and reads its batches from the node's store.
func (a *Archive) prepare(block consensus.Block) (*archivedBlock, error) {
	serialized, err := block.Serialize()
	if err != nil {
		return nil, err
	}

	batches := make(map[crypto.Digest][]byte, len(block.Payload))
	for _, digest := range block.Payload {
		// A committed block was executed, so its batches are in the store;
		// NotifyRead only guards against the write still being queued
		data, err := a.store.NotifyRead(digest[:])
		if err != nil {
			return nil, fmt.Errorf("reading batch %v of %v: %w", digest, block.Digest(), err)
		}
		batches[digest] = *data
	}

	return &archivedBlock{digest: block.Digest(), serialized: serialized, batches: batches}, nil
}

func (a *Archive) readStoreBlock(digest crypto.Digest) (*consensus.Block, error) {
	data, err := a.store.Read(digest[:])
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("block %v is not in the store", digest)
	}
	if err != nil {
		return nil, err
	}
	return new(consensus.Block).Deserialize(*data)
}

// Close closes the archive database. The archive must not be used after.
func (a *Archive) Close() error {
	return a.db.close()
}
