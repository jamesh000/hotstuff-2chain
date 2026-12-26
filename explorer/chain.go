// Package explorer is a command line client that downloads the committed
// chain from nodes' archives, replays it to rebuild the state, and lets the
// user browse blocks, transactions, and the state after any block.
package explorer

import (
	"fmt"
	"sort"

	jmt "github.com/jamesh000/SimpleJMT"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/mempool"
)

// TxEntry is a transaction of a block and its outcome.
type TxEntry struct {
	// Tx is nil if the transaction is malformed
	Tx     *execution.Transaction
	Size   int
	Batch  crypto.Digest
	Result execution.TxResult
}

// BlockEntry is a committed block and the result of replaying it.
type BlockEntry struct {
	Height  uint64
	Digest  crypto.Digest
	Block   consensus.Block
	Txs     []TxEntry
	Applied int
	// PreRootOK reports whether the block's state root (the state after its
	// parent) matches the root computed by replaying the chain
	PreRootOK bool
	// PostRoot is the replayed state root after the block. It is confirmed
	// by the next block's state root, so the tip's is unconfirmed.
	PostRoot crypto.Digest
	// Version is the index version holding the state after this block
	Version int
}

// Skipped is the number of transactions that had no effect.
func (b *BlockEntry) Skipped() int {
	return len(b.Txs) - b.Applied
}

type permKey struct {
	user   execution.UserID
	device execution.DeviceID
}

// indexDiff is what a block's applied transactions changed: new device
// owners and the resulting flags of every user/device record written.
type indexDiff struct {
	height uint64
	owners map[execution.DeviceID]execution.UserID
	perms  map[permKey]execution.Flags
}

// memState is the current state, keyed like the JMT, for the executor to read.
type memState map[execution.Key][]byte

func (m memState) Get(key execution.Key) ([]byte, error) {
	return m[key], nil
}

// Chain is the downloaded chain and its replayed state. Only blocks with
// applied transactions create a new index version; every other block shares
// the version before it.
type Chain struct {
	RootIssuer execution.UserID
	// Blocks[h-1] is the block at height h
	Blocks []*BlockEntry
	// RootMismatches counts blocks whose state root disagrees with the replay
	RootMismatches int

	// versions[0] is the genesis state
	versions []indexDiff

	exec        execution.DACExecutor
	values      memState
	tree        *jmt.JellyfishMerkleTree
	treeVersion jmt.Version
	root        jmt.Hash

	// cache is the last materialized index; see IndexAt
	cache *Index
}

func NewChain(rootIssuer execution.UserID) *Chain {
	store := jmt.NewMemStore()
	return &Chain{
		RootIssuer: rootIssuer,
		versions:   []indexDiff{{}},
		exec:       execution.NewDACExecutor(rootIssuer),
		values:     make(memState),
		tree:       jmt.NewJellyfishMerkleTree(store, store),
		root:       jmt.EmptyRootHash,
	}
}

// Height is the height of the last block, 0 if there are none.
func (c *Chain) Height() uint64 {
	return uint64(len(c.Blocks))
}

// TipDigest is the digest of the last block, the zero digest for genesis.
func (c *Chain) TipDigest() crypto.Digest {
	if len(c.Blocks) == 0 {
		return crypto.Digest{}
	}
	return c.Blocks[len(c.Blocks)-1].Digest
}

// DigestAt returns the digest of the block at height, if known.
func (c *Chain) DigestAt(height uint64) (crypto.Digest, bool) {
	if height == 0 {
		return crypto.Digest{}, true
	}
	if height > c.Height() {
		return crypto.Digest{}, false
	}
	return c.Blocks[height-1].Digest, true
}

// Block returns the block at height, or nil.
func (c *Chain) Block(height uint64) *BlockEntry {
	if height == 0 || height > c.Height() {
		return nil
	}
	return c.Blocks[height-1]
}

// Versions is the number of index versions, including genesis.
func (c *Chain) Versions() int {
	return len(c.versions)
}

// Append replays blocks on top of the chain. Each must extend the previous
// one, and batches must hold every batch in their payloads.
func (c *Chain) Append(blocks []consensus.Block, batches map[crypto.Digest][]byte) error {
	for _, b := range blocks {
		if err := c.append(b, batches); err != nil {
			return fmt.Errorf("block at height %d: %w", c.Height()+1, err)
		}
	}
	return nil
}

func (c *Chain) append(block consensus.Block, batches map[crypto.Digest][]byte) error {
	if block.Parent() != c.TipDigest() {
		return fmt.Errorf("%v does not extend %v", block.Digest(), c.TipDigest())
	}

	entry := &BlockEntry{
		Height:    c.Height() + 1,
		Digest:    block.Digest(),
		Block:     block,
		PreRootOK: block.StateRoot == crypto.Digest(c.root),
	}
	if !entry.PreRootOK {
		c.RootMismatches++
	}

	var raw [][]byte
	for _, digest := range block.Payload {
		data, ok := batches[digest]
		if !ok {
			return fmt.Errorf("batch %v is missing", digest)
		}
		batch, err := mempool.DeserializeBatch(data)
		if err != nil {
			return fmt.Errorf("batch %v: %w", digest, err)
		}
		for _, tx := range batch {
			e := TxEntry{Size: len(tx), Batch: digest}
			if parsed, err := execution.DeserializeTransaction(tx); err == nil {
				e.Tx = &parsed
			}
			entry.Txs = append(entry.Txs, e)
			raw = append(raw, tx)
		}
	}

	writes, results, err := c.exec.Execute(raw, c.values)
	if err != nil {
		return fmt.Errorf("execution failed: %w", err)
	}
	for i := range entry.Txs {
		entry.Txs[i].Result = results[i]
		if results[i].Applied() {
			entry.Applied++
		}
	}

	if len(writes) > 0 {
		updates, err := writes.Updates()
		if err != nil {
			return err
		}
		root, err := c.tree.BatchUpdate(c.treeVersion, c.treeVersion+1, updates)
		if err != nil {
			return fmt.Errorf("updating the state tree: %w", err)
		}
		c.treeVersion++
		c.root = *root
		for key, value := range writes {
			c.values[key] = value
		}
	}
	entry.PostRoot = crypto.Digest(c.root)

	if diff := diffFromBlock(entry, writes); diff != nil {
		c.versions = append(c.versions, *diff)
	}
	entry.Version = len(c.versions) - 1

	c.Blocks = append(c.Blocks, entry)
	return nil
}

// diffFromBlock derives the index changes of a block from its applied
// transactions and the records they wrote, or nil if there are none.
func diffFromBlock(entry *BlockEntry, writes execution.WriteSet) *indexDiff {
	if entry.Applied == 0 {
		return nil
	}

	diff := &indexDiff{
		height: entry.Height,
		owners: make(map[execution.DeviceID]execution.UserID),
		perms:  make(map[permKey]execution.Flags),
	}

	for _, e := range entry.Txs {
		if !e.Result.Applied() || e.Tx == nil {
			continue
		}
		tx := e.Tx
		if tx.Type == execution.TxDeviceRegistration {
			diff.owners[tx.Device] = tx.User
		}
		// writes holds the record's value after the whole block, so several
		// transactions on the same record all yield its final flags
		if data, ok := writes[execution.PermissionKey(tx.User, tx.Device)]; ok {
			if flags, err := execution.DecodeFlags(data); err == nil {
				diff.perms[permKey{tx.User, tx.Device}] = flags
			}
		}
	}

	return diff
}

// Index is the user/device index of the state after some block. A user is
// the root issuer, a device owner, or anyone holding a permission.
type Index struct {
	Version int
	// Height is the block that created this version (0 for genesis)
	Height     uint64
	RootIssuer execution.UserID

	Owners      map[execution.DeviceID]execution.UserID
	UserPerms   map[execution.UserID]map[execution.DeviceID]execution.Flags
	DevicePerms map[execution.DeviceID]map[execution.UserID]execution.Flags

	users   []execution.UserID
	devices []execution.DeviceID
}

// Users lists the users: the root issuer first, then the rest in order.
func (ix *Index) Users() []execution.UserID {
	return ix.users
}

// Devices lists the registered devices in order.
func (ix *Index) Devices() []execution.DeviceID {
	return ix.devices
}

func newIndex(root execution.UserID) *Index {
	return &Index{
		RootIssuer:  root,
		Owners:      make(map[execution.DeviceID]execution.UserID),
		UserPerms:   make(map[execution.UserID]map[execution.DeviceID]execution.Flags),
		DevicePerms: make(map[execution.DeviceID]map[execution.UserID]execution.Flags),
	}
}

func (ix *Index) apply(version int, diff indexDiff) {
	ix.Version = version
	ix.Height = diff.height

	for device, owner := range diff.owners {
		ix.Owners[device] = owner
	}

	for k, flags := range diff.perms {
		if flags == 0 {
			// A user with no flags left on any device drops out
			if m := ix.UserPerms[k.user]; m != nil {
				delete(m, k.device)
				if len(m) == 0 {
					delete(ix.UserPerms, k.user)
				}
			}
			if m := ix.DevicePerms[k.device]; m != nil {
				delete(m, k.user)
				if len(m) == 0 {
					delete(ix.DevicePerms, k.device)
				}
			}
			continue
		}

		if ix.UserPerms[k.user] == nil {
			ix.UserPerms[k.user] = make(map[execution.DeviceID]execution.Flags)
		}
		ix.UserPerms[k.user][k.device] = flags

		if ix.DevicePerms[k.device] == nil {
			ix.DevicePerms[k.device] = make(map[execution.UserID]execution.Flags)
		}
		ix.DevicePerms[k.device][k.user] = flags
	}
}

func (ix *Index) sort() {
	ix.users = ix.users[:0]
	ix.users = append(ix.users, ix.RootIssuer)
	others := make([]execution.UserID, 0, len(ix.UserPerms))
	for u := range ix.UserPerms {
		if u != ix.RootIssuer {
			others = append(others, u)
		}
	}
	sort.Slice(others, func(i, j int) bool { return others[i].String() < others[j].String() })
	ix.users = append(ix.users, others...)

	ix.devices = ix.devices[:0]
	for d := range ix.Owners {
		ix.devices = append(ix.devices, d)
	}
	sort.Slice(ix.devices, func(i, j int) bool { return ix.devices[i].String() < ix.devices[j].String() })
}

// IndexAt returns the index at a version. Versions are stored as diffs; the
// last materialized index is cached and moved forward in place when a later
// version is requested, so the returned index is only valid until the next
// call.
func (c *Chain) IndexAt(version int) *Index {
	if version < 0 || version >= len(c.versions) {
		panic(fmt.Errorf("index version %d out of range", version))
	}

	if c.cache == nil || c.cache.Version > version {
		c.cache = newIndex(c.RootIssuer)
		c.cache.Version = 0
	}
	if c.cache.Version == version && c.cache.users != nil {
		return c.cache
	}

	for v := c.cache.Version + 1; v <= version; v++ {
		c.cache.apply(v, c.versions[v])
	}
	c.cache.sort()
	return c.cache
}
