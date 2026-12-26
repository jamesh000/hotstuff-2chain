// Package execution turns the transactions of a block into a write set that
// the state module applies to the Jellyfish Merkle Tree.
package execution

import (
	"fmt"

	jmt "github.com/jamesh000/SimpleJMT"
)

// Key is the hashed state key a value is stored under.
type Key = jmt.Hash

// WriteSet maps state keys to the raw value they hold after executing a block.
// Values must be non-nil: the JMT does not support deletion.
type WriteSet map[Key][]byte

// Updates converts the write set to the key -> value hash updates applied to
// the JMT. It fails if any value is nil, since deletion is not supported.
func (w WriteSet) Updates() (map[jmt.Hash]jmt.Hash, error) {
	updates := make(map[jmt.Hash]jmt.Hash, len(w))
	for key, value := range w {
		if value == nil {
			return nil, fmt.Errorf("executor deleted key %v, deletion is not supported", key)
		}
		updates[key] = jmt.NewHash(value)
	}
	return updates, nil
}

// StateReader gives read-only access to the state a block is executed on top
// of (the state at the end of its parent block).
type StateReader interface {
	// Get returns the raw value stored under key, or nil if there is none.
	Get(key Key) ([]byte, error)
}

// TxResult is the outcome of one transaction of a block.
type TxResult struct {
	// Err is why the transaction was skipped, or nil if it was applied.
	Err error
}

// Applied reports whether the transaction took effect.
func (r TxResult) Applied() bool {
	return r.Err == nil
}

// Skipped counts the skipped transactions in results.
func Skipped(results []TxResult) int {
	n := 0
	for _, r := range results {
		if !r.Applied() {
			n++
		}
	}
	return n
}

// Executor executes the transactions of a block, in order, against the parent
// state and returns the resulting writes, along with one result per
// transaction (in the same order). Execution must be deterministic. An error
// means the block could not be executed (e.g. a storage failure); invalid
// transactions should be skipped, and reported in their result, instead.
// Executors should not log skipped transactions; callers decide what to do
// with the results.
type Executor interface {
	Execute(txs [][]byte, state StateReader) (WriteSet, []TxResult, error)
}
