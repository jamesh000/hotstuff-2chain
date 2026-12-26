package archive

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cockroachdb/pebble"
	"github.com/jamesh000/hotstuff-2chain/crypto"
)

// Key prefixes of the archive database.
//
//	prefixHeight | height (8, big endian) -> block digest
//	prefixBlock  | block digest           -> height (8, big endian) | serialized block
//	prefixBatch  | batch digest           -> serialized batch
//	prefixMeta   | "tip"                  -> height (8, big endian) | block digest
const (
	prefixHeight byte = 0x00
	prefixBlock  byte = 0x01
	prefixBatch  byte = 0x02
	prefixMeta   byte = 0x03
)

var tipKey = []byte{prefixMeta, 't', 'i', 'p'}

const heightLen = 8

// Tip is the last archived block. Height 0 with the zero digest is the
// genesis block, which is never stored.
type Tip struct {
	Height uint64
	Digest crypto.Digest
}

func heightKey(height uint64) []byte {
	key := make([]byte, 1+heightLen)
	key[0] = prefixHeight
	binary.BigEndian.PutUint64(key[1:], height)
	return key
}

func digestKey(prefix byte, digest crypto.Digest) []byte {
	key := make([]byte, 1+crypto.DIGEST_LEN)
	key[0] = prefix
	copy(key[1:], digest[:])
	return key
}

func encodeTip(t Tip) []byte {
	data := make([]byte, heightLen+crypto.DIGEST_LEN)
	binary.BigEndian.PutUint64(data, t.Height)
	copy(data[heightLen:], t.Digest[:])
	return data
}

func decodeTip(data []byte) (Tip, error) {
	if len(data) != heightLen+crypto.DIGEST_LEN {
		return Tip{}, fmt.Errorf("archive tip has length %d, want %d", len(data), heightLen+crypto.DIGEST_LEN)
	}
	var t Tip
	t.Height = binary.BigEndian.Uint64(data)
	copy(t.Digest[:], data[heightLen:])
	return t, nil
}

// db is the archive's pebble database. Pebble is safe for concurrent use, so
// queries read it directly while the archive goroutine writes.
type db struct {
	pdb *pebble.DB
}

func openDB(path string) (*db, error) {
	pdb, err := pebble.Open(path, &pebble.Options{})
	if err != nil {
		return nil, err
	}
	return &db{pdb}, nil
}

func (d *db) close() error {
	return d.pdb.Close()
}

// get returns a copy of the value under key, or nil if there is none.
func (d *db) get(key []byte) ([]byte, error) {
	data, closer, err := d.pdb.Get(key)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer closer.Close()
	return append([]byte{}, data...), nil
}

func (d *db) loadTip() (Tip, error) {
	data, err := d.get(tipKey)
	if err != nil || data == nil {
		return Tip{}, err
	}
	return decodeTip(data)
}

// blockHeight returns the height of an archived block, or false if it isn't
// archived. The genesis block is always archived, at height 0.
func (d *db) blockHeight(digest crypto.Digest) (uint64, bool, error) {
	if digest == (crypto.Digest{}) {
		return 0, true, nil
	}
	data, err := d.get(digestKey(prefixBlock, digest))
	if err != nil || data == nil {
		return 0, false, err
	}
	if len(data) < heightLen {
		return 0, false, fmt.Errorf("archived block %v is corrupt", digest)
	}
	return binary.BigEndian.Uint64(data), true, nil
}

// blockAt returns the serialized block at height, or nil if there is none.
func (d *db) blockAt(height uint64) ([]byte, error) {
	digestBytes, err := d.get(heightKey(height))
	if err != nil || digestBytes == nil {
		return nil, err
	}

	var digest crypto.Digest
	if _, err := digest.FromBytes(digestBytes); err != nil {
		return nil, fmt.Errorf("height index entry %d is corrupt: %w", height, err)
	}

	data, err := d.get(digestKey(prefixBlock, digest))
	if err != nil {
		return nil, err
	}
	if len(data) < heightLen {
		return nil, fmt.Errorf("archived block %v at height %d is missing or corrupt", digest, height)
	}
	return data[heightLen:], nil
}

// batch returns a serialized batch, or nil if it isn't archived.
func (d *db) batch(digest crypto.Digest) ([]byte, error) {
	return d.get(digestKey(prefixBatch, digest))
}

// archivedBlock is a committed block ready to be written.
type archivedBlock struct {
	digest     crypto.Digest
	serialized []byte
	batches    map[crypto.Digest][]byte
}

// size is roughly how many bytes writing the block takes.
func (b archivedBlock) size() int {
	n := len(b.serialized)
	for _, data := range b.batches {
		n += len(data)
	}
	return n
}

// appendBlocks atomically writes consecutive blocks starting at height,
// their batches, and the new tip, with a single sync.
func (d *db) appendBlocks(height uint64, blocks []archivedBlock) error {
	if len(blocks) == 0 {
		return nil
	}

	batch := d.pdb.NewBatch()
	defer batch.Close()

	for i, b := range blocks {
		h := height + uint64(i)

		blockValue := make([]byte, heightLen+len(b.serialized))
		binary.BigEndian.PutUint64(blockValue, h)
		copy(blockValue[heightLen:], b.serialized)

		if err := batch.Set(heightKey(h), b.digest[:], nil); err != nil {
			return err
		}
		if err := batch.Set(digestKey(prefixBlock, b.digest), blockValue, nil); err != nil {
			return err
		}
		for digest, data := range b.batches {
			if err := batch.Set(digestKey(prefixBatch, digest), data, nil); err != nil {
				return err
			}
		}
	}

	last := blocks[len(blocks)-1]
	if err := batch.Set(tipKey, encodeTip(Tip{height + uint64(len(blocks)) - 1, last.digest}), nil); err != nil {
		return err
	}

	return batch.Commit(pebble.Sync)
}
