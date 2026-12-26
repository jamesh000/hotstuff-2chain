package store

import (
	"errors"
	"io"

	"github.com/cockroachdb/pebble"
)

const CHANNEL_CAPACITY = 100

// maxWriteBatch bounds how many queued writes one commit syncs. Writing each
// value with its own fsync makes the disk journal the bottleneck when many
// batches are stored at once; writing consecutive queued values in one
// pebble batch costs one fsync for all of them.
const maxWriteBatch = 128

type Key = []uint8
type Value = []uint8

var ErrNotFound = errors.New("value not found in store")

type commandType uint

const (
	writeCommand commandType = iota
	readCommand
	notifyReadCommand
	closeCommand
)

type StoreResult struct {
	Value *Value
	Err   error
}

type command struct {
	t        commandType
	key      Key
	value    Value
	response chan StoreResult
}

type Store struct {
	channel chan<- command
}

func NewStore(path string) (*Store, error) {
	db, err := pebble.Open(path, &pebble.Options{})
	if err != nil {
		return nil, err
	}

	obligations := make(map[string][]chan StoreResult)

	channel := make(chan command, CHANNEL_CAPACITY)

	applyWrites := func(writes []command) {
		if len(writes) == 0 {
			return
		}

		batch := db.NewBatch()
		for _, cmd := range writes {
			batch.Set(cmd.key, cmd.value, nil)
		}
		err := batch.Commit(pebble.Sync)
		batch.Close()

		for _, cmd := range writes {
			if cmd.response != nil {
				cmd.response <- StoreResult{nil, err}
			}
		}

		// Deliver the last value written for each key in the batch, if
		// something was waiting for it.
		seen := make(map[string]bool, len(writes))
		for i := len(writes) - 1; i >= 0; i-- {
			cmd := writes[i]
			key := string(cmd.key)
			if seen[key] {
				continue
			}
			seen[key] = true

			senders, ok := obligations[key]
			if !ok {
				continue
			}
			delete(obligations, key)
			for _, s := range senders {
				if err != nil {
					s <- StoreResult{nil, err}
					continue
				}
				value := make(Value, len(cmd.value))
				copy(value, cmd.value)
				s <- StoreResult{&value, nil}
			}
		}
	}

	go func() {
		var pending *command
		for {
			var cmd command
			if pending != nil {
				cmd = *pending
				pending = nil
			} else {
				next, ok := <-channel
				if !ok {
					db.Close()
					return
				}
				cmd = next
			}

			if cmd.t != writeCommand {
				switch cmd.t {
				case readCommand:
					val, closer, err := db.Get(cmd.key)
					if err != nil {
						if err == pebble.ErrNotFound {
							err = ErrNotFound
						}
						cmd.response <- StoreResult{nil, err}
						continue
					}

					cmd.response <- StoreResult{copyAndClose(val, closer), nil}

				case notifyReadCommand:
					val, closer, err := db.Get(cmd.key)
					if err == pebble.ErrNotFound {
						if _, ok := obligations[string(cmd.key)]; !ok {
							obligations[string(cmd.key)] = make([]chan StoreResult, 0, 10)
						}
						obligations[string(cmd.key)] = append(obligations[string(cmd.key)], cmd.response)
						continue
					}

					if err != nil {
						cmd.response <- StoreResult{nil, err}
						continue
					}

					cmd.response <- StoreResult{copyAndClose(val, closer), nil}

				case closeCommand:
					db.Close()
					return
				}
				continue
			}

			writes := []command{cmd}
		drain:
			for len(writes) < maxWriteBatch {
				select {
				case next, ok := <-channel:
					if !ok {
						applyWrites(writes)
						db.Close()
						return
					}
					if next.t == writeCommand {
						writes = append(writes, next)
					} else {
						pending = &next
						break drain
					}
				default:
					break drain
				}
			}
			applyWrites(writes)
		}
	}()

	return &Store{
			channel: channel,
		},
		nil
}

// copyAndClose copies a value returned by pebble and releases it. The store
// goroutine never returns, so deferring the close would leak every read.
func copyAndClose(val []byte, closer io.Closer) *Value {
	responseVal := make(Value, len(val))
	copy(responseVal, val)
	closer.Close()
	return &responseVal
}

func (s Store) Write(key Key, value Value) {
	s.channel <- command{writeCommand, key, value, nil}
}

// WriteSync writes a value and waits until it has been persisted.
func (s Store) WriteSync(key Key, value Value) error {
	responseCh := make(chan StoreResult, 1)
	s.channel <- command{writeCommand, key, value, responseCh}

	return (<-responseCh).Err
}

func (s Store) Read(key Key) (*Value, error) {
	responseCh := make(chan StoreResult, 1)
	s.channel <- command{readCommand, key, nil, responseCh}

	response := <-responseCh

	return response.Value, response.Err
}

func (s Store) NotifyRead(key Key) (*Value, error) {
	responseCh := make(chan StoreResult, 1)
	s.channel <- command{notifyReadCommand, key, nil, responseCh}

	response := <-responseCh

	return response.Value, response.Err
}

func (s Store) NotifyReadChannel(key Key) <-chan StoreResult {
	responseCh := make(chan StoreResult, 1)
	s.channel <- command{notifyReadCommand, key, nil, responseCh}

	return responseCh
}

func (s Store) Close() {
	s.channel <- command{closeCommand, nil, nil, nil}
}
