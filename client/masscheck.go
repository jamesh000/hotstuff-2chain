package client

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/explorer"
	"github.com/jamesh000/hotstuff-2chain/mempool"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// txKind separates device registrations from the clients' transactions in
// the commit check, since the latter depend on the former.
type txKind int

const (
	kindRegistration txKind = iota
	kindTransaction
	numKinds
)

// txID identifies a transaction: each issuer uses a nonce only once, and
// the executor runs only the first transaction with a given ID.
type txID struct {
	issuer execution.UserID
	nonce  uint64
}

func idOf(tx execution.Transaction) txID {
	return txID{tx.Issuer, tx.Nonce}
}

type pendingTx struct {
	kind txKind
	sent time.Time
	// digest identifies the exact transaction sent with this ID
	digest crypto.Digest
}

// commitTracker records the transactions massclient sends and finds them in
// the committed chain, downloaded from the nodes' archives, by issuer and
// nonce. Since the executor only runs the first transaction with a given
// issuer and nonce, a sent transaction is committed once that is found:
// later copies (resent, or in a batch committed twice) are rejected and
// ignored here too.
//
// It implements explorer.Target, but stores only the digests of the blocks
// it has seen (to link and cross-check new ones) and starts at the tip when
// the run began, since nothing sent afterwards can be in earlier blocks.
type commitTracker struct {
	syncer *explorer.Syncer
	client *archive.Client

	mu        sync.Mutex
	pending   map[txID]pendingTx
	sent      [numKinds]uint64
	committed [numKinds]uint64
	// conflicts counts sent transactions whose nonce was used by a different
	// transaction first, so they can never commit. Only another user of the
	// same key can cause that.
	conflicts [numKinds]uint64

	// Only touched by Sync, which callers run one at a time
	base    archive.Tip
	digests []crypto.Digest
}

// commitStatus is a snapshot of the tracker.
type commitStatus struct {
	height    uint64
	sent      [numKinds]uint64
	committed [numKinds]uint64
	conflicts [numKinds]uint64
	// oldest is the send time of the oldest transaction not yet committed,
	// zero if there are none
	oldest time.Time
}

func (s commitStatus) total(field [numKinds]uint64) uint64 {
	return field[kindRegistration] + field[kindTransaction]
}

// checkTipTimeout bounds how long each check waits for the sampled nodes'
// tips, so a few unresponsive nodes delay a stats report only briefly.
const checkTipTimeout = 10 * time.Second

// newCommitTracker starts tracking at the highest tip among a sample of the
// nodes, so it must be created before anything is sent. It waits up to
// timeout (zero for no limit) for the first answer.
func newCommitTracker(ctx context.Context, host *network.RoutedHost, nodes []peer.ID, sample int,
	timeout time.Duration) (*commitTracker, error) {

	client := archive.NewClient(*host)
	client.RequestTimeout = 30 * time.Second

	t := &commitTracker{
		syncer:  &explorer.Syncer{Client: client, Nodes: nodes, Sample: sample},
		client:  client,
		pending: make(map[txID]pendingTx),
	}

	t.syncer.Timeout = timeout
	if timeout <= 0 {
		t.syncer.Timeout = 24 * time.Hour
	}
	tip, err := t.syncer.HighestTip(ctx)
	t.syncer.Timeout = checkTipTimeout
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("could not query the nodes' archives: %w", err)
	}
	t.base = tip
	log.Printf("Checking commits from height %d onwards\n", tip.Height+1)

	return t, nil
}

func (t *commitTracker) Close() {
	t.client.Close()
}

// record notes that a transaction is about to be sent. Record before
// sending, so a commit can never be seen before its transaction is
// recorded, and call unrecord if the send fails. Every transaction must
// have a nonce its issuer hasn't used.
func (t *commitTracker) record(kind txKind, tx execution.Transaction) {
	p := pendingTx{kind: kind, sent: time.Now(), digest: crypto.NewDigest(tx.Serialize())}

	t.mu.Lock()
	defer t.mu.Unlock()

	id := idOf(tx)
	if _, ok := t.pending[id]; ok {
		panic(fmt.Sprintf("nonce %d of %v sent twice", tx.Nonce, tx.Issuer))
	}
	t.pending[id] = p
	t.sent[kind]++
}

// unrecord undoes the record of tx.
func (t *commitTracker) unrecord(tx execution.Transaction) {
	t.mu.Lock()
	defer t.mu.Unlock()

	id := idOf(tx)
	if p, ok := t.pending[id]; ok {
		delete(t.pending, id)
		t.sent[p.kind]--
	}
}

// refresh downloads the blocks committed since the last refresh and marks
// the transactions in them as committed.
func (t *commitTracker) refresh(ctx context.Context) error {
	result, err := t.syncer.Sync(ctx, t)
	if result != nil {
		for _, w := range result.Warnings {
			log.Printf("Commit check: %s\n", w)
		}
	}
	return err
}

func (t *commitTracker) status() commitStatus {
	t.mu.Lock()
	defer t.mu.Unlock()

	s := commitStatus{height: t.Height(), sent: t.sent, committed: t.committed, conflicts: t.conflicts}
	for _, p := range t.pending {
		if s.oldest.IsZero() || p.sent.Before(s.oldest) {
			s.oldest = p.sent
		}
	}
	return s
}

// Height implements explorer.Target.
func (t *commitTracker) Height() uint64 {
	return t.base.Height + uint64(len(t.digests))
}

// TipDigest implements explorer.Target.
func (t *commitTracker) TipDigest() crypto.Digest {
	if len(t.digests) == 0 {
		return t.base.Digest
	}
	return t.digests[len(t.digests)-1]
}

// DigestAt implements explorer.Target. Only the starting block and those
// after it are known.
func (t *commitTracker) DigestAt(height uint64) (crypto.Digest, bool) {
	switch {
	case height == t.base.Height:
		return t.base.Digest, true
	case height > t.base.Height && height <= t.Height():
		return t.digests[height-t.base.Height-1], true
	}
	return crypto.Digest{}, false
}

// Append implements explorer.Target.
func (t *commitTracker) Append(blocks []consensus.Block, batches map[crypto.Digest][]byte) error {
	// Parse everything before changing any state, so a bad batch leaves the
	// tracker where it was and the blocks are simply downloaded again
	var found []execution.Transaction
	prev := t.TipDigest()

	for _, b := range blocks {
		if b.Parent() != prev {
			return fmt.Errorf("block %v does not extend %v", b.Digest(), prev)
		}
		prev = b.Digest()

		for _, bd := range b.Payload {
			data, ok := batches[bd]
			if !ok {
				return fmt.Errorf("batch %v of block %v is missing", bd, b.Digest())
			}
			batch, err := mempool.DeserializeBatch(data)
			if err != nil {
				return fmt.Errorf("batch %v: %w", bd, err)
			}
			for _, raw := range batch {
				// Malformed transactions aren't ours
				if tx, err := execution.DeserializeTransaction(raw); err == nil {
					found = append(found, tx)
				}
			}
		}
	}

	for _, b := range blocks {
		t.digests = append(t.digests, b.Digest())
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tx := range found {
		// Ignore transactions that aren't ours, and ours after the first
		// with their nonce, which the executor rejects
		id := idOf(tx)
		p, ok := t.pending[id]
		if !ok {
			continue
		}
		switch {
		case crypto.NewDigest(tx.Serialize()) == p.digest:
			delete(t.pending, id)
			t.committed[p.kind]++
		// A different transaction with our nonce. Unless it's a forgery,
		// which the executor rejects without using the nonce, ours can
		// never commit
		case tx.VerifySignature() == nil:
			delete(t.pending, id)
			t.conflicts[p.kind]++
		}
	}

	return nil
}

// check refreshes the tracker and returns a summary of how many sent
// transactions have committed, for appending to a status line.
func (t *commitTracker) check(ctx context.Context) string {
	if err := t.refresh(ctx); err != nil {
		if ctx.Err() != nil {
			return "commit check interrupted"
		}
		return fmt.Sprintf("commit check failed: %v", err)
	}

	s := t.status()
	line := fmt.Sprintf("committed %d of %d (%s) at height %d",
		s.committed[kindTransaction], s.sent[kindTransaction],
		percent(s.committed[kindTransaction], s.sent[kindTransaction]), s.height)
	if s.committed[kindRegistration] < s.sent[kindRegistration] {
		line += fmt.Sprintf(", registrations %d of %d", s.committed[kindRegistration], s.sent[kindRegistration])
	}
	if c := s.total(s.conflicts); c > 0 {
		line += fmt.Sprintf(", %d lost to nonce conflicts", c)
	}
	if !s.oldest.IsZero() {
		line += fmt.Sprintf(", oldest pending sent %v ago", time.Since(s.oldest).Round(100*time.Millisecond))
	}
	return line
}

// waitForRegistrations polls until every registration has committed or the
// timeout passes.
func (t *commitTracker) waitForRegistrations(ctx context.Context, timeout time.Duration) {
	start := time.Now()
	deadline := start.Add(timeout)

	for {
		err := t.refresh(ctx)
		s := t.status()
		done, total := s.committed[kindRegistration], s.sent[kindRegistration]
		lost := s.conflicts[kindRegistration]

		if err == nil && done+lost == total {
			if lost > 0 {
				log.Printf("%d of %d device registrations lost to nonce conflicts\n", lost, total)
			}
			log.Printf("All %d device registrations committed after %v\n", total, time.Since(start).Round(100*time.Millisecond))
			return
		}
		if ctx.Err() != nil {
			return
		}
		if time.Now().After(deadline) {
			if err != nil {
				log.Printf("Commit check failed: %v\n", err)
			}
			log.Printf("Only %d of %d device registrations committed after %v; starting anyway\n",
				done, total, timeout)
			return
		}

		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return
		}
	}
}

// finalCheck waits for transactions still in flight to commit, then reports
// how many of everything sent made it into the chain.
func (t *commitTracker) finalCheck(ctx context.Context, wait time.Duration) {
	if wait > 0 {
		log.Printf("Waiting %v for the last transactions to commit\n", wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			log.Println("Final commit check skipped")
			return
		}
	}

	if err := t.refresh(ctx); err != nil {
		log.Printf("Final commit check failed: %v\n", err)
		return
	}

	s := t.status()
	log.Printf("Final check at height %d: %d of %d transactions committed (%s), %d of %d device registrations\n",
		s.height, s.committed[kindTransaction], s.sent[kindTransaction],
		percent(s.committed[kindTransaction], s.sent[kindTransaction]),
		s.committed[kindRegistration], s.sent[kindRegistration])
	if c := s.total(s.conflicts); c > 0 {
		log.Printf("%d sent transaction(s) lost because a different transaction used their nonce first\n", c)
	}
	if missing := s.total(s.sent) - s.total(s.committed) - s.total(s.conflicts); missing > 0 {
		log.Printf("%d sent transaction(s) never committed; the oldest was sent %v ago\n",
			missing, time.Since(s.oldest).Round(100*time.Millisecond))
	}
}

func percent(part, whole uint64) string {
	if whole == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(part)/float64(whole))
}
