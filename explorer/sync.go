package explorer

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Syncer downloads the chain from a random sample of nodes' archives.
type Syncer struct {
	Client *archive.Client
	// Nodes are the peers serving archives (the committee's nodes)
	Nodes []peer.ID
	// Sample is the number of random nodes asked for their tip
	Sample int
	// Timeout bounds the wait for the sampled nodes to answer
	Timeout time.Duration
	// Progress receives progress messages
	Progress io.Writer
}

// SyncResult describes a sync.
type SyncResult struct {
	NewBlocks int
	// Source is the node the blocks were downloaded from
	Source peer.ID
	// Tips are the tips reported by the nodes that answered
	Tips     map[peer.ID]archive.Tip
	Warnings []string
}

// Target is a chain the Syncer extends. Chain is one; others can track only
// what they need, and may start at any height rather than genesis.
type Target interface {
	// Height is the height of the last block.
	Height() uint64
	// TipDigest is the digest of the last block.
	TipDigest() crypto.Digest
	// DigestAt returns the digest of the block at height, if known.
	DigestAt(height uint64) (crypto.Digest, bool)
	// Append adds blocks that extend the tip, with every batch in their
	// payloads.
	Append(blocks []consensus.Block, batches map[crypto.Digest][]byte) error
}

type nodeTip struct {
	pid peer.ID
	tip archive.Tip
}

// Sync asks a sample of nodes for their tips, downloads the blocks (and
// their batches) the chain is missing from the node with the highest tip,
// checks every sampled node's tip is on the downloaded chain, and appends
// the new blocks to chain.
func (s *Syncer) Sync(ctx context.Context, chain Target) (*SyncResult, error) {
	result := &SyncResult{}

	sample := s.sample()
	s.progress("Asking %d node(s) for their tip\n", len(sample))

	tips, unanswered, err := s.queryTips(ctx, sample)
	if err != nil {
		return nil, err
	}
	result.Tips = make(map[peer.ID]archive.Tip, len(tips))
	for _, t := range tips {
		result.Tips[t.pid] = t.tip
	}
	for _, pid := range unanswered {
		result.Warnings = append(result.Warnings, fmt.Sprintf("node %v did not answer", pid))
	}

	// Highest tip first; on failure fall back to the next
	sort.Slice(tips, func(i, j int) bool { return tips[i].tip.Height > tips[j].tip.Height })

	var blocks []consensus.Block
	var batches map[crypto.Digest][]byte
	for _, t := range tips {
		if t.tip.Height <= chain.Height() {
			break
		}

		blocks, batches, err = s.download(ctx, chain, t)
		if err == nil {
			result.Source = t.pid
			break
		}
		result.Warnings = append(result.Warnings, fmt.Sprintf("downloading from %v failed: %v", t.pid, err))
		blocks, batches = nil, nil
	}
	if blocks == nil && len(tips) > 0 && tips[0].tip.Height > chain.Height() {
		return result, fmt.Errorf("could not download the chain from any node")
	}

	// Every node's tip must be on the chain; a lagging node is fine, a
	// conflicting one means someone is lying (or there's a fork)
	digestAt := func(height uint64) (crypto.Digest, bool) {
		if d, ok := chain.DigestAt(height); ok {
			return d, true
		}
		i := height - chain.Height() - 1
		if i < uint64(len(blocks)) {
			return blocks[i].Digest(), true
		}
		return crypto.Digest{}, false
	}
	for _, t := range tips {
		d, ok := digestAt(t.tip.Height)
		if !ok {
			// Below the start of a chain that doesn't begin at genesis
			// there is nothing to compare against
			if t.tip.Height > chain.Height() {
				result.Warnings = append(result.Warnings,
					fmt.Sprintf("node %v reports height %d, beyond the downloaded chain", t.pid, t.tip.Height))
			}
			continue
		}
		if d != t.tip.Digest {
			return result, fmt.Errorf("nodes disagree: %v reports block %v at height %d, but the chain has %v",
				t.pid, t.tip.Digest, t.tip.Height, d)
		}
	}

	if len(blocks) > 0 {
		s.progress("Replaying %d block(s)\n", len(blocks))
		if err := chain.Append(blocks, batches); err != nil {
			return result, err
		}
	}
	result.NewBlocks = len(blocks)

	return result, nil
}

// HighestTip asks a sample of nodes for their tips and returns the highest.
func (s *Syncer) HighestTip(ctx context.Context) (archive.Tip, error) {
	tips, _, err := s.queryTips(ctx, s.sample())
	if err != nil {
		return archive.Tip{}, err
	}

	highest := tips[0].tip
	for _, t := range tips[1:] {
		if t.tip.Height > highest.Height {
			highest = t.tip
		}
	}
	return highest, nil
}

func (s *Syncer) progress(format string, args ...any) {
	if s.Progress != nil {
		fmt.Fprintf(s.Progress, format, args...)
	}
}

func (s *Syncer) sample() []peer.ID {
	nodes := append([]peer.ID(nil), s.Nodes...)
	rand.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
	return nodes[:min(max(s.Sample, 1), len(nodes))]
}

// queryTips asks every node for its tip, retrying those that fail (e.g.
// while the DHT is still bootstrapping). It waits for all of them up to the
// timeout, but no more than a few seconds once at least one has answered.
func (s *Syncer) queryTips(ctx context.Context, nodes []peer.ID) ([]nodeTip, []peer.ID, error) {
	const grace = 3 * time.Second
	const attemptTimeout = 5 * time.Second

	deadline := time.Now().Add(s.Timeout)
	var firstAnswer time.Time
	var tips []nodeTip
	var lastErr error
	pending := nodes

	for len(pending) > 0 {
		type answer struct {
			pid peer.ID
			tip archive.Tip
			err error
		}
		answers := make([]answer, len(pending))

		var wg sync.WaitGroup
		for i, pid := range pending {
			wg.Add(1)
			go func() {
				defer wg.Done()
				actx, cancel := context.WithTimeout(ctx, attemptTimeout)
				defer cancel()
				tip, err := s.Client.Tip(actx, pid)
				answers[i] = answer{pid, tip, err}
			}()
		}
		wg.Wait()

		var failed []peer.ID
		for _, a := range answers {
			if a.err != nil {
				failed = append(failed, a.pid)
				lastErr = a.err
				continue
			}
			tips = append(tips, nodeTip{a.pid, a.tip})
			if firstAnswer.IsZero() {
				firstAnswer = time.Now()
			}
		}
		pending = failed

		if len(pending) == 0 || ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		if !firstAnswer.IsZero() && time.Since(firstAnswer) > grace {
			break
		}

		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	}

	if len(tips) == 0 {
		return nil, pending, fmt.Errorf("no node answered: %v", lastErr)
	}
	return tips, pending, nil
}

// download fetches the blocks after the chain's tip up to the node's tip,
// checking they form a chain ending at the advertised tip, and their
// batches.
func (s *Syncer) download(ctx context.Context, chain Target, from nodeTip) ([]consensus.Block, map[crypto.Digest][]byte, error) {
	start := chain.Height() + 1
	total := from.tip.Height - chain.Height()
	s.progress("Downloading %d block(s) from %v\n", total, from.pid)

	blocks := make([]consensus.Block, 0, total)
	prev := chain.TipDigest()
	lastReport := time.Now()

	for height := start; height <= from.tip.Height; {
		count := min(uint64(archive.MaxBlocksPerResponse), from.tip.Height-height+1)
		got, err := s.Client.Blocks(ctx, from.pid, height, count)
		if err != nil {
			return nil, nil, err
		}
		if len(got) == 0 {
			return nil, nil, fmt.Errorf("no blocks returned at height %d", height)
		}

		for _, b := range got {
			if b.Parent() != prev {
				return nil, nil, fmt.Errorf("block at height %d does not extend the previous block", height)
			}
			prev = b.Digest()
			blocks = append(blocks, b)
			height++
		}

		if time.Since(lastReport) > time.Second {
			s.progress("  %d/%d blocks\n", len(blocks), total)
			lastReport = time.Now()
		}
	}
	if prev != from.tip.Digest {
		return nil, nil, fmt.Errorf("chain ends at %v, not the advertised tip %v", prev, from.tip.Digest)
	}

	seen := make(map[crypto.Digest]bool)
	var digests []crypto.Digest
	for _, b := range blocks {
		for _, d := range b.Payload {
			if !seen[d] {
				seen[d] = true
				digests = append(digests, d)
			}
		}
	}

	var batches map[crypto.Digest][]byte
	if len(digests) > 0 {
		s.progress("Downloading %d batch(es)\n", len(digests))
		var err error
		batches, err = s.Client.Batches(ctx, from.pid, digests)
		if err != nil {
			return nil, nil, err
		}
	}

	return blocks, batches, nil
}
