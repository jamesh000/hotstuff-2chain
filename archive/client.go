package archive

import (
	"context"
	"fmt"
	"time"

	pb "github.com/jamesh000/hotstuff-2chain/archivepb"
	"github.com/jamesh000/hotstuff-2chain/consensus"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

// Client queries the archives of nodes.
type Client struct {
	rc *network.RequestClient
	// RequestTimeout, if positive, bounds each request (calls such as
	// Batches may make several).
	RequestTimeout time.Duration
}

func NewClient(host network.RoutedHost) *Client {
	return &Client{rc: network.NewRequestClient(host, Protocol)}
}

func (c *Client) Close() {
	c.rc.Close()
}

func (c *Client) request(ctx context.Context, pid peer.ID, req *pb.ArchiveRequest) (*pb.ArchiveResponse, error) {
	data, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}

	if c.RequestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.RequestTimeout)
		defer cancel()
	}

	respData, err := c.rc.Request(ctx, pid, data)
	if err != nil {
		return nil, err
	}

	resp := &pb.ArchiveResponse{}
	if err := proto.Unmarshal(respData, resp); err != nil {
		return nil, fmt.Errorf("invalid response from %v: %w", pid, err)
	}
	if e, ok := resp.Response.(*pb.ArchiveResponse_Error); ok {
		return nil, fmt.Errorf("%v: %s", pid, e.Error)
	}
	return resp, nil
}

// Tip returns the node's last archived block.
func (c *Client) Tip(ctx context.Context, pid peer.ID) (Tip, error) {
	resp, err := c.request(ctx, pid, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Tip_{Tip: &pb.ArchiveRequest_Tip{}}})
	if err != nil {
		return Tip{}, err
	}

	r, ok := resp.Response.(*pb.ArchiveResponse_Tip_)
	if !ok {
		return Tip{}, fmt.Errorf("unexpected response from %v", pid)
	}

	var digest crypto.Digest
	if _, err := digest.FromBytes(r.Tip.Digest); err != nil {
		return Tip{}, fmt.Errorf("invalid tip digest from %v: %w", pid, err)
	}
	return Tip{Height: r.Tip.Height, Digest: digest}, nil
}

// Blocks returns up to maxCount blocks starting at height start. The node may
// return fewer, and returns none if start is past its tip.
func (c *Client) Blocks(ctx context.Context, pid peer.ID, start, maxCount uint64) ([]consensus.Block, error) {
	if maxCount == 0 || maxCount > MaxBlocksPerResponse {
		maxCount = MaxBlocksPerResponse
	}

	resp, err := c.request(ctx, pid, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Blocks_{
		Blocks: &pb.ArchiveRequest_Blocks{Start: start, MaxCount: maxCount},
	}})
	if err != nil {
		return nil, err
	}

	r, ok := resp.Response.(*pb.ArchiveResponse_Blocks_)
	if !ok {
		return nil, fmt.Errorf("unexpected response from %v", pid)
	}
	if r.Blocks.Start != start {
		return nil, fmt.Errorf("%v returned blocks from height %d, asked for %d", pid, r.Blocks.Start, start)
	}
	if uint64(len(r.Blocks.Blocks)) > maxCount {
		return nil, fmt.Errorf("%v returned %d blocks, asked for at most %d", pid, len(r.Blocks.Blocks), maxCount)
	}

	blocks := make([]consensus.Block, len(r.Blocks.Blocks))
	for i, data := range r.Blocks.Blocks {
		b, err := new(consensus.Block).Deserialize(data)
		if err != nil {
			return nil, fmt.Errorf("invalid block %d from %v: %w", start+uint64(i), pid, err)
		}
		blocks[i] = *b
	}
	return blocks, nil
}

// Batches fetches batches by digest, checking each against its digest. It
// keeps requesting until every batch is fetched, and fails if the node is
// missing any of them.
func (c *Client) Batches(ctx context.Context, pid peer.ID, digests []crypto.Digest) (map[crypto.Digest][]byte, error) {
	const perRequest = 512

	result := make(map[crypto.Digest][]byte, len(digests))
	remaining := digests

	for len(remaining) > 0 {
		chunk := remaining[:min(perRequest, len(remaining))]

		req := &pb.ArchiveRequest_Batches{Digests: make([][]byte, len(chunk))}
		for i, d := range chunk {
			req.Digests[i] = d[:]
		}

		resp, err := c.request(ctx, pid, &pb.ArchiveRequest{Request: &pb.ArchiveRequest_Batches_{Batches: req}})
		if err != nil {
			return nil, err
		}
		r, ok := resp.Response.(*pb.ArchiveResponse_Batches_)
		if !ok {
			return nil, fmt.Errorf("unexpected response from %v", pid)
		}
		if len(r.Batches.Missing) > 0 {
			var d crypto.Digest
			d.FromBytes(r.Batches.Missing[0])
			return nil, fmt.Errorf("%v is missing %d batches (e.g. %v)", pid, len(r.Batches.Missing), d)
		}
		if len(r.Batches.Batches) == 0 {
			return nil, fmt.Errorf("%v returned no batches", pid)
		}

		// Batches come back in request order, possibly cut short
		for i, b := range r.Batches.Batches {
			if i >= len(chunk) {
				return nil, fmt.Errorf("%v returned more batches than requested", pid)
			}
			want := chunk[i]
			if got := crypto.NewDigest(b.Data); got != want {
				return nil, fmt.Errorf("%v returned batch with digest %v, want %v", pid, got, want)
			}
			result[want] = b.Data
		}
		remaining = remaining[len(r.Batches.Batches):]
	}

	return result, nil
}
