package archive

import (
	"fmt"
	"log"

	pb "github.com/jamesh000/hotstuff-2chain/archivepb"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"google.golang.org/protobuf/proto"
)

const (
	// maxResponseBytes bounds the payload of a response, well under msgio's
	// 8 MiB message limit. A response always holds at least one item, so a
	// single oversized item can still be fetched.
	maxResponseBytes = 4 << 20
	// MaxBlocksPerResponse bounds the number of blocks in one response.
	MaxBlocksPerResponse = 1000
)

func (a *Archive) handleRequest(data []byte) []byte {
	resp, err := a.respond(data)
	if err != nil {
		resp = &pb.ArchiveResponse{Response: &pb.ArchiveResponse_Error{Error: err.Error()}}
	}

	out, err := proto.Marshal(resp)
	if err != nil {
		log.Printf("Archive: failed to serialize response: %v\n", err)
		out, _ = proto.Marshal(&pb.ArchiveResponse{Response: &pb.ArchiveResponse_Error{Error: "internal error"}})
	}
	return out
}

func (a *Archive) respond(data []byte) (*pb.ArchiveResponse, error) {
	req := &pb.ArchiveRequest{}
	if err := proto.Unmarshal(data, req); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	switch r := req.Request.(type) {
	case *pb.ArchiveRequest_Tip_:
		tip := a.Tip()
		return &pb.ArchiveResponse{Response: &pb.ArchiveResponse_Tip_{
			Tip: &pb.ArchiveResponse_Tip{Height: tip.Height, Digest: tip.Digest[:]},
		}}, nil

	case *pb.ArchiveRequest_Blocks_:
		return a.respondBlocks(r.Blocks.Start, r.Blocks.MaxCount)

	case *pb.ArchiveRequest_Batches_:
		return a.respondBatches(r.Batches.Digests)

	default:
		return nil, fmt.Errorf("unknown request")
	}
}

func (a *Archive) respondBlocks(start, maxCount uint64) (*pb.ArchiveResponse, error) {
	if start == 0 {
		return nil, fmt.Errorf("heights start at 1")
	}
	if maxCount == 0 || maxCount > MaxBlocksPerResponse {
		maxCount = MaxBlocksPerResponse
	}

	tip := a.Tip()
	blocks := make([][]byte, 0)
	size := 0

	for height := start; height <= tip.Height && uint64(len(blocks)) < maxCount; height++ {
		data, err := a.db.blockAt(height)
		if err != nil {
			return nil, err
		}
		if data == nil {
			return nil, fmt.Errorf("block at height %d is missing", height)
		}
		if len(blocks) > 0 && size+len(data) > maxResponseBytes {
			break
		}
		blocks = append(blocks, data)
		size += len(data)
	}

	return &pb.ArchiveResponse{Response: &pb.ArchiveResponse_Blocks_{
		Blocks: &pb.ArchiveResponse_Blocks{Start: start, Blocks: blocks},
	}}, nil
}

func (a *Archive) respondBatches(digests [][]byte) (*pb.ArchiveResponse, error) {
	resp := &pb.ArchiveResponse_Batches{}
	size := 0

	for _, digestBytes := range digests {
		var digest crypto.Digest
		if _, err := digest.FromBytes(digestBytes); err != nil {
			return nil, fmt.Errorf("invalid batch digest: %w", err)
		}

		data, err := a.db.batch(digest)
		if err != nil {
			return nil, err
		}
		if data == nil {
			resp.Missing = append(resp.Missing, digestBytes)
			continue
		}
		if len(resp.Batches) > 0 && size+len(data) > maxResponseBytes {
			break
		}
		resp.Batches = append(resp.Batches, &pb.ArchiveResponse_Batch{Digest: digestBytes, Data: data})
		size += len(data)
	}

	return &pb.ArchiveResponse{Response: &pb.ArchiveResponse_Batches_{Batches: resp}}, nil
}
