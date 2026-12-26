package network

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	p2pnet "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-msgio"
)

// RequestHandler answers one request. It is called sequentially for the
// requests of a stream, so a client's requests are answered in order.
type RequestHandler func(request []byte) []byte

// SpawnResponder serves request/response protocol proto: each message
// received on a stream is passed to handler and its result is written back
// on the same stream.
func SpawnResponder(host RoutedHost, proto protocol.ID, handler RequestHandler) {
	SpawnReceiver(host, responder{handler}, proto)
}

type responder struct {
	handler RequestHandler
}

func (r responder) Dispatch(writer msgio.WriteCloser, msg []byte) error {
	return writer.WriteMsg(r.handler(msg))
}

// RequestClient sends requests to peers serving a SpawnResponder protocol and
// waits for their responses. It keeps one stream per peer and is safe for
// concurrent use; concurrent requests to the same peer are sent one at a
// time.
type RequestClient struct {
	host  RoutedHost
	proto protocol.ID

	mu      sync.Mutex
	streams map[peer.ID]*requestStream
}

// requestStream is an open stream to a peer. mu is held for the whole of a
// request so responses can't be matched to the wrong request.
type requestStream struct {
	mu     sync.Mutex
	stream p2pnet.Stream
	rw     msgio.ReadWriteCloser
	broken bool
}

func NewRequestClient(host RoutedHost, proto protocol.ID) *RequestClient {
	return &RequestClient{
		host:    host,
		proto:   proto,
		streams: make(map[peer.ID]*requestStream),
	}
}

// Request sends request to pid and returns its response. The request is
// abandoned when ctx is done. A request on a stream that turns out to be
// broken (e.g. the peer restarted) is retried once on a new stream.
func (c *RequestClient) Request(ctx context.Context, pid peer.ID, request []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		rs, fresh, err := c.stream(ctx, pid)
		if err != nil {
			return nil, err
		}

		response, err := rs.roundTrip(ctx, request)
		if err == nil {
			return response, nil
		}

		c.drop(pid, rs)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		// A reused stream may have died while idle, so give a new one a
		// chance; a fresh stream failing is a real error
		if fresh || attempt > 0 {
			return nil, fmt.Errorf("request to %v failed: %w", pid, err)
		}
	}
}

// Close closes every open stream.
func (c *RequestClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for pid, rs := range c.streams {
		rs.stream.Close()
		delete(c.streams, pid)
	}
}

// stream returns the open stream to pid, opening one if needed. fresh
// reports whether it was just opened.
func (c *RequestClient) stream(ctx context.Context, pid peer.ID) (*requestStream, bool, error) {
	c.mu.Lock()
	rs, ok := c.streams[pid]
	c.mu.Unlock()
	if ok {
		return rs, false, nil
	}

	if err := c.host.Connect(ctx, pid); err != nil {
		return nil, false, fmt.Errorf("connecting to %v: %w", pid, err)
	}

	stream, err := c.host.node.NewStream(ctx, pid, c.proto)
	if err != nil {
		return nil, false, fmt.Errorf("opening %v stream to %v: %w", c.proto, pid, err)
	}
	rs = &requestStream{stream: stream, rw: msgio.NewReadWriter(stream)}

	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.streams[pid]; ok {
		// Lost a race with a concurrent request; use its stream
		stream.Close()
		return existing, false, nil
	}
	c.streams[pid] = rs
	return rs, true, nil
}

// drop forgets a broken stream, unless it was already replaced.
func (c *RequestClient) drop(pid peer.ID, rs *requestStream) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.streams[pid] == rs {
		delete(c.streams, pid)
	}
}

func (rs *requestStream) roundTrip(ctx context.Context, request []byte) ([]byte, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if rs.broken {
		return nil, fmt.Errorf("stream is broken")
	}

	// Unblock the read/write if ctx is cancelled
	deadline, _ := ctx.Deadline()
	if err := rs.stream.SetDeadline(deadline); err != nil {
		log.Printf("Failed to set stream deadline: %v\n", err)
	}
	stop := context.AfterFunc(ctx, func() {
		rs.stream.SetDeadline(time.Now())
	})
	defer stop()

	if err := rs.rw.WriteMsg(request); err != nil {
		rs.fail()
		return nil, err
	}

	response, err := rs.rw.ReadMsg()
	if err != nil {
		rs.fail()
		return nil, err
	}

	// ReadMsg's buffer is pooled, so copy before releasing it
	result := append([]byte(nil), response...)
	rs.rw.ReleaseMsg(response)
	return result, nil
}

// fail marks the stream as unusable: after a failed read or write the next
// message on it could belong to an earlier request.
func (rs *requestStream) fail() {
	rs.broken = true
	rs.stream.Reset()
}
