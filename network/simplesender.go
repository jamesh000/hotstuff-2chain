package network

import (
	"context"
	"fmt"
	"math/rand"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-msgio"
)

var zeroValueSenderMu sync.Mutex

type SimpleSender struct {
	connections map[peer.ID]connChannels
	host        RoutedHost
	proto       protocol.ID
	mu          *sync.Mutex
}

func NewSimpleSender(host RoutedHost, proto protocol.ID) *SimpleSender {
	return &SimpleSender{
		connections: make(map[peer.ID]connChannels),
		host:        host,
		proto:       proto,
		mu:          &sync.Mutex{},
	}
}

func (sender SimpleSender) mutex() *sync.Mutex {
	if sender.mu != nil {
		return sender.mu
	}
	return &zeroValueSenderMu
}

func (sender SimpleSender) getConnection(pid peer.ID) (connChannels, bool) {
	sender.mutex().Lock()
	defer sender.mutex().Unlock()
	conn, ok := sender.connections[pid]
	return conn, ok
}

func (sender SimpleSender) setConnection(pid peer.ID, conn connChannels) {
	sender.mutex().Lock()
	defer sender.mutex().Unlock()
	sender.connections[pid] = conn
}

func (sender SimpleSender) dropConnection(pid peer.ID, conn connChannels) {
	sender.mutex().Lock()
	defer sender.mutex().Unlock()
	if current, ok := sender.connections[pid]; ok && current.receiver == conn.receiver && current.errCh == conn.errCh {
		delete(sender.connections, pid)
	}
}

func (sender SimpleSender) Send(pid peer.ID, data []byte) error {
	if conn, ok := sender.getConnection(pid); ok {
		// Check whether the connection already failed before trying to queue
		// on its receiver channel.
		select {
		case <-conn.errCh:
			sender.dropConnection(pid, conn)
		default:
			select {
			case conn.receiver <- data:
				select {
				case <-conn.errCh:
					sender.dropConnection(pid, conn)
				default:
					return nil
				}
			case <-conn.errCh:
				sender.dropConnection(pid, conn)
			}
		}
	}

	conn := spawnConnection(pid, sender.host, sender.proto)
	select {
	case conn.receiver <- data:
		sender.setConnection(pid, conn)
		return nil
	case err := <-conn.errCh:
		return fmt.Errorf("Send failed: %w", err)
	}
}

func (sender SimpleSender) Broadcast(pids []peer.ID, data []byte) {
	for _, pid := range pids {
		sender.Send(pid, data)
	}
}

func (sender SimpleSender) LuckyBroadcast(pids []peer.ID, data []byte, nodes uint) {
	shuffledPids := make([]peer.ID, len(pids))
	copy(shuffledPids, pids)
	rand.Shuffle(len(shuffledPids), func(i, j int) {
		shuffledPids[i], shuffledPids[j] = shuffledPids[j], shuffledPids[i]
	})

	if nodes < uint(len(shuffledPids)) {
		shuffledPids = shuffledPids[:nodes]
	}

	sender.Broadcast(shuffledPids, data)
}

type connChannels struct {
	receiver chan []byte
	errCh    chan error
}

type connection struct {
	pid      peer.ID
	receiver chan []byte
	errCh    chan error
}

func spawnConnection(pid peer.ID, host RoutedHost, proto protocol.ID) connChannels {
	receiver := make(chan []byte, 1000)
	errCh := make(chan error, 1)
	c := connection{pid, receiver, errCh}
	ctx := context.Background()

	go c.run(host, proto, ctx)

	return connChannels{receiver, errCh}
}

func (c *connection) run(host RoutedHost, proto protocol.ID, ctx context.Context) {

	// connect
	peerInfo := host.node.Peerstore().PeerInfo(c.pid)

	if len(peerInfo.Addrs) == 0 {
		var err error
		peerInfo, err = host.dht.FindPeer(ctx, c.pid)
		if err != nil {
			c.errCh <- fmt.Errorf("Failed to locate peer %v through dht", c.pid)
			return
		}
	}

	if err := host.node.Connect(ctx, peerInfo); err != nil {
		c.errCh <- fmt.Errorf("Failed to connect to peer %v", c.pid)
		return
	}

	stream, err := host.node.NewStream(ctx, c.pid, proto)
	if err != nil {
		c.errCh <- fmt.Errorf("Failed to open stream to peer %v with protocol %v", c.pid, proto)
		return
	}

	delimStream := msgio.NewReadWriter(stream)

	// transmit messages from the receiver
	for data := range c.receiver {
		if err := delimStream.WriteMsg(data); err != nil {
			c.errCh <- fmt.Errorf("Write broke for peer %v", c.pid)
			return
		}
	}
}
