package network

import (
	"context"
	"fmt"
	"log"
	"strconv"

	libp2p "github.com/libp2p/go-libp2p"
	kaddht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	p2pnet "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-msgio"
	multiaddr "github.com/multiformats/go-multiaddr"
)

// DefaultBootstrapPort is the TCP port a bootstrapper listens on when no
// other port is specified.
const DefaultBootstrapPort = 4001

// ListenAddr builds a multiaddr that listens on all interfaces on the given
// TCP port.
func ListenAddr(port int) string {
	return fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", port)
}

// TCPPortFromMultiaddr extracts the TCP port component from a multiaddr
// string, such as a bootstrap peer address.
func TCPPortFromMultiaddr(addr string) (int, error) {
	ma, err := multiaddr.NewMultiaddr(addr)
	if err != nil {
		return 0, err
	}

	value, err := ma.ValueForProtocol(multiaddr.P_TCP)
	if err != nil {
		return 0, err
	}

	port, err := strconv.Atoi(value)
	if err != nil {
		return 0, err
	}

	return port, nil
}

type RoutedHost struct {
	node host.Host
	dht  *kaddht.IpfsDHT
}

func (rh RoutedHost) ID() peer.ID {
	return rh.node.ID()
}

func (rh RoutedHost) String() string {
	return rh.node.ID().String()
}

// Addrs returns the full dialable addresses of this host, each including a
// /p2p/<id> suffix so they can be used directly as bootstrap peer addresses.
func (rh RoutedHost) Addrs() []string {
	multiaddrs := rh.node.Addrs()
	addrs := make([]string, 0, len(multiaddrs))

	for _, a := range multiaddrs {
		addrs = append(addrs, fmt.Sprintf("%s/p2p/%s", a, rh.node.ID()))
	}

	return addrs
}

// LogConnections logs every connection opened or closed by this host,
// prefixed with the given label. Useful for confirming that nodes are
// reaching a bootstrapper.
func (rh RoutedHost) LogConnections(label string) {
	rh.node.Network().Notify(&p2pnet.NotifyBundle{
		ConnectedF: func(n p2pnet.Network, c p2pnet.Conn) {
			log.Printf("[%s] connected: peer=%s addr=%s dir=%s (peers=%d)",
				label, c.RemotePeer(), c.RemoteMultiaddr(), c.Stat().Direction, len(n.Peers()))
		},
		DisconnectedF: func(n p2pnet.Network, c p2pnet.Conn) {
			log.Printf("[%s] disconnected: peer=%s addr=%s (peers=%d)",
				label, c.RemotePeer(), c.RemoteMultiaddr(), len(n.Peers()))
		},
	})
}

func (rh RoutedHost) PrintAddrs() {
	for _, addr := range rh.node.Addrs() {
		fmt.Printf("%s/p2p/%s\n", addr, rh.node.ID())
	}
}

func NewRoutedHost(ctx context.Context, addr string, priv crypto.PrivKey, bsPeers []string) (*RoutedHost, error) {
	// Create the address of the node
	nodeAddr, err := multiaddr.NewMultiaddr(addr)
	if err != nil {
		log.Println(err)
		return nil, err
	}

	bootstrapPeers := make([]peer.AddrInfo, 0, len(bsPeers))
	for _, p := range bsPeers {
		pinfo, err := peer.AddrInfoFromString(p)
		if err != nil {
			return nil, err
		}
		bootstrapPeers = append(bootstrapPeers, *pinfo)
	}

	// Set up routing
	var dht *kaddht.IpfsDHT
	newDHT := func(h host.Host) (routing.PeerRouting, error) {
		dht, err = kaddht.New(ctx, h, kaddht.Mode(kaddht.ModeServer), kaddht.BootstrapPeers(bootstrapPeers...))
		return dht, err
	}

	// Create node. A host with no bootstrap peers is a bootstrapper itself, so
	// it runs a circuit relay to make NAT'd peers reachable. Every other host
	// uses those bootstrappers as static relays and advertises a relay address
	// so it can be dialed even when it has no public address of its own.
	opts := []libp2p.Option{
		libp2p.ListenAddrs(nodeAddr),
		libp2p.Identity(priv),
		libp2p.Routing(newDHT),
	}
	if len(bootstrapPeers) == 0 {
		opts = append(opts,
			libp2p.EnableRelayService(),
			libp2p.EnableNATService(),
			libp2p.ForceReachabilityPublic(),
		)
	} else {
		opts = append(opts,
			libp2p.EnableAutoRelayWithStaticRelays(bootstrapPeers),
			libp2p.EnableHolePunching(),
			libp2p.ForceReachabilityPrivate(),
		)
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, err
	}

	if err = dht.Bootstrap(ctx); err != nil {
		return nil, err
	}

	return &RoutedHost{h, dht}, nil
}

// Connect locates pid (through the DHT if its addresses are unknown) and
// connects to it.
func (rh RoutedHost) Connect(ctx context.Context, pid peer.ID) error {
	peerInfo := rh.node.Peerstore().PeerInfo(pid)

	if len(peerInfo.Addrs) == 0 {
		var err error
		peerInfo, err = rh.dht.FindPeer(ctx, pid)
		if err != nil {
			return err
		}
	}

	return rh.node.Connect(ctx, peerInfo)
}

func (host RoutedHost) dhtConnect(ctx context.Context, pid peer.ID, proto protocol.ID) (msgio.ReadWriteCloser, error) {
	peerInfo := host.node.Peerstore().PeerInfo(pid)

	if len(peerInfo.Addrs) == 0 {
		var err error
		peerInfo, err = host.dht.FindPeer(ctx, pid)
		if err != nil {
			return nil, err
		}
	}

	if err := host.node.Connect(ctx, peerInfo); err != nil {
		return nil, err
	}

	stream, err := host.node.NewStream(ctx, pid, proto)
	if err != nil {
		return nil, err
	}

	return msgio.NewReadWriter(stream), nil
}
