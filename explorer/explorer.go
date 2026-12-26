package explorer

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/jamesh000/hotstuff-2chain/archive"
	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
)

// Config configures Run.
type Config struct {
	CommitteeFile string
	// Nodes is the number of random nodes asked for their tip
	Nodes int
	// Timeout bounds the wait for nodes to answer
	Timeout time.Duration
	// RequestTimeout bounds each archive request
	RequestTimeout time.Duration
	In             io.Reader
	Out            io.Writer
}

// Run downloads the committee's chain, replays it, and starts the
// interactive explorer.
func Run(ctx context.Context, cfg Config) error {
	committee, err := node.ReadJSON[node.Committee](cfg.CommitteeFile)
	if err != nil {
		return err
	}

	_, nodes := committee.Mempool.BroadcastAddresses(crypto.PublicKey{})
	if len(nodes) == 0 {
		return fmt.Errorf("committee %q has no nodes", cfg.CommitteeFile)
	}

	priv, _, err := libp2pcrypto.GenerateEd25519Key(crand.Reader)
	if err != nil {
		return err
	}
	host, err := network.NewRoutedHost(ctx, "/ip4/0.0.0.0/tcp/0", priv, committee.BootstrapPeers)
	if err != nil {
		return err
	}

	client := archive.NewClient(*host)
	client.RequestTimeout = cfg.RequestTimeout
	defer client.Close()

	syncer := &Syncer{
		Client:   client,
		Nodes:    nodes,
		Sample:   cfg.Nodes,
		Timeout:  cfg.Timeout,
		Progress: cfg.Out,
	}

	chain := NewChain(committee.RootIssuer)
	result, err := syncer.Sync(ctx, chain)
	if result != nil {
		for _, w := range result.Warnings {
			fmt.Fprintf(cfg.Out, "warning: %s\n", w)
		}
	}
	if err != nil {
		return err
	}

	c := &cli{ctx: ctx, chain: chain, syncer: syncer, out: cfg.Out}

	fmt.Fprintf(cfg.Out, "Downloaded %d block(s) (answered: %d of %d sampled nodes)\n",
		chain.Height(), len(result.Tips), min(max(cfg.Nodes, 1), len(nodes)))
	c.printRootMismatches()
	c.printf("\n")
	c.info()
	c.printf("\nType 'help' for commands, 'blocks' to list blocks with transactions.\n")

	return c.run(cfg.In)
}
