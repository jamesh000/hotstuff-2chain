package client

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// MassConfig configures RunMass.
type MassConfig struct {
	// CommitteeFile is the committee to submit transactions to.
	CommitteeFile string
	// RootIssuerKeyFile is the committee's root issuer key, used to register
	// the clients' devices.
	RootIssuerKeyFile string
	// Clients is the number of client keys to create.
	Clients int
	// DevicesPerClient is the number of devices registered to each client.
	DevicesPerClient int
	// Rate is the number of transactions each client submits per second.
	Rate float64
	// Workers is the number of goroutines generating transactions; each
	// owns a disjoint subset of the clients. Zero means one per client up to
	// the number of CPUs.
	Workers int
	// Settle is how long to wait after submitting the device registrations
	// before the clients start, so the registrations can commit first.
	Settle time.Duration
	// Duration is how long to submit transactions for; zero runs until ctx
	// is cancelled.
	Duration time.Duration
	// StatsInterval is how often to print throughput; zero disables it.
	StatsInterval time.Duration
	// KeysDir, if set, is a directory the client keys are written to (as
	// client_N.key) so they can be reused, e.g. with txclient.
	KeysDir string
	// ConnectTimeout bounds how long to wait for every mempool node to be
	// reachable before submitting anything.
	ConnectTimeout time.Duration

	// Check enables checking that the sent transactions commit, using the
	// nodes' archives: on every stats report, and once more at the end.
	// While waiting for the registrations to settle it also stops early once
	// they have all committed.
	Check bool
	// CheckNodes is the number of random nodes asked for their tip on each
	// check; the chain is downloaded from the highest.
	CheckNodes int
	// CheckWait is how long to wait after the last transaction before the
	// final check.
	CheckWait time.Duration
}

// massClient is one simulated user. Only its own worker touches it.
type massClient struct {
	index   int
	key     UserKey
	devices []execution.DeviceID
	// perms tracks the permissions this client has granted on its devices,
	// so it can choose a grant or revoke that will succeed. Only owners
	// change permissions on their devices, so this view stays accurate as
	// long as every transaction commits in order.
	perms map[execution.DeviceID]map[execution.UserID]execution.Flags
	// node is the mempool node this client submits to. Sticking to one
	// node keeps the client's transactions in order.
	node   int
	nonces *NonceSource
}

type massStats struct {
	sent   atomic.Uint64
	failed atomic.Uint64
	// skipped counts transactions dropped because a worker fell more than
	// a second behind schedule.
	skipped atomic.Uint64
}

// RunMass creates cfg.Clients client keys, registers cfg.DevicesPerClient
// devices to each of them using the root issuer key, then has every client
// submit cfg.Rate random permission grants/revocations per second until ctx
// is cancelled or cfg.Duration passes.
func RunMass(ctx context.Context, cfg MassConfig) error {
	if cfg.Clients <= 0 {
		return fmt.Errorf("number of clients must be positive, got %d", cfg.Clients)
	}
	if cfg.DevicesPerClient <= 0 {
		return fmt.Errorf("devices per client must be positive, got %d", cfg.DevicesPerClient)
	}
	if cfg.Rate < 0 {
		return fmt.Errorf("rate must not be negative, got %v", cfg.Rate)
	}

	committee, err := node.ReadJSON[node.Committee](cfg.CommitteeFile)
	if err != nil {
		return err
	}

	rootKey, err := ReadUserKey(cfg.RootIssuerKeyFile)
	if err != nil {
		return err
	}
	if rootKey.ID != committee.RootIssuer {
		return fmt.Errorf("%q holds user %v, but the committee's root issuer is %v",
			cfg.RootIssuerKeyFile, rootKey.ID, committee.RootIssuer)
	}

	_, addresses := committee.Mempool.BroadcastAddresses(crypto.PublicKey{})
	if len(addresses) == 0 {
		return fmt.Errorf("committee %q has no mempool nodes", cfg.CommitteeFile)
	}

	clients, err := createMassClients(cfg, len(addresses))
	if err != nil {
		return err
	}
	log.Printf("Created %d client keys with %d device(s) each\n", len(clients), cfg.DevicesPerClient)

	priv, _, err := libp2pcrypto.GenerateEd25519Key(crand.Reader)
	if err != nil {
		return err
	}
	host, err := network.NewRoutedHost(ctx, "/ip4/0.0.0.0/tcp/0", priv, committee.BootstrapPeers)
	if err != nil {
		return err
	}

	// Transactions are fire and forget, and anything sent before a node is
	// reachable is silently lost, so make sure every node is reachable first
	if err := connectAll(ctx, host, addresses, cfg.ConnectTimeout); err != nil {
		return err
	}

	// The tracker starts at the current tip, so create it before sending
	var tracker *commitTracker
	if cfg.Check {
		tracker, err = newCommitTracker(ctx, host, addresses, cfg.CheckNodes, cfg.ConnectTimeout)
		if err != nil {
			return err
		}
		defer tracker.Close()
	}

	if err := registerDevices(rootKey, clients, host, addresses, tracker); err != nil {
		return err
	}

	if cfg.Settle > 0 {
		log.Printf("Waiting up to %v for the registrations to commit\n", cfg.Settle)
		if tracker != nil {
			tracker.waitForRegistrations(ctx, cfg.Settle)
		} else {
			select {
			case <-time.After(cfg.Settle):
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			return nil
		}
	}

	// The final check runs after ctx (which may be bounded by Duration) is
	// done, so it gets its own context; see finalContext
	runCtx := ctx

	if cfg.Rate == 0 {
		log.Println("Rate is 0; not submitting any transactions")
		if tracker != nil {
			tracker.finalCheck(finalContext(runCtx), cfg.CheckWait)
		} else {
			flush()
		}
		return nil
	}

	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Duration)
		defer cancel()
	}

	users := make([]execution.UserID, len(clients))
	for i, c := range clients {
		users[i] = c.key.ID
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = min(len(clients), runtime.NumCPU())
	}
	workers = min(workers, len(clients))

	log.Printf("Starting %d clients at %v tx/s each (%v tx/s total) across %d worker(s)\n",
		len(clients), cfg.Rate, cfg.Rate*float64(len(clients)), workers)

	var stats massStats
	start := time.Now()

	statsDone := make(chan struct{})
	if cfg.StatsInterval > 0 {
		go reportStats(ctx, &stats, tracker, cfg.StatsInterval, statsDone)
	} else {
		close(statsDone)
	}

	var wg sync.WaitGroup
	for w := range workers {
		var owned []*massClient
		for i := w; i < len(clients); i += workers {
			owned = append(owned, clients[i])
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			runWorker(ctx, owned, users, cfg.Rate, host, addresses, &stats, tracker)
		}()
	}

	wg.Wait()
	<-statsDone

	elapsed := time.Since(start)
	sent := stats.sent.Load()
	log.Printf("Done: sent %d transactions in %v (%.1f tx/s), %d send failures, %d skipped for falling behind\n",
		sent, elapsed.Round(time.Millisecond), float64(sent)/elapsed.Seconds(), stats.failed.Load(), stats.skipped.Load())

	if tracker != nil {
		tracker.finalCheck(finalContext(runCtx), cfg.CheckWait)
	} else {
		flush()
	}
	return nil
}

// finalContext returns the context for the final commit check. If ctx is
// still live (the run ended because its duration passed), cancelling it
// skips the check. If it is already cancelled (the run was interrupted), the
// check runs anyway; interrupting again is up to the caller, e.g. by
// restoring the default signal handling once ctx is done.
func finalContext(ctx context.Context) context.Context {
	if ctx.Err() == nil {
		return ctx
	}
	log.Println("Running the final commit check; interrupt again to quit without it")
	return context.WithoutCancel(ctx)
}

// flush gives the senders' connection goroutines a moment to write out
// buffered transactions before the process exits.
func flush() {
	time.Sleep(time.Second)
}

func createMassClients(cfg MassConfig, nodes int) ([]*massClient, error) {
	if cfg.KeysDir != "" {
		if err := os.MkdirAll(cfg.KeysDir, 0o755); err != nil {
			return nil, err
		}
	}

	clients := make([]*massClient, cfg.Clients)
	for i := range clients {
		key, err := GenerateUserKey()
		if err != nil {
			return nil, err
		}

		if cfg.KeysDir != "" {
			if err := WriteUserKey(filepath.Join(cfg.KeysDir, fmt.Sprintf("client_%d.key", i)), key); err != nil {
				return nil, err
			}
		}

		c := &massClient{
			index:   i,
			key:     key,
			devices: make([]execution.DeviceID, cfg.DevicesPerClient),
			perms:   make(map[execution.DeviceID]map[execution.UserID]execution.Flags, cfg.DevicesPerClient),
			node:    i % nodes,
			nonces:  NewNonceSource(),
		}
		for d := range c.devices {
			if _, err := crand.Read(c.devices[d][:]); err != nil {
				return nil, err
			}
			c.perms[c.devices[d]] = make(map[execution.UserID]execution.Flags)
		}

		clients[i] = c
	}

	return clients, nil
}

// connectAll connects to every mempool node, retrying until they are all
// reachable or the timeout passes.
func connectAll(ctx context.Context, host *network.RoutedHost, addresses []peer.ID, timeout time.Duration) error {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	log.Printf("Connecting to %d mempool node(s)\n", len(addresses))

	pending := append([]peer.ID(nil), addresses...)
	for {
		var failed []peer.ID
		var lastErr error
		for _, pid := range pending {
			attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := host.Connect(attemptCtx, pid)
			cancel()
			if err != nil {
				failed = append(failed, pid)
				lastErr = err
			}
		}

		if len(failed) == 0 {
			log.Println("Connected to every mempool node")
			return nil
		}
		pending = failed

		log.Printf("%d mempool node(s) not reachable yet (%v), retrying\n", len(pending), lastErr)

		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return fmt.Errorf("could not reach mempool nodes %v: %w", pending, lastErr)
		}
	}
}

// registerDevices has the root issuer register every client's devices,
// spreading the registrations over the mempool nodes.
func registerDevices(rootKey UserKey, clients []*massClient, host *network.RoutedHost, addresses []peer.ID,
	tracker *commitTracker) error {
	sender := network.NewSimpleSender(*host, "client")
	nonces := NewNonceSource()

	total := 0
	failed := 0
	for _, c := range clients {
		for _, device := range c.devices {
			tx := execution.NewDeviceRegistration(rootKey.Private, nonces.Next(), device, c.key.ID)
			if err := sendTracked(sender, addresses, total%len(addresses), tx, tracker, kindRegistration); err != nil {
				failed++
			}
			total++
		}
	}

	if failed > 0 {
		return fmt.Errorf("failed to send %d of %d device registrations", failed, total)
	}
	log.Printf("Submitted %d device registrations\n", total)
	return nil
}

// sendWithFallback sends data to addresses[preferred], trying the other
// nodes in turn if that fails.
func sendWithFallback(sender *network.SimpleSender, addresses []peer.ID, preferred int, data []byte) error {
	var err error
	for i := range addresses {
		if err = sender.Send(addresses[(preferred+i)%len(addresses)], data); err == nil {
			return nil
		}
	}
	return err
}

// sendTracked is sendWithFallback, recording the transaction with the
// tracker if there is one.
func sendTracked(sender *network.SimpleSender, addresses []peer.ID, preferred int, tx execution.Transaction,
	tracker *commitTracker, kind txKind) error {

	data := tx.Serialize()
	if tracker == nil {
		return sendWithFallback(sender, addresses, preferred, data)
	}

	tracker.record(kind, tx)
	err := sendWithFallback(sender, addresses, preferred, data)
	if err != nil {
		tracker.unrecord(tx)
	}
	return err
}

// runWorker paces its clients so each submits rate transactions per
// second, round robin.
func runWorker(ctx context.Context, clients []*massClient, users []execution.UserID, rate float64,
	host *network.RoutedHost, addresses []peer.ID, stats *massStats, tracker *commitTracker) {

	sender := network.NewSimpleSender(*host, "client")
	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))

	workerRate := rate * float64(len(clients))
	// Allow at most a second of backlog, so a stall doesn't turn into a
	// burst far above the requested rate
	maxBacklog := max(uint64(workerRate), 1)

	tick := 10 * time.Millisecond
	if interval := time.Duration(float64(time.Second) / workerRate); interval > tick {
		tick = interval
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	start := time.Now()
	var scheduled uint64
	next := 0

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		due := uint64(workerRate * time.Since(start).Seconds())
		if due > scheduled+maxBacklog {
			stats.skipped.Add(due - scheduled - maxBacklog)
			scheduled = due - maxBacklog
		}

		for scheduled < due {
			if ctx.Err() != nil {
				return
			}

			c := clients[next]
			next = (next + 1) % len(clients)
			scheduled++

			tx := c.randomTransaction(rng, users)
			if err := sendTracked(sender, addresses, c.node, tx, tracker, kindTransaction); err != nil {
				stats.failed.Add(1)
				continue
			}
			stats.sent.Add(1)
		}
	}
}

// randomTransaction picks one of the client's devices, another user, and a
// permission, and grants the permission if the user lacks it or revokes it
// otherwise, so the transaction is valid.
func (c *massClient) randomTransaction(rng *rand.Rand, users []execution.UserID) execution.Transaction {
	device := c.devices[rng.IntN(len(c.devices))]

	var user execution.UserID
	if len(users) > 1 {
		j := rng.IntN(len(users) - 1)
		if j >= c.index {
			j++
		}
		user = users[j]
	} else {
		// No other clients; target a random (nonexistent) user, which is
		// still a valid transaction
		for i := range user {
			user[i] = byte(rng.Uint32())
		}
	}

	perm := execution.PermAccess
	if rng.IntN(2) == 1 {
		perm = execution.PermChperm
	}

	perms := c.perms[device]
	flags := perms[user]
	if flags.Has(perm.Flag()) {
		perms[user] = flags &^ perm.Flag()
		return execution.NewPermissionRevocation(c.key.Private, c.nonces.Next(), user, device, perm)
	}
	perms[user] = flags | perm.Flag()
	return execution.NewPermissionGrant(c.key.Private, c.nonces.Next(), user, device, perm)
}

// reportStats logs throughput every interval and, with a tracker, how many
// of the sent transactions have committed. A check that takes longer than
// the interval delays the next report.
func reportStats(ctx context.Context, stats *massStats, tracker *commitTracker, interval time.Duration,
	done chan<- struct{}) {

	defer close(done)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	last := time.Now()
	var lastSent uint64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			sent := stats.sent.Load()
			line := fmt.Sprintf("sent %d (%.1f tx/s), %d send failures, %d skipped",
				sent, float64(sent-lastSent)/now.Sub(last).Seconds(), stats.failed.Load(), stats.skipped.Load())
			if tracker != nil {
				line += "; " + tracker.check(ctx)
			}
			log.Println(line)
			last, lastSent = now, sent
		}
	}
}
