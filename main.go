package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/jamesh000/hotstuff-2chain/client"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/urfave/cli/v3"
)

func main() {
	cmd := &cli.Command{
		Commands: []*cli.Command{
			{
				Name:  "test",
				Usage: "Create a random committee and run consensus",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					fmt.Println("Not implemented")
					return nil
				},
			},
			{
				Name:   "teststore",
				Usage:  "Test the store",
				Action: storeTest,
			},
			{
				Name:   "gensecrets",
				Usage:  "Create a set of secrets",
				Action: genSecrets,
			},
			{
				Name:  "bootstrapper",
				Usage: "Run a bootstrapper node",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "keyfile",
						Aliases: []string{"k"},
						Usage:   "libp2p key file; loaded if it exists, otherwise a new key is generated and written to it (omit for an ephemeral key)",
					},
					&cli.IntFlag{
						Name:    "port",
						Aliases: []string{"p"},
						Usage:   "TCP port to listen on",
						Value:   network.DefaultBootstrapPort,
					},
				},
				Action: bootstrapper,
			},
			{
				Name:   "gencommittee",
				Usage:  "Generate a commitee using generated secrets",
				Action: generateCommittee,
			},
			{
				Name:   "testrun",
				Usage:  "Run a test node using generated secrets/committee",
				Action: testRun,
			},
			{
				Name:   "fulltest",
				Usage:  "Run multiple test nodes using generated secrets/committee",
				Action: fullTest,
			},
			{
				Name:   "testclient",
				Usage:  "Run a test client",
				Action: testClient,
			},
			{
				Name:  "txclient",
				Usage: "Submit device registration and permission transactions to the mempool",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "committee",
						Aliases: []string{"c"},
						Usage:   "committee file",
						Value:   "testcommittee.cmt",
					},
					&cli.StringFlag{
						Name:    "key",
						Aliases: []string{"k"},
						Usage:   "user key file; loaded if it exists, otherwise a new key is generated and written to it",
						Value:   "user.key",
					},
				},
				Action: func(ctx context.Context, cmd *cli.Command) error {
					return client.Run(cmd.String("committee"), cmd.String("key"))
				},
			},
			{
				Name:      "massclient",
				Usage:     "Create many client keys, register devices for them with the root issuer key, then have every client submit random permission transactions at a fixed rate",
				ArgsUsage: "[committee-dir]",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "committee",
						Aliases: []string{"c"},
						Usage:   "committee file (default: <committee-dir>/" + committeeFileName + ")",
					},
					&cli.StringFlag{
						Name:    "root-key",
						Aliases: []string{"r"},
						Usage:   "root issuer key file (default: <committee-dir>/" + rootIssuerKeyName + ")",
					},
					&cli.IntFlag{
						Name:    "clients",
						Aliases: []string{"n"},
						Usage:   "number of client keys to create",
						Value:   10,
					},
					&cli.IntFlag{
						Name:    "devices",
						Aliases: []string{"d"},
						Usage:   "number of devices registered to each client",
						Value:   1,
					},
					&cli.FloatFlag{
						Name:  "rate",
						Usage: "transactions per second submitted by each client",
						Value: 1,
					},
					&cli.IntFlag{
						Name:  "workers",
						Usage: "goroutines generating transactions (0 = number of CPUs)",
					},
					&cli.DurationFlag{
						Name:  "settle",
						Usage: "time to wait after submitting device registrations before the clients start",
						Value: 5 * time.Second,
					},
					&cli.DurationFlag{
						Name:  "duration",
						Usage: "how long to submit transactions for (0 = until interrupted)",
					},
					&cli.DurationFlag{
						Name:  "stats",
						Usage: "interval between throughput reports (0 = disabled)",
						Value: 5 * time.Second,
					},
					&cli.DurationFlag{
						Name:  "connect-timeout",
						Usage: "how long to wait for every mempool node to become reachable (0 = forever)",
						Value: time.Minute,
					},
					&cli.StringFlag{
						Name:  "keys-dir",
						Usage: "if set, write the client keys to this directory as client_N.key",
					},
					&cli.BoolFlag{
						Name:  "check",
						Usage: "check that the sent transactions commit, using the nodes' archives, on every stats report and once more at the end (also ends --settle early once the registrations commit)",
					},
					&cli.IntFlag{
						Name:  "check-nodes",
						Usage: "number of random nodes asked for their tip on each check",
						Value: 3,
					},
					&cli.DurationFlag{
						Name:  "check-wait",
						Usage: "how long to wait after the last transaction before the final check",
						Value: 15 * time.Second,
					},
				},
				Action: massClient,
			},
			{
				Name:      "explorer",
				Usage:     "Download the committed chain from a few random nodes, rebuild its state, and browse blocks, transactions, and state",
				ArgsUsage: "[committee-dir]",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "committee",
						Aliases: []string{"c"},
						Usage:   "committee file (default: <committee-dir>/" + committeeFileName + ")",
					},
					&cli.IntFlag{
						Name:    "nodes",
						Aliases: []string{"n"},
						Usage:   "number of random nodes to ask for their tip",
						Value:   3,
					},
					&cli.DurationFlag{
						Name:  "timeout",
						Usage: "how long to wait for nodes to answer",
						Value: 30 * time.Second,
					},
					&cli.DurationFlag{
						Name:  "request-timeout",
						Usage: "timeout of each archive request",
						Value: 30 * time.Second,
					},
				},
				Action: runExplorer,
			},
			{
				Name:   "testcrypto",
				Usage:  "Test the cryptography module",
				Action: testCrypto,
			},
			{
				Name:  "createfullcommittee",
				Usage: "Generate a bootstrapper key, node secrets, and a committee file for a whole committee",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "dir",
						Aliases: []string{"d"},
						Usage:   "output directory for the committee's data",
						Value:   "committee",
					},
					&cli.IntFlag{
						Name:    "count",
						Aliases: []string{"n"},
						Usage:   "number of nodes in the committee",
						Value:   secretCount,
					},
					&cli.StringFlag{
						Name:  "bootstrap-host",
						Usage: "address other nodes will use to reach the bootstrapper (hostname or IP)",
						Value: "127.0.0.1",
					},
					&cli.IntFlag{
						Name:  "bootstrap-port",
						Usage: "TCP port the bootstrapper will listen on",
						Value: network.DefaultBootstrapPort,
					},
					&cli.StringFlag{
						Name:  "bootstrap-addr",
						Usage: "full multiaddr of the bootstrapper, written to the committee file as-is (e.g. /ip4/1.2.3.4/tcp/4001/p2p/<id>); overrides --bootstrap-host/--bootstrap-port. If it has no /p2p/<id> component, the generated bootstrapper key's ID is appended",
					},
				},
				Action: createFullCommittee,
			},
			{
				Name:      "run",
				Usage:     "Run a node using a committee file and a secret file",
				ArgsUsage: "<committee-file> <secret-file> <store-path>",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "params",
						Usage: "optional parameter file (defaults to built-in defaults)",
					},
				},
				Action: runNode,
			},
			{
				Name:      "massrun",
				Usage:     "Run nodes of a committee created by createfullcommittee, all on this machine (every node by default, optionally with the bootstrapper)",
				ArgsUsage: "<committee-dir>",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:    "bootstrapper",
						Aliases: []string{"b"},
						Usage:   "also run the committee's bootstrapper in this process",
					},
					&cli.StringFlag{
						Name:    "nodes",
						Aliases: []string{"n"},
						Usage:   "nodes to run, as comma-separated indices and ranges (e.g. \"0-3,5,7\"); \"all\" runs every node, \"none\" runs no nodes (bootstrapper only)",
						Value:   "all",
					},
					&cli.StringFlag{
						Name:  "params",
						Usage: "optional parameter file (defaults to built-in defaults)",
					},
				},
				Action: massRun,
			},
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}
