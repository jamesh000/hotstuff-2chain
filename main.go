package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/jamesh000/hotstuff-2chain/client"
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
				Name:  "run",
				Usage: "Run a node",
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
				Usage: "Submit testing transactions to the mempool",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					return client.Run("testcommittee.cmt")
				},
			},
			{
				Name:   "testcrypto",
				Usage:  "Test the cryptography module",
				Action: testCrypto,
			},
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}
