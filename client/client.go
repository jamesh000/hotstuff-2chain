// Package client provides a command line client that submits DAC
// transactions to the mempool.
package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/jamesh000/hotstuff-2chain/crypto"
	"github.com/jamesh000/hotstuff-2chain/execution"
	"github.com/jamesh000/hotstuff-2chain/network"
	"github.com/jamesh000/hotstuff-2chain/node"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
)

const usage = `commands:
  whoami                                   print this user's id
  register <device> <owner>                register a device (root issuer only)
  grant <user> <device> <access|chperm>    grant a permission
  revoke <user> <device> <access|chperm>   revoke a permission
  quit
users are base64 public keys (or "self"), devices are 32 hex digits`

// Run starts an interactive transaction client. The user's key is loaded
// from keyFile, which is created with a new key if it does not exist.
//
// Transactions are only submitted; the client cannot tell whether they
// succeeded, since state cannot be queried yet.
func Run(committeeFile string, keyFile string) error {
	key, created, err := LoadOrCreateUserKey(keyFile)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("Created a new user key in %q\n", keyFile)
	}
	fmt.Printf("Using user %v\n", key.ID)

	committee, err := node.ReadJSON[node.Committee](committeeFile)
	if err != nil {
		return err
	}
	if key.ID == committee.RootIssuer {
		fmt.Println("This user is the committee's root issuer")
	}

	priv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return err
	}

	host, err := network.NewRoutedHost(context.Background(), "/ip4/0.0.0.0/tcp/0", priv, committee.BootstrapPeers)
	if err != nil {
		return err
	}

	sender := network.NewSimpleSender(*host, "client")
	_, addresses := committee.Mempool.BroadcastAddresses(crypto.PublicKey{})

	send := func(tx execution.Transaction) {
		sender.LuckyBroadcast(addresses, tx.Serialize(), 1)
		log.Printf("Sent %v\n", tx)
	}

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")

		if !scanner.Scan() {
			break
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}

		if fields[0] == "quit" || fields[0] == "exit" {
			return nil
		}

		tx, err := parseCommand(key, fields)
		if err != nil {
			fmt.Println(err)
			continue
		}
		if tx != nil {
			send(*tx)
		}
	}

	return scanner.Err()
}

// parseCommand turns a command line into a signed transaction. It returns a
// nil transaction for commands that don't submit anything.
func parseCommand(key UserKey, fields []string) (*execution.Transaction, error) {
	parseUser := func(s string) (execution.UserID, error) {
		if s == "self" {
			return key.ID, nil
		}
		return execution.ParseUserID(s)
	}

	switch fields[0] {
	case "whoami":
		fmt.Println(key.ID)
		return nil, nil

	case "register":
		if len(fields) != 3 {
			return nil, fmt.Errorf("usage: register <device> <owner>")
		}
		device, err := execution.ParseDeviceID(fields[1])
		if err != nil {
			return nil, err
		}
		owner, err := parseUser(fields[2])
		if err != nil {
			return nil, err
		}
		tx := execution.NewDeviceRegistration(key.Private, device, owner)
		return &tx, nil

	case "grant", "revoke":
		if len(fields) != 4 {
			return nil, fmt.Errorf("usage: %s <user> <device> <access|chperm>", fields[0])
		}
		user, err := parseUser(fields[1])
		if err != nil {
			return nil, err
		}
		device, err := execution.ParseDeviceID(fields[2])
		if err != nil {
			return nil, err
		}
		perm, err := execution.ParsePermission(fields[3])
		if err != nil {
			return nil, err
		}

		var tx execution.Transaction
		if fields[0] == "grant" {
			tx = execution.NewPermissionGrant(key.Private, user, device, perm)
		} else {
			tx = execution.NewPermissionRevocation(key.Private, user, device, perm)
		}
		return &tx, nil

	default:
		return nil, fmt.Errorf("%s", usage)
	}
}
