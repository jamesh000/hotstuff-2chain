package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/jamesh000/hotstuff-2chain/execution"
)

// UserKey is a user's Ed25519 keypair.
type UserKey struct {
	Private ed25519.PrivateKey
	ID      execution.UserID
}

// userKeyFile is the on-disk JSON format of a UserKey. The public key is
// redundant but makes the file easy to inspect.
type userKeyFile struct {
	Public execution.UserID `json:"public"`
	Seed   []byte           `json:"seed"`
}

// GenerateUserKey creates a new random user keypair.
func GenerateUserKey() (UserKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return UserKey{}, err
	}
	return userKeyFromPrivate(priv)
}

func userKeyFromPrivate(priv ed25519.PrivateKey) (UserKey, error) {
	id, err := execution.UserIDFromPublicKey(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return UserKey{}, err
	}
	return UserKey{Private: priv, ID: id}, nil
}

// ReadUserKey loads a user key file.
func ReadUserKey(path string) (UserKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return UserKey{}, fmt.Errorf("reading user key file %q: %w", path, err)
	}

	var f userKeyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return UserKey{}, fmt.Errorf("parsing user key file %q: %w", path, err)
	}
	if len(f.Seed) != ed25519.SeedSize {
		return UserKey{}, fmt.Errorf("user key file %q: seed has length %d, want %d", path, len(f.Seed), ed25519.SeedSize)
	}

	key, err := userKeyFromPrivate(ed25519.NewKeyFromSeed(f.Seed))
	if err != nil {
		return UserKey{}, err
	}
	if key.ID != f.Public {
		return UserKey{}, fmt.Errorf("user key file %q: public key does not match the seed", path)
	}

	return key, nil
}

// WriteUserKey writes a user key file. It fails if the file already exists,
// so a key is never overwritten.
func WriteUserKey(path string, key UserKey) error {
	data, err := json.MarshalIndent(userKeyFile{Public: key.ID, Seed: key.Private.Seed()}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("creating user key file %q: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("writing user key file %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing user key file %q: %w", path, err)
	}

	return nil
}

// LoadOrCreateUserKey loads the user key at path, or generates one and writes
// it there if the file does not exist. created reports whether a new key was
// generated.
func LoadOrCreateUserKey(path string) (key UserKey, created bool, err error) {
	key, err = ReadUserKey(path)
	if err == nil {
		return key, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return UserKey{}, false, err
	}

	key, err = GenerateUserKey()
	if err != nil {
		return UserKey{}, false, err
	}
	if err := WriteUserKey(path, key); err != nil {
		return UserKey{}, false, err
	}
	return key, true, nil
}
