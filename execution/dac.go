package execution

import (
	"encoding/binary"
	"errors"
	"fmt"

	jmt "github.com/jamesh000/SimpleJMT"
)

// State layout. Every key is a domain separated hash so the record types can
// never collide.
//
//	PermissionKey(user, device) = H(permissionKeyDomain | H(user pubkey) | device) -> Flags (1 byte)
//	DeviceKey(device)           = H(deviceKeyDomain | device)                      -> owner UserID (32 bytes)
//	NonceKey(issuer, nonce)     = H(nonceKeyDomain | H(issuer pubkey) | nonce)     -> NonceUsed (1 byte)
//
// Records are never deleted (the JMT does not support it): revoking a user's
// last permission leaves a record with no flags, which means the same as no
// record.
const (
	permissionKeyDomain = "hotstuff-2chain/dac/permission/v1\x00"
	deviceKeyDomain     = "hotstuff-2chain/dac/device/v1\x00"
	nonceKeyDomain      = "hotstuff-2chain/dac/nonce/v1\x00"

	flagsRecordLen = 1
)

// NonceUsed is the value of a used nonce's record.
const NonceUsed byte = 0x01

// ErrNonceUsed is the result of a transaction whose issuer already used its
// nonce.
var ErrNonceUsed = errors.New("nonce already used")

// PermissionKey is the state key of a user's record for a device.
func PermissionKey(user UserID, device DeviceID) Key {
	userHash := user.Hash()
	data := make([]byte, 0, len(permissionKeyDomain)+len(userHash)+DeviceIDLen)
	data = append(data, permissionKeyDomain...)
	data = append(data, userHash[:]...)
	data = append(data, device[:]...)
	return jmt.NewHash(data)
}

// NonceKey is the state key recording that issuer used nonce.
func NonceKey(issuer UserID, nonce uint64) Key {
	issuerHash := issuer.Hash()
	data := make([]byte, 0, len(nonceKeyDomain)+len(issuerHash)+NonceLen)
	data = append(data, nonceKeyDomain...)
	data = append(data, issuerHash[:]...)
	data = binary.BigEndian.AppendUint64(data, nonce)
	return jmt.NewHash(data)
}

// DeviceKey is the state key of a device's registration record.
func DeviceKey(device DeviceID) Key {
	data := make([]byte, 0, len(deviceKeyDomain)+DeviceIDLen)
	data = append(data, deviceKeyDomain...)
	data = append(data, device[:]...)
	return jmt.NewHash(data)
}

func EncodeFlags(f Flags) []byte {
	return []byte{byte(f)}
}

func DecodeFlags(data []byte) (Flags, error) {
	if len(data) != flagsRecordLen {
		return 0, fmt.Errorf("permission record has length %d, want %d", len(data), flagsRecordLen)
	}
	f := Flags(data[0])
	if f&^knownFlags != 0 {
		return 0, fmt.Errorf("permission record has unknown flags %v", f)
	}
	return f, nil
}

func EncodeOwner(owner UserID) []byte {
	return append([]byte{}, owner[:]...)
}

func DecodeOwner(data []byte) (UserID, error) {
	var owner UserID
	if len(data) != UserIDLen {
		return owner, fmt.Errorf("device record has length %d, want %d", len(data), UserIDLen)
	}
	copy(owner[:], data)
	return owner, nil
}

// DACExecutor executes device registrations and permission transactions.
//
// Rules:
//   - Only the root issuer can register devices, for any owner (including
//     itself). A device can only be registered once.
//   - Permissions (access, chperm) can be granted and revoked by the device's
//     owner or by users holding chperm on it.
//   - Nobody can change their own record, and the owner's record can never be
//     changed by permission transactions. The owner implicitly holds every
//     permission on their device.
//   - Transactions that would change nothing (granting a held permission,
//     revoking a missing one) fail.
//   - Each issuer can use a nonce once. A transaction whose nonce is used
//     fails.
//
// Failed transactions are skipped and have no effect, except that a
// correctly signed transaction with an unused nonce uses up its nonce even
// if it fails the rules above. A signed transaction is thus executed at its
// first inclusion and never again: otherwise one that fails now (say, a
// revocation of a permission not yet granted) could be replayed by anyone
// once it would succeed. Malformed and badly signed transactions use
// nothing, since anyone could forge them.
type DACExecutor struct {
	RootIssuer UserID
}

func NewDACExecutor(rootIssuer UserID) DACExecutor {
	return DACExecutor{RootIssuer: rootIssuer}
}

// view is the state seen by a transaction: earlier writes in the block on top
// of the parent state.
type view struct {
	writes WriteSet
	state  StateReader
}

func (v view) get(key Key) ([]byte, error) {
	if value, ok := v.writes[key]; ok {
		return value, nil
	}
	return v.state.Get(key)
}

// txError is a transaction that is invalid; it is skipped. Any other error
// aborts the block.
type txError struct{ error }

func reject(format string, args ...any) error {
	return txError{fmt.Errorf(format, args...)}
}

func (v view) flags(user UserID, device DeviceID) (Flags, error) {
	data, err := v.get(PermissionKey(user, device))
	if err != nil {
		return 0, err
	}
	if data == nil {
		return 0, nil
	}
	f, err := DecodeFlags(data)
	if err != nil {
		// Only this executor writes records, so this is corrupted state
		return 0, fmt.Errorf("record of %v on %v: %w", user, device, err)
	}
	return f, nil
}

func (v view) owner(device DeviceID) (*UserID, error) {
	data, err := v.get(DeviceKey(device))
	if err != nil || data == nil {
		return nil, err
	}
	owner, err := DecodeOwner(data)
	if err != nil {
		return nil, fmt.Errorf("device %v: %w", device, err)
	}
	return &owner, nil
}

func (e DACExecutor) Execute(txs [][]byte, state StateReader) (WriteSet, []TxResult, error) {
	v := view{writes: make(WriteSet), state: state}
	results := make([]TxResult, len(txs))

	for i, raw := range txs {
		tx, err := DeserializeTransaction(raw)
		if err != nil {
			results[i].Err = fmt.Errorf("invalid transaction: %w", err)
			continue
		}

		// Already checked when the batch arrived; checked again here so
		// execution never depends on how data got into the store
		if err := tx.VerifySignature(); err != nil {
			results[i].Err = err
			continue
		}

		nonceKey := NonceKey(tx.Issuer, tx.Nonce)
		used, err := v.get(nonceKey)
		if err != nil {
			return nil, nil, err
		}
		if used != nil {
			results[i].Err = fmt.Errorf("%w: %d by %v", ErrNonceUsed, tx.Nonce, tx.Issuer)
			continue
		}
		v.writes[nonceKey] = []byte{NonceUsed}

		if err := e.apply(v, tx); err != nil {
			if _, ok := err.(txError); ok {
				results[i].Err = err
				continue
			}
			return nil, nil, err
		}
	}

	return v.writes, results, nil
}

func (e DACExecutor) apply(v view, tx Transaction) error {
	switch tx.Type {
	case TxDeviceRegistration:
		return e.register(v, tx)
	case TxPermissionGrant, TxPermissionRevocation:
		return e.changePermission(v, tx)
	default:
		return reject("unknown transaction type %v", tx.Type)
	}
}

func (e DACExecutor) register(v view, tx Transaction) error {
	if tx.Issuer != e.RootIssuer {
		return reject("only the root issuer can register devices")
	}

	owner, err := v.owner(tx.Device)
	if err != nil {
		return err
	}
	if owner != nil {
		return reject("device %v is already registered to %v", tx.Device, *owner)
	}

	flags, err := v.flags(tx.User, tx.Device)
	if err != nil {
		return err
	}

	v.writes[DeviceKey(tx.Device)] = EncodeOwner(tx.User)
	v.writes[PermissionKey(tx.User, tx.Device)] = EncodeFlags(flags | FlagOwner)
	return nil
}

func (e DACExecutor) changePermission(v view, tx Transaction) error {
	if !tx.Permission.Valid() {
		return reject("unknown permission %v", tx.Permission)
	}
	if tx.User == tx.Issuer {
		return reject("users cannot change their own permissions")
	}

	issuerFlags, err := v.flags(tx.Issuer, tx.Device)
	if err != nil {
		return err
	}
	if !issuerFlags.Has(FlagOwner) && !issuerFlags.Has(FlagChperm) {
		return reject("issuer does not own and has no chperm on device %v", tx.Device)
	}

	userFlags, err := v.flags(tx.User, tx.Device)
	if err != nil {
		return err
	}
	if userFlags.Has(FlagOwner) {
		return reject("the owner's permissions cannot be changed")
	}

	flag := tx.Permission.Flag()
	var updated Flags
	if tx.Type == TxPermissionGrant {
		if userFlags.Has(flag) {
			return reject("user already has %v", tx.Permission)
		}
		updated = userFlags | flag
	} else {
		if !userFlags.Has(flag) {
			return reject("user does not have %v", tx.Permission)
		}
		updated = userFlags &^ flag
	}

	v.writes[PermissionKey(tx.User, tx.Device)] = EncodeFlags(updated)
	return nil
}
