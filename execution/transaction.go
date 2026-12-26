package execution

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
)

// Transaction wire format. All fields are fixed length; the signature covers
// SignatureDomain followed by every byte before the signature.
//
//	DeviceRegistration:   type | issuer (32) | nonce (8) | device (16) | owner (32)          | signature (64)
//	PermissionGrant:      type | issuer (32) | nonce (8) | user (32)   | device (16) | perm  | signature (64)
//	PermissionRevocation: type | issuer (32) | nonce (8) | user (32)   | device (16) | perm  | signature (64)
//
// Users are identified by their Ed25519 public key. The nonce is a big
// endian uint64 chosen by the issuer; each issuer can use a nonce only once
// (see DACExecutor), so a signed transaction can't be replayed. Nonces need
// not be sequential: any unused value is accepted, in any order.

// TxType identifies the kind of transaction.
type TxType byte

const (
	TxDeviceRegistration   TxType = 0x01
	TxPermissionGrant      TxType = 0x02
	TxPermissionRevocation TxType = 0x03
)

func (t TxType) String() string {
	switch t {
	case TxDeviceRegistration:
		return "DeviceRegistration"
	case TxPermissionGrant:
		return "PermissionGrant"
	case TxPermissionRevocation:
		return "PermissionRevocation"
	default:
		return fmt.Sprintf("Unknown(%#02x)", byte(t))
	}
}

// SignatureDomain is prepended to the transaction body before signing so that
// transaction signatures can never be valid for any other purpose.
// v2 added the nonce; v1 signatures are not valid for v2 transactions.
const SignatureDomain = "hotstuff-2chain/dac/tx/v2\x00"

const (
	SignatureLen = ed25519.SignatureSize
	NonceLen     = 8

	headerLen           = 1 + UserIDLen + NonceLen
	registrationBodyLen = headerLen + DeviceIDLen + UserIDLen
	permissionBodyLen   = headerLen + UserIDLen + DeviceIDLen + 1

	RegistrationTxLen = registrationBodyLen + SignatureLen
	PermissionTxLen   = permissionBodyLen + SignatureLen
)

// ErrBadSignature is returned for transactions whose signature does not verify.
var ErrBadSignature = errors.New("invalid transaction signature")

// Transaction is a parsed DAC transaction.
type Transaction struct {
	Type   TxType
	Issuer UserID
	// Nonce distinguishes the issuer's transactions; each can be used once.
	Nonce uint64
	// User is the owner for device registrations and the affected user for
	// permission transactions.
	User   UserID
	Device DeviceID
	// Permission is zero for device registrations.
	Permission Permission
	Signature  [SignatureLen]byte
}

// NewDeviceRegistration builds a registration of device to owner, signed by
// the issuer's key.
func NewDeviceRegistration(issuer ed25519.PrivateKey, nonce uint64, device DeviceID, owner UserID) Transaction {
	tx := Transaction{Type: TxDeviceRegistration, Nonce: nonce, User: owner, Device: device}
	tx.Sign(issuer)
	return tx
}

// NewPermissionGrant builds a grant of perm on device to user, signed by the
// issuer's key.
func NewPermissionGrant(issuer ed25519.PrivateKey, nonce uint64, user UserID, device DeviceID, perm Permission) Transaction {
	tx := Transaction{Type: TxPermissionGrant, Nonce: nonce, User: user, Device: device, Permission: perm}
	tx.Sign(issuer)
	return tx
}

// NewPermissionRevocation builds a revocation of perm on device from user,
// signed by the issuer's key.
func NewPermissionRevocation(issuer ed25519.PrivateKey, nonce uint64, user UserID, device DeviceID, perm Permission) Transaction {
	tx := Transaction{Type: TxPermissionRevocation, Nonce: nonce, User: user, Device: device, Permission: perm}
	tx.Sign(issuer)
	return tx
}

// body returns the signed part of the encoding.
func (tx Transaction) body() []byte {
	header := func(capacity int) []byte {
		data := make([]byte, 0, capacity)
		data = append(data, byte(tx.Type))
		data = append(data, tx.Issuer[:]...)
		return binary.BigEndian.AppendUint64(data, tx.Nonce)
	}

	switch tx.Type {
	case TxDeviceRegistration:
		data := header(registrationBodyLen)
		data = append(data, tx.Device[:]...)
		data = append(data, tx.User[:]...)
		return data
	case TxPermissionGrant, TxPermissionRevocation:
		data := header(permissionBodyLen)
		data = append(data, tx.User[:]...)
		data = append(data, tx.Device[:]...)
		data = append(data, byte(tx.Permission))
		return data
	default:
		panic(fmt.Errorf("unknown transaction type %v", tx.Type))
	}
}

func signingMessage(body []byte) []byte {
	msg := make([]byte, 0, len(SignatureDomain)+len(body))
	msg = append(msg, SignatureDomain...)
	return append(msg, body...)
}

// Sign sets the issuer to the key's public key and signs the transaction.
func (tx *Transaction) Sign(key ed25519.PrivateKey) {
	copy(tx.Issuer[:], key.Public().(ed25519.PublicKey))
	sig := ed25519.Sign(key, signingMessage(tx.body()))
	copy(tx.Signature[:], sig)
}

// VerifySignature checks that the transaction was signed by its issuer.
func (tx Transaction) VerifySignature() error {
	if !ed25519.Verify(tx.Issuer.PublicKey(), signingMessage(tx.body()), tx.Signature[:]) {
		return ErrBadSignature
	}
	return nil
}

func (tx Transaction) Serialize() []byte {
	return append(tx.body(), tx.Signature[:]...)
}

// DeserializeTransaction parses a transaction. It checks the format, but not
// the signature.
func DeserializeTransaction(data []byte) (Transaction, error) {
	if len(data) == 0 {
		return Transaction{}, fmt.Errorf("empty transaction")
	}

	var tx Transaction
	tx.Type = TxType(data[0])
	rest := data[1:]

	take := func(dst []byte) {
		copy(dst, rest[:len(dst)])
		rest = rest[len(dst):]
	}
	takeNonce := func() {
		tx.Nonce = binary.BigEndian.Uint64(rest)
		rest = rest[NonceLen:]
	}

	switch tx.Type {
	case TxDeviceRegistration:
		if len(data) != RegistrationTxLen {
			return Transaction{}, fmt.Errorf("%v has length %d, want %d", tx.Type, len(data), RegistrationTxLen)
		}
		take(tx.Issuer[:])
		takeNonce()
		take(tx.Device[:])
		take(tx.User[:])
	case TxPermissionGrant, TxPermissionRevocation:
		if len(data) != PermissionTxLen {
			return Transaction{}, fmt.Errorf("%v has length %d, want %d", tx.Type, len(data), PermissionTxLen)
		}
		take(tx.Issuer[:])
		takeNonce()
		take(tx.User[:])
		take(tx.Device[:])
		tx.Permission = Permission(rest[0])
		rest = rest[1:]
		if !tx.Permission.Valid() {
			return Transaction{}, fmt.Errorf("unknown permission type %#02x", byte(tx.Permission))
		}
	default:
		return Transaction{}, fmt.Errorf("unknown transaction type %#02x", data[0])
	}

	take(tx.Signature[:])
	return tx, nil
}

// ValidateTransaction performs the stateless checks on a raw transaction:
// it must be well formed and signed by its issuer. The mempool uses it to
// filter transactions and batches as they arrive.
func ValidateTransaction(data []byte) error {
	tx, err := DeserializeTransaction(data)
	if err != nil {
		return err
	}
	return tx.VerifySignature()
}

func (tx Transaction) String() string {
	switch tx.Type {
	case TxDeviceRegistration:
		return fmt.Sprintf("DeviceRegistration(issuer %v, nonce %d, device %v, owner %v)", tx.Issuer, tx.Nonce, tx.Device, tx.User)
	case TxPermissionGrant, TxPermissionRevocation:
		return fmt.Sprintf("%v(issuer %v, nonce %d, user %v, device %v, %v)", tx.Type, tx.Issuer, tx.Nonce, tx.User, tx.Device, tx.Permission)
	default:
		return tx.Type.String()
	}
}
