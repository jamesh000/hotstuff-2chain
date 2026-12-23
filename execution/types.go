package execution

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// UserIDLen is the length of a user identifier (an Ed25519 public key).
const UserIDLen = ed25519.PublicKeySize

// UserID identifies a user by their Ed25519 public key.
type UserID [UserIDLen]byte

// UserIDFromPublicKey converts an Ed25519 public key to a UserID.
func UserIDFromPublicKey(pk ed25519.PublicKey) (UserID, error) {
	var id UserID
	if len(pk) != UserIDLen {
		return id, fmt.Errorf("public key has length %d, want %d", len(pk), UserIDLen)
	}
	copy(id[:], pk)
	return id, nil
}

// PublicKey returns the Ed25519 public key of the user.
func (u UserID) PublicKey() ed25519.PublicKey {
	return ed25519.PublicKey(u[:])
}

// Hash is the user's public key hash, used to derive their state keys.
func (u UserID) Hash() [sha256.Size]byte {
	return sha256.Sum256(u[:])
}

func (u UserID) String() string {
	return base64.StdEncoding.EncodeToString(u[:])
}

// ParseUserID parses a base64 encoded public key.
func ParseUserID(s string) (UserID, error) {
	var id UserID
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return id, fmt.Errorf("invalid user id %q: %w", s, err)
	}
	if len(b) != UserIDLen {
		return id, fmt.Errorf("user id has length %d, want %d", len(b), UserIDLen)
	}
	copy(id[:], b)
	return id, nil
}

func (u UserID) MarshalText() ([]byte, error) {
	return []byte(u.String()), nil
}

func (u *UserID) UnmarshalText(data []byte) error {
	id, err := ParseUserID(string(data))
	if err != nil {
		return err
	}
	*u = id
	return nil
}

// DeviceIDLen is the length of a device identifier.
const DeviceIDLen = 16

// DeviceID identifies a device.
type DeviceID [DeviceIDLen]byte

func (d DeviceID) String() string {
	return hex.EncodeToString(d[:])
}

// ParseDeviceID parses a hex encoded device id.
func ParseDeviceID(s string) (DeviceID, error) {
	var id DeviceID
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return id, fmt.Errorf("invalid device id %q: %w", s, err)
	}
	if len(b) != DeviceIDLen {
		return id, fmt.Errorf("device id has length %d bytes, want %d", len(b), DeviceIDLen)
	}
	copy(id[:], b)
	return id, nil
}

func (d DeviceID) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

func (d *DeviceID) UnmarshalText(data []byte) error {
	id, err := ParseDeviceID(string(data))
	if err != nil {
		return err
	}
	*d = id
	return nil
}

// Flags is the content of a user/device record. A missing record is
// equivalent to a record with no flags set.
type Flags byte

const (
	// FlagOwner marks the user as the owner of the device. It is only set by
	// device registration and can never be changed by permission transactions.
	FlagOwner Flags = 1 << 0
	// FlagAccess allows the user to access the device.
	FlagAccess Flags = 1 << 1
	// FlagChperm allows the user to change the access and chperm permissions
	// of other users on the device.
	FlagChperm Flags = 1 << 2

	knownFlags = FlagOwner | FlagAccess | FlagChperm
)

// Has reports whether every flag in f2 is set.
func (f Flags) Has(f2 Flags) bool {
	return f&f2 == f2
}

// Allows reports whether a user with these flags holds perm. Owners
// implicitly hold every permission on their device.
func (f Flags) Allows(perm Permission) bool {
	return f.Has(FlagOwner) || f.Has(perm.Flag())
}

func (f Flags) String() string {
	names := make([]string, 0, 3)
	if f.Has(FlagOwner) {
		names = append(names, "owner")
	}
	if f.Has(FlagAccess) {
		names = append(names, "access")
	}
	if f.Has(FlagChperm) {
		names = append(names, "chperm")
	}
	if f&^knownFlags != 0 {
		names = append(names, fmt.Sprintf("unknown(%#02x)", byte(f&^knownFlags)))
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "|")
}

// Permission is a permission that can be granted or revoked. Its value is the
// record flag it controls; ownership is deliberately not a Permission.
type Permission byte

const (
	PermAccess = Permission(FlagAccess)
	PermChperm = Permission(FlagChperm)
)

// Valid reports whether p is a known grantable permission.
func (p Permission) Valid() bool {
	return p == PermAccess || p == PermChperm
}

// Flag returns the record flag controlled by the permission.
func (p Permission) Flag() Flags {
	return Flags(p)
}

func (p Permission) String() string {
	switch p {
	case PermAccess:
		return "access"
	case PermChperm:
		return "chperm"
	default:
		return fmt.Sprintf("unknown(%#02x)", byte(p))
	}
}

// ParsePermission parses "access" or "chperm".
func ParsePermission(s string) (Permission, error) {
	switch strings.ToLower(s) {
	case "access":
		return PermAccess, nil
	case "chperm":
		return PermChperm, nil
	default:
		return 0, fmt.Errorf("unknown permission %q, want access or chperm", s)
	}
}
