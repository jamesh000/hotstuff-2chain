package execution

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

type memState map[Key][]byte

func (m memState) Get(key Key) ([]byte, error) {
	return m[key], nil
}

// apply merges a write set into the state, like committing a block.
func (m memState) apply(writes WriteSet) {
	for k, v := range writes {
		m[k] = v
	}
}

type user struct {
	key ed25519.PrivateKey
	id  UserID
}

func newUser(t *testing.T) user {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := UserIDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return user{priv, id}
}

func device(i byte) DeviceID {
	var d DeviceID
	d[0] = i
	d[DeviceIDLen-1] = 0xAA
	return d
}

type fixture struct {
	t     *testing.T
	root  user
	exec  DACExecutor
	state memState
}

func newFixture(t *testing.T) *fixture {
	root := newUser(t)
	return &fixture{t, root, NewDACExecutor(root.id), memState{}}
}

// run executes a block and commits its writes.
func (f *fixture) run(txs ...Transaction) WriteSet {
	f.t.Helper()
	raw := make([][]byte, 0, len(txs))
	for _, tx := range txs {
		raw = append(raw, tx.Serialize())
	}
	writes, _, err := f.exec.Execute(raw, f.state)
	if err != nil {
		f.t.Fatal(err)
	}
	f.state.apply(writes)
	return writes
}

// mustReject checks that a transaction is skipped and writes nothing.
func (f *fixture) mustReject(tx Transaction) {
	f.t.Helper()
	if writes := f.run(tx); len(writes) != 0 {
		f.t.Fatalf("%v was accepted, wrote %d records", tx, len(writes))
	}
}

func (f *fixture) flags(u user, d DeviceID) Flags {
	f.t.Helper()
	data := f.state[PermissionKey(u.id, d)]
	if data == nil {
		return 0
	}
	flags, err := DecodeFlags(data)
	if err != nil {
		f.t.Fatal(err)
	}
	return flags
}

func (f *fixture) wantFlags(u user, d DeviceID, want Flags) {
	f.t.Helper()
	if got := f.flags(u, d); got != want {
		f.t.Fatalf("flags %v, want %v", got, want)
	}
}

func TestRoundTrip(t *testing.T) {
	issuer, other := newUser(t), newUser(t)
	for _, tx := range []Transaction{
		NewDeviceRegistration(issuer.key, device(1), other.id),
		NewPermissionGrant(issuer.key, other.id, device(2), PermAccess),
		NewPermissionRevocation(issuer.key, other.id, device(3), PermChperm),
	} {
		data := tx.Serialize()
		parsed, err := DeserializeTransaction(data)
		if err != nil {
			t.Fatal(err)
		}
		if parsed != tx {
			t.Fatalf("round trip mismatch: %v != %v", parsed, tx)
		}
		if parsed.Issuer != issuer.id {
			t.Fatal("issuer is not the signing key")
		}
		if err := ValidateTransaction(data); err != nil {
			t.Fatalf("%v: %v", tx, err)
		}
	}
}

func TestMalformedTransactions(t *testing.T) {
	a, b := newUser(t), newUser(t)
	grant := NewPermissionGrant(a.key, b.id, device(1), PermAccess).Serialize()

	badPerm := append([]byte{}, grant...)
	badPerm[permissionBodyLen-1] = byte(FlagOwner)

	for name, data := range map[string][]byte{
		"empty":        nil,
		"unknown type": append([]byte{0x7F}, grant[1:]...),
		"short":        grant[:len(grant)-1],
		"long":         append(append([]byte{}, grant...), 0),
		"owner perm":   badPerm,
	} {
		if _, err := DeserializeTransaction(data); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestSignatures(t *testing.T) {
	a, b := newUser(t), newUser(t)
	tx := NewPermissionGrant(a.key, b.id, device(1), PermAccess)

	// any change to a signed field invalidates the signature
	tampered := tx
	tampered.Permission = PermChperm
	if err := tampered.VerifySignature(); err == nil {
		t.Fatal("tampered permission verified")
	}
	tampered = tx
	tampered.Issuer = b.id
	if err := tampered.VerifySignature(); err == nil {
		t.Fatal("tampered issuer verified")
	}

	// a signature over the body without the domain is not valid
	noDomain := tx
	copy(noDomain.Signature[:], ed25519.Sign(a.key, tx.body()))
	if err := noDomain.VerifySignature(); err == nil {
		t.Fatal("signature without domain separation verified")
	}

	if err := ValidateTransaction(tampered.Serialize()); err == nil {
		t.Fatal("ValidateTransaction accepted a bad signature")
	}
}

func TestKeysAreDomainSeparated(t *testing.T) {
	u := newUser(t)
	if PermissionKey(u.id, device(1)) == PermissionKey(u.id, device(2)) {
		t.Fatal("devices share a permission key")
	}
	if DeviceKey(device(1)) == DeviceKey(device(2)) {
		t.Fatal("devices share a device key")
	}
	if PermissionKey(u.id, device(1)) == DeviceKey(device(1)) {
		t.Fatal("permission and device keys collide")
	}
}

func TestRegistration(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)

	f.run(NewDeviceRegistration(f.root.key, device(1), alice.id))
	f.wantFlags(alice, device(1), FlagOwner)
	if !bytes.Equal(f.state[DeviceKey(device(1))], alice.id[:]) {
		t.Fatal("device record does not hold the owner")
	}

	// only the root issuer can register
	f.mustReject(NewDeviceRegistration(alice.key, device(2), alice.id))
	f.mustReject(NewDeviceRegistration(bob.key, device(2), bob.id))

	// a device can only be registered once, by anyone
	f.mustReject(NewDeviceRegistration(f.root.key, device(1), bob.id))
	f.mustReject(NewDeviceRegistration(f.root.key, device(1), alice.id))

	// the root issuer can register to itself
	f.run(NewDeviceRegistration(f.root.key, device(3), f.root.id))
	f.wantFlags(f.root, device(3), FlagOwner)
}

func TestRegistrationInSameBlock(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)

	// the second registration sees the first one's write
	f.run(
		NewDeviceRegistration(f.root.key, device(1), alice.id),
		NewDeviceRegistration(f.root.key, device(1), bob.id),
	)
	f.wantFlags(alice, device(1), FlagOwner)
	f.wantFlags(bob, device(1), 0)
}

func TestOwnerGrantsAndRevokes(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)
	d := device(1)

	// register and grant in the same block
	f.run(
		NewDeviceRegistration(f.root.key, d, alice.id),
		NewPermissionGrant(alice.key, bob.id, d, PermAccess),
	)
	f.wantFlags(bob, d, FlagAccess)

	// granting a held permission is a no-op and fails
	f.mustReject(NewPermissionGrant(alice.key, bob.id, d, PermAccess))

	f.run(NewPermissionGrant(alice.key, bob.id, d, PermChperm))
	f.wantFlags(bob, d, FlagAccess|FlagChperm)

	f.run(NewPermissionRevocation(alice.key, bob.id, d, PermAccess))
	f.wantFlags(bob, d, FlagChperm)

	// revoking a missing permission fails
	f.mustReject(NewPermissionRevocation(alice.key, bob.id, d, PermAccess))

	// revoking the last permission leaves an empty record
	f.run(NewPermissionRevocation(alice.key, bob.id, d, PermChperm))
	if data := f.state[PermissionKey(bob.id, d)]; !bytes.Equal(data, []byte{0}) {
		t.Fatalf("record %v, want empty flags", data)
	}
	f.mustReject(NewPermissionRevocation(alice.key, bob.id, d, PermChperm))

	// and permissions can be granted again afterwards
	f.run(NewPermissionGrant(alice.key, bob.id, d, PermAccess))
	f.wantFlags(bob, d, FlagAccess)

	// the root issuer has no special rights over registered devices
	f.mustReject(NewPermissionRevocation(f.root.key, bob.id, d, PermAccess))
}

func TestOwnerRecordIsImmutable(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)
	d := device(1)
	f.run(
		NewDeviceRegistration(f.root.key, d, alice.id),
		NewPermissionGrant(alice.key, bob.id, d, PermChperm),
	)

	// the owner cannot change their own record
	f.mustReject(NewPermissionGrant(alice.key, alice.id, d, PermAccess))
	f.mustReject(NewPermissionRevocation(alice.key, alice.id, d, PermAccess))

	// nor can a chperm holder change the owner's
	f.mustReject(NewPermissionGrant(bob.key, alice.id, d, PermAccess))
	f.mustReject(NewPermissionRevocation(bob.key, alice.id, d, PermChperm))

	f.wantFlags(alice, d, FlagOwner)
	if !f.flags(alice, d).Allows(PermAccess) || !f.flags(alice, d).Allows(PermChperm) {
		t.Fatal("owner does not implicitly hold every permission")
	}
}

func TestChperm(t *testing.T) {
	f := newFixture(t)
	alice, bob, carol, dave := newUser(t), newUser(t), newUser(t), newUser(t)
	d := device(1)
	f.run(
		NewDeviceRegistration(f.root.key, d, alice.id),
		NewPermissionGrant(alice.key, bob.id, d, PermChperm),
	)

	// a chperm holder can grant and revoke access and chperm for others
	f.run(NewPermissionGrant(bob.key, carol.id, d, PermAccess))
	f.run(NewPermissionGrant(bob.key, carol.id, d, PermChperm))
	f.wantFlags(carol, d, FlagAccess|FlagChperm)

	f.run(NewPermissionGrant(carol.key, dave.id, d, PermAccess))
	f.run(NewPermissionRevocation(carol.key, bob.id, d, PermChperm))
	f.wantFlags(bob, d, 0)
	f.wantFlags(dave, d, FlagAccess)

	// bob lost chperm, so he can no longer change permissions
	f.mustReject(NewPermissionRevocation(bob.key, dave.id, d, PermAccess))

	// chperm holders cannot change their own permissions
	f.mustReject(NewPermissionGrant(carol.key, carol.id, d, PermAccess))
	f.mustReject(NewPermissionRevocation(carol.key, carol.id, d, PermChperm))
	f.wantFlags(carol, d, FlagAccess|FlagChperm)

	// access alone does not allow changing permissions
	f.mustReject(NewPermissionGrant(dave.key, bob.id, d, PermAccess))

	// chperm is per device
	other := device(2)
	f.run(NewDeviceRegistration(f.root.key, other, alice.id))
	f.mustReject(NewPermissionGrant(carol.key, dave.id, other, PermAccess))
}

func TestUnregisteredDevice(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)
	f.mustReject(NewPermissionGrant(alice.key, bob.id, device(9), PermAccess))
	f.mustReject(NewPermissionGrant(f.root.key, bob.id, device(9), PermAccess))
}

func TestInvalidTransactionsAreSkipped(t *testing.T) {
	f := newFixture(t)
	alice := newUser(t)

	forged := NewDeviceRegistration(f.root.key, device(1), alice.id)
	forged.Device = device(2)

	writes, results, err := f.exec.Execute([][]byte{
		nil,
		{0xFF},
		forged.Serialize(),
		NewDeviceRegistration(f.root.key, device(3), alice.id).Serialize(),
		NewDeviceRegistration(f.root.key, device(3), alice.id).Serialize(),
	}, f.state)
	if err != nil {
		t.Fatal(err)
	}
	f.state.apply(writes)

	wantApplied := []bool{false, false, false, true, false}
	if len(results) != len(wantApplied) {
		t.Fatalf("results = %d, want %d", len(results), len(wantApplied))
	}
	for i, want := range wantApplied {
		if results[i].Applied() != want {
			t.Errorf("tx %d: applied = %v (err %v), want %v", i, results[i].Applied(), results[i].Err, want)
		}
	}
	if results[2].Err != ErrBadSignature {
		t.Errorf("forged tx: err = %v, want %v", results[2].Err, ErrBadSignature)
	}
	if Skipped(results) != 4 {
		t.Errorf("Skipped = %d, want 4", Skipped(results))
	}

	if len(writes) != 2 {
		t.Fatalf("writes = %d, want 2", len(writes))
	}
	f.wantFlags(alice, device(2), 0)
	f.wantFlags(alice, device(3), FlagOwner)
}

func TestCorruptStateAbortsBlock(t *testing.T) {
	f := newFixture(t)
	alice, bob := newUser(t), newUser(t)
	f.state[PermissionKey(alice.id, device(1))] = []byte{0x01, 0x02}

	_, _, err := f.exec.Execute([][]byte{
		NewPermissionGrant(alice.key, bob.id, device(1), PermAccess).Serialize(),
	}, f.state)
	if err == nil {
		t.Fatal("corrupt record did not abort the block")
	}
}
