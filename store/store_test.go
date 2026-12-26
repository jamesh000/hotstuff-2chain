package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestStoreConcurrentWrites(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const n = 300
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.Write([]byte(fmt.Sprintf("key-%03d", i)), []byte(fmt.Sprintf("value-%03d", i)))
		}(i)
	}
	wg.Wait()

	for i := range n {
		v, err := s.Read([]byte(fmt.Sprintf("key-%03d", i)))
		if err != nil {
			t.Fatalf("reading key-%03d: %v", i, err)
		}
		if got, want := string(*v), fmt.Sprintf("value-%03d", i); got != want {
			t.Fatalf("key-%03d = %q, want %q", i, got, want)
		}
	}

	if _, err := s.Read([]byte("missing")); err != ErrNotFound {
		t.Fatalf("reading a missing key: err = %v, want %v", err, ErrNotFound)
	}
}

func TestStoreWriteSyncAndNotifyRead(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	key := []byte("key")

	// A read notification queued before the write resolves once it lands
	notify := s.NotifyReadChannel(key)
	if err := s.WriteSync(key, []byte("first")); err != nil {
		t.Fatal(err)
	}
	res := <-notify
	if res.Err != nil || string(*res.Value) != "first" {
		t.Fatalf("NotifyRead got %q, %v; want first", *res.Value, res.Err)
	}

	// The last write of a batch wins
	if err := s.WriteSync(key, []byte("second")); err != nil {
		t.Fatal(err)
	}
	v, err := s.Read(key)
	if err != nil || string(*v) != "second" {
		t.Fatalf("Read got %q, %v; want second", *v, err)
	}
}
