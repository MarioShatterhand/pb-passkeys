package recovery

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"testing"
)

func TestArgon2idKey(t *testing.T) {
	// Small parameters: the test is about the wiring, not the cost.
	p := Argon2idParams{MemoryKiB: 64, Time: 1, Threads: 1}
	salt := bytes.Repeat([]byte{1}, argon2idSaltBytes)

	key := argon2idKey(p, []byte("0123456789"), salt)
	if len(key) != argon2idKeyBytes {
		t.Fatalf("key has %d bytes, want %d", len(key), argon2idKeyBytes)
	}
	if !bytes.Equal(key, argon2idKey(p, []byte("0123456789"), salt)) {
		t.Error("the same input gave two different keys")
	}
	if bytes.Equal(key, argon2idKey(p, []byte("0123456780"), salt)) {
		t.Error("another secret gave the same key")
	}
	if bytes.Equal(key, argon2idKey(p, []byte("0123456789"), bytes.Repeat([]byte{2}, argon2idSaltBytes))) {
		t.Error("another salt gave the same key")
	}
	if bytes.Equal(key, argon2idKey(Argon2idParams{MemoryKiB: 128, Time: 1, Threads: 1}, []byte("0123456789"), salt)) {
		t.Error("other parameters gave the same key")
	}
}

func TestDefaultArgon2idParams(t *testing.T) {
	want := Argon2idParams{MemoryKiB: 32 * 1024, Time: 3, Threads: 1}
	if DefaultArgon2idParams != want {
		t.Errorf("DefaultArgon2idParams = %+v, want %+v as documented in docs/security.md", DefaultArgon2idParams, want)
	}
}

// BenchmarkArgon2id measures one verification of a recovery code: a heavier
// set, the default one and the lightest one worth using. Run it on the machine that will serve
// production traffic; docs/security.md tells how to read the result.
//
//	go test -run '^$' -bench Argon2id -benchmem ./internal/recovery
func BenchmarkArgon2id(b *testing.B) {
	variants := []Argon2idParams{
		{MemoryKiB: 64 * 1024, Time: 3, Threads: 1},
		DefaultArgon2idParams,
		{MemoryKiB: 19 * 1024, Time: 2, Threads: 1},
	}

	secret := []byte("0123456789") // the size of a verifier

	salt := make([]byte, argon2idSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		b.Fatal(err)
	}

	for _, p := range variants {
		name := fmt.Sprintf("m=%dMiB/t=%d/p=%d", p.MemoryKiB/1024, p.Time, p.Threads)

		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()

			for b.Loop() {
				argon2idKey(p, secret, salt)
			}
		})
	}
}
