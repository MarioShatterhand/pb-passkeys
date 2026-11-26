package recovery

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// Limits on the parameters read back from a stored hash. They are far above
// anything the module writes; they only keep a damaged row from asking for
// an absurd amount of work.
const (
	maxMemoryKiB = 1024 * 1024
	maxTime      = 16
	maxThreads   = 16
	maxSaltBytes = 64
	maxKeyBytes  = 64
)

var errMalformedHash = errors.New("recovery: malformed Argon2id hash")

// Hasher hashes and verifies the verifier part of recovery codes with
// Argon2id, and never runs more than a fixed number of hashes at once.
//
// One hash holds tens of megabytes for a moment, and verification is reached
// from a public route. The limit turns a flood of requests into a queue
// instead of into memory exhaustion.
type Hasher struct {
	params Argon2idParams
	slots  chan struct{}

	// dummy is the hash that verification runs against when there is no
	// real one, so that a request for an unknown user or code costs the
	// same as one that reaches a stored hash.
	dummy string

	verifications atomic.Uint64
	running       atomic.Int64
	peak          atomic.Int64
}

// NewHasher returns a Hasher that writes hashes with the given parameters and
// runs at most maxConcurrent of them at a time. It computes the dummy hash,
// which takes as long as one verification.
func NewHasher(params Argon2idParams, maxConcurrent int) (*Hasher, error) {
	if maxConcurrent < 1 {
		return nil, fmt.Errorf("recovery: maxConcurrent is %d, want at least 1", maxConcurrent)
	}
	if params.MemoryKiB < 8*uint32(max(params.Threads, 1)) || params.MemoryKiB > maxMemoryKiB ||
		params.Time < 1 || params.Time > maxTime || params.Threads < 1 || params.Threads > maxThreads {
		return nil, fmt.Errorf("recovery: Argon2id parameters %+v are out of range", params)
	}

	h := &Hasher{params: params, slots: make(chan struct{}, maxConcurrent)}

	placeholder, err := NewCode()
	if err != nil {
		return nil, err
	}

	h.dummy, err = encodeHash(params, placeholder.verifier())
	if err != nil {
		return nil, err
	}

	return h, nil
}

// Params returns the parameters new hashes are written with.
func (h *Hasher) Params() Argon2idParams { return h.params }

// Hash returns the form of a code that is stored: a PHC string with the
// Argon2id hash of its verifier under a fresh random salt. It waits for a
// free slot and gives up when ctx is done.
func (h *Hasher) Hash(ctx context.Context, code Code) (string, error) {
	if code.IsZero() {
		return "", errors.New("recovery: cannot hash the zero code")
	}

	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()

	return encodeHash(h.params, code.verifier())
}

// Verify reports whether code is the one whose stored hash is storedHash. It
// runs exactly one Argon2id hash whatever the outcome: when storedHash is
// empty or unreadable, the hash is computed against a dummy and the answer is
// false. Pass an empty storedHash for an unknown user or an unknown selector.
//
// The parameters come from the stored hash, so codes written with older
// parameters keep working. Verify waits for a free slot and returns an error
// only when ctx is done first.
func (h *Hasher) Verify(ctx context.Context, code Code, storedHash string) (bool, error) {
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()

	h.verifications.Add(1)

	params, salt, want, err := decodeHash(storedHash)
	stored := err == nil

	if !stored {
		// The dummy was written by encodeHash and always decodes.
		params, salt, want, _ = decodeHash(h.dummy)
	}

	got := argon2.IDKey(code.verifier(), salt, params.Time, params.MemoryKiB, params.Threads, uint32(len(want))) //nolint:gosec // len(want) is at most maxKeyBytes

	equal := subtle.ConstantTimeCompare(got, want) == 1

	return equal && stored && !code.IsZero(), nil
}

// Stats returns how many verifications ran so far and the highest number of
// hashes that were running at the same moment. It is for tests and metrics.
func (h *Hasher) Stats() (verifications uint64, peak int) {
	return h.verifications.Load(), int(h.peak.Load())
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}

	running := h.running.Add(1)

	for {
		peak := h.peak.Load()
		if running <= peak || h.peak.CompareAndSwap(peak, running) {
			return nil
		}
	}
}

func (h *Hasher) release() {
	h.running.Add(-1)
	<-h.slots
}

// encodeHash hashes secret under a fresh salt and returns the PHC string:
// $argon2id$v=19$m=<KiB>,t=<passes>,p=<threads>$<salt>$<key>, both parts in
// base64 without padding.
func encodeHash(p Argon2idParams, secret []byte) (string, error) {
	salt := make([]byte, argon2idSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("recovery: generate salt: %w", err)
	}

	key := argon2idKey(p, secret, salt)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// decodeHash reads a PHC string written by encodeHash.
func decodeHash(s string) (p Argon2idParams, salt, key []byte, err error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return p, nil, nil, errMalformedHash
	}

	var m, t, threads uint32
	if n, scanErr := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &threads); scanErr != nil || n != 3 {
		return p, nil, nil, errMalformedHash
	}
	if threads < 1 || threads > maxThreads || t < 1 || t > maxTime || m < 8*threads || m > maxMemoryKiB {
		return p, nil, nil, errMalformedHash
	}

	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > maxSaltBytes {
		return p, nil, nil, errMalformedHash
	}

	key, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > maxKeyBytes {
		return p, nil, nil, errMalformedHash
	}

	return Argon2idParams{MemoryKiB: m, Time: t, Threads: uint8(threads)}, salt, key, nil
}
