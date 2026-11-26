package recovery

import "golang.org/x/crypto/argon2"

// Sizes of the salt and of the derived key, in bytes.
const (
	argon2idSaltBytes = 16
	argon2idKeyBytes  = 32
)

// Argon2idParams are the cost parameters of the Argon2id hash that protects
// the verifier part of a recovery code.
type Argon2idParams struct {
	// MemoryKiB is the memory used by one hash, in KiB.
	MemoryKiB uint32

	// Time is the number of passes over the memory.
	Time uint32

	// Threads is the degree of parallelism.
	Threads uint8
}

// DefaultArgon2idParams is 32 MiB, 3 passes, 1 thread. The verifier has only
// 50 bits, so the hash is what makes a stolen database expensive to search.
// The set was chosen from measurements on a small server: docs/security.md
// explains the choice and BenchmarkArgon2id repeats the measurement.
var DefaultArgon2idParams = Argon2idParams{MemoryKiB: 32 * 1024, Time: 3, Threads: 1}

// argon2idKey derives the key that is stored for secret under salt.
func argon2idKey(p Argon2idParams, secret, salt []byte) []byte {
	return argon2.IDKey(secret, salt, p.Time, p.MemoryKiB, p.Threads, argon2idKeyBytes)
}
