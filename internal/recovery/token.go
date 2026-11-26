// Package recovery holds the secrets that open a path to an account other
// than a passkey login: single-use tokens and recovery codes. It contains no
// cryptography of its own: randomness comes from crypto/rand, hashing from
// crypto/sha256 and golang.org/x/crypto/argon2, comparison from crypto/subtle.
package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
)

// tokenBytes is the size of a token before encoding: 256 bits.
const tokenBytes = 32

// tokenLength is the length of a token in its text form (base64url, no padding).
const tokenLength = 43

// redacted is what a Token shows wherever it is printed.
const redacted = "[redacted]"

// Token is a single-use secret: an enrollment token, a step-up token or the
// secret that binds an enrollment to a browser.
//
// A token has 256 bits from crypto/rand. Only its SHA-256 is stored; with
// that much entropy a slow hash would add nothing. The plaintext exists in
// two places only: the response that hands it to the client, and the request
// that presents it.
//
// A Token cannot be printed by accident. Formatting it with any verb, logging
// it with slog, or encoding it as JSON gives "[redacted]". The plaintext is
// available only through [Token.Reveal].
type Token struct {
	// The plaintext sits behind a pointer on purpose. When a Token is an
	// unexported field of another struct, fmt cannot call the methods below
	// and prints the field by reflection; for a pointer that is an address,
	// for a string it would be the secret.
	value *string
}

// NewToken returns a fresh random token.
func NewToken() (Token, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, fmt.Errorf("recovery: generate token: %w", err)
	}

	value := base64.RawURLEncoding.EncodeToString(raw)

	return Token{value: &value}, nil
}

// ParseToken accepts a token presented by a client. It reports false for
// anything that does not have the shape of a token, so that malformed input
// is refused before any lookup.
func ParseToken(s string) (Token, bool) {
	if len(s) != tokenLength {
		return Token{}, false
	}

	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) != tokenBytes {
		return Token{}, false
	}

	// Decoding accepts more than one spelling of the same bytes when the
	// unused trailing bits differ. Only the canonical spelling is a token.
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return Token{}, false
	}

	return Token{value: &s}, true
}

// IsZero reports whether t is the zero Token, which no client can present.
func (t Token) IsZero() bool { return t.value == nil }

// Reveal returns the plaintext. Call it only to put the token into the
// response that delivers it; never log or store the result.
func (t Token) Reveal() string {
	if t.value == nil {
		return ""
	}

	return *t.value
}

// Hash returns the form of the token that is stored and looked up: the
// SHA-256 of its text form, in lower-case hex. The hash of the zero Token is
// the empty string, which matches no stored hash.
func (t Token) Hash() string {
	if t.IsZero() {
		return ""
	}

	sum := sha256.Sum256([]byte(*t.value))

	return hex.EncodeToString(sum[:])
}

// Matches reports whether t is the token whose hash is storedHash. The
// comparison takes the same time whether or not the hashes are equal.
func (t Token) Matches(storedHash string) bool {
	if t.IsZero() || storedHash == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(t.Hash()), []byte(storedHash)) == 1
}

// String implements fmt.Stringer.
func (Token) String() string { return redacted }

// GoString implements fmt.GoStringer, which %#v uses.
func (Token) GoString() string { return redacted }

// Format implements fmt.Formatter, so that every verb prints the same thing.
func (Token) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue implements slog.LogValuer.
func (Token) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler, which encoding/json uses.
// Put a token into a response with Reveal, not by encoding the Token.
func (Token) MarshalText() ([]byte, error) { return []byte(redacted), nil }
