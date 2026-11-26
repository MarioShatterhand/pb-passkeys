package recovery

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"strings"
)

// A recovery code is 16 characters of Crockford base32, 80 bits from
// crypto/rand. The first 6 characters are the selector and the last 10 the
// verifier.
const (
	codeAlphabet   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	selectorLength = 6
	verifierLength = 10
	codeLength     = selectorLength + verifierLength

	// maxCodeInput bounds what ParseCode looks at: a code as displayed has
	// 18 characters, and a user may add some spaces.
	maxCodeInput = 64
)

// Code is a one-time recovery code.
//
// Its selector only finds the stored row and is not a secret. Its verifier is
// the secret: 50 bits, of which only an Argon2id hash is stored, see
// [Hasher]. The plaintext exists in two places only: the response that shows
// a new set of codes to the user, and the request that redeems one.
//
// Like a [Token], a Code prints as "[redacted]" everywhere; the plaintext is
// available only through [Code.Reveal].
type Code struct {
	// Behind a pointer for the same reason as in Token.
	value *string
}

// NewCode returns a fresh random code.
func NewCode() (Code, error) {
	// 10 bytes are exactly 16 groups of 5 bits.
	raw := make([]byte, codeLength*5/8)
	if _, err := rand.Read(raw); err != nil {
		return Code{}, fmt.Errorf("recovery: generate code: %w", err)
	}

	out := make([]byte, 0, codeLength)

	var (
		acc  uint
		bits uint
	)

	for _, b := range raw {
		acc = acc<<8 | uint(b)
		bits += 8

		for bits >= 5 {
			bits -= 5
			out = append(out, codeAlphabet[(acc>>bits)&31])
		}
	}

	value := string(out)

	return Code{value: &value}, nil
}

// ParseCode accepts a code typed by a user. It ignores hyphens and spaces,
// accepts lower case, and reads the letters Crockford base32 leaves out the
// way its specification says: O as 0, I and L as 1. It reports false for
// anything that is not a code after that.
func ParseCode(s string) (Code, bool) {
	if len(s) > maxCodeInput {
		return Code{}, false
	}

	out := make([]byte, 0, codeLength)

	for i := range len(s) {
		c := s[i]

		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}

		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}

		if strings.IndexByte(codeAlphabet, c) < 0 || len(out) == codeLength {
			return Code{}, false
		}

		out = append(out, c)
	}

	if len(out) != codeLength {
		return Code{}, false
	}

	value := string(out)

	return Code{value: &value}, true
}

// IsZero reports whether c is the zero Code, which no user can present.
func (c Code) IsZero() bool { return c.value == nil }

// Selector returns the part of the code that finds its row. It is stored in
// plaintext and is not a secret.
func (c Code) Selector() string {
	if c.value == nil {
		return ""
	}

	return (*c.value)[:selectorLength]
}

// verifier returns the secret part of the code.
func (c Code) verifier() []byte {
	if c.value == nil {
		return nil
	}

	return []byte((*c.value)[selectorLength:])
}

// Reveal returns the code the way it is shown to the user:
// SSSSSS-VVVVV-VVVVV. Call it only to put a new code into the response that
// delivers it; never log or store the result.
func (c Code) Reveal() string {
	if c.value == nil {
		return ""
	}

	v := *c.value

	return v[:selectorLength] + "-" + v[selectorLength:selectorLength+5] + "-" + v[selectorLength+5:]
}

// String implements fmt.Stringer.
func (Code) String() string { return redacted }

// GoString implements fmt.GoStringer, which %#v uses.
func (Code) GoString() string { return redacted }

// Format implements fmt.Formatter, so that every verb prints the same thing.
func (Code) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue implements slog.LogValuer.
func (Code) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler, which encoding/json uses.
// Put a code into a response with Reveal, not by encoding the Code.
func (Code) MarshalText() ([]byte, error) { return []byte(redacted), nil }
