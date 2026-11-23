package recovery_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
)

func mustToken(t *testing.T) recovery.Token {
	t.Helper()

	token, err := recovery.NewToken()
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}

	return token
}

func TestNewToken(t *testing.T) {
	seen := map[string]bool{}

	for range 1000 {
		token := mustToken(t)
		plain := token.Reveal()

		if len(plain) != 43 {
			t.Fatalf("token length = %d, want 43", len(plain))
		}

		raw, err := base64.RawURLEncoding.DecodeString(plain)
		if err != nil || len(raw) != 32 {
			t.Fatalf("token does not decode to 32 bytes: %v", err)
		}

		if seen[plain] {
			t.Fatal("NewToken returned the same token twice")
		}
		seen[plain] = true

		if token.IsZero() {
			t.Fatal("a new token reports IsZero")
		}
	}
}

func TestTokenHash(t *testing.T) {
	token := mustToken(t)

	sum := sha256.Sum256([]byte(token.Reveal()))
	if want := hex.EncodeToString(sum[:]); token.Hash() != want {
		t.Errorf("Hash = %q, want the SHA-256 of the text form, %q", token.Hash(), want)
	}
	if len(token.Hash()) != 64 {
		t.Errorf("hash length = %d, want 64 hex characters", len(token.Hash()))
	}
	if strings.Contains(token.Hash(), token.Reveal()) {
		t.Error("the hash contains the plaintext")
	}

	if got := (recovery.Token{}).Hash(); got != "" {
		t.Errorf("hash of the zero token = %q, want empty", got)
	}
}

func TestParseToken(t *testing.T) {
	token := mustToken(t)
	plain := token.Reveal()

	parsed, ok := recovery.ParseToken(plain)
	if !ok || parsed.Reveal() != plain || parsed.Hash() != token.Hash() {
		t.Fatalf("ParseToken did not round-trip a valid token")
	}

	// A second spelling of the same 32 bytes: the last character carries
	// four unused bits, so changing only those decodes to the same bytes.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, plain[len(plain)-1])
	alias := plain[:len(plain)-1] + string(alphabet[last^1])

	rejected := map[string]string{
		"empty":                  "",
		"too short":              plain[:42],
		"too long":               plain + "A",
		"padded":                 plain[:42] + "=",
		"standard alphabet":      strings.Repeat("+", 43),
		"not base64":             strings.Repeat("*", 43),
		"with a space":           plain[:42] + " ",
		"non-canonical spelling": alias,
	}

	for name, input := range rejected {
		if got, ok := recovery.ParseToken(input); ok || !got.IsZero() {
			t.Errorf("ParseToken(%s) accepted %q", name, input)
		}
	}
}

func TestZeroToken(t *testing.T) {
	var zero recovery.Token

	if !zero.IsZero() || zero.Reveal() != "" || zero.Hash() != "" {
		t.Errorf("zero token: IsZero=%v Reveal=%q Hash=%q; want true and empty strings", zero.IsZero(), zero.Reveal(), zero.Hash())
	}
	if got := fmt.Sprint(zero); got != "[redacted]" {
		t.Errorf("zero token prints %q", got)
	}
}

func TestTokenMatches(t *testing.T) {
	token, other := mustToken(t), mustToken(t)

	if !token.Matches(token.Hash()) {
		t.Error("a token does not match its own hash")
	}

	for name, stored := range map[string]string{
		"hash of another token": other.Hash(),
		"empty":                 "",
		"the plaintext":         token.Reveal(),
		"upper-case hash":       strings.ToUpper(token.Hash()),
		"truncated hash":        token.Hash()[:63],
	} {
		if token.Matches(stored) {
			t.Errorf("token matches %s", name)
		}
	}

	var zero recovery.Token
	if zero.Matches("") || zero.Matches(token.Hash()) {
		t.Error("the zero token matches something")
	}
}

// A token must not end up in a log, an error message or a JSON document by
// accident. Every way of printing it gives the same placeholder.
func TestTokenCannotBePrintedByAccident(t *testing.T) {
	token := mustToken(t)
	plain := token.Reveal()

	type holder struct {
		Name  string
		Token recovery.Token
	}

	// fmt cannot call methods on unexported fields; it prints them by reflection.
	type private struct {
		name  string
		token recovery.Token
		list  []recovery.Token
	}

	hidden := private{name: "x", token: token, list: []recovery.Token{token}}

	outputs := map[string]string{}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs["fmt "+verb] = fmt.Sprintf(verb, token)
		outputs["fmt "+verb+" pointer"] = fmt.Sprintf(verb, &token)
		outputs["fmt "+verb+" in a struct"] = fmt.Sprintf(verb, holder{Name: "x", Token: token})
		outputs["fmt "+verb+" in an unexported field"] = fmt.Sprintf(verb, hidden)
		outputs["fmt "+verb+" in an unexported field, by pointer"] = fmt.Sprintf(verb, &hidden)
	}

	outputs["fmt.Sprint"] = fmt.Sprint(token)
	outputs["error"] = fmt.Errorf("token %v was refused: %w", token, fmt.Errorf("inner %s", token)).Error()

	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("event", "token", token, "holder", holder{Token: token}, "hidden", hidden)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("event", "token", token, "holder", holder{Token: token}, "hidden", hidden)
	outputs["slog text"] = text.String()
	outputs["slog json"] = structured.String()

	encoded, err := json.Marshal(map[string]any{"token": token, "holder": holder{Token: token}, "list": []recovery.Token{token}})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	outputs["json"] = string(encoded)

	for name, out := range outputs {
		if strings.Contains(out, plain) {
			t.Errorf("%s prints the token: %s", name, out)
		}
		if strings.Contains(out, token.Hash()) {
			t.Errorf("%s prints the hash of the token: %s", name, out)
		}
	}

	for _, name := range []string{"fmt %v", "fmt %s", "slog text", "json"} {
		if !strings.Contains(outputs[name], "[redacted]") {
			t.Errorf("%s = %q, want the placeholder", name, outputs[name])
		}
	}
}
