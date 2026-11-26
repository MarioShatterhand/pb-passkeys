package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// cheap keeps the tests fast; the cost of the default parameters is the
// business of BenchmarkArgon2id.
var cheap = Argon2idParams{MemoryKiB: 64, Time: 1, Threads: 1}

func newCode(t *testing.T) Code {
	t.Helper()

	code, err := NewCode()
	if err != nil {
		t.Fatalf("NewCode: %v", err)
	}

	return code
}

func newHasher(t *testing.T, params Argon2idParams, maxConcurrent int) *Hasher {
	t.Helper()

	h, err := NewHasher(params, maxConcurrent)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}

	return h
}

func TestNewCode(t *testing.T) {
	shape := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{6}-[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)
	seen := map[string]bool{}

	for range 200 {
		code := newCode(t)
		shown := code.Reveal()

		if !shape.MatchString(shown) {
			t.Fatalf("code %q does not look like SSSSSS-VVVVV-VVVVV in Crockford base32", shown)
		}
		if code.Selector() != shown[:6] || len(code.verifier()) != 10 {
			t.Fatalf("selector %q and a verifier of %d characters do not match %q", code.Selector(), len(code.verifier()), shown)
		}
		if seen[shown] {
			t.Fatalf("code %q was generated twice", shown)
		}

		seen[shown] = true
	}
}

func TestParseCode(t *testing.T) {
	const canonical = "0123456789ABCDEF"

	accepted := map[string]string{
		"as displayed":            "012345-6789A-BCDEF",
		"without hyphens":         "0123456789ABCDEF",
		"lower case":              "012345-6789a-bcdef",
		"spaces":                  " 012345 6789A BCDEF ",
		"letters read as digits":  "oI2345-6789A-BCDEF",
		"lower case L as a digit": "0l2345-6789A-BCDEF",
	}

	for name, input := range accepted {
		code, ok := ParseCode(input)
		if !ok {
			t.Errorf("%s: %q was refused", name, input)
			continue
		}
		if got := strings.ReplaceAll(code.Reveal(), "-", ""); got != canonical {
			t.Errorf("%s: %q was read as %q, want %q", name, input, got, canonical)
		}
	}

	refused := map[string]string{
		"empty":                "",
		"too short":            "012345-6789A-BCDE",
		"too long":             "012345-6789A-BCDEF0",
		"letter U":             "U12345-6789A-BCDEF",
		"other punctuation":    "012345_6789A_BCDEF",
		"not ASCII":            "012345-6789A-BCDEé",
		"far too long":         strings.Repeat("0", 1000),
		"padded past the size": strings.Repeat(" ", 60) + "0123456789ABCDEF",
	}

	for name, input := range refused {
		if code, ok := ParseCode(input); ok || !code.IsZero() {
			t.Errorf("%s: %q was accepted", name, input)
		}
	}

	if code, ok := ParseCode(newCode(t).Reveal()); !ok || code.IsZero() {
		t.Error("a generated code was refused")
	}
}

// Security invariant 17: a code cannot be printed by accident.
func TestCodeIsRedactedWhereverItIsPrinted(t *testing.T) {
	code := newCode(t)
	secret := code.Reveal()
	raw := strings.ReplaceAll(secret, "-", "")
	verifier := string(code.verifier())

	type holder struct {
		Code  Code
		inner Code
	}

	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("code", "code", code, "holder", holder{code, code})

	encoded, err := json.Marshal(map[string]any{"code": code, "holder": holder{Code: code}})
	if err != nil {
		t.Fatal(err)
	}

	outputs := map[string]string{
		"%v":     fmt.Sprintf("%v", code),
		"%+v":    fmt.Sprintf("%+v", code),
		"%#v":    fmt.Sprintf("%#v", code),
		"%s":     fmt.Sprintf("%s", code),
		"%q":     fmt.Sprintf("%q", code),
		"%x":     fmt.Sprintf("%x", code),
		"%d":     fmt.Sprintf("%d", code),
		"struct": fmt.Sprintf("%v %+v %#v", holder{code, code}, holder{code, code}, holder{code, code}),
		"ptr":    fmt.Sprintf("%v %+v", &code, &holder{code, code}),
		"slog":   logged.String(),
		"json":   string(encoded),
		"error":  fmt.Errorf("bad code %v", code).Error(),
	}

	for name, out := range outputs {
		for what, value := range map[string]string{"code": secret, "code without hyphens": raw, "verifier": verifier, "verifier half": verifier[:5]} {
			if strings.Contains(out, value) {
				t.Errorf("%s shows the %s: %s", name, what, out)
			}
		}
	}

	if !strings.Contains(outputs["%v"], redacted) || !strings.Contains(outputs["json"], redacted) || !strings.Contains(outputs["slog"], redacted) {
		t.Errorf("expected %q in the outputs, got %v", redacted, outputs)
	}
}

func TestHasher(t *testing.T) {
	h := newHasher(t, cheap, 2)
	ctx := context.Background()
	code := newCode(t)

	hash, err := h.Hash(ctx, code)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	if !regexp.MustCompile(`^\$argon2id\$v=19\$m=64,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`).MatchString(hash) {
		t.Errorf("hash %q is not the expected PHC string", hash)
	}
	if strings.Contains(hash, string(code.verifier())) || strings.Contains(hash, code.Selector()) {
		t.Errorf("hash %q contains a part of the code", hash)
	}

	again, err := h.Hash(ctx, code)
	if err != nil || again == hash {
		t.Errorf("a second hash of the same code = %q, %v; want another salt", again, err)
	}

	verify := func(c Code, stored string) bool {
		t.Helper()

		ok, err := h.Verify(ctx, c, stored)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}

		return ok
	}

	if !verify(code, hash) || !verify(code, again) {
		t.Error("the code does not match its own hash")
	}

	// The same selector with another verifier.
	sibling, ok := ParseCode(code.Selector() + "0000000000")
	if !ok {
		t.Fatal("cannot build the sibling code")
	}

	rejected := map[string]struct {
		code   Code
		stored string
	}{
		"another code":            {newCode(t), hash},
		"same selector":           {sibling, hash},
		"no stored hash":          {code, ""},
		"the dummy itself":        {code, h.dummy},
		"garbage":                 {code, "placeholder"},
		"another algorithm":       {code, strings.Replace(hash, "argon2id", "argon2i", 1)},
		"another version":         {code, strings.Replace(hash, "v=19", "v=16", 1)},
		"absurd memory":           {code, strings.Replace(hash, "m=64", "m=4294967295", 1)},
		"zero passes":             {code, strings.Replace(hash, "t=1", "t=0", 1)},
		"truncated key":           {code, hash[:len(hash)-30]},
		"zero code, real hash":    {Code{}, hash},
		"zero code, no hash":      {Code{}, ""},
		"other parameters in PHC": {code, strings.Replace(hash, "m=64", "m=128", 1)},
	}

	for name, c := range rejected {
		if verify(c.code, c.stored) {
			t.Errorf("%s: accepted", name)
		}
	}

	// Every call above ran exactly one hash.
	if n, _ := h.Stats(); n != uint64(2+len(rejected)) {
		t.Errorf("verifications = %d, want %d", n, 2+len(rejected))
	}

	// A hash written with other parameters still verifies: they travel with it.
	other := newHasher(t, Argon2idParams{MemoryKiB: 128, Time: 2, Threads: 2}, 1)

	otherHash, err := other.Hash(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(otherHash, "$m=128,t=2,p=2$") || !verify(code, otherHash) {
		t.Errorf("hash %q with other parameters was not accepted", otherHash)
	}

	if _, err := h.Hash(ctx, Code{}); err == nil {
		t.Error("the zero code was hashed")
	}
}

func TestNewHasherRejectsBadSettings(t *testing.T) {
	bad := map[string]func() (*Hasher, error){
		"no slots":      func() (*Hasher, error) { return NewHasher(cheap, 0) },
		"no memory":     func() (*Hasher, error) { return NewHasher(Argon2idParams{Time: 1, Threads: 1}, 1) },
		"no passes":     func() (*Hasher, error) { return NewHasher(Argon2idParams{MemoryKiB: 64, Threads: 1}, 1) },
		"no threads":    func() (*Hasher, error) { return NewHasher(Argon2idParams{MemoryKiB: 64, Time: 1}, 1) },
		"absurd memory": func() (*Hasher, error) { return NewHasher(Argon2idParams{MemoryKiB: 1 << 30, Time: 1, Threads: 1}, 1) },
	}

	for name, build := range bad {
		if h, err := build(); err == nil || h != nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if h := newHasher(t, DefaultArgon2idParams, 1); h.Params() != DefaultArgon2idParams {
		t.Errorf("Params = %+v", h.Params())
	}
}

// Security invariant 21: never more hashes at once than the limit.
func TestHasherConcurrencyLimit(t *testing.T) {
	const limit, calls = 2, 16

	// Costly enough for the calls to overlap.
	h := newHasher(t, Argon2idParams{MemoryKiB: 4 * 1024, Time: 2, Threads: 1}, limit)
	code := newCode(t)

	hash, err := h.Hash(context.Background(), code)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	for i := range calls {
		wg.Add(1)

		go func() {
			defer wg.Done()

			stored := hash
			if i%2 == 1 {
				stored = "" // the dummy path counts too
			}

			if _, err := h.Verify(context.Background(), code, stored); err != nil {
				t.Errorf("Verify: %v", err)
			}
		}()
	}

	wg.Wait()

	verifications, peak := h.Stats()
	if verifications != calls {
		t.Errorf("verifications = %d, want %d", verifications, calls)
	}
	if peak != limit {
		t.Errorf("at most %d hashes ran at once, want exactly the limit %d", peak, limit)
	}
}

func TestHasherGivesUpWhenTheContextIsDone(t *testing.T) {
	h := newHasher(t, cheap, 1)
	code := newCode(t)

	h.slots <- struct{}{} // the only slot is taken

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if ok, err := h.Verify(ctx, code, ""); err == nil || ok {
		t.Errorf("Verify = %v, %v; want the context error", ok, err)
	}
	if _, err := h.Hash(ctx, code); err == nil {
		t.Error("Hash did not give up")
	}
	if n, _ := h.Stats(); n != 0 {
		t.Errorf("verifications = %d, want none", n)
	}
}
