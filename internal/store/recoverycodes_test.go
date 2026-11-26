package store_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

func codeSet(prefix string, n int) []store.NewRecoveryCode {
	codes := make([]store.NewRecoveryCode, n)
	for i := range codes {
		codes[i] = store.NewRecoveryCode{Selector: fmt.Sprintf("%s%02d", prefix, i), CodeHash: fmt.Sprintf("hash-%s-%d", prefix, i)}
	}

	return codes
}

func countCodes(t testing.TB, app core.App, recordRef string) (total, remaining int) {
	t.Helper()

	total, remaining, err := store.CountRecoveryCodes(app, names, membersRef, recordRef)
	if err != nil {
		t.Fatalf("CountRecoveryCodes: %v", err)
	}

	return total, remaining
}

func TestRecoveryCodesRoundTrip(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	const alice, bob = "user00000000001", "user00000000002"

	if err := store.ReplaceRecoveryCodes(app, names, membersRef, alice, codeSet("AAAA", 8)); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, bob, codeSet("BBBB", 3)); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}

	if total, remaining := countCodes(t, app, alice); total != 8 || remaining != 8 {
		t.Errorf("alice has %d codes, %d unused; want 8 and 8", total, remaining)
	}

	record, err := store.FindRecoveryCode(app, names, "AAAA03")
	if err != nil {
		t.Fatalf("FindRecoveryCode: %v", err)
	}
	if record.GetString(store.FieldRecordRef) != alice || record.GetString(store.FieldCodeHash) != "hash-AAAA-3" {
		t.Errorf("unexpected row: %v", record.FieldsData())
	}

	for _, selector := range []string{"", "ZZZZ00", "aaaa03"} {
		if _, err := store.FindRecoveryCode(app, names, selector); !errors.Is(err, store.ErrRecoveryCodeNotFound) {
			t.Errorf("selector %q: %v, want ErrRecoveryCodeNotFound", selector, err)
		}
	}

	// Security invariant 8: a code is used once.
	if err := store.UseRecoveryCode(app, names, record.Id); err != nil {
		t.Fatalf("UseRecoveryCode: %v", err)
	}
	if err := store.UseRecoveryCode(app, names, record.Id); !errors.Is(err, store.ErrRecoveryCodeUsed) {
		t.Errorf("second use: %v, want ErrRecoveryCodeUsed", err)
	}
	if err := store.UseRecoveryCode(app, names, "nosuchrow000000"); !errors.Is(err, store.ErrRecoveryCodeNotFound) {
		t.Errorf("unknown row: %v, want ErrRecoveryCodeNotFound", err)
	}

	if total, remaining := countCodes(t, app, alice); total != 8 || remaining != 7 {
		t.Errorf("alice has %d codes, %d unused; want 8 and 7", total, remaining)
	}

	// A new set replaces the old one, used codes included, and leaves bob's alone.
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, alice, codeSet("CCCC", 5)); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	if total, remaining := countCodes(t, app, alice); total != 5 || remaining != 5 {
		t.Errorf("alice has %d codes, %d unused; want 5 and 5", total, remaining)
	}
	if _, err := store.FindRecoveryCode(app, names, "AAAA00"); !errors.Is(err, store.ErrRecoveryCodeNotFound) {
		t.Errorf("a code of the old set: %v, want ErrRecoveryCodeNotFound", err)
	}
	if total, remaining := countCodes(t, app, bob); total != 3 || remaining != 3 {
		t.Errorf("bob has %d codes, %d unused; want 3 and 3", total, remaining)
	}
}

func TestRecoveryCodeSelectorTaken(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	const alice, bob = "user00000000001", "user00000000002"

	if err := store.ReplaceRecoveryCodes(app, names, membersRef, alice, codeSet("AAAA", 2)); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, bob, codeSet("BBBB", 2)); err != nil {
		t.Fatal(err)
	}

	// Bob's new set collides with one of alice's codes: nothing changes for him.
	clash := append(codeSet("DDDD", 2), store.NewRecoveryCode{Selector: "AAAA01", CodeHash: "hash"})
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, bob, clash); !errors.Is(err, store.ErrSelectorTaken) {
		t.Fatalf("ReplaceRecoveryCodes: %v, want ErrSelectorTaken", err)
	}
	if _, err := store.FindRecoveryCode(app, names, "BBBB00"); err != nil {
		t.Errorf("bob lost his old set: %v", err)
	}
	if _, err := store.FindRecoveryCode(app, names, "DDDD00"); !errors.Is(err, store.ErrRecoveryCodeNotFound) {
		t.Errorf("part of the refused set was stored: %v", err)
	}

	// A selector of the user's own old set is free again.
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, alice, codeSet("AAAA", 2)); err != nil {
		t.Errorf("reusing an own selector: %v", err)
	}

	// Twice in one set.
	twice := []store.NewRecoveryCode{{Selector: "EEEE00", CodeHash: "a"}, {Selector: "EEEE00", CodeHash: "b"}}
	if err := store.ReplaceRecoveryCodes(app, names, membersRef, bob, twice); !errors.Is(err, store.ErrSelectorTaken) {
		t.Errorf("duplicate inside a set: %v, want ErrSelectorTaken", err)
	}
}

// Security invariant 8: of concurrent uses of one code, one succeeds.
func TestRecoveryCodeConcurrentUse(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	if err := store.ReplaceRecoveryCodes(app, names, membersRef, "user00000000001", codeSet("AAAA", 1)); err != nil {
		t.Fatal(err)
	}

	record, err := store.FindRecoveryCode(app, names, "AAAA00")
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		success int
		used    int
	)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			err := store.UseRecoveryCode(app, names, record.Id)

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				success++
			case errors.Is(err, store.ErrRecoveryCodeUsed):
				used++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}

	wg.Wait()

	if success != 1 || used != workers-1 {
		t.Errorf("%d uses succeeded and %d were refused, want 1 and %d", success, used, workers-1)
	}
}
