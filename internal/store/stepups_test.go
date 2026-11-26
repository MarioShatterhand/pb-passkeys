package store_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

func saveStepUp(t testing.TB, app core.App, tokenHash, recordRef string, expiresAt time.Time) {
	t.Helper()

	err := store.SaveStepUp(app, names, store.StepUp{
		CollectionRef: membersRef,
		RecordRef:     recordRef,
		CredentialRef: "credential00001",
		TokenHash:     tokenHash,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		t.Fatalf("SaveStepUp: %v", err)
	}
}

func TestStepUpRoundTrip(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	saveStepUp(t, app, "hash-1", "user00000000001", time.Now().Add(time.Minute))

	got, err := store.ConsumeStepUp(app, names, "hash-1")
	if err != nil {
		t.Fatalf("ConsumeStepUp: %v", err)
	}
	if got.CollectionRef != membersRef || got.RecordRef != "user00000000001" || got.CredentialRef != "credential00001" || got.TokenHash != "hash-1" {
		t.Errorf("unexpected step-up: %+v", got)
	}

	// Single use.
	if _, err := store.ConsumeStepUp(app, names, "hash-1"); !errors.Is(err, store.ErrStepUpNotFound) {
		t.Errorf("second use: %v, want ErrStepUpNotFound", err)
	}

	for _, hash := range []string{"", "hash-2"} {
		if _, err := store.ConsumeStepUp(app, names, hash); !errors.Is(err, store.ErrStepUpNotFound) {
			t.Errorf("hash %q: %v, want ErrStepUpNotFound", hash, err)
		}
	}
}

// An expired token is refused, and presenting it still uses it up.
func TestStepUpExpired(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	saveStepUp(t, app, "hash-1", "user00000000001", time.Now().Add(-time.Second))

	if _, err := store.ConsumeStepUp(app, names, "hash-1"); !errors.Is(err, store.ErrStepUpExpired) {
		t.Errorf("expired: %v, want ErrStepUpExpired", err)
	}
	if n := countRows(t, app, names.StepUps); n != 0 {
		t.Errorf("rows left = %d, want 0", n)
	}
}

// Security invariant 11 at the level of the store.
func TestStepUpConcurrentUse(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	saveStepUp(t, app, "hash-1", "user00000000001", time.Now().Add(time.Minute))

	const attempts = 16

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		success int
		other   []error
	)

	start := make(chan struct{})

	for range attempts {
		wg.Add(1)

		go func() {
			defer wg.Done()
			<-start

			_, err := store.ConsumeStepUp(app, names, "hash-1")

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				success++
			case !errors.Is(err, store.ErrStepUpNotFound):
				other = append(other, err)
			}
		}()
	}

	close(start)
	wg.Wait()

	if success != 1 || len(other) != 0 {
		t.Errorf("successful uses = %d, errors %v; want exactly 1", success, other)
	}
}

// Used inside a larger transaction, the token comes back if that fails.
func TestStepUpConsumedWithItsTransaction(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	saveStepUp(t, app, "hash-1", "user00000000001", time.Now().Add(time.Minute))

	err := app.RunInTransaction(func(txApp core.App) error {
		if _, err := store.ConsumeStepUp(txApp, names, "hash-1"); err != nil {
			return err
		}

		return errors.New("the action failed")
	})
	if err == nil {
		t.Fatalf("want the transaction to fail")
	}

	if _, err := store.ConsumeStepUp(app, names, "hash-1"); err != nil {
		t.Errorf("after a rolled-back use: %v, want the token to be there", err)
	}
}

func TestDeleteStepUpsOf(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	saveStepUp(t, app, "hash-1", "user00000000001", time.Now().Add(time.Minute))
	saveStepUp(t, app, "hash-2", "user00000000001", time.Now().Add(time.Minute))
	saveStepUp(t, app, "hash-3", "user00000000002", time.Now().Add(time.Minute))

	if n, err := store.DeleteStepUpsOf(app, names, membersRef, "user00000000001"); err != nil || n != 2 {
		t.Errorf("DeleteStepUpsOf = %d, %v; want 2", n, err)
	}
	if _, err := store.ConsumeStepUp(app, names, "hash-3"); err != nil {
		t.Errorf("the other user's step-up is gone: %v", err)
	}
}
