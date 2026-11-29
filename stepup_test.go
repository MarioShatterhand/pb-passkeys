package passkeys

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

// Security invariant 27: a step-up token accepted by ConsumeStepUp names the
// passkey that signed, and works once.
func TestConsumeStepUp(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	stepUpToken := s.stepUp(phone, token)

	stepUp, err := s.module.ConsumeStepUp(s.app, alice, stepUpToken)
	if err != nil {
		t.Fatalf("ConsumeStepUp: %v", err)
	}

	if want := s.storedCredential(alice).Id; stepUp.CredentialRecordID != want {
		t.Errorf("CredentialRecordID = %q, want the passkey that signed, %q", stepUp.CredentialRecordID, want)
	}
	if left := time.Until(stepUp.ExpiresAt); left < 4*time.Minute || left > 5*time.Minute {
		t.Errorf("ExpiresAt is %s away, want the default lifetime of 5 minutes", left)
	}

	if n := s.count(DefaultStepUpsCollection); n != 0 {
		t.Errorf("step-ups left = %d, want 0", n)
	}

	if _, err := s.module.ConsumeStepUp(s.app, alice, stepUpToken); !errors.Is(err, ErrStepUpRequired) {
		t.Errorf("second use: error = %v, want ErrStepUpRequired", err)
	}

	// Used up for the module's own routes as well.
	status, body := s.optionsWithStepUp(token, stepUpToken)
	wantStepUpRequired(t, status, body)
}

// Security invariant 27: every token that is not a fresh one of the same
// user gets the same error.
func TestConsumeStepUpRefused(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, aliceToken := s.newRecord("members", "alice@example.com")
	bob, bobToken := s.newRecord("members", "bob@example.com")

	alicePhone, bobPhone := passkeystest.New(), passkeystest.New()
	s.register(alicePhone, aliceToken, "Phone")
	s.register(bobPhone, bobToken, "Phone")

	expired := s.stepUp(alicePhone, aliceToken)

	rows, err := s.app.FindAllRecords(DefaultStepUpsCollection)
	if err != nil || len(rows) != 1 {
		t.Fatalf("step-ups = %d, %v", len(rows), err)
	}

	past, _ := types.ParseDateTime(time.Now().Add(-time.Second))
	rows[0].Set(store.FieldExpiresAt, past)

	if err := s.app.Save(rows[0]); err != nil {
		t.Fatalf("expire the step-up: %v", err)
	}

	used := s.stepUp(alicePhone, aliceToken)
	if status, body := s.optionsWithStepUp(aliceToken, used); status != http.StatusOK {
		t.Fatalf("use a step-up in a route of the module: status %d, body %s", status, body)
	}

	bobs := s.stepUp(bobPhone, bobToken)

	cases := map[string]string{
		"empty":           "",
		"malformed":       "not a token",
		"unknown":         strings.Repeat("A", 43),
		"expired":         expired,
		"used by a route": used,
		"of another user": bobs,
	}

	for name, presented := range cases {
		t.Run(name, func(t *testing.T) {
			stepUp, err := s.module.ConsumeStepUp(s.app, alice, presented)
			if !errors.Is(err, ErrStepUpRequired) || stepUp != nil {
				t.Fatalf("ConsumeStepUp = %v, %v; want nil and ErrStepUpRequired", stepUp, err)
			}

			// One answer for every reason, and nothing of the token in it.
			if err.Error() != ErrStepUpRequired.Error() {
				t.Errorf("error = %q, want exactly %q", err, ErrStepUpRequired)
			}
		})
	}

	// A token is used up by whoever presents it: bob's own is gone now.
	if _, err := s.module.ConsumeStepUp(s.app, bob, bobs); !errors.Is(err, ErrStepUpRequired) {
		t.Errorf("bob's token after alice presented it: error = %v, want ErrStepUpRequired", err)
	}

	if n := s.count(DefaultStepUpsCollection); n != 0 {
		t.Errorf("step-ups left = %d, want 0", n)
	}
}

// Security invariant 27: a step-up token is single-use, also when several
// calls present it at once.
func TestConsumeStepUpConcurrentUse(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	stepUpToken := s.stepUp(phone, token)

	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
	)

	for range 10 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			_, err := s.module.ConsumeStepUp(s.app, alice, stepUpToken)

			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, ErrStepUpRequired):
			default:
				t.Errorf("ConsumeStepUp: %v", err)
			}
		}()
	}

	wg.Wait()

	if got := succeeded.Load(); got != 1 {
		t.Errorf("%d calls accepted one step-up token, want 1", got)
	}
}

// Inside a transaction the token is used up together with the action it
// permits: when the action is rolled back, the token is still there.
func TestConsumeStepUpInTransaction(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	stepUpToken := s.stepUp(phone, token)

	errActionFailed := errors.New("the action failed")

	err := s.app.RunInTransaction(func(txApp core.App) error {
		if _, err := s.module.ConsumeStepUp(txApp, alice, stepUpToken); err != nil {
			t.Errorf("ConsumeStepUp in a transaction: %v", err)
		}

		return errActionFailed
	})
	if !errors.Is(err, errActionFailed) {
		t.Fatalf("transaction: %v", err)
	}

	err = s.app.RunInTransaction(func(txApp core.App) error {
		_, err := s.module.ConsumeStepUp(txApp, alice, stepUpToken)
		return err
	})
	if err != nil {
		t.Fatalf("ConsumeStepUp after a rolled back transaction: %v", err)
	}

	if _, err := s.module.ConsumeStepUp(s.app, alice, stepUpToken); !errors.Is(err, ErrStepUpRequired) {
		t.Errorf("after a committed transaction: error = %v, want ErrStepUpRequired", err)
	}
}

// A call that cannot be about a user of the module is a mistake of the
// caller, told apart from a refused token, and leaves the token alone.
func TestConsumeStepUpInvalidCall(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")
	partner, _ := s.newRecord("partners", "carol@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	stepUpToken := s.stepUp(phone, token)

	unsaved := core.NewRecord(alice.Collection())

	calls := map[string]func() (*StepUp, error){
		"nil app":                     func() (*StepUp, error) { return s.module.ConsumeStepUp(nil, alice, stepUpToken) },
		"nil record":                  func() (*StepUp, error) { return s.module.ConsumeStepUp(s.app, nil, stepUpToken) },
		"unsaved record":              func() (*StepUp, error) { return s.module.ConsumeStepUp(s.app, unsaved, stepUpToken) },
		"collection without passkeys": func() (*StepUp, error) { return s.module.ConsumeStepUp(s.app, partner, stepUpToken) },
	}

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			stepUp, err := call()
			if err == nil || stepUp != nil || errors.Is(err, ErrStepUpRequired) {
				t.Fatalf("ConsumeStepUp = %v, %v; want an error that is not ErrStepUpRequired", stepUp, err)
			}
			if strings.Contains(err.Error(), stepUpToken) {
				t.Errorf("the error contains the token: %v", err)
			}
		})
	}

	if _, err := s.module.ConsumeStepUp(s.app, alice, stepUpToken); err != nil {
		t.Errorf("the token after the invalid calls: %v", err)
	}
}
