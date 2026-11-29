package ceremony_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/MarioShatterhand/pb-passkeys/internal/ceremony"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

// stepUp starts a step-up for user and lets auth answer it.
func stepUp(t *testing.T, svc *ceremony.Service, auth *passkeystest.Authenticator, user *ceremony.User, ceremonyOrigin string) (ceremony.Session, []byte) {
	t.Helper()

	started, err := svc.BeginStepUp(user)
	if err != nil {
		t.Fatalf("BeginStepUp: %v", err)
	}

	resp, err := auth.Get(passkeystest.GetOptions{RPID: rpID, Origin: ceremonyOrigin, Challenge: started.Challenge})
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}

	return stored(t, started.Session), resp.JSON
}

func TestStepUp(t *testing.T) {
	svc := newService(t, nil)
	alice := newUser("alice-handle-01")
	auth := passkeystest.New()
	first := mustRegister(t, svc, auth, alice)
	mustRegister(t, svc, passkeystest.New(), alice)

	started, err := svc.BeginStepUp(alice)
	if err != nil {
		t.Fatalf("BeginStepUp: %v", err)
	}

	var options struct {
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
		UserVerification string `json:"userVerification"`
	}
	if err := json.Unmarshal(started.Options, &options); err != nil {
		t.Fatalf("options: %v", err)
	}
	if len(options.AllowCredentials) != 2 || options.UserVerification != "required" {
		t.Errorf("options = %+v, want both credentials and required user verification", options)
	}

	session, response := stepUp(t, svc, auth, alice, origin)

	result, err := svc.FinishStepUp(alice, session, response)
	if err != nil {
		t.Fatalf("FinishStepUp: %v (%s)", err, ceremony.Reason(err))
	}
	if string(result.Credential.ID) != string(first.ID) || !result.UserVerified || result.User != alice {
		t.Errorf("unexpected result: %+v", result)
	}
	if result.Credential.SignCount <= first.SignCount {
		t.Errorf("sign count = %d, want more than %d", result.Credential.SignCount, first.SignCount)
	}
}

func TestStepUpNeedsACredential(t *testing.T) {
	svc := newService(t, nil)

	for name, user := range map[string]*ceremony.User{"no user": nil, "no credentials": newUser("alice-handle-01")} {
		if _, err := svc.BeginStepUp(user); !errors.Is(err, ceremony.ErrNoCredentials) {
			t.Errorf("%s: %v, want ErrNoCredentials", name, err)
		}
	}
}

// Security invariant 11: only a credential of the user the step-up was
// started for can finish it.
func TestStepUpRejected(t *testing.T) {
	svc := newService(t, nil)

	alice, bob := newUser("alice-handle-01"), newUser("bob-handle-0001")
	aliceAuth, bobAuth := passkeystest.New(), passkeystest.New()
	mustRegister(t, svc, aliceAuth, alice)
	mustRegister(t, svc, bobAuth, bob)

	t.Run("signed by another user's credential", func(t *testing.T) {
		session, response := stepUp(t, svc, bobAuth, alice, origin)

		_, err := svc.FinishStepUp(alice, session, response)
		wantRejected(t, err, "")
	})

	t.Run("finished for another user", func(t *testing.T) {
		session, response := stepUp(t, svc, aliceAuth, alice, origin)

		_, err := svc.FinishStepUp(bob, session, response)
		wantRejected(t, err, "")
	})

	t.Run("another user's whole ceremony presented as one's own", func(t *testing.T) {
		session, response := stepUp(t, svc, bobAuth, bob, origin)

		_, err := svc.FinishStepUp(alice, session, response)
		wantRejected(t, err, "")
	})

	t.Run("credential added after the ceremony started", func(t *testing.T) {
		started, err := svc.BeginStepUp(alice)
		if err != nil {
			t.Fatalf("BeginStepUp: %v", err)
		}

		later := passkeystest.New()
		withNew := *alice
		withNew.Credentials = append([]ceremony.Credential(nil), alice.Credentials...)
		mustRegister(t, svc, later, &withNew)

		resp, err := later.Get(passkeystest.GetOptions{RPID: rpID, Origin: origin, Challenge: started.Challenge})
		if err != nil {
			t.Fatalf("authenticator: %v", err)
		}

		_, err = svc.FinishStepUp(&withNew, stored(t, started.Session), resp.JSON)
		wantRejected(t, err, "")
	})

	t.Run("a discoverable login session", func(t *testing.T) {
		started, err := svc.BeginLogin()
		if err != nil {
			t.Fatalf("BeginLogin: %v", err)
		}

		resp, err := aliceAuth.Get(passkeystest.GetOptions{RPID: rpID, Origin: origin, Challenge: started.Challenge})
		if err != nil {
			t.Fatalf("authenticator: %v", err)
		}

		_, err = svc.FinishStepUp(alice, stored(t, started.Session), resp.JSON)
		wantRejected(t, err, "")
	})

	t.Run("wrong origin", func(t *testing.T) {
		session, response := stepUp(t, svc, aliceAuth, alice, "https://evil.example")

		_, err := svc.FinishStepUp(alice, session, response)
		wantRejected(t, err, "")
	})

	t.Run("without user verification", func(t *testing.T) {
		aliceAuth.UserVerified = false
		defer func() { aliceAuth.UserVerified = true }()

		session, response := stepUp(t, svc, aliceAuth, alice, origin)

		_, err := svc.FinishStepUp(alice, session, response)
		wantRejected(t, err, "")
	})

	t.Run("no user", func(t *testing.T) {
		session, response := stepUp(t, svc, aliceAuth, alice, origin)

		_, err := svc.FinishStepUp(nil, session, response)
		wantRejected(t, err, "")
	})

	t.Run("malformed response", func(t *testing.T) {
		session, _ := stepUp(t, svc, aliceAuth, alice, origin)

		_, err := svc.FinishStepUp(alice, session, []byte(`{}`))
		wantRejected(t, err, "")
	})
}
