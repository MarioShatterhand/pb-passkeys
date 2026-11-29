package passkeys

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

func deleteWithAny(c *Config)   { c.StepUp.ForCredentialDelete = StepUpDeleteAnyCredential }
func deleteWithOther(c *Config) { c.StepUp.ForCredentialDelete = StepUpDeleteOtherCredential }

// deleteCredential calls credentials/delete as a signed-in user.
func (s *testServer) deleteCredential(token, id, stepUpToken string) (int, []byte) {
	s.t.Helper()

	body := map[string]any{"id": id}
	if stepUpToken != "" {
		body["stepUpToken"] = stepUpToken
	}

	return s.post("/api/passkeys/members/credentials/delete", token, body)
}

// deleteRule returns the delete rule of the credentials collection as stored.
func (s *testServer) deleteRule() *string {
	s.t.Helper()

	collection, err := s.app.FindCollectionByNameOrId(DefaultCredentialsCollection)
	if err != nil {
		s.t.Fatalf("find credentials collection: %v", err)
	}

	return collection.DeleteRule
}

// twoPasskeys creates a user with two passkeys and returns the user, the auth
// token, the authenticators and the record IDs of the passkeys, in the same order.
func (s *testServer) twoPasskeys(email string) (*core.Record, string, [2]*passkeystest.Authenticator, []string) {
	s.t.Helper()

	record, token := s.newRecord("members", email)
	auths := [2]*passkeystest.Authenticator{passkeystest.New(), passkeystest.New()}
	s.register(auths[0], token, "Phone")
	s.register(auths[1], token, "Laptop")

	ids := s.credentialIDs(record)
	if len(ids) != 2 {
		s.t.Fatalf("credentials = %v, want 2", ids)
	}

	return record, token, auths, ids
}

// Security invariant 25: with the option on, a session token alone does not
// delete a passkey.
func TestDeleteCredentialNeedsStepUp(t *testing.T) {
	s := newTestServer(t, deleteWithAny)
	alice, token, auths, ids := s.twoPasskeys("alice@example.com")
	_, bobToken := s.newRecord("members", "bob@example.com")
	bobAuth := passkeystest.New()
	s.register(bobAuth, bobToken, "Phone")

	if rule := s.deleteRule(); rule != nil {
		t.Fatalf("delete rule = %q, want it closed", *rule)
	}

	t.Run("collection API refuses the owner", func(t *testing.T) {
		status, body := s.send(http.MethodDelete, credentialsAPI+ids[0], token, "")
		if status != http.StatusForbidden && status != http.StatusNotFound {
			t.Errorf("status %d, body %s; want a refusal", status, body)
		}
	})

	t.Run("collection API refuses the owner after the rule is reopened by hand", func(t *testing.T) {
		collection, err := s.app.FindCollectionByNameOrId(DefaultCredentialsCollection)
		if err != nil {
			t.Fatal(err)
		}

		collection.DeleteRule = types.Pointer("recordRef = @request.auth.id")
		if err := s.app.Save(collection); err != nil {
			t.Fatal(err)
		}

		status, body := s.send(http.MethodDelete, credentialsAPI+ids[0], token, "")
		wantStepUpRequired(t, status, body)
	})

	t.Run("no step-up token", func(t *testing.T) {
		status, body := s.deleteCredential(token, ids[0], "")
		wantStepUpRequired(t, status, body)
	})

	t.Run("unknown step-up token", func(t *testing.T) {
		status, body := s.deleteCredential(token, ids[0], strings.Repeat("A", 43))
		wantStepUpRequired(t, status, body)
	})

	t.Run("step-up token of another user", func(t *testing.T) {
		status, body := s.deleteCredential(token, ids[0], s.stepUp(bobAuth, bobToken))
		wantStepUpRequired(t, status, body)
	})

	t.Run("step-up token already spent on a refused request", func(t *testing.T) {
		stepUp := s.stepUp(auths[0], token)

		if status, body := s.deleteCredential(token, "nosuchcredential", stepUp); status != http.StatusNotFound {
			t.Fatalf("status %d, body %s; want 404", status, body)
		}

		status, body := s.deleteCredential(token, ids[0], stepUp)
		wantStepUpRequired(t, status, body)
	})

	if left := s.credentialIDs(alice); len(left) != 2 {
		t.Fatalf("remaining credentials = %v, want both", left)
	}

	t.Run("with a step-up", func(t *testing.T) {
		var got *CredentialDeletedEvent

		s.module.OnCredentialDeleted().BindFunc(func(e *CredentialDeletedEvent) error {
			got = e
			return e.Next()
		})

		// With AnyCredential the passkey that is deleted may sign.
		stepUp := s.stepUp(auths[0], token)

		if status, body := s.deleteCredential(token, ids[0], stepUp); status != http.StatusNoContent || len(body) != 0 {
			t.Fatalf("status %d, body %s; want 204", status, body)
		}
		if left := s.credentialIDs(alice); len(left) != 1 || left[0] != ids[1] {
			t.Errorf("remaining credentials = %v, want only %s", left, ids[1])
		}
		if got == nil || got.Record == nil || got.Record.Id != alice.Id || got.Credential.Id != ids[0] || got.Request == nil || got.App == nil {
			t.Errorf("event = %+v, want alice, the deleted credential, the request and the transaction", got)
		}

		// The token is spent.
		status, body := s.deleteCredential(token, ids[1], stepUp)
		wantStepUpRequired(t, status, body)
	})
}

// Security invariant 25: with OtherCredential the step-up must come from a
// passkey other than the one being deleted.
func TestDeleteCredentialWithOtherCredential(t *testing.T) {
	s := newTestServer(t, deleteWithOther)
	alice, token, auths, ids := s.twoPasskeys("alice@example.com")

	stepUp := s.stepUp(auths[0], token)

	status, body := s.deleteCredential(token, ids[0], stepUp)
	if status != http.StatusForbidden || !strings.Contains(string(body), msgStepUpOtherCredential) {
		t.Errorf("signed by the deleted passkey: status %d, body %s; want 403 %q", status, body, msgStepUpOtherCredential)
	}
	if left := s.credentialIDs(alice); len(left) != 2 {
		t.Fatalf("remaining credentials = %v, want both", left)
	}

	// The refused request used the token up.
	status, body = s.deleteCredential(token, ids[1], stepUp)
	wantStepUpRequired(t, status, body)

	if status, body := s.deleteCredential(token, ids[1], s.stepUp(auths[0], token)); status != http.StatusNoContent {
		t.Fatalf("signed by the other passkey: status %d, body %s; want 204", status, body)
	}
	if left := s.credentialIDs(alice); len(left) != 1 || left[0] != ids[0] {
		t.Errorf("remaining credentials = %v, want only %s", left, ids[0])
	}
}

func TestDeleteCredentialOfAnotherUser(t *testing.T) {
	s := newTestServer(t, deleteWithAny)
	_, token, auths, _ := s.twoPasskeys("alice@example.com")
	bob, _, _, bobIDs := s.twoPasskeys("bob@example.com")

	status, foreign := s.deleteCredential(token, bobIDs[0], s.stepUp(auths[0], token))
	if status != http.StatusNotFound {
		t.Errorf("status %d, body %s; want 404", status, foreign)
	}

	status, missing := s.deleteCredential(token, "nosuchcredential", s.stepUp(auths[0], token))
	if status != http.StatusNotFound || string(missing) != string(foreign) {
		t.Errorf("missing credential: status %d, body %s; want the same answer as for a foreign one, %s", status, missing, foreign)
	}

	if left := s.credentialIDs(bob); len(left) != 2 {
		t.Errorf("bob's credentials = %v, want both", left)
	}
}

// Security invariant 13 holds on the step-up route too.
func TestDeleteLastCredentialWithStepUp(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		s := newTestServer(t, deleteWithAny)
		alice, token := s.newRecord("members", "alice@example.com")
		auth := passkeystest.New()
		s.register(auth, token, "Phone")
		id := s.credentialIDs(alice)[0]

		status, body := s.deleteCredential(token, id, s.stepUp(auth, token))
		if status != http.StatusBadRequest || !strings.Contains(string(body), msgLastCredential) {
			t.Errorf("status %d, body %s; want 400 %q", status, body, msgLastCredential)
		}
		if left := s.credentialIDs(alice); len(left) != 1 {
			t.Errorf("remaining credentials = %v, want 1", left)
		}
	})

	t.Run("allowed when configured", func(t *testing.T) {
		s := newTestServer(t, func(c *Config) {
			deleteWithAny(c)
			c.AllowDeleteLastCredential = true
		})
		alice, token := s.newRecord("members", "alice@example.com")
		auth := passkeystest.New()
		s.register(auth, token, "Phone")

		if status, body := s.deleteCredential(token, s.credentialIDs(alice)[0], s.stepUp(auth, token)); status != http.StatusNoContent {
			t.Errorf("status %d, body %s; want 204", status, body)
		}
		if left := s.credentialIDs(alice); len(left) != 0 {
			t.Errorf("remaining credentials = %v, want none", left)
		}
	})
}

// One step-up token deletes one passkey, however many requests carry it.
func TestDeleteCredentialConcurrentUse(t *testing.T) {
	s := newTestServer(t, deleteWithAny)
	alice, token := s.newRecord("members", "alice@example.com")
	auth := passkeystest.New()
	s.register(auth, token, "Phone")

	for range 4 {
		s.register(passkeystest.New(), token, "Spare")
	}

	ids := s.credentialIDs(alice)
	stepUp := s.stepUp(auth, token)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		deleted int
	)

	for _, id := range ids[1:] {
		wg.Add(1)

		go func() {
			defer wg.Done()

			status, _ := s.deleteCredential(token, id, stepUp)

			mu.Lock()
			defer mu.Unlock()

			if status == http.StatusNoContent {
				deleted++
			}
		}()
	}

	wg.Wait()

	if deleted != 1 {
		t.Errorf("%d requests succeeded with one step-up token, want 1", deleted)
	}
	if left := s.credentialIDs(alice); len(left) != len(ids)-1 {
		t.Errorf("%d credentials left of %d, want one fewer", len(left), len(ids))
	}
}

func TestDeleteCredentialAccessControl(t *testing.T) {
	s := newTestServer(t, deleteWithAny)
	alice, token, auths, ids := s.twoPasskeys("alice@example.com")

	t.Run("no auth token", func(t *testing.T) {
		if status, body := s.deleteCredential("", ids[0], ""); status != http.StatusUnauthorized {
			t.Errorf("status %d, body %s; want 401", status, body)
		}
	})

	t.Run("no id", func(t *testing.T) {
		status, body := s.post("/api/passkeys/members/credentials/delete", token, map[string]any{"stepUpToken": s.stepUp(auths[0], token)})
		if status != http.StatusBadRequest || !strings.Contains(string(body), msgDeleteFailed) {
			t.Errorf("status %d, body %s; want 400 %q", status, body, msgDeleteFailed)
		}
	})

	t.Run("superuser still deletes through the collection API", func(t *testing.T) {
		if status, body := s.send(http.MethodDelete, credentialsAPI+ids[1], s.superuserToken(), ""); status != http.StatusNoContent {
			t.Errorf("status %d, body %s; want 204", status, body)
		}
	})

	if left := s.credentialIDs(alice); len(left) != 1 || left[0] != ids[0] {
		t.Errorf("remaining credentials = %v, want only %s", left, ids[0])
	}
}

func TestDeleteCredentialHookErrorKeepsTheCredential(t *testing.T) {
	s := newTestServer(t, deleteWithAny)
	alice, token, auths, ids := s.twoPasskeys("alice@example.com")

	s.module.OnCredentialDeleted().BindFunc(func(*CredentialDeletedEvent) error {
		return errors.New("notification service unavailable")
	})

	status, body := s.deleteCredential(token, ids[0], s.stepUp(auths[0], token))
	if status != http.StatusBadRequest || !strings.Contains(string(body), msgDeleteFailed) {
		t.Errorf("status %d, body %s; want 400 %q", status, body, msgDeleteFailed)
	}
	if strings.Contains(string(body), "notification service") {
		t.Errorf("the response reveals the hook's error: %s", body)
	}
	if left := s.credentialIDs(alice); len(left) != 2 {
		t.Errorf("remaining credentials = %v, want both", left)
	}
}

// Without the option the route does not exist and the collection API deletes.
func TestDeleteCredentialRouteIsOffByDefault(t *testing.T) {
	s := newTestServer(t, nil)
	alice, token, auths, ids := s.twoPasskeys("alice@example.com")

	if status, body := s.deleteCredential(token, ids[0], s.stepUp(auths[0], token)); status != http.StatusNotFound {
		t.Errorf("status %d, body %s; want 404", status, body)
	}
	if left := s.credentialIDs(alice); len(left) != 2 {
		t.Errorf("remaining credentials = %v, want both", left)
	}
}

// Security invariant 25: the delete rule follows the option from one start to
// the next, in both directions.
func TestDeleteRuleFollowsTheOption(t *testing.T) {
	s := newTestServer(t, nil)
	_, token, _, ids := s.twoPasskeys("alice@example.com")

	original := s.deleteRule()
	if original == nil {
		t.Fatal("delete rule is closed although the option is off")
	}

	restart := func(mode StepUpDelete) {
		t.Helper()

		cfg := s.module.Config()
		cfg.StepUp.ForCredentialDelete = mode

		m, err := newModule(s.app, cfg)
		if err != nil {
			t.Fatalf("newModule: %v", err)
		}
		if err := m.syncDeleteRule(s.app); err != nil {
			t.Fatalf("syncDeleteRule: %v", err)
		}
	}

	for _, mode := range []StepUpDelete{StepUpDeleteAnyCredential, StepUpDeleteOtherCredential} {
		restart(mode)
		if rule := s.deleteRule(); rule != nil {
			t.Fatalf("mode %d: delete rule = %q, want it closed", mode, *rule)
		}

		restart(StepUpDeleteOff)
		if rule := s.deleteRule(); rule == nil || *rule != *original {
			t.Fatalf("back to off after mode %d: delete rule = %v, want %q", mode, rule, *original)
		}
	}

	// Reopened, the collection API works for the owner again.
	if status, body := s.send(http.MethodDelete, credentialsAPI+ids[0], token, ""); status != http.StatusNoContent {
		t.Errorf("status %d, body %s; want 204", status, body)
	}

	// A rule the application wrote is not replaced while the option is off.
	collection, err := s.app.FindCollectionByNameOrId(DefaultCredentialsCollection)
	if err != nil {
		t.Fatal(err)
	}

	custom := "recordRef = @request.auth.id && @request.auth.verified = true"
	collection.DeleteRule = types.Pointer(custom)
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	restart(StepUpDeleteOff)
	if rule := s.deleteRule(); rule == nil || *rule != custom {
		t.Errorf("delete rule = %v, want the application's own %q", rule, custom)
	}
}
