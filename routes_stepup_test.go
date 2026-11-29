package passkeys

import (
	"encoding/base64"
	"encoding/json"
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

// withStepUp is the default configuration: a second passkey needs a step-up.
func withStepUp(c *Config) { c.StepUp.SkipForNewCredential = false }

const stepUpRequired = `{"data":{},"message":"This action must be confirmed with a passkey.","status":403}`

func wantStepUpRequired(t *testing.T, status int, body []byte) {
	t.Helper()

	if status != http.StatusForbidden || strings.TrimSpace(string(body)) != stepUpRequired {
		t.Errorf("status %d, body %s\nwant 403 and %s", status, body, stepUpRequired)
	}
}

func wantStepUpFailed(t *testing.T, status int, body []byte) {
	t.Helper()

	const want = `{"data":{},"message":"Failed to confirm with a passkey.","status":400}`

	if status != http.StatusBadRequest || strings.TrimSpace(string(body)) != want {
		t.Errorf("status %d, body %s\nwant 400 and %s", status, body, want)
	}
}

// stepUpOptions calls step-up/options and requires success.
func (s *testServer) stepUpOptions(token string) requestOptions {
	s.t.Helper()

	status, body := s.post("/api/passkeys/members/step-up/options", token, nil)
	if status != http.StatusOK {
		s.t.Fatalf("step-up/options: status %d, body %s", status, body)
	}

	var opts requestOptions
	if err := json.Unmarshal(body, &opts); err != nil || opts.Challenge == "" {
		s.t.Fatalf("step-up/options: unusable body %s (%v)", body, err)
	}

	return opts
}

func (s *testServer) stepUpVerify(token string, credential []byte) (int, []byte) {
	s.t.Helper()

	return s.post("/api/passkeys/members/step-up/verify", token, map[string]any{"credential": json.RawMessage(credential)})
}

// stepUp runs a whole step-up and returns the step-up token.
func (s *testServer) stepUp(auth *passkeystest.Authenticator, token string) string {
	s.t.Helper()

	status, body := s.stepUpVerify(token, s.assert(auth, s.stepUpOptions(token), testOrigin))
	if status != http.StatusOK {
		s.t.Fatalf("step-up/verify: status %d, body %s", status, body)
	}

	var answer struct {
		StepUpToken string `json:"stepUpToken"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.StepUpToken) != 43 || answer.ExpiresAt == "" {
		s.t.Fatalf("step-up/verify: unusable body %s (%v)", body, err)
	}

	return answer.StepUpToken
}

// optionsWithStepUp calls register/options as a signed-in user with a step-up token.
func (s *testServer) optionsWithStepUp(token, stepUpToken string) (int, []byte) {
	s.t.Helper()

	var body any
	if stepUpToken != "" {
		body = map[string]any{"stepUpToken": stepUpToken}
	}

	return s.post("/api/passkeys/members/register/options", token, body)
}

func TestStepUpCeremony(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")

	// The first passkey needs no step-up: there is nothing to step up with.
	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	status, body := s.post("/api/passkeys/members/step-up/options", token, nil)
	if status != http.StatusOK {
		t.Fatalf("step-up/options: status %d, body %s", status, body)
	}

	var opts struct {
		requestOptions
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
		UserVerification string `json:"userVerification"`
	}
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatalf("options: %v", err)
	}

	wantID := base64.RawURLEncoding.EncodeToString(phone.CredentialIDs()[0])
	if len(opts.AllowCredentials) != 1 || opts.AllowCredentials[0].ID != wantID {
		t.Errorf("allowCredentials = %v, want alice's passkey %s", opts.AllowCredentials, wantID)
	}
	if opts.UserVerification != "required" {
		t.Errorf("userVerification = %q, want required", opts.UserVerification)
	}

	challenges, err := s.app.FindAllRecords(DefaultChallengesCollection)
	if err != nil || len(challenges) != 1 || challenges[0].GetString(store.FieldType) != string(store.ChallengeStepUp) ||
		challenges[0].GetString(store.FieldRecordRef) != alice.Id {
		t.Fatalf("stored challenge is not a step-up challenge for alice")
	}

	before := s.storedCredential(alice)

	status, body = s.stepUpVerify(token, s.assert(phone, opts.requestOptions, testOrigin))
	if status != http.StatusOK {
		t.Fatalf("step-up/verify: status %d, body %s", status, body)
	}

	var answer struct {
		StepUpToken string `json:"stepUpToken"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// No session is issued: a step-up is not a login.
	if strings.Contains(string(body), `"token"`) || strings.Contains(string(body), `"record"`) {
		t.Errorf("step-up/verify answered like a login: %s", body)
	}

	expires, err := types.ParseDateTime(answer.ExpiresAt)
	if err != nil {
		t.Fatalf("expiresAt %q: %v", answer.ExpiresAt, err)
	}
	if left := time.Until(expires.Time()); left < 4*time.Minute || left > 5*time.Minute {
		t.Errorf("lifetime = %s, want the default of 5 minutes", left)
	}

	// Only a hash is stored, with the passkey that signed.
	rows, err := s.app.FindAllRecords(DefaultStepUpsCollection)
	if err != nil || len(rows) != 1 {
		t.Fatalf("step-ups = %d, %v; want 1", len(rows), err)
	}

	stored, _ := json.Marshal(rows[0].FieldsData())
	if strings.Contains(string(stored), answer.StepUpToken) || len(rows[0].GetString(store.FieldTokenHash)) != 64 {
		t.Errorf("the step-up token is not stored as a hash")
	}
	if rows[0].GetString(store.FieldCredentialRef) != before.Id || rows[0].GetString(store.FieldRecordRef) != alice.Id {
		t.Errorf("step-up row = %s", stored)
	}

	// The assertion counts as a use of the passkey.
	after := s.storedCredential(alice)
	if after.GetInt(store.FieldSignCount) <= before.GetInt(store.FieldSignCount) || after.GetDateTime(store.FieldLastUsedAt).IsZero() {
		t.Errorf("the passkey's counter or last use did not move")
	}

	// The token lets alice add a second passkey.
	status, body = s.optionsWithStepUp(token, answer.StepUpToken)
	if status != http.StatusOK {
		t.Fatalf("register/options with a step-up: status %d, body %s", status, body)
	}

	var creation creationOptions
	if err := json.Unmarshal(body, &creation); err != nil {
		t.Fatalf("options: %v", err)
	}

	// register/verify needs no token of its own: the challenge carries the permission.
	if status, body := s.registerVerify(token, s.attest(passkeystest.New(), creation, testOrigin), "Laptop"); status != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", status, body)
	}

	if n := s.count(DefaultStepUpsCollection); n != 0 {
		t.Errorf("step-ups left = %d, want 0", n)
	}
	if records, _ := s.module.ListCredentials(alice); len(records) != 2 {
		t.Errorf("passkeys = %d, want 2", len(records))
	}
}

// Security invariant 11: a session token alone does not add a passkey to an
// account that already has one.
func TestSecondPasskeyNeedsStepUp(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, aliceToken := s.newRecord("members", "alice@example.com")
	_, bobToken := s.newRecord("members", "bob@example.com")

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
		t.Fatalf("first use: status %d, body %s", status, body)
	}

	tokens := map[string]string{
		"none":                   "",
		"malformed":              "not-a-token",
		"unknown":                strings.Repeat("A", 43),
		"expired":                expired,
		"used":                   used,
		"of another user":        s.stepUp(bobPhone, bobToken),
		"alice's session token":  aliceToken,
		"a credential record ID": s.storedCredential(alice).Id,
	}

	challengesBefore := s.count(DefaultChallengesCollection)

	for name, stepUpToken := range tokens {
		t.Run(name, func(t *testing.T) {
			status, body := s.optionsWithStepUp(aliceToken, stepUpToken)
			wantStepUpRequired(t, status, body)
		})
	}

	if got := s.count(DefaultChallengesCollection); got != challengesBefore {
		t.Errorf("challenges = %d, want %d: a refused request got a challenge", got, challengesBefore)
	}

	// Bob's token was presented by alice: it is used up, for bob as well.
	if n := s.count(DefaultStepUpsCollection); n != 0 {
		t.Errorf("step-ups left = %d, want 0", n)
	}

	// The token must be in the body; a query string is not read.
	fresh := s.stepUp(alicePhone, aliceToken)
	status, body := s.post("/api/passkeys/members/register/options?stepUpToken="+fresh, aliceToken, nil)
	wantStepUpRequired(t, status, body)

	if status, body := s.optionsWithStepUp(aliceToken, fresh); status != http.StatusOK {
		t.Errorf("a fresh step-up: status %d, body %s", status, body)
	}
}

// Security invariant 11: a step-up token is single-use, also when two
// requests present it at once.
func TestStepUpTokenConcurrentUse(t *testing.T) {
	s := newTestServer(t, withStepUp)
	_, token := s.newRecord("members", "alice@example.com")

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

			switch status, body := s.optionsWithStepUp(token, stepUpToken); status {
			case http.StatusOK:
				succeeded.Add(1)
			case http.StatusForbidden:
			default:
				t.Errorf("status %d, body %s", status, body)
			}
		}()
	}

	wg.Wait()

	if got := succeeded.Load(); got != 1 {
		t.Errorf("%d requests were accepted with one step-up token, want 1", got)
	}
}

// Security invariant 11: an assertion by another account's passkey does not
// produce a step-up token.
func TestStepUpRejected(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, aliceToken := s.newRecord("members", "alice@example.com")
	_, bobToken := s.newRecord("members", "bob@example.com")
	_, noPasskeyToken := s.newRecord("members", "erin@example.com")

	alicePhone, bobPhone := passkeystest.New(), passkeystest.New()
	s.register(alicePhone, aliceToken, "Phone")
	s.register(bobPhone, bobToken, "Phone")

	t.Run("signed by another user's passkey", func(t *testing.T) {
		// Bob's authenticator answers alice's challenge with bob's passkey.
		opts := s.stepUpOptions(aliceToken)

		status, body := s.stepUpVerify(aliceToken, s.assert(bobPhone, opts, testOrigin))
		wantStepUpFailed(t, status, body)
	})

	t.Run("another user's challenge", func(t *testing.T) {
		// Alice finishes a ceremony that was started for bob.
		opts := s.stepUpOptions(bobToken)

		status, body := s.stepUpVerify(aliceToken, s.assert(alicePhone, opts, testOrigin))
		wantStepUpFailed(t, status, body)
	})

	t.Run("another user's whole ceremony", func(t *testing.T) {
		// Bob's valid response, sent with alice's session.
		response := s.assert(bobPhone, s.stepUpOptions(bobToken), testOrigin)

		status, body := s.stepUpVerify(aliceToken, response)
		wantStepUpFailed(t, status, body)
	})

	t.Run("a login challenge", func(t *testing.T) {
		response := s.assert(alicePhone, s.loginOptions("members"), testOrigin)

		status, body := s.stepUpVerify(aliceToken, response)
		wantStepUpFailed(t, status, body)
	})

	t.Run("a step-up response used to log in", func(t *testing.T) {
		response := s.assert(alicePhone, s.stepUpOptions(aliceToken), testOrigin)

		status, body := s.loginVerify("members", response)
		wantLoginFailed(t, status, body)
	})

	t.Run("replayed", func(t *testing.T) {
		response := s.assert(alicePhone, s.stepUpOptions(aliceToken), testOrigin)

		if status, body := s.stepUpVerify(aliceToken, response); status != http.StatusOK {
			t.Fatalf("first use: status %d, body %s", status, body)
		}

		status, body := s.stepUpVerify(aliceToken, response)
		wantStepUpFailed(t, status, body)
	})

	t.Run("wrong origin", func(t *testing.T) {
		response := s.assert(alicePhone, s.stepUpOptions(aliceToken), "https://evil.example")

		status, body := s.stepUpVerify(aliceToken, response)
		wantStepUpFailed(t, status, body)
	})

	t.Run("without user verification", func(t *testing.T) {
		alicePhone.UserVerified = false
		defer func() { alicePhone.UserVerified = true }()

		response := s.assert(alicePhone, s.stepUpOptions(aliceToken), testOrigin)

		status, body := s.stepUpVerify(aliceToken, response)
		wantStepUpFailed(t, status, body)
	})

	t.Run("malformed body", func(t *testing.T) {
		status, body := s.post("/api/passkeys/members/step-up/verify", aliceToken, `{"credential":{}}`)
		wantStepUpFailed(t, status, body)

		status, body = s.post("/api/passkeys/members/step-up/verify", aliceToken, `{`)
		wantStepUpFailed(t, status, body)
	})

	t.Run("user without a passkey", func(t *testing.T) {
		status, body := s.post("/api/passkeys/members/step-up/options", noPasskeyToken, nil)
		wantStepUpFailed(t, status, body)
	})

	// The one successful step-up above is alice's, signed by her passkey.
	rows, err := s.app.FindAllRecords(DefaultStepUpsCollection)
	if err != nil || len(rows) != 1 || rows[0].GetString(store.FieldRecordRef) != alice.Id {
		t.Errorf("step-ups = %d, %v; want exactly alice's one", len(rows), err)
	}
}

func TestStepUpAccessControl(t *testing.T) {
	s := newTestServer(t, withStepUp)
	_, partnerToken := s.newRecord("partners", "carol@example.com")

	tests := []struct {
		name       string
		collection string
		token      string
		want       int
	}{
		{"no token", "members", "", http.StatusUnauthorized},
		{"token of another auth collection", "members", partnerToken, http.StatusForbidden},
		{"auth collection without passkeys", "partners", partnerToken, http.StatusNotFound},
		{"superusers collection", core.CollectionNameSuperusers, "", http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, route := range []string{"options", "verify"} {
				status, body := s.post("/api/passkeys/"+tt.collection+"/step-up/"+route, tt.token, `{"credential":{}}`)
				if status != tt.want {
					t.Errorf("step-up/%s: status %d, want %d (%s)", route, status, tt.want, body)
				}
			}
		})
	}
}

// With SkipForNewCredential a session token is enough, as in 0.1.
func TestStepUpSkippedForNewCredential(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.StepUp.SkipForNewCredential = true })
	alice, token := s.newRecord("members", "alice@example.com")

	s.register(passkeystest.New(), token, "Phone")
	s.register(passkeystest.New(), token, "Laptop")

	if records, _ := s.module.ListCredentials(alice); len(records) != 2 {
		t.Errorf("passkeys = %d, want 2", len(records))
	}
}

// An enrollment token is its own authorization: it needs no step-up.
func TestEnrollmentNeedsNoStepUp(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, token := s.newRecord("members", "alice@example.com")
	s.register(passkeystest.New(), token, "Phone")

	issued := s.issue(alice, nil)
	if status, body := s.enroll(passkeystest.New(), issued.Token); status != http.StatusOK {
		t.Errorf("enroll: status %d, body %s", status, body)
	}
}

// The sign count policy applies to a step-up as it does to a login.
func TestStepUpSignCountPolicy(t *testing.T) {
	s := newTestServer(t, func(c *Config) {
		withStepUp(c)
		c.SignCountPolicy = SignCountReject
	})
	_, token := s.newRecord("members", "alice@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")
	s.stepUp(phone, token)
	s.stepUp(phone, token)

	var anomalies int

	s.module.OnSignCountAnomaly().BindFunc(func(e *SignCountAnomalyEvent) error {
		anomalies++
		return e.Next()
	})

	// A clone whose counter runs behind.
	phone.SetSignCount(phone.CredentialIDs()[0], 0)

	status, body := s.stepUpVerify(token, s.assert(phone, s.stepUpOptions(token), testOrigin))
	wantStepUpFailed(t, status, body)

	if anomalies != 1 {
		t.Errorf("anomaly hook fired %d times, want 1", anomalies)
	}
}

// Step-up tokens end with what they prove: the user, or the user's passkeys.
func TestStepUpTokensAreRemovedWithTheirSubject(t *testing.T) {
	s := newTestServer(t, withStepUp)
	alice, aliceToken := s.newRecord("members", "alice@example.com")
	bob, bobToken := s.newRecord("members", "bob@example.com")

	alicePhone, bobPhone := passkeystest.New(), passkeystest.New()
	s.register(alicePhone, aliceToken, "Phone")
	s.register(bobPhone, bobToken, "Phone")
	s.stepUp(alicePhone, aliceToken)
	s.stepUp(bobPhone, bobToken)

	if err := s.module.RevokeAllCredentials(s.app, alice); err != nil {
		t.Fatalf("RevokeAllCredentials: %v", err)
	}
	if n := s.ownedRows(DefaultStepUpsCollection, alice); n != 0 {
		t.Errorf("alice's step-ups after revoking her passkeys = %d, want 0", n)
	}

	if err := s.app.Delete(bob); err != nil {
		t.Fatalf("delete bob: %v", err)
	}
	if n := s.count(DefaultStepUpsCollection); n != 0 {
		t.Errorf("step-ups after deleting bob = %d, want 0", n)
	}
}

// Security invariant 17 for step-up tokens.
func TestStepUpTokensAreNotLogged(t *testing.T) {
	s, capture := newLoggedServer(t, withStepUp)
	_, token := s.newRecord("members", "alice@example.com")

	phone := passkeystest.New()
	s.register(phone, token, "Phone")

	used := s.stepUp(phone, token)
	if status, body := s.optionsWithStepUp(token, used); status != http.StatusOK {
		t.Fatalf("options: status %d, body %s", status, body)
	}

	status, body := s.optionsWithStepUp(token, used)
	wantStepUpRequired(t, status, body)

	unused := s.stepUp(phone, token)

	status, body = s.stepUpVerify(token, s.assert(phone, s.stepUpOptions(token), "https://evil.example"))
	wantStepUpFailed(t, status, body)

	rows, err := s.app.FindAllRecords(DefaultStepUpsCollection)
	if err != nil || len(rows) != 1 {
		t.Fatalf("step-ups = %d, %v", len(rows), err)
	}

	logged := capture.String()
	if !strings.Contains(logged, "step-up token refused") || !strings.Contains(logged, "step-up refused") {
		t.Fatalf("the refusals were not logged, so this test proves nothing:\n%s", logged)
	}

	for name, value := range map[string]string{
		"used step-up token":   used,
		"unused step-up token": unused,
		"step-up token hash":   rows[0].GetString(store.FieldTokenHash),
	} {
		if strings.Contains(logged, value) {
			t.Errorf("the log contains the %s", name)
		}
	}
}
