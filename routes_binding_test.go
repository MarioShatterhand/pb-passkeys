package passkeys

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

// boundStatus calls enrollment/status with an optional binding secret and
// returns the decoded answer.
func (s *testServer) boundStatus(token, bindingSecret string) map[string]any {
	s.t.Helper()

	body := map[string]any{"token": token}
	if bindingSecret != "" {
		body["bindingSecret"] = bindingSecret
	}

	status, raw := s.post("/api/passkeys/members/enrollment/status", "", body)
	if status != http.StatusOK {
		s.t.Fatalf("enrollment/status: status %d, body %s", status, raw)
	}

	var answer map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		s.t.Fatalf("enrollment/status: %v", err)
	}

	return answer
}

// boundOptions calls register/options with an enrollment token and a binding secret.
func (s *testServer) boundOptions(token, bindingSecret string, extra map[string]any) (int, []byte) {
	s.t.Helper()

	body := map[string]any{"enrollmentToken": token}
	if bindingSecret != "" {
		body["bindingSecret"] = bindingSecret
	}
	if extra != nil {
		body["extra"] = extra
	}

	return s.post("/api/passkeys/members/register/options", "", body)
}

// boundVerify calls register/verify with an enrollment token and a binding secret.
func (s *testServer) boundVerify(token, bindingSecret string, credential []byte) (int, []byte) {
	s.t.Helper()

	body := map[string]any{"credential": json.RawMessage(credential), "enrollmentToken": token}
	if bindingSecret != "" {
		body["bindingSecret"] = bindingSecret
	}

	return s.post("/api/passkeys/members/register/verify", "", body)
}

func bound() func(*EnrollmentRequest) {
	return func(r *EnrollmentRequest) { r.BindToFirstDevice = Bool(true) }
}

// otherSecret returns a well-formed binding secret that is not the right one.
func otherSecret(t *testing.T) string {
	t.Helper()

	secret, err := recovery.NewToken()
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}

	return secret.Reveal()
}

// Security invariant 24: the first use binds the token and returns the secret
// once; afterwards the token works only together with the secret.
func TestEnrollmentBindingThroughStatus(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	var mismatches []*EnrollmentBindingMismatchEvent

	s.module.OnEnrollmentBindingMismatch().BindFunc(func(e *EnrollmentBindingMismatchEvent) error {
		mismatches = append(mismatches, e)
		return e.Next()
	})

	issued := s.issue(alice, bound())

	if row := s.enrollmentRow(issued.ID); row.GetString(store.FieldBindingHash) != "" || !row.GetDateTime(store.FieldBoundAt).IsZero() {
		t.Fatalf("a new token is already bound")
	}

	first := s.boundStatus(issued.Token, "")
	secret, _ := first["bindingSecret"].(string)
	if first["valid"] != true || len(secret) != 43 {
		t.Fatalf("first status = %v, want valid with a binding secret", first)
	}

	// Only the hash of the secret is stored.
	row := s.enrollmentRow(issued.ID)
	stored, _ := json.Marshal(row.FieldsData())
	if strings.Contains(string(stored), secret) || len(row.GetString(store.FieldBindingHash)) != 64 || row.GetDateTime(store.FieldBoundAt).IsZero() {
		t.Fatalf("binding is not stored as a hash with a time")
	}

	// With the secret: valid, and the secret is not returned again.
	again := s.boundStatus(issued.Token, secret)
	if again["valid"] != true {
		t.Errorf("status with the secret = %v, want valid", again)
	}
	if _, ok := again["bindingSecret"]; ok {
		t.Errorf("the binding secret was returned a second time")
	}

	if len(mismatches) != 0 {
		t.Fatalf("mismatch hook fired %d times for the rightful browser", len(mismatches))
	}

	// Another browser: no secret, a wrong one, a malformed one.
	wrong := otherSecret(t)

	for name, presented := range map[string]string{"missing": "", "wrong": wrong, "malformed": "not-a-secret", "the token itself": issued.Token} {
		t.Run(name, func(t *testing.T) {
			before := len(mismatches)

			answer := s.boundStatus(issued.Token, presented)
			if len(answer) != 1 || answer["valid"] != false {
				t.Errorf("status = %v, want exactly valid:false", answer)
			}

			status, body := s.boundOptions(issued.Token, presented, nil)
			wantGenericFailure(t, status, body)

			status, body = s.boundVerify(issued.Token, presented, []byte(`{"id":"x"}`))
			wantGenericFailure(t, status, body)

			if got := len(mismatches) - before; got != 3 {
				t.Errorf("mismatch hook fired %d times, want 3", got)
			}
		})
	}

	// None of that changed the token.
	after := s.enrollmentRow(issued.ID)
	if after.GetInt(store.FieldAttempts) != 0 || !after.GetDateTime(store.FieldRevokedAt).IsZero() ||
		after.GetString(store.FieldBindingHash) != row.GetString(store.FieldBindingHash) ||
		after.GetString(store.FieldBoundAt) != row.GetString(store.FieldBoundAt) {
		t.Errorf("refused requests changed the enrollment")
	}
	if n := s.count(DefaultChallengesCollection); n != 0 {
		t.Errorf("challenges = %d, want 0", n)
	}

	// The rightful browser finishes.
	status, body := s.boundOptions(issued.Token, secret, nil)
	if status != http.StatusOK {
		t.Fatalf("options with the secret: status %d, body %s", status, body)
	}
	if strings.Contains(string(body), "bindingSecret") {
		t.Errorf("options returned a binding secret for a token that was bound already")
	}

	var opts creationOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatalf("options: %v", err)
	}

	credential := s.attest(passkeystest.New(), opts, testOrigin)

	// The challenge alone is not enough: verify wants the secret as well.
	status, body = s.boundVerify(issued.Token, "", credential)
	wantGenericFailure(t, status, body)
	status, body = s.boundVerify(issued.Token, wrong, credential)
	wantGenericFailure(t, status, body)

	status, body = s.boundVerify(issued.Token, secret, credential)
	if status != http.StatusOK {
		t.Fatalf("verify with the secret: status %d, body %s", status, body)
	}

	authToken(t, body)
}

// The first use can be register/options as well; the secret then comes with
// the options.
func TestEnrollmentBindingThroughOptions(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	issued := s.issue(alice, bound())

	status, body := s.boundOptions(issued.Token, "", nil)
	if status != http.StatusOK {
		t.Fatalf("options: status %d, body %s", status, body)
	}

	var first struct {
		creationOptions
		BindingSecret string `json:"bindingSecret"`
	}
	if err := json.Unmarshal(body, &first); err != nil || first.Challenge == "" || len(first.BindingSecret) != 43 {
		t.Fatalf("options = %s (%v), want options with a binding secret", body, err)
	}

	// A second options call without the secret is another browser.
	status, body = s.boundOptions(issued.Token, "", nil)
	wantGenericFailure(t, status, body)

	if answer := s.boundStatus(issued.Token, ""); answer["valid"] != false {
		t.Errorf("status without the secret = %v", answer)
	}

	status, body = s.boundVerify(issued.Token, first.BindingSecret, s.attest(passkeystest.New(), first.creationOptions, testOrigin))
	if status != http.StatusOK {
		t.Fatalf("verify: status %d, body %s", status, body)
	}
}

// A request that is refused for another reason must not bind the token: the
// secret would be lost with the error response.
func TestEnrollmentBindingWaitsForASuccessfulRequest(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		if e.Extra["code"] != "246810" {
			return ErrEnrollmentVerificationFailed
		}

		return e.Next()
	})

	issued := s.issue(alice, bound())

	status, body := s.boundOptions(issued.Token, "", map[string]any{"code": "000000"})
	wantGenericFailure(t, status, body)

	row := s.enrollmentRow(issued.ID)
	if row.GetString(store.FieldBindingHash) != "" {
		t.Fatalf("a refused request bound the token")
	}
	if row.GetInt(store.FieldAttempts) != 1 {
		t.Errorf("attempts = %d, want 1", row.GetInt(store.FieldAttempts))
	}

	status, body = s.boundOptions(issued.Token, "", map[string]any{"code": "246810"})
	if status != http.StatusOK || !strings.Contains(string(body), `"bindingSecret":"`) {
		t.Fatalf("options with the right code: status %d, body %s", status, body)
	}

	// Once bound, a request without the secret does not reach the
	// application's check and is not an attempt.
	status, body = s.boundOptions(issued.Token, "", map[string]any{"code": "000000"})
	wantGenericFailure(t, status, body)

	if got := s.enrollmentRow(issued.ID).GetInt(store.FieldAttempts); got != 1 {
		t.Errorf("attempts after a binding mismatch = %d, want 1", got)
	}
}

// Security invariant 24: concurrent first uses bind the token exactly once.
func TestEnrollmentBindingUnderConcurrency(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	issued := s.issue(alice, bound())

	const callers = 12

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		secrets []string
		refused int
	)

	start := make(chan struct{})

	for i := range callers {
		wg.Add(1)

		go func() {
			defer wg.Done()
			<-start

			var secret string

			if i%2 == 0 {
				secret, _ = s.boundStatus(issued.Token, "")["bindingSecret"].(string)
			} else if status, body := s.boundOptions(issued.Token, "", nil); status == http.StatusOK {
				var answer struct {
					BindingSecret string `json:"bindingSecret"`
				}
				_ = json.Unmarshal(body, &answer)
				secret = answer.BindingSecret
			}

			mu.Lock()
			defer mu.Unlock()

			if secret != "" {
				secrets = append(secrets, secret)
			} else {
				refused++
			}
		}()
	}

	close(start)
	wg.Wait()

	if len(secrets) != 1 || refused != callers-1 {
		t.Fatalf("%d callers got a binding secret and %d were refused; want 1 and %d", len(secrets), refused, callers-1)
	}

	if answer := s.boundStatus(issued.Token, secrets[0]); answer["valid"] != true {
		t.Errorf("the one secret that was handed out does not work: %v", answer)
	}
}

// The hook gets allow-listed request data and can revoke the token.
func TestEnrollmentBindingMismatchHook(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	issued := s.issue(alice, func(r *EnrollmentRequest) {
		r.BindToFirstDevice = Bool(true)
		r.Purpose = "admin_reset"
	})

	var events []*EnrollmentBindingMismatchEvent

	s.module.OnEnrollmentBindingMismatch().BindFunc(func(e *EnrollmentBindingMismatchEvent) error {
		events = append(events, e)

		if err := s.module.RevokeEnrollment(e.App, e.Enrollment.ID); err != nil {
			return err
		}

		return errors.New("an error from the hook changes nothing")
	})

	secret, _ := s.boundStatus(issued.Token, "")["bindingSecret"].(string)

	req := httptest.NewRequest(http.MethodPost, "/api/passkeys/members/enrollment/status",
		strings.NewReader(`{"token":"`+issued.Token+`","bindingSecret":"`+otherSecret(t)+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ExampleBrowser/1.0 "+strings.Repeat("x", 400))
	req.RemoteAddr = "203.0.113.7:4321"

	before := time.Now()
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != invalidStatus {
		t.Fatalf("status %d, body %s; want %s", rec.Code, rec.Body, invalidStatus)
	}

	if len(events) != 1 {
		t.Fatalf("hook fired %d times, want 1", len(events))
	}

	event := events[0]
	if event.Record.Id != alice.Id || event.Enrollment.ID != issued.ID || event.Enrollment.Purpose != "admin_reset" ||
		!event.Enrollment.BindToFirstDevice || event.Enrollment.BoundAt.IsZero() {
		t.Errorf("unexpected event: record %s, enrollment %+v", event.Record.Id, event.Enrollment)
	}
	if event.Request.IP != "203.0.113.7" {
		t.Errorf("IP = %q, want 203.0.113.7", event.Request.IP)
	}
	if !strings.HasPrefix(event.Request.UserAgent, "ExampleBrowser/1.0 ") || len(event.Request.UserAgent) != 256 {
		t.Errorf("user agent = %q (%d bytes), want the header cut to 256 bytes", event.Request.UserAgent, len(event.Request.UserAgent))
	}
	if event.Request.Time.Before(before) || event.Request.Time.After(time.Now()) {
		t.Errorf("time = %s, want now", event.Request.Time)
	}

	// The hook revoked the token: the rightful browser is locked out as well.
	if answer := s.boundStatus(issued.Token, secret); answer["valid"] != false {
		t.Errorf("status after the hook revoked the token = %v", answer)
	}
}

// Without the option a token works as before, whatever is sent as a secret.
func TestEnrollmentWithoutBinding(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	s.module.OnEnrollmentBindingMismatch().BindFunc(func(e *EnrollmentBindingMismatchEvent) error {
		t.Errorf("mismatch hook fired for a token without binding")
		return e.Next()
	})

	issued := s.issue(alice, nil)

	for range 2 {
		answer := s.boundStatus(issued.Token, "")
		if _, ok := answer["bindingSecret"]; ok || answer["valid"] != true {
			t.Fatalf("status = %v, want valid without a binding secret", answer)
		}
	}

	status, body := s.boundOptions(issued.Token, otherSecret(t), nil)
	if status != http.StatusOK || strings.Contains(string(body), "bindingSecret") {
		t.Fatalf("options: status %d, body %s", status, body)
	}

	if row := s.enrollmentRow(issued.ID); row.GetString(store.FieldBindingHash) != "" || !row.GetDateTime(store.FieldBoundAt).IsZero() {
		t.Errorf("a token without the option was bound")
	}

	if status, body := s.enroll(passkeystest.New(), issued.Token); status != http.StatusOK {
		t.Errorf("enroll: status %d, body %s", status, body)
	}
}

// The option defaults to the configuration and can be set per token.
func TestEnrollmentBindingDefault(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.Enrollment.BindToFirstDevice = true })
	alice, _ := s.newRecord("members", "alice@example.com")

	byDefault := s.issue(alice, nil)
	if !s.enrollmentRow(byDefault.ID).GetBool(store.FieldBindToFirstDevice) {
		t.Errorf("the configured default was not applied")
	}

	optedOut := s.issue(alice, func(r *EnrollmentRequest) { r.BindToFirstDevice = Bool(false) })
	if s.enrollmentRow(optedOut.ID).GetBool(store.FieldBindToFirstDevice) {
		t.Errorf("the token's own setting was overridden by the default")
	}
}

// Security invariant 17 for binding secrets.
func TestBindingSecretsAreNotLogged(t *testing.T) {
	s, capture := newLoggedServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	issued := s.issue(alice, bound())

	secret, _ := s.boundStatus(issued.Token, "")["bindingSecret"].(string)
	wrong := otherSecret(t)

	s.boundStatus(issued.Token, wrong)
	status, body := s.boundOptions(issued.Token, wrong, nil)
	wantGenericFailure(t, status, body)

	status, body = s.boundOptions(issued.Token, secret, nil)
	if status != http.StatusOK {
		t.Fatalf("options: status %d, body %s", status, body)
	}

	var opts creationOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatalf("options: %v", err)
	}

	credential := s.attest(passkeystest.New(), opts, testOrigin)

	status, body = s.boundVerify(issued.Token, wrong, credential)
	wantGenericFailure(t, status, body)

	if status, body = s.boundVerify(issued.Token, secret, credential); status != http.StatusOK {
		t.Fatalf("verify: status %d, body %s", status, body)
	}

	logged := capture.String()
	if !strings.Contains(logged, "enrollment token refused") {
		t.Fatalf("the refusals were not logged, so this test proves nothing:\n%s", logged)
	}

	for name, value := range map[string]string{
		"binding secret":       secret,
		"wrong binding secret": wrong,
		"enrollment token":     issued.Token,
		"binding hash":         s.enrollmentRow(issued.ID).GetString(store.FieldBindingHash),
	} {
		if strings.Contains(logged, value) {
			t.Errorf("the log contains the %s", name)
		}
	}
}
