package passkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

// logCapture is a slog handler that keeps everything logged, at every level,
// as text: the message and all attributes, nested ones included.
type logCapture struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	text slog.Handler
}

func newLogCapture() *logCapture {
	c := &logCapture{}
	c.text = slog.NewTextHandler(&c.buf, &slog.HandlerOptions{Level: slog.LevelDebug})

	return c
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *logCapture) Handle(ctx context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.text.Handle(ctx, r)
}

func (c *logCapture) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &logCaptureView{parent: c, handler: c.text.WithAttrs(attrs)}
}

func (c *logCapture) WithGroup(name string) slog.Handler {
	return &logCaptureView{parent: c, handler: c.text.WithGroup(name)}
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.String()
}

// logCaptureView is a derived logger that writes into the same buffer.
type logCaptureView struct {
	parent  *logCapture
	handler slog.Handler
}

func (v *logCaptureView) Enabled(context.Context, slog.Level) bool { return true }

func (v *logCaptureView) Handle(ctx context.Context, r slog.Record) error {
	v.parent.mu.Lock()
	defer v.parent.mu.Unlock()

	return v.handler.Handle(ctx, r)
}

func (v *logCaptureView) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &logCaptureView{parent: v.parent, handler: v.handler.WithAttrs(attrs)}
}

func (v *logCaptureView) WithGroup(name string) slog.Handler {
	return &logCaptureView{parent: v.parent, handler: v.handler.WithGroup(name)}
}

// loggedApp is the test app with its logger replaced, so that everything the
// request handlers log through e.App.Logger() can be inspected: the module's
// own lines and PocketBase's request log.
type loggedApp struct {
	core.App
	logger *slog.Logger
}

func (a *loggedApp) Logger() *slog.Logger { return a.logger }

// newLoggedServer is newTestServer with all logging captured and PocketBase's
// request log switched on.
func newLoggedServer(t *testing.T, edit func(*Config)) (*testServer, *logCapture) {
	t.Helper()

	s := newTestServer(t, edit)
	capture := newLogCapture()

	// The test app turns the request log off; it is wanted here, because it
	// records the error message and data of every failed request.
	s.app.Settings().Logs.MaxDays = 7
	s.app.Settings().Logs.MinLevel = int(slog.LevelDebug)

	app := &loggedApp{App: s.app, logger: slog.New(capture)}

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// Bind the module's routes on the new router without running startup twice.
	event := new(core.ServeEvent)
	event.App = app
	event.Router = router
	s.module.bindRoutes(event)

	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}

	s.handler = mux

	return s, capture
}

// responseFields returns the base64url values inside credential.response
// (clientDataJSON, attestationObject, authenticatorData, signature, ...).
func responseFields(t *testing.T, credential []byte) map[string]string {
	t.Helper()

	var doc struct {
		Response map[string]any `json:"response"`
	}
	if err := json.Unmarshal(credential, &doc); err != nil {
		t.Fatalf("decode credential: %v", err)
	}

	out := map[string]string{}
	for k, v := range doc.Response {
		if s, ok := v.(string); ok && len(s) >= 16 {
			out[k] = s
		}
	}

	return out
}

// Security invariant 17: tokens, challenges, session data and raw client data
// never reach the log, on success or on failure, at any log level.
func TestLogsContainNoSecrets(t *testing.T) {
	s, capture := newLoggedServer(t, nil)

	// Everything that must not appear in the log, by a name for the report.
	secrets := map[string]string{}
	add := func(name, value string) {
		if len(value) >= 12 {
			secrets[name] = value
		}
	}
	addCredential := func(name string, credential []byte) {
		for field, value := range responseFields(t, credential) {
			add(name+" "+field, value)

			// The decoded client data is also raw client data.
			if field == "clientDataJSON" {
				if raw, err := base64.RawURLEncoding.DecodeString(value); err == nil {
					add(name+" clientDataJSON (decoded)", string(raw))
				}
			}
		}
	}

	alice, aliceToken := s.newRecord("members", "alice@example.com")
	add("alice's auth token", aliceToken)

	auth := passkeystest.New()

	// --- registration: success
	opts := s.registerOptions(aliceToken)
	add("registration challenge", opts.Challenge)

	attestation := s.attest(auth, opts, testOrigin)
	addCredential("registration", attestation)

	if status, body := s.registerVerify(aliceToken, attestation, "Phone"); status != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", status, body)
	}

	stored := s.storedCredential(alice)
	add("stored public key", stored.GetString(store.FieldPublicKey))

	// --- registration: failures
	// The same response again (challenge already used).
	if status, _ := s.registerVerify(aliceToken, attestation, "Phone"); status != http.StatusBadRequest {
		t.Fatalf("replayed registration: status %d, want 400", status)
	}

	// A response from another origin.
	opts = s.registerOptions(aliceToken)
	add("second registration challenge", opts.Challenge)

	wrongOrigin := s.attest(passkeystest.New(), opts, "https://evil.example")
	addCredential("wrong-origin registration", wrongOrigin)

	if status, _ := s.registerVerify(aliceToken, wrongOrigin, "x"); status != http.StatusBadRequest {
		t.Fatalf("wrong-origin registration: status %d, want 400", status)
	}

	// A response without user verification.
	opts = s.registerOptions(aliceToken)
	add("third registration challenge", opts.Challenge)

	noUV := passkeystest.New()
	noUV.UserVerified = false

	noUVAttestation := s.attest(noUV, opts, testOrigin)
	addCredential("no-UV registration", noUVAttestation)

	if status, _ := s.registerVerify(aliceToken, noUVAttestation, "x"); status != http.StatusBadRequest {
		t.Fatalf("no-UV registration: status %d, want 400", status)
	}

	// A body that is not a WebAuthn response at all.
	s.post("/api/passkeys/members/register/verify", aliceToken, `{"credential":{"id":"AAAA"},"name":"x"}`)

	// --- login: success
	loginOpts := s.loginOptions("members")
	add("login challenge", loginOpts.Challenge)

	assertion := s.assert(auth, loginOpts, testOrigin)
	addCredential("login", assertion)

	status, body := s.loginVerify("members", assertion)
	if status != http.StatusOK {
		t.Fatalf("login/verify: status %d, body %s", status, body)
	}

	var authResponse struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &authResponse); err != nil || authResponse.Token == "" {
		t.Fatalf("no token in the login response: %s", body)
	}
	add("token issued by the login", authResponse.Token)

	// --- login: failures
	if status, _ := s.loginVerify("members", assertion); status != http.StatusBadRequest {
		t.Fatalf("replayed login: status %d, want 400", status)
	}

	loginOpts = s.loginOptions("members")
	add("second login challenge", loginOpts.Challenge)

	wrongOriginAssertion := s.assert(auth, loginOpts, "https://evil.example")
	addCredential("wrong-origin login", wrongOriginAssertion)

	if status, _ := s.loginVerify("members", wrongOriginAssertion); status != http.StatusBadRequest {
		t.Fatalf("wrong-origin login: status %d, want 400", status)
	}

	loginOpts = s.loginOptions("members")
	add("third login challenge", loginOpts.Challenge)

	tampered := setResponseField(t, s.assert(auth, loginOpts, testOrigin), "signature", []byte("forged signature bytes"))
	addCredential("tampered login", tampered)

	if status, _ := s.loginVerify("members", tampered); status != http.StatusBadRequest {
		t.Fatalf("tampered login: status %d, want 400", status)
	}

	// A login refused by an application hook.
	loginOpts = s.loginOptions("members")
	add("fourth login challenge", loginOpts.Challenge)

	hookID := s.module.OnBeforeLogin().BindFunc(func(*BeforeLoginEvent) error {
		return errors.New("refused by the application")
	})

	refused := s.assert(auth, loginOpts, testOrigin)
	addCredential("hook-refused login", refused)

	if status, _ := s.loginVerify("members", refused); status != http.StatusBadRequest {
		t.Fatalf("hook-refused login: status %d, want 400", status)
	}

	s.module.OnBeforeLogin().Unbind(hookID)

	// A ceremony left pending: its challenge and session data stay in the database.
	pending := s.loginOptions("members")
	add("pending login challenge", pending.Challenge)

	// --- the log
	log := capture.String()

	// The capture must be working, or the test proves nothing.
	for _, want := range []string{
		"passkeys: registration refused",
		"passkeys: login refused",
		"evil.example", // the reason of an origin mismatch is logged
		"refused by the application",
		"/api/passkeys/members/login/verify", // PocketBase's request log
		"Failed to authenticate.",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("the captured log does not contain %q; the capture may be broken", want)
		}
	}

	wantNotLogged(t, log, secrets)
}

// wantNotLogged fails the test for every secret that appears in the log.
func wantNotLogged(t *testing.T, log string, secrets map[string]string) {
	t.Helper()

	for name, secret := range secrets {
		if strings.Contains(log, secret) {
			t.Errorf("the log contains %s", name)
		}

		// The same value inside a JSON-encoded attribute would have its
		// quotes escaped.
		if escaped := strings.Trim(fmt.Sprintf("%q", secret), `"`); escaped != secret && strings.Contains(log, escaped) {
			t.Errorf("the log contains %s (escaped)", name)
		}
	}

	if t.Failed() {
		t.Logf("captured log:\n%s", log)
	}
}

// Security invariant 17 for the secrets of 0.2: enrollment tokens, binding
// secrets, step-up tokens and recovery codes, with their stored hashes, never
// reach the log, on success or on failure, at any log level. One user goes
// through every route that takes or returns one of them.
func TestLogsContainNoRecoverySecrets(t *testing.T) {
	s, capture := newLoggedServer(t, func(c *Config) {
		withStepUp(c)
		withRecovery(c)
		deleteWithAny(c)
		c.Enrollment.BindToFirstDevice = true
	})

	secrets := map[string]string{}
	add := func(name, value string) {
		if len(value) < 10 {
			t.Fatalf("%s is too short to look for: %q", name, value)
		}

		secrets[name] = value
	}

	alice, aliceToken := s.newRecord("members", "alice@example.com")
	_, bobToken := s.newRecord("members", "bob@example.com")
	s.register(passkeystest.New(), bobToken, "Phone") // a first passkey needs no step-up

	// --- enrollment token and binding secret: an invitation with a check of
	// the application's own.
	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		if e.Enrollment.Purpose == "invite" && e.Extra["code"] != "246810" {
			return ErrEnrollmentVerificationFailed
		}

		return e.Next()
	})

	invite := s.issue(alice, nil)
	add("enrollment token", invite.Token)

	revoked := s.issue(alice, nil)
	add("revoked enrollment token", revoked.Token)

	if err := s.module.RevokeEnrollment(s.app, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	unknown := otherSecret(t)
	add("unknown enrollment token", unknown)

	bindingSecret, _ := s.boundStatus(invite.Token, "")["bindingSecret"].(string)
	add("binding secret", bindingSecret)

	wrongBinding := otherSecret(t)
	add("wrong binding secret", wrongBinding)

	// Refused: revoked, unknown, without and with a wrong binding secret,
	// wrong code of the application.
	s.boundStatus(revoked.Token, "")
	s.boundStatus(unknown, "")
	s.boundStatus(invite.Token, wrongBinding)

	for name, attempt := range map[string]func() (int, []byte){
		"revoked token":     func() (int, []byte) { return s.boundOptions(revoked.Token, "", nil) },
		"unknown token":     func() (int, []byte) { return s.boundOptions(unknown, "", nil) },
		"no binding secret": func() (int, []byte) { return s.boundOptions(invite.Token, "", map[string]any{"code": "246810"}) },
		"wrong binding secret": func() (int, []byte) {
			return s.boundOptions(invite.Token, wrongBinding, map[string]any{"code": "246810"})
		},
		"wrong code": func() (int, []byte) {
			return s.boundOptions(invite.Token, bindingSecret, map[string]any{"code": "135790"})
		},
	} {
		if status, body := attempt(); status != http.StatusBadRequest {
			t.Fatalf("%s: status %d, body %s; want 400", name, status, body)
		}
	}

	// Successful.
	status, body := s.boundOptions(invite.Token, bindingSecret, map[string]any{"code": "246810"})
	if status != http.StatusOK {
		t.Fatalf("register/options with the invitation: status %d, body %s", status, body)
	}

	var opts creationOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}

	phone := passkeystest.New()

	if status, body := s.boundVerify(invite.Token, wrongBinding, s.attest(passkeystest.New(), opts, testOrigin)); status != http.StatusBadRequest {
		t.Fatalf("register/verify with a wrong binding secret: status %d, body %s", status, body)
	}

	status, body = s.boundOptions(invite.Token, bindingSecret, map[string]any{"code": "246810"})
	if status != http.StatusOK {
		t.Fatalf("register/options again: status %d, body %s", status, body)
	}
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}

	status, body = s.boundVerify(invite.Token, bindingSecret, s.attest(phone, opts, testOrigin))
	if status != http.StatusOK {
		t.Fatalf("register/verify with the invitation: status %d, body %s", status, body)
	}

	add("auth token issued by the enrollment", authToken(t, body))

	// Used: refused from now on.
	if status, _ := s.boundOptions(invite.Token, bindingSecret, nil); status != http.StatusBadRequest {
		t.Fatalf("used invitation: status %d, want 400", status)
	}

	row := s.enrollmentRow(invite.ID)
	add("enrollment token hash", row.GetString(store.FieldTokenHash))
	add("binding hash", row.GetString(store.FieldBindingHash))

	// --- step-up tokens
	forPasskey := s.stepUp(phone, aliceToken)
	add("step-up token used for a passkey", forPasskey)

	laptop := passkeystest.New()

	status, body = s.optionsWithStepUp(aliceToken, forPasskey)
	if status != http.StatusOK {
		t.Fatalf("register/options with a step-up: status %d, body %s", status, body)
	}
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}
	if status, body := s.registerVerify(aliceToken, s.attest(laptop, opts, testOrigin), "Laptop"); status != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", status, body)
	}

	// Refused: used, unknown, somebody else's, and a failed ceremony.
	status, body = s.optionsWithStepUp(aliceToken, forPasskey)
	wantStepUpRequired(t, status, body)

	unknownStepUp := otherSecret(t)
	add("unknown step-up token", unknownStepUp)

	status, body = s.optionsWithStepUp(aliceToken, unknownStepUp)
	wantStepUpRequired(t, status, body)

	forBob := s.stepUp(phone, aliceToken)
	add("step-up token presented by another user", forBob)

	status, body = s.optionsWithStepUp(bobToken, forBob)
	wantStepUpRequired(t, status, body)

	status, body = s.stepUpVerify(aliceToken, s.assert(phone, s.stepUpOptions(aliceToken), "https://evil.example"))
	wantStepUpFailed(t, status, body)

	// For deleting a passkey: refused once, then successful.
	forDelete := s.stepUp(phone, aliceToken)
	add("step-up token spent on a refused delete", forDelete)

	if status, body := s.deleteCredential(aliceToken, "nosuchcredential", forDelete); status != http.StatusNotFound {
		t.Fatalf("credentials/delete of an unknown passkey: status %d, body %s", status, body)
	}

	forDelete = s.stepUp(phone, aliceToken)
	add("step-up token used for a delete", forDelete)

	if status, body := s.deleteCredential(aliceToken, s.credentialIDs(alice)[1], forDelete); status != http.StatusNoContent {
		t.Fatalf("credentials/delete: status %d, body %s", status, body)
	}

	// One that stays in the database.
	add("unused step-up token", s.stepUp(phone, aliceToken))

	stepUps, err := s.app.FindAllRecords(DefaultStepUpsCollection)
	if err != nil || len(stepUps) != 1 {
		t.Fatalf("step-ups = %d, %v; want the unused one", len(stepUps), err)
	}

	add("step-up token hash", stepUps[0].GetString(store.FieldTokenHash))

	// --- recovery codes
	forCodes := s.stepUp(phone, aliceToken)
	add("step-up token used for recovery codes", forCodes)

	status, body = s.generateCodes(aliceToken, forCodes)
	if status != http.StatusOK {
		t.Fatalf("recovery-codes: status %d, body %s", status, body)
	}

	var generated struct {
		Codes []string `json:"codes"`
	}
	if err := json.Unmarshal(body, &generated); err != nil || len(generated.Codes) < 4 {
		t.Fatalf("recovery-codes: body %s (%v)", body, err)
	}

	codes := generated.Codes

	for i, code := range codes {
		name := fmt.Sprintf("recovery code %d", i)
		add(name, code)
		add(name+" without hyphens", strings.ReplaceAll(code, "-", ""))
		add(name+": verifier", code[7:])
		add(name+": verifier without the hyphen", strings.ReplaceAll(code[7:], "-", ""))
	}

	codeRows, err := s.app.FindAllRecords(DefaultRecoveryCodesCollection)
	if err != nil || len(codeRows) != len(codes) {
		t.Fatalf("recovery code rows = %d, %v", len(codeRows), err)
	}

	for i, codeRow := range codeRows {
		add(fmt.Sprintf("recovery code hash %d", i), codeRow.GetString(store.FieldCodeHash))
	}

	// The status route, and a refused generation.
	s.codesStatus(aliceToken)

	status, body = s.generateCodes(aliceToken, forCodes)
	wantStepUpRequired(t, status, body)

	// Successful redeem, then the registration it permits.
	status, body = s.redeem("alice@example.com", codes[0])
	if status != http.StatusOK {
		t.Fatalf("recovery/redeem: status %d, body %s", status, body)
	}

	var redeemed struct {
		EnrollmentToken string `json:"enrollmentToken"`
	}
	if err := json.Unmarshal(body, &redeemed); err != nil {
		t.Fatal(err)
	}

	add("enrollment token from a recovery code", redeemed.EnrollmentToken)

	recoveryBinding, _ := s.boundStatus(redeemed.EnrollmentToken, "")["bindingSecret"].(string)
	add("binding secret of the recovery enrollment", recoveryBinding)

	status, body = s.boundOptions(redeemed.EnrollmentToken, recoveryBinding, nil)
	if status != http.StatusOK {
		t.Fatalf("register/options after recovery: status %d, body %s", status, body)
	}
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatal(err)
	}
	if status, body := s.boundVerify(redeemed.EnrollmentToken, recoveryBinding, s.attest(passkeystest.New(), opts, testOrigin)); status != http.StatusOK {
		t.Fatalf("register/verify after recovery: status %d, body %s", status, body)
	}

	// Refused: used, wrong verifier, unknown user, somebody else's identity,
	// malformed, and refused by a hook of the application.
	malformed := codes[3] + "0"
	add("malformed recovery code", malformed)

	for _, attempt := range [][2]string{
		{"alice@example.com", codes[0]},
		{"alice@example.com", otherVerifier(codes[1])},
		{"nobody@example.com", codes[1]},
		{"bob@example.com", codes[2]},
		{"alice@example.com", malformed},
	} {
		status, body := s.redeem(attempt[0], attempt[1])
		wantRecoveryFailed(t, status, body)
	}

	hookID := s.module.OnRecoveryCodeRedeemed().BindFunc(func(*RecoveryCodeRedeemedEvent) error {
		return errors.New("refused by the application")
	})

	status, body = s.redeem("alice@example.com", codes[2])
	wantRecoveryFailed(t, status, body)

	s.module.OnRecoveryCodeRedeemed().Unbind(hookID)

	// --- the log
	log := capture.String()

	// The capture must be working, or the test proves nothing.
	for _, want := range []string{
		"passkeys: enrollment token refused",
		"passkeys: enrollment verification failed",
		"passkeys: step-up token refused",
		"passkeys: step-up refused",
		"passkeys: recovery code refused",
		"passkeys: refused by a hook",
		"refused by the application",
		reasonRecoveryWrongCode,
		reasonRecoveryUnknownUser,
		"/api/passkeys/members/recovery/redeem", // PocketBase's request log
		"/api/passkeys/members/enrollment/status",
		"/api/passkeys/members/credentials/delete",
		"Failed to redeem the recovery code.",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("the captured log does not contain %q; the capture may be broken", want)
		}
	}

	wantNotLogged(t, log, secrets)

	// The identity of a refused redeem is personal data of whoever typed it.
	if strings.Contains(log, "nobody@example.com") {
		t.Error("the log contains the identity of a refused redeem")
	}
}

// Secrets travel in JSON bodies only (hard rule 4 and security invariant 17):
// no route of the module has a path parameter other than the collection, and
// no handler reads the query string.
func TestRoutesTakeNoSecretsFromTheURL(t *testing.T) {
	s := newTestServer(t, nil)
	_, token := s.newRecord("members", "alice@example.com")
	auth := passkeystest.New()
	s.register(auth, token, "Phone")

	// A valid login response moved from the body into the query string is not accepted.
	credential := s.assert(auth, s.loginOptions("members"), testOrigin)

	req := httptest.NewRequest(http.MethodPost, "/api/passkeys/members/login/verify?credential="+base64.RawURLEncoding.EncodeToString(credential), strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	wantLoginFailed(t, rec.Code, rec.Body.Bytes())

	// The routes the module binds: each is {prefix}/{collection}/<fixed words>.
	for _, r := range moduleRoutes {
		if strings.Count(r.path, "{") != 0 {
			t.Errorf("route %q has a path parameter besides the collection", r.path)
		}
	}
}
