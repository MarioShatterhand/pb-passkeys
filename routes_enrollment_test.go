package passkeys

import (
	"encoding/json"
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

const invalidStatus = `{"valid":false}`

// issue creates an enrollment token for a user.
func (s *testServer) issue(record *core.Record, edit func(*EnrollmentRequest)) *IssuedEnrollment {
	s.t.Helper()

	req := EnrollmentRequest{Record: record, Purpose: "invite"}
	if edit != nil {
		edit(&req)
	}

	issued, err := s.module.IssueEnrollment(s.app, req)
	if err != nil {
		s.t.Fatalf("IssueEnrollment: %v", err)
	}

	return issued
}

// enrollOptions calls register/options with an enrollment token and no auth token.
func (s *testServer) enrollOptions(token string, extra map[string]any) (int, []byte) {
	s.t.Helper()

	body := map[string]any{"enrollmentToken": token}
	if extra != nil {
		body["extra"] = extra
	}

	return s.post("/api/passkeys/members/register/options", "", body)
}

// mustEnrollOptions is enrollOptions that requires success.
func (s *testServer) mustEnrollOptions(token string) creationOptions {
	s.t.Helper()

	status, body := s.enrollOptions(token, nil)
	if status != http.StatusOK {
		s.t.Fatalf("register/options with an enrollment token: status %d, body %s", status, body)
	}

	var opts creationOptions
	if err := json.Unmarshal(body, &opts); err != nil || opts.Challenge == "" {
		s.t.Fatalf("register/options: unusable body %s (%v)", body, err)
	}

	return opts
}

// enrollVerify calls register/verify with an enrollment token and no auth token.
func (s *testServer) enrollVerify(token string, credential []byte) (int, []byte) {
	s.t.Helper()

	return s.post("/api/passkeys/members/register/verify", "", map[string]any{
		"credential":      json.RawMessage(credential),
		"name":            "Enrolled",
		"enrollmentToken": token,
	})
}

// enroll runs a whole enrollment and returns the answer of register/verify.
func (s *testServer) enroll(auth *passkeystest.Authenticator, token string) (int, []byte) {
	s.t.Helper()

	return s.enrollVerify(token, s.attest(auth, s.mustEnrollOptions(token), testOrigin))
}

// enrollmentStatus calls enrollment/status and returns the body.
func (s *testServer) enrollmentStatus(token string) string {
	s.t.Helper()

	status, body := s.post("/api/passkeys/members/enrollment/status", "", map[string]any{"token": token})
	if status != http.StatusOK {
		s.t.Fatalf("enrollment/status: status %d, body %s", status, body)
	}

	return strings.TrimSpace(string(body))
}

// enrollmentRow reads the stored enrollment.
func (s *testServer) enrollmentRow(id string) *core.Record {
	s.t.Helper()

	record, err := s.app.FindRecordById(DefaultEnrollmentsCollection, id)
	if err != nil {
		s.t.Fatalf("find enrollment %s: %v", id, err)
	}

	return record
}

// authToken extracts the token from a PocketBase auth response.
func authToken(t *testing.T, body []byte) string {
	t.Helper()

	var response struct {
		Token  string         `json:"token"`
		Record map[string]any `json:"record"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Token == "" || response.Record == nil {
		t.Fatalf("not an auth response: %s (%v)", body, err)
	}

	return response.Token
}

func TestEnrollmentCeremony(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	var completed []*EnrollmentCompletedEvent

	s.module.OnEnrollmentCompleted().BindFunc(func(e *EnrollmentCompletedEvent) error {
		completed = append(completed, e)
		return e.Next()
	})

	issued := s.issue(alice, func(r *EnrollmentRequest) {
		r.CreatedBy = "admin1"
		r.Meta = map[string]any{"note": "first invitation"}
	})

	// Defaults from the configuration.
	if got := time.Until(issued.ExpiresAt); got < 23*time.Hour || got > 24*time.Hour {
		t.Errorf("lifetime = %s, want the default of 24 hours", got)
	}

	row := s.enrollmentRow(issued.ID)
	if got := row.GetInt(store.FieldMaxAttempts); got != DefaultEnrollmentMaxAttempts {
		t.Errorf("maxAttempts = %d, want %d", got, DefaultEnrollmentMaxAttempts)
	}

	// Only a hash of the token is stored.
	stored, err := json.Marshal(row.FieldsData())
	if err != nil {
		t.Fatalf("encode row: %v", err)
	}
	if strings.Contains(string(stored), issued.Token) {
		t.Fatalf("the enrollment row contains the plaintext token")
	}
	if len(row.GetString(store.FieldTokenHash)) != 64 {
		t.Errorf("tokenHash = %q, want a SHA-256 in hex", row.GetString(store.FieldTokenHash))
	}

	status := s.enrollmentStatus(issued.Token)
	for _, want := range []string{`"valid":true`, `"purpose":"invite"`, `"expiresAt":"`} {
		if !strings.Contains(status, want) {
			t.Errorf("status %s does not contain %s", status, want)
		}
	}
	if strings.Contains(status, alice.Id) || strings.Contains(status, "alice@") || strings.Contains(status, "admin1") || strings.Contains(status, "note") {
		t.Errorf("status reveals more than the purpose and the expiry: %s", status)
	}

	auth := passkeystest.New()
	opts := s.mustEnrollOptions(issued.Token)

	challenges, err := s.app.FindAllRecords(DefaultChallengesCollection)
	if err != nil || len(challenges) != 1 {
		t.Fatalf("challenges = %d, %v; want 1", len(challenges), err)
	}
	if got := challenges[0].GetString(store.FieldEnrollmentRef); got != issued.ID {
		t.Errorf("challenge enrollmentRef = %q, want %q", got, issued.ID)
	}

	code, body := s.enrollVerify(issued.Token, s.attest(auth, opts, testOrigin))
	if code != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", code, body)
	}

	// The answer signs the user in.
	token := authToken(t, body)
	if !strings.Contains(string(body), `"id":"`+alice.Id+`"`) {
		t.Errorf("auth response is not for alice: %s", body)
	}
	if status, body := s.post("/api/passkeys/members/register/options", token, nil); status != http.StatusOK {
		t.Errorf("the issued auth token does not work: status %d, body %s", status, body)
	}

	if n := s.count(DefaultCredentialsCollection); n != 1 {
		t.Errorf("credentials = %d, want 1", n)
	}

	row = s.enrollmentRow(issued.ID)
	if row.GetDateTime(store.FieldConsumedAt).IsZero() {
		t.Errorf("the enrollment is not marked as used")
	}

	if len(completed) != 1 {
		t.Fatalf("OnEnrollmentCompleted fired %d times, want 1", len(completed))
	}
	event := completed[0]
	if event.Record.Id != alice.Id || event.Credential == nil || event.Enrollment.ID != issued.ID ||
		event.Enrollment.Purpose != "invite" || event.Enrollment.CreatedBy != "admin1" || event.Enrollment.Meta["note"] != "first invitation" {
		t.Errorf("unexpected event: record %s, enrollment %+v", event.Record.Id, event.Enrollment)
	}

	// The new passkey logs in.
	if status, body := s.login(auth); status != http.StatusOK {
		t.Errorf("login with the enrolled passkey: status %d, body %s", status, body)
	}

	if got := s.enrollmentStatus(issued.Token); got != invalidStatus {
		t.Errorf("status of a used token = %s, want %s", got, invalidStatus)
	}
}

// Security invariant 10: a token that is unknown, expired, used or revoked is
// refused, and every such token gets the same answer.
func TestEnrollmentInvalidTokensLookTheSame(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.AuthCollections = []string{"members", "partners"} })
	alice, _ := s.newRecord("members", "alice@example.com")
	carol, _ := s.newRecord("partners", "carol@example.com")
	dave, _ := s.newRecord("members", "dave@example.com")

	expired := s.issue(alice, nil)
	row := s.enrollmentRow(expired.ID)
	past, _ := types.ParseDateTime(time.Now().Add(-time.Second))
	row.Set(store.FieldExpiresAt, past)
	if err := s.app.Save(row); err != nil {
		t.Fatalf("expire the token: %v", err)
	}

	used := s.issue(alice, nil)
	if status, body := s.enroll(passkeystest.New(), used.Token); status != http.StatusOK {
		t.Fatalf("enroll: status %d, body %s", status, body)
	}

	revoked := s.issue(alice, nil)
	if err := s.module.RevokeEnrollment(s.app, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	otherCollection := s.issue(carol, nil)

	deletedUser := s.issue(dave, nil)
	if err := s.app.Delete(dave); err != nil {
		t.Fatalf("delete dave: %v", err)
	}

	valid := s.issue(alice, nil)
	unknown := valid.Token[:len(valid.Token)-4] + "AAAA"
	if unknown == valid.Token {
		unknown = valid.Token[:len(valid.Token)-4] + "BBBB"
	}

	// A registration that was started while its token was still good.
	startedThenRevoked := s.issue(alice, nil)
	pendingAuth := passkeystest.New()
	pending := s.attest(pendingAuth, s.mustEnrollOptions(startedThenRevoked.Token), testOrigin)
	if err := s.module.RevokeEnrollment(s.app, startedThenRevoked.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	credentialsBefore := s.count(DefaultCredentialsCollection)

	tokens := map[string]string{
		"unknown":                 unknown,
		"malformed":               "not-a-token",
		"empty-looking":           strings.Repeat("A", 43),
		"expired":                 expired.Token,
		"used":                    used.Token,
		"revoked":                 revoked.Token,
		"of another collection":   otherCollection.Token,
		"of a deleted user":       deletedUser.Token,
		"revoked after a start":   startedThenRevoked.Token,
		"an enrollment record ID": valid.ID,
	}

	for name, token := range tokens {
		t.Run(name, func(t *testing.T) {
			if got := s.enrollmentStatus(token); got != invalidStatus {
				t.Errorf("status = %s, want %s", got, invalidStatus)
			}

			status, body := s.enrollOptions(token, nil)
			wantGenericFailure(t, status, body)

			credential := s.attest(passkeystest.New(), s.mustEnrollOptions(valid.Token), testOrigin)
			if name == "revoked after a start" {
				credential = pending
			}

			status, body = s.enrollVerify(token, credential)
			wantGenericFailure(t, status, body)
		})
	}

	if got := s.count(DefaultCredentialsCollection); got != credentialsBefore {
		t.Errorf("credentials = %d, want %d: a refused token registered a passkey", got, credentialsBefore)
	}

	// The token of the other collection is good where it belongs.
	status, body := s.post("/api/passkeys/partners/enrollment/status", "", map[string]any{"token": otherCollection.Token})
	if status != http.StatusOK || !strings.Contains(string(body), `"valid":true`) {
		t.Errorf("status on the token's own collection: %d %s", status, body)
	}

	// And the valid one still works after all of the above.
	if status, body := s.enroll(passkeystest.New(), valid.Token); status != http.StatusOK {
		t.Errorf("enroll with the valid token: status %d, body %s", status, body)
	}
}

func TestEnrollmentStatusNeverConsumes(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	issued := s.issue(alice, nil)

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		return e.Next()
	})

	before := s.enrollmentRow(issued.ID)

	for range 10 {
		if got := s.enrollmentStatus(issued.Token); !strings.Contains(got, `"valid":true`) {
			t.Fatalf("status = %s, want valid", got)
		}
	}

	after := s.enrollmentRow(issued.ID)
	if after.GetInt(store.FieldAttempts) != 0 || !after.GetDateTime(store.FieldConsumedAt).IsZero() ||
		!after.GetDateTime(store.FieldRevokedAt).IsZero() || after.GetString(store.FieldUpdated) != before.GetString(store.FieldUpdated) {
		t.Errorf("status changed the enrollment row")
	}

	if status, body := s.enroll(passkeystest.New(), issued.Token); status != http.StatusOK {
		t.Errorf("enroll after status calls: status %d, body %s", status, body)
	}
}

// Security invariant 10: failed checks by the application are counted, and
// reaching the limit revokes the token.
func TestEnrollmentVerifyHook(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	var seen []*EnrollmentVerifyEvent

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		seen = append(seen, e)

		if code, _ := e.Extra["code"].(string); code != e.Enrollment.Meta["code"] {
			return ErrEnrollmentVerificationFailed
		}

		return e.Next()
	})

	issued := s.issue(alice, func(r *EnrollmentRequest) {
		r.Purpose = "admin_reset"
		r.MaxAttempts = 3
		r.Meta = map[string]any{"code": "246810"}
	})

	wrong := map[string]any{"code": "000000"}
	right := map[string]any{"code": "246810"}

	// Two failures are counted and leave the token usable.
	for want := 1; want <= 2; want++ {
		status, body := s.enrollOptions(issued.Token, wrong)
		wantGenericFailure(t, status, body)

		if got := s.enrollmentRow(issued.ID).GetInt(store.FieldAttempts); got != want {
			t.Fatalf("attempts = %d, want %d", got, want)
		}
	}

	if n := s.count(DefaultChallengesCollection); n != 0 {
		t.Errorf("challenges = %d, want 0: a refused token got a challenge", n)
	}

	last := seen[len(seen)-1]
	if last.Record.Id != alice.Id || last.Enrollment.Purpose != "admin_reset" || last.Enrollment.Attempts != 1 || last.Enrollment.MaxAttempts != 3 {
		t.Errorf("unexpected event: %+v", last.Enrollment)
	}

	// A passed check is not an attempt.
	if status, body := s.enrollOptions(issued.Token, right); status != http.StatusOK {
		t.Fatalf("options with the right code: status %d, body %s", status, body)
	}
	if got := s.enrollmentRow(issued.ID).GetInt(store.FieldAttempts); got != 2 {
		t.Errorf("attempts after a passed check = %d, want 2", got)
	}

	// The third failure revokes the token, for the right code too.
	status, body := s.enrollOptions(issued.Token, nil)
	wantGenericFailure(t, status, body)

	row := s.enrollmentRow(issued.ID)
	if row.GetInt(store.FieldAttempts) != 3 || row.GetDateTime(store.FieldRevokedAt).IsZero() {
		t.Fatalf("attempts = %d, revokedAt = %q; want 3 and a revocation", row.GetInt(store.FieldAttempts), row.GetString(store.FieldRevokedAt))
	}

	calls := len(seen)

	status, body = s.enrollOptions(issued.Token, right)
	wantGenericFailure(t, status, body)

	if len(seen) != calls {
		t.Errorf("the hook ran for a revoked token")
	}
	if got := s.enrollmentStatus(issued.Token); got != invalidStatus {
		t.Errorf("status = %s, want %s", got, invalidStatus)
	}
}

// Requests sent in parallel cannot buy more guesses than the limit.
func TestEnrollmentAttemptLimitUnderConcurrency(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	var checks atomic.Int32

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		checks.Add(1)
		time.Sleep(20 * time.Millisecond) // keep the checks overlapping

		return ErrEnrollmentVerificationFailed
	})

	issued := s.issue(alice, func(r *EnrollmentRequest) { r.MaxAttempts = 3 })

	var wg sync.WaitGroup

	for range 12 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if status, _ := s.enrollOptions(issued.Token, map[string]any{"code": "guess"}); status != http.StatusBadRequest {
				t.Errorf("status %d, want 400", status)
			}
		}()
	}

	wg.Wait()

	if got := checks.Load(); got != 3 {
		t.Errorf("the application's check ran %d times, want exactly the limit of 3", got)
	}
	if s.enrollmentRow(issued.ID).GetDateTime(store.FieldRevokedAt).IsZero() {
		t.Errorf("the token is not revoked")
	}
}

// A handler that wants the client to see a specific answer returns an API error.
func TestEnrollmentVerifyHookAPIError(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		return e.ForbiddenError("Enter the code you received.", nil)
	})

	issued := s.issue(alice, nil)

	status, body := s.enrollOptions(issued.Token, nil)
	if status != http.StatusForbidden || !strings.Contains(string(body), "Enter the code you received.") {
		t.Errorf("status %d, body %s; want the hook's 403", status, body)
	}
	if got := s.enrollmentRow(issued.ID).GetInt(store.FieldAttempts); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

// Security invariant 22: of two registrations started with one token, only
// the first to finish succeeds.
func TestEnrollmentTokenUsedOnlyOnce(t *testing.T) {
	t.Run("one after the other", func(t *testing.T) {
		s := newTestServer(t, nil)
		alice, _ := s.newRecord("members", "alice@example.com")
		issued := s.issue(alice, nil)

		first := s.attest(passkeystest.New(), s.mustEnrollOptions(issued.Token), testOrigin)
		second := s.attest(passkeystest.New(), s.mustEnrollOptions(issued.Token), testOrigin)

		if status, body := s.enrollVerify(issued.Token, first); status != http.StatusOK {
			t.Fatalf("first verify: status %d, body %s", status, body)
		}

		status, body := s.enrollVerify(issued.Token, second)
		wantGenericFailure(t, status, body)

		status, body = s.enrollOptions(issued.Token, nil)
		wantGenericFailure(t, status, body)

		if n := s.count(DefaultCredentialsCollection); n != 1 {
			t.Errorf("credentials = %d, want 1", n)
		}
	})

	t.Run("in parallel", func(t *testing.T) {
		s := newTestServer(t, nil)
		alice, _ := s.newRecord("members", "alice@example.com")
		issued := s.issue(alice, nil)

		const ceremonies = 6

		responses := make([][]byte, ceremonies)
		for i := range responses {
			responses[i] = s.attest(passkeystest.New(), s.mustEnrollOptions(issued.Token), testOrigin)
		}

		var (
			wg        sync.WaitGroup
			succeeded atomic.Int32
		)

		for _, response := range responses {
			wg.Add(1)

			go func() {
				defer wg.Done()

				switch status, body := s.enrollVerify(issued.Token, response); status {
				case http.StatusOK:
					succeeded.Add(1)
				case http.StatusBadRequest:
				default:
					t.Errorf("status %d, body %s", status, body)
				}
			}()
		}

		wg.Wait()

		if got := succeeded.Load(); got != 1 {
			t.Errorf("%d registrations succeeded with one token, want 1", got)
		}
		if n := s.count(DefaultCredentialsCollection); n != 1 {
			t.Errorf("credentials = %d, want 1", n)
		}
	})
}

// Security invariant 14: a reset removes the old passkeys and recovery codes
// and ends the old sessions.
func TestEnrollmentRevokeExisting(t *testing.T) {
	s := newTestServer(t, nil)
	alice, oldToken := s.newRecord("members", "alice@example.com")
	bob, bobToken := s.newRecord("members", "bob@example.com")

	oldAuth := passkeystest.New()
	s.register(oldAuth, oldToken, "Lost phone")
	s.register(passkeystest.New(), bobToken, "Bob's phone")
	s.addRecoveryCode(alice, "AAAAAA")
	s.addRecoveryCode(bob, "BBBBBB")

	issued := s.issue(alice, func(r *EnrollmentRequest) {
		r.Purpose = "admin_reset"
		r.RevokeExisting = true
	})

	// Nothing changes until the enrollment succeeds.
	opts := s.mustEnrollOptions(issued.Token)
	if len(opts.Exclude) != 0 {
		t.Errorf("excludeCredentials = %v, want none: the old passkeys are about to be removed", opts.Exclude)
	}
	if status, _ := s.post("/api/passkeys/members/register/options", oldToken, nil); status != http.StatusOK {
		t.Fatalf("the old session ended before the reset was completed")
	}

	newAuth := passkeystest.New()

	status, body := s.enrollVerify(issued.Token, s.attest(newAuth, opts, testOrigin))
	if status != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", status, body)
	}

	newToken := authToken(t, body)

	if status, _ := s.post("/api/passkeys/members/register/options", oldToken, nil); status != http.StatusUnauthorized {
		t.Errorf("old session token: status %d, want 401", status)
	}
	if status, body := s.post("/api/passkeys/members/register/options", newToken, nil); status != http.StatusOK {
		t.Errorf("new session token: status %d, body %s", status, body)
	}

	records, err := s.module.ListCredentials(alice)
	if err != nil || len(records) != 1 || records[0].GetString(store.FieldName) != "Enrolled" {
		t.Errorf("alice's passkeys = %d, %v; want only the new one", len(records), err)
	}

	if status, body := s.login(oldAuth); status != http.StatusBadRequest {
		t.Errorf("login with the old passkey: status %d, body %s", status, body)
	}
	if status, body := s.login(newAuth); status != http.StatusOK {
		t.Errorf("login with the new passkey: status %d, body %s", status, body)
	}

	if n := s.ownedRows(DefaultRecoveryCodesCollection, alice); n != 0 {
		t.Errorf("alice's recovery codes = %d, want 0", n)
	}

	// Another user is not touched.
	if n := s.ownedRows(DefaultRecoveryCodesCollection, bob); n != 1 {
		t.Errorf("bob's recovery codes = %d, want 1", n)
	}
	if status, _ := s.post("/api/passkeys/members/register/options", bobToken, nil); status != http.StatusOK {
		t.Errorf("bob's session ended")
	}
	if records, _ := s.module.ListCredentials(bob); len(records) != 1 {
		t.Errorf("bob's passkeys = %d, want 1", len(records))
	}
}

// Without RevokeExisting an enrollment adds a passkey and leaves the rest alone.
func TestEnrollmentKeepsExistingByDefault(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.MaxCredentialsPerUser = 2 })
	alice, token := s.newRecord("members", "alice@example.com")

	oldAuth := passkeystest.New()
	s.register(oldAuth, token, "Phone")
	s.addRecoveryCode(alice, "AAAAAA")

	issued := s.issue(alice, nil)

	opts := s.mustEnrollOptions(issued.Token)
	if len(opts.Exclude) != 1 {
		t.Errorf("excludeCredentials = %v, want the existing passkey", opts.Exclude)
	}

	if status, body := s.enrollVerify(issued.Token, s.attest(passkeystest.New(), opts, testOrigin)); status != http.StatusOK {
		t.Fatalf("register/verify: status %d, body %s", status, body)
	}

	if status, _ := s.post("/api/passkeys/members/register/options", token, nil); status == http.StatusUnauthorized {
		t.Errorf("the existing session ended")
	}
	if status, body := s.login(oldAuth); status != http.StatusOK {
		t.Errorf("login with the existing passkey: status %d, body %s", status, body)
	}
	if n := s.ownedRows(DefaultRecoveryCodesCollection, alice); n != 1 {
		t.Errorf("recovery codes = %d, want 1", n)
	}

	// The passkey limit applies to enrollments that add...
	full := s.issue(alice, nil)

	status, body := s.enrollOptions(full.Token, nil)
	if status != http.StatusBadRequest || !strings.Contains(string(body), msgCredentialLimit) {
		t.Errorf("at the limit: status %d, body %s", status, body)
	}

	// ...but not to one that replaces.
	reset := s.issue(alice, func(r *EnrollmentRequest) { r.RevokeExisting = true })
	if status, body := s.enroll(passkeystest.New(), reset.Token); status != http.StatusOK {
		t.Errorf("reset at the limit: status %d, body %s", status, body)
	}
	if records, _ := s.module.ListCredentials(alice); len(records) != 1 {
		t.Errorf("passkeys after the reset = %d, want 1", len(records))
	}
}

// A challenge can only be finished the way it was started.
func TestEnrollmentChallengeIsBoundToItsToken(t *testing.T) {
	s := newTestServer(t, nil)
	alice, sessionToken := s.newRecord("members", "alice@example.com")
	bob, _ := s.newRecord("members", "bob@example.com")

	first := s.issue(alice, nil)
	second := s.issue(alice, nil)
	forBob := s.issue(bob, nil)

	t.Run("started with a token, finished with a session", func(t *testing.T) {
		credential := s.attest(passkeystest.New(), s.mustEnrollOptions(first.Token), testOrigin)

		status, body := s.registerVerify(sessionToken, credential, "x")
		wantGenericFailure(t, status, body)
	})

	t.Run("started with a session, finished with a token", func(t *testing.T) {
		credential := s.attest(passkeystest.New(), s.registerOptions(sessionToken), testOrigin)

		status, body := s.enrollVerify(first.Token, credential)
		wantGenericFailure(t, status, body)
	})

	t.Run("finished with another token of the same user", func(t *testing.T) {
		credential := s.attest(passkeystest.New(), s.mustEnrollOptions(first.Token), testOrigin)

		status, body := s.enrollVerify(second.Token, credential)
		wantGenericFailure(t, status, body)
	})

	t.Run("finished with the token of another user", func(t *testing.T) {
		credential := s.attest(passkeystest.New(), s.mustEnrollOptions(first.Token), testOrigin)

		status, body := s.enrollVerify(forBob.Token, credential)
		wantGenericFailure(t, status, body)
	})

	if n := s.count(DefaultCredentialsCollection); n != 0 {
		t.Errorf("credentials = %d, want 0", n)
	}

	// None of the refusals used a token up.
	for _, issued := range []*IssuedEnrollment{first, second, forBob} {
		if !s.enrollmentRow(issued.ID).GetDateTime(store.FieldConsumedAt).IsZero() {
			t.Errorf("enrollment %s was used up by a refused request", issued.ID)
		}
	}
}

// A hook that refuses the finished enrollment rolls everything back.
func TestEnrollmentCompletedHookCanRefuse(t *testing.T) {
	s := newTestServer(t, nil)
	alice, oldToken := s.newRecord("members", "alice@example.com")
	s.register(passkeystest.New(), oldToken, "Phone")

	refuse := true

	s.module.OnEnrollmentCompleted().BindFunc(func(e *EnrollmentCompletedEvent) error {
		if refuse {
			return errors.New("not now")
		}

		return e.Next()
	})

	issued := s.issue(alice, func(r *EnrollmentRequest) { r.RevokeExisting = true })

	status, body := s.enroll(passkeystest.New(), issued.Token)
	wantGenericFailure(t, status, body)

	if records, _ := s.module.ListCredentials(alice); len(records) != 1 || records[0].GetString(store.FieldName) != "Phone" {
		t.Errorf("the old passkey did not survive a refused reset")
	}
	if status, _ := s.post("/api/passkeys/members/register/options", oldToken, nil); status != http.StatusOK {
		t.Errorf("the old session ended although the reset was refused")
	}
	if !s.enrollmentRow(issued.ID).GetDateTime(store.FieldConsumedAt).IsZero() {
		t.Errorf("the token was used up by a refused enrollment")
	}

	refuse = false

	if status, body := s.enroll(passkeystest.New(), issued.Token); status != http.StatusOK {
		t.Errorf("second try: status %d, body %s", status, body)
	}
}

func TestIssueEnrollmentValidation(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	carol, _ := s.newRecord("partners", "carol@example.com")

	members, err := s.app.FindCollectionByNameOrId("members")
	if err != nil {
		t.Fatalf("find members: %v", err)
	}

	tests := map[string]EnrollmentRequest{
		"no record":                  {Purpose: "invite"},
		"unsaved record":             {Record: core.NewRecord(members), Purpose: "invite"},
		"collection without passkey": {Record: carol, Purpose: "invite"},
		"no purpose":                 {Record: alice, Purpose: "  "},
		"purpose too long":           {Record: alice, Purpose: strings.Repeat("p", 65)},
		"negative TTL":               {Record: alice, Purpose: "invite", TTL: -time.Minute},
		"TTL too long":               {Record: alice, Purpose: "invite", TTL: 31 * 24 * time.Hour},
		"negative attempts":          {Record: alice, Purpose: "invite", MaxAttempts: -1},
		"too many attempts":          {Record: alice, Purpose: "invite", MaxAttempts: 21},
	}

	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			issued, err := s.module.IssueEnrollment(s.app, req)
			if !errors.Is(err, ErrInvalidEnrollmentRequest) || issued != nil {
				t.Errorf("got %v, %v; want ErrInvalidEnrollmentRequest", issued, err)
			}
		})
	}

	if _, err := s.module.IssueEnrollment(nil, EnrollmentRequest{Record: alice, Purpose: "invite"}); !errors.Is(err, ErrInvalidEnrollmentRequest) {
		t.Errorf("nil app: %v", err)
	}

	if n := s.count(DefaultEnrollmentsCollection); n != 0 {
		t.Errorf("enrollments = %d, want 0", n)
	}

	// Own values are kept.
	issued := s.issue(alice, func(r *EnrollmentRequest) {
		r.TTL = time.Hour
		r.MaxAttempts = 7
	})
	if got := time.Until(issued.ExpiresAt); got < 59*time.Minute || got > time.Hour {
		t.Errorf("lifetime = %s, want 1 hour", got)
	}
	if got := s.enrollmentRow(issued.ID).GetInt(store.FieldMaxAttempts); got != 7 {
		t.Errorf("maxAttempts = %d, want 7", got)
	}

	// Two tokens never repeat.
	if other := s.issue(alice, nil); other.Token == issued.Token || other.ID == issued.ID {
		t.Errorf("two enrollments share a token or an ID")
	}
}

// A token issued inside a transaction exists only if the transaction commits.
func TestIssueEnrollmentInTransaction(t *testing.T) {
	s := newTestServer(t, nil)

	members, err := s.app.FindCollectionByNameOrId("members")
	if err != nil {
		t.Fatalf("find members: %v", err)
	}

	invite := func(email string, fail bool) (*IssuedEnrollment, error) {
		var issued *IssuedEnrollment

		err := s.app.RunInTransaction(func(txApp core.App) error {
			user := core.NewRecord(members)
			user.SetEmail(email)
			user.SetRandomPassword()

			if err := txApp.Save(user); err != nil {
				return err
			}

			var err error
			if issued, err = s.module.IssueEnrollment(txApp, EnrollmentRequest{Record: user, Purpose: "invite"}); err != nil {
				return err
			}

			if fail {
				return errors.New("something else failed")
			}

			return nil
		})

		return issued, err
	}

	rolledBack, err := invite("erin@example.com", true)
	if err == nil {
		t.Fatalf("want the transaction to fail")
	}
	if got := s.enrollmentStatus(rolledBack.Token); got != invalidStatus {
		t.Errorf("status of a rolled-back token = %s", got)
	}

	issued, err := invite("frank@example.com", false)
	if err != nil {
		t.Fatalf("invite: %v", err)
	}

	// A user who never had a password or a session enrolls and is signed in.
	status, body := s.enroll(passkeystest.New(), issued.Token)
	if status != http.StatusOK {
		t.Fatalf("enroll: status %d, body %s", status, body)
	}

	authToken(t, body)
}

func TestRevokeEnrollment(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	if err := s.module.RevokeEnrollment(s.app, "nosuchenrollmt1"); !errors.Is(err, ErrEnrollmentNotFound) {
		t.Errorf("unknown ID: %v, want ErrEnrollmentNotFound", err)
	}
	if err := s.module.RevokeEnrollment(s.app, ""); !errors.Is(err, ErrEnrollmentNotFound) {
		t.Errorf("empty ID: %v, want ErrEnrollmentNotFound", err)
	}

	issued := s.issue(alice, nil)

	if err := s.module.RevokeEnrollment(s.app, issued.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	revokedAt := s.enrollmentRow(issued.ID).GetString(store.FieldRevokedAt)
	if revokedAt == "" {
		t.Fatalf("revokedAt is empty")
	}

	// Revoking again changes nothing.
	time.Sleep(5 * time.Millisecond)

	if err := s.module.RevokeEnrollment(s.app, issued.ID); err != nil {
		t.Fatalf("second RevokeEnrollment: %v", err)
	}
	if got := s.enrollmentRow(issued.ID).GetString(store.FieldRevokedAt); got != revokedAt {
		t.Errorf("revokedAt changed from %s to %s", revokedAt, got)
	}

	// A used token stays "used".
	used := s.issue(alice, nil)
	if status, body := s.enroll(passkeystest.New(), used.Token); status != http.StatusOK {
		t.Fatalf("enroll: status %d, body %s", status, body)
	}
	if err := s.module.RevokeEnrollment(s.app, used.ID); err != nil {
		t.Fatalf("RevokeEnrollment of a used token: %v", err)
	}
	if got := s.enrollmentRow(used.ID).GetString(store.FieldRevokedAt); got != "" {
		t.Errorf("a used token was marked revoked")
	}
}

// Security invariant 14, through the Go API.
func TestRevokeAllCredentials(t *testing.T) {
	s := newTestServer(t, nil)
	alice, oldToken := s.newRecord("members", "alice@example.com")
	bob, bobToken := s.newRecord("members", "bob@example.com")
	carol, _ := s.newRecord("partners", "carol@example.com")

	auth := passkeystest.New()
	s.register(auth, oldToken, "Phone")
	s.register(passkeystest.New(), oldToken, "Laptop")
	s.register(passkeystest.New(), bobToken, "Bob's phone")
	s.addRecoveryCode(alice, "AAAAAA")

	if err := s.module.RevokeAllCredentials(s.app, alice); err != nil {
		t.Fatalf("RevokeAllCredentials: %v", err)
	}

	if records, _ := s.module.ListCredentials(alice); len(records) != 0 {
		t.Errorf("alice's passkeys = %d, want 0", len(records))
	}
	if n := s.ownedRows(DefaultRecoveryCodesCollection, alice); n != 0 {
		t.Errorf("alice's recovery codes = %d, want 0", n)
	}
	if status, _ := s.post("/api/passkeys/members/register/options", oldToken, nil); status != http.StatusUnauthorized {
		t.Errorf("old session token: status %d, want 401", status)
	}
	if status, body := s.login(auth); status != http.StatusBadRequest {
		t.Errorf("login with a revoked passkey: status %d, body %s", status, body)
	}

	// The caller's record carries the new key.
	fresh, err := alice.NewAuthToken()
	if err != nil {
		t.Fatalf("NewAuthToken: %v", err)
	}
	if status, body := s.post("/api/passkeys/members/register/options", fresh, nil); status != http.StatusOK {
		t.Errorf("token from the updated record: status %d, body %s", status, body)
	}

	if records, _ := s.module.ListCredentials(bob); len(records) != 1 {
		t.Errorf("bob's passkeys = %d, want 1", len(records))
	}

	if err := s.module.RevokeAllCredentials(s.app, carol); !errors.Is(err, ErrInvalidEnrollmentRequest) {
		t.Errorf("record of a collection without passkeys: %v", err)
	}
	if err := s.module.RevokeAllCredentials(s.app, nil); !errors.Is(err, ErrInvalidEnrollmentRequest) {
		t.Errorf("nil record: %v", err)
	}
}

// Deleting a user removes the tokens and codes that point to it.
func TestEnrollmentsAreDeletedWithTheirUser(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	bob, _ := s.newRecord("members", "bob@example.com")

	s.issue(alice, nil)
	s.issue(alice, nil)
	s.issue(bob, nil)
	s.addRecoveryCode(alice, "AAAAAA")
	s.addRecoveryCode(bob, "BBBBBB")

	if err := s.app.Delete(alice); err != nil {
		t.Fatalf("delete alice: %v", err)
	}

	if n := s.count(DefaultEnrollmentsCollection); n != 1 {
		t.Errorf("enrollments = %d, want only bob's", n)
	}
	if n := s.count(DefaultRecoveryCodesCollection); n != 1 {
		t.Errorf("recovery codes = %d, want only bob's", n)
	}
}

// Security invariant 17 for enrollment tokens: neither the token nor what the
// client sent for the application's check reaches a log.
func TestEnrollmentSecretsAreNotLogged(t *testing.T) {
	s, capture := newLoggedServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	s.module.OnEnrollmentVerify().BindFunc(func(e *EnrollmentVerifyEvent) error {
		if e.Extra["code"] != "246810" {
			return ErrEnrollmentVerificationFailed
		}

		return e.Next()
	})

	issued := s.issue(alice, func(r *EnrollmentRequest) { r.MaxAttempts = 2 })
	revoked := s.issue(alice, nil)
	if err := s.module.RevokeEnrollment(s.app, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	// Refused: wrong code, revoked token.
	status, body := s.enrollOptions(issued.Token, map[string]any{"code": "135790"})
	wantGenericFailure(t, status, body)
	status, body = s.enrollOptions(revoked.Token, nil)
	wantGenericFailure(t, status, body)
	s.enrollmentStatus(revoked.Token)
	s.enrollmentStatus(issued.Token)

	// Successful.
	status, body = s.enrollOptions(issued.Token, map[string]any{"code": "246810"})
	if status != http.StatusOK {
		t.Fatalf("options: status %d, body %s", status, body)
	}

	var opts creationOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		t.Fatalf("options: %v", err)
	}

	status, body = s.enrollVerify(issued.Token, s.attest(passkeystest.New(), opts, testOrigin))
	if status != http.StatusOK {
		t.Fatalf("verify: status %d, body %s", status, body)
	}

	sessionToken := authToken(t, body)

	// Used: refused from now on.
	status, body = s.enrollVerify(issued.Token, []byte(`{}`))
	wantGenericFailure(t, status, body)

	logged := capture.String()
	if !strings.Contains(logged, "enrollment token refused") || !strings.Contains(logged, "enrollment verification failed") {
		t.Fatalf("the refusals were not logged, so this test proves nothing:\n%s", logged)
	}

	secrets := map[string]string{
		"enrollment token":         issued.Token,
		"revoked enrollment token": revoked.Token,
		"wrong code":               "135790",
		"right code":               "246810",
		"token hash":               s.enrollmentRow(issued.ID).GetString(store.FieldTokenHash),
		"session token":            sessionToken,
	}

	for name, secret := range secrets {
		if strings.Contains(logged, secret) {
			t.Errorf("the log contains the %s", name)
		}
	}
}

// addRecoveryCode stores a recovery code row for a user. The hash is a
// placeholder: these tests only care about who owns the row.
func (s *testServer) addRecoveryCode(owner *core.Record, selector string) {
	s.t.Helper()

	collection, err := s.app.FindCollectionByNameOrId(DefaultRecoveryCodesCollection)
	if err != nil {
		s.t.Fatalf("find recovery codes: %v", err)
	}

	record := core.NewRecord(collection)
	record.Set(store.FieldCollectionRef, owner.Collection().Id)
	record.Set(store.FieldRecordRef, owner.Id)
	record.Set(store.FieldSelector, selector)
	record.Set(store.FieldCodeHash, "placeholder")

	if err := s.app.Save(record); err != nil {
		s.t.Fatalf("save recovery code: %v", err)
	}
}

// ownedRows counts the rows of one of the module's collections that belong to a user.
func (s *testServer) ownedRows(collection string, owner *core.Record) int {
	s.t.Helper()

	records, err := s.app.FindAllRecords(collection)
	if err != nil {
		s.t.Fatalf("list %s: %v", collection, err)
	}

	n := 0

	for _, record := range records {
		if record.GetString(store.FieldRecordRef) == owner.Id && record.GetString(store.FieldCollectionRef) == owner.Collection().Id {
			n++
		}
	}

	return n
}
