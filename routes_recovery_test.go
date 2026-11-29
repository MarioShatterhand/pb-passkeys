package passkeys

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

func withRecovery(c *Config) { c.RecoveryCodes.Enabled = true }

const recoveryFailed = `{"data":{},"message":"Failed to redeem the recovery code.","status":400}`

var recoveryCodeShape = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{6}-[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)

func wantRecoveryFailed(t *testing.T, status int, body []byte) {
	t.Helper()

	if status != http.StatusBadRequest || strings.TrimSpace(string(body)) != recoveryFailed {
		t.Errorf("status %d, body %s\nwant 400 and %s", status, body, recoveryFailed)
	}
}

// generateCodes calls recovery-codes with a step-up token.
func (s *testServer) generateCodes(token, stepUpToken string) (int, []byte) {
	s.t.Helper()

	var body any
	if stepUpToken != "" {
		body = map[string]any{"stepUpToken": stepUpToken}
	}

	return s.post("/api/passkeys/members/recovery-codes", token, body)
}

// newCodes runs a step-up, generates a set of recovery codes and returns them.
func (s *testServer) newCodes(auth *passkeystest.Authenticator, token string) []string {
	s.t.Helper()

	status, body := s.generateCodes(token, s.stepUp(auth, token))
	if status != http.StatusOK {
		s.t.Fatalf("recovery-codes: status %d, body %s", status, body)
	}

	var answer struct {
		Codes []string `json:"codes"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.Codes) == 0 {
		s.t.Fatalf("recovery-codes: unusable body %s (%v)", body, err)
	}

	return answer.Codes
}

func (s *testServer) redeem(identity, code string) (int, []byte) {
	s.t.Helper()

	return s.post("/api/passkeys/members/recovery/redeem", "", map[string]any{"identity": identity, "code": code})
}

// mustRedeem redeems a code and returns the enrollment token.
func (s *testServer) mustRedeem(identity, code string) string {
	s.t.Helper()

	status, body := s.redeem(identity, code)
	if status != http.StatusOK {
		s.t.Fatalf("recovery/redeem: status %d, body %s", status, body)
	}

	var answer struct {
		EnrollmentToken string `json:"enrollmentToken"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.EnrollmentToken) != 43 {
		s.t.Fatalf("recovery/redeem: unusable body %s (%v)", body, err)
	}

	return answer.EnrollmentToken
}

func (s *testServer) codesStatus(token string) (total, remaining int) {
	s.t.Helper()

	status, body := s.get("/api/passkeys/members/recovery-codes/status", token)
	if status != http.StatusOK {
		s.t.Fatalf("recovery-codes/status: status %d, body %s", status, body)
	}

	var answer map[string]int
	if err := json.Unmarshal(body, &answer); err != nil || len(answer) != 2 {
		s.t.Fatalf("recovery-codes/status: body %s (%v), want exactly total and remaining", body, err)
	}

	return answer["total"], answer["remaining"]
}

// verifications returns how many Argon2id verifications ran so far.
func (s *testServer) verifications() uint64 {
	n, _ := s.module.hasher.Stats()

	return n
}

// recoveryUser creates a user with one passkey and a set of recovery codes.
func (s *testServer) recoveryUser(email string) (*core.Record, string, *passkeystest.Authenticator, []string) {
	s.t.Helper()

	record, token := s.newRecord("members", email)
	auth := passkeystest.New()
	s.register(auth, token, "Phone")

	return record, token, auth, s.newCodes(auth, token)
}

// otherVerifier returns a well-formed code with the selector of code and
// another verifier.
func otherVerifier(code string) string {
	verifier := "00000-00000"
	if strings.HasSuffix(code, verifier) {
		verifier = "11111-11111"
	}

	return code[:7] + verifier
}

func TestRecoveryCodesGenerate(t *testing.T) {
	s := newTestServer(t, withRecovery)
	alice, token := s.newRecord("members", "alice@example.com")
	auth := passkeystest.New()
	s.register(auth, token, "Phone")

	if total, remaining := s.codesStatus(token); total != 0 || remaining != 0 {
		t.Errorf("before generating: total %d, remaining %d; want 0 and 0", total, remaining)
	}

	t.Run("needs a step-up", func(t *testing.T) {
		status, body := s.generateCodes(token, "")
		wantStepUpRequired(t, status, body)

		status, body = s.generateCodes(token, strings.Repeat("A", 43))
		wantStepUpRequired(t, status, body)

		if n := s.ownedRows(DefaultRecoveryCodesCollection, alice); n != 0 {
			t.Errorf("%d codes were stored without a step-up", n)
		}
	})

	var events []*RecoveryCodesGeneratedEvent

	s.module.OnRecoveryCodesGenerated().BindFunc(func(e *RecoveryCodesGeneratedEvent) error {
		events = append(events, e)
		return e.Next()
	})

	codes := s.newCodes(auth, token)

	t.Run("returns the codes and stores only hashes", func(t *testing.T) {
		if len(codes) != DefaultRecoveryCodeCount {
			t.Fatalf("got %d codes, want %d", len(codes), DefaultRecoveryCodeCount)
		}

		rows, err := s.app.FindAllRecords(DefaultRecoveryCodesCollection)
		if err != nil || len(rows) != len(codes) {
			t.Fatalf("stored rows = %d, %v", len(rows), err)
		}

		stored := ""
		selectors := map[string]bool{}

		for _, row := range rows {
			raw, err := json.Marshal(row.FieldsData())
			if err != nil {
				t.Fatal(err)
			}

			stored += string(raw)
			selectors[row.GetString(store.FieldSelector)] = true

			if !strings.HasPrefix(row.GetString(store.FieldCodeHash), "$argon2id$v=19$m=64,t=1,p=1$") {
				t.Errorf("codeHash %q is not an Argon2id PHC string", row.GetString(store.FieldCodeHash))
			}
			if row.GetString(store.FieldRecordRef) != alice.Id || !row.GetDateTime(store.FieldUsedAt).IsZero() {
				t.Errorf("unexpected row: %s", raw)
			}
		}

		seen := map[string]bool{}

		for _, code := range codes {
			if !recoveryCodeShape.MatchString(code) || seen[code] {
				t.Errorf("code %q is malformed or repeated", code)
			}

			seen[code] = true

			if !selectors[code[:6]] {
				t.Errorf("no row has the selector of code %q", code)
			}

			// Security invariant 16: the secret part is not in the database.
			for _, secret := range []string{code[7:], code[7:12], code[13:], strings.ReplaceAll(code[7:], "-", "")} {
				if strings.Contains(stored, secret) {
					t.Errorf("the stored rows contain part of the verifier of %q", code)
				}
			}
		}
	})

	t.Run("fires the hook without the codes", func(t *testing.T) {
		if len(events) != 1 || events[0].Record.Id != alice.Id || events[0].Count != len(codes) || events[0].App == nil || events[0].Request == nil {
			t.Fatalf("events = %+v, want one for alice with the count", events)
		}
	})

	t.Run("status tells the counts only", func(t *testing.T) {
		if total, remaining := s.codesStatus(token); total != len(codes) || remaining != len(codes) {
			t.Errorf("total %d, remaining %d; want %d and %d", total, remaining, len(codes), len(codes))
		}
	})

	t.Run("a new set replaces the old one", func(t *testing.T) {
		s.mustRedeem("alice@example.com", codes[0])

		fresh := s.newCodes(auth, token)

		if total, remaining := s.codesStatus(token); total != len(fresh) || remaining != len(fresh) {
			t.Errorf("total %d, remaining %d; want a full new set of %d", total, remaining, len(fresh))
		}

		for _, old := range codes {
			status, body := s.redeem("alice@example.com", old)
			wantRecoveryFailed(t, status, body)
		}

		s.mustRedeem("alice@example.com", fresh[0])
	})
}

func TestRecoveryCodesCount(t *testing.T) {
	s := newTestServer(t, func(c *Config) {
		withRecovery(c)
		c.RecoveryCodes.Count = 3
	})
	_, token, _, codes := s.recoveryUser("alice@example.com")

	if len(codes) != 3 {
		t.Errorf("got %d codes, want 3", len(codes))
	}
	if total, remaining := s.codesStatus(token); total != 3 || remaining != 3 {
		t.Errorf("total %d, remaining %d; want 3 and 3", total, remaining)
	}
}

func TestRecoveryCodesGeneratedHookErrorKeepsTheOldSet(t *testing.T) {
	s := newTestServer(t, withRecovery)
	_, token, auth, codes := s.recoveryUser("alice@example.com")

	s.module.OnRecoveryCodesGenerated().BindFunc(func(*RecoveryCodesGeneratedEvent) error {
		return errors.New("notification service unavailable")
	})

	status, body := s.generateCodes(token, s.stepUp(auth, token))
	if status != http.StatusBadRequest || !strings.Contains(string(body), msgRecoveryCodesFailed) || strings.Contains(string(body), "notification") {
		t.Errorf("status %d, body %s; want 400 %q", status, body, msgRecoveryCodesFailed)
	}

	s.mustRedeem("alice@example.com", codes[0])
}

// Security invariant 9: a recovery code gives an enrollment token and nothing else.
func TestRecoveryRedeem(t *testing.T) {
	s := newTestServer(t, withRecovery)
	alice, token, phone, codes := s.recoveryUser("alice@example.com")

	var events []*RecoveryCodeRedeemedEvent

	s.module.OnRecoveryCodeRedeemed().BindFunc(func(e *RecoveryCodeRedeemedEvent) error {
		events = append(events, e)
		return e.Next()
	})

	before := time.Now()

	status, body := s.redeem("alice@example.com", codes[0])
	if status != http.StatusOK {
		t.Fatalf("status %d, body %s", status, body)
	}

	var answer map[string]any
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer) != 2 || answer["enrollmentToken"] == nil || answer["expiresAt"] == nil {
		t.Fatalf("body %s, want exactly enrollmentToken and expiresAt: no session token, no record", body)
	}

	enrollmentToken, _ := answer["enrollmentToken"].(string)

	if len(events) != 1 || events[0].Record.Id != alice.Id || events[0].Remaining != len(codes)-1 || events[0].EnrollmentID == "" {
		t.Fatalf("events = %+v, want one for alice with %d codes remaining", events, len(codes)-1)
	}

	row := s.enrollmentRow(events[0].EnrollmentID)
	if row.GetString(store.FieldPurpose) != PurposeRecoveryCode || row.GetBool(store.FieldRevokeExisting) || row.GetString(store.FieldRecordRef) != alice.Id {
		t.Errorf("enrollment = %v, want purpose %q for alice without revokeExisting", row.FieldsData(), PurposeRecoveryCode)
	}

	lifetime := row.GetDateTime(store.FieldExpiresAt).Time().Sub(before)
	if lifetime < DefaultRecoveryEnrollmentTTL-time.Second || lifetime > DefaultRecoveryEnrollmentTTL+time.Minute {
		t.Errorf("the enrollment token lives %s, want about %s", lifetime, DefaultRecoveryEnrollmentTTL)
	}

	// The enrollment token is not a session.
	if status, _ := s.get("/api/passkeys/members/recovery-codes/status", enrollmentToken); status != http.StatusUnauthorized {
		t.Errorf("the enrollment token was accepted as an auth token: status %d", status)
	}

	if total, remaining := s.codesStatus(token); total != len(codes) || remaining != len(codes)-1 {
		t.Errorf("total %d, remaining %d; want %d and %d", total, remaining, len(codes), len(codes)-1)
	}

	// It registers a new passkey, and the old one stays.
	laptop := passkeystest.New()

	status, body = s.enroll(laptop, enrollmentToken)
	if status != http.StatusOK {
		t.Fatalf("enroll with the token: status %d, body %s", status, body)
	}

	authToken(t, body)

	if n := len(s.credentialIDs(alice)); n != 2 {
		t.Errorf("alice has %d passkeys, want the old one and the new one", n)
	}
	if status, body := s.login(phone); status != http.StatusOK {
		t.Errorf("login with the old passkey: status %d, body %s", status, body)
	}
	if status, body := s.login(laptop); status != http.StatusOK {
		t.Errorf("login with the new passkey: status %d, body %s", status, body)
	}

	t.Run("accepts the code as a user types it", func(t *testing.T) {
		typed := " " + strings.ToLower(strings.ReplaceAll(codes[1], "-", " ")) + " "
		s.mustRedeem("alice@example.com", typed)
		s.mustRedeem("  alice@example.com ", strings.ReplaceAll(codes[2], "-", ""))
	})
}

// Security invariant 8: a used code does not work again.
func TestRecoveryCodeIsSingleUse(t *testing.T) {
	s := newTestServer(t, withRecovery)
	_, token, _, codes := s.recoveryUser("alice@example.com")

	s.mustRedeem("alice@example.com", codes[0])

	status, body := s.redeem("alice@example.com", codes[0])
	wantRecoveryFailed(t, status, body)

	if _, remaining := s.codesStatus(token); remaining != len(codes)-1 {
		t.Errorf("remaining %d, want %d", remaining, len(codes)-1)
	}

	t.Run("in parallel", func(t *testing.T) {
		const workers = 8

		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			success int
		)

		enrollmentsBefore := s.count(DefaultEnrollmentsCollection)

		for range workers {
			wg.Add(1)

			go func() {
				defer wg.Done()

				status, body := s.redeem("alice@example.com", codes[1])

				mu.Lock()
				defer mu.Unlock()

				switch {
				case status == http.StatusOK:
					success++
				case status != http.StatusBadRequest || strings.TrimSpace(string(body)) != recoveryFailed:
					t.Errorf("status %d, body %s", status, body)
				}
			}()
		}

		wg.Wait()

		if success != 1 {
			t.Errorf("%d of %d parallel requests redeemed the code, want 1", success, workers)
		}
		if issued := s.count(DefaultEnrollmentsCollection) - enrollmentsBefore; issued != 1 {
			t.Errorf("%d enrollment tokens were issued for one code, want 1", issued)
		}
		if _, remaining := s.codesStatus(token); remaining != len(codes)-2 {
			t.Errorf("remaining %d, want %d", remaining, len(codes)-2)
		}
	})
}

// Security invariant 7: every refusal looks the same and runs exactly one
// Argon2id verification.
func TestRecoveryRedeemRefusalsAreUniform(t *testing.T) {
	s := newTestServer(t, withRecovery)
	_, _, _, aliceCodes := s.recoveryUser("alice@example.com")
	_, _, _, bobCodes := s.recoveryUser("bob@example.com")

	s.mustRedeem("alice@example.com", aliceCodes[1])

	var reasons []string

	s.module.OnRecoveryCodeRejected().BindFunc(func(e *RecoveryCodeRejectedEvent) error {
		reasons = append(reasons, e.Reason)
		return e.Next()
	})

	cases := []struct {
		name, identity, code, reason string
	}{
		{"unknown user", "nobody@example.com", aliceCodes[0], reasonRecoveryUnknownUser},
		{"unknown user, unknown selector", "nobody@example.com", "ZZZZZZ-00000-00000", reasonRecoveryUnknownUser},
		{"unknown selector", "alice@example.com", "ZZZZZZ-00000-00000", reasonRecoveryUnknownCode},
		{"wrong verifier", "alice@example.com", otherVerifier(aliceCodes[0]), reasonRecoveryWrongCode},
		{"code of another user", "alice@example.com", bobCodes[0], reasonRecoveryUnknownCode},
		{"own code, another identity", "bob@example.com", aliceCodes[0], reasonRecoveryUnknownCode},
		{"used code", "alice@example.com", aliceCodes[1], reasonRecoveryUsedCode},
		{"used code, wrong verifier", "alice@example.com", otherVerifier(aliceCodes[1]), reasonRecoveryWrongCode},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reasons = nil
			before := s.verifications()

			status, body := s.redeem(c.identity, c.code)
			wantRecoveryFailed(t, status, body)

			if ran := s.verifications() - before; ran != 1 {
				t.Errorf("%d Argon2id verifications ran, want exactly 1", ran)
			}
			if len(reasons) != 1 || reasons[0] != c.reason {
				t.Errorf("hook reasons = %v, want %q", reasons, c.reason)
			}
		})
	}

	t.Run("a success runs one verification too", func(t *testing.T) {
		before := s.verifications()
		s.mustRedeem("alice@example.com", aliceCodes[0])

		if ran := s.verifications() - before; ran != 1 {
			t.Errorf("%d Argon2id verifications ran, want exactly 1", ran)
		}
	})

	// Nothing above used bob's codes up.
	s.mustRedeem("bob@example.com", bobCodes[0])

	t.Run("a malformed request is refused before the hash", func(t *testing.T) {
		before := s.verifications()

		bodies := []any{
			map[string]any{"identity": "alice@example.com", "code": "too short"},
			map[string]any{"identity": "alice@example.com"},
			map[string]any{"code": aliceCodes[2]},
			map[string]any{"identity": strings.Repeat("a", 300), "code": aliceCodes[2]},
			map[string]any{"identity": "alice@example.com", "code": aliceCodes[2] + "0"},
			`{"identity": 7, "code": []}`,
			`not json`,
			nil,
		}

		for _, body := range bodies {
			status, response := s.post("/api/passkeys/members/recovery/redeem", "", body)
			wantRecoveryFailed(t, status, response)
		}

		if ran := s.verifications() - before; ran != 0 {
			t.Errorf("%d Argon2id verifications ran for malformed requests, want none", ran)
		}
	})
}

// Security invariant 21: redeems in parallel never run more Argon2id hashes
// at once than MaxConcurrentHashes.
func TestRecoveryRedeemConcurrencyLimit(t *testing.T) {
	const limit, requests = 2, 12

	s := newTestServer(t, func(c *Config) {
		withRecovery(c)
		c.RecoveryCodes.MaxConcurrentHashes = limit
	})
	_, _, _, codes := s.recoveryUser("alice@example.com")

	// Costly enough for the requests to overlap.
	hasher, err := recovery.NewHasher(recovery.Argon2idParams{MemoryKiB: 4 * 1024, Time: 2, Threads: 1}, s.module.Config().RecoveryCodes.MaxConcurrentHashes)
	if err != nil {
		t.Fatal(err)
	}

	s.module.hasher = hasher

	var wg sync.WaitGroup

	for i := range requests {
		wg.Add(1)

		go func() {
			defer wg.Done()

			identity := "alice@example.com"
			if i%2 == 1 {
				identity = "nobody@example.com"
			}

			status, body := s.redeem(identity, otherVerifier(codes[0]))
			if status != http.StatusBadRequest || strings.TrimSpace(string(body)) != recoveryFailed {
				t.Errorf("status %d, body %s", status, body)
			}
		}()
	}

	wg.Wait()

	verifications, peak := hasher.Stats()
	if verifications != requests {
		t.Errorf("verifications = %d, want %d", verifications, requests)
	}
	if peak != limit {
		t.Errorf("at most %d hashes ran at once, want exactly the limit %d", peak, limit)
	}
}

func TestRecoveryCodeRedeemedHookErrorKeepsTheCode(t *testing.T) {
	s := newTestServer(t, withRecovery)
	_, token, _, codes := s.recoveryUser("alice@example.com")

	refuse := true

	s.module.OnRecoveryCodeRedeemed().BindFunc(func(e *RecoveryCodeRedeemedEvent) error {
		if refuse {
			return errors.New("notification service unavailable")
		}

		return e.Next()
	})

	enrollments := s.count(DefaultEnrollmentsCollection)

	status, body := s.redeem("alice@example.com", codes[0])
	wantRecoveryFailed(t, status, body)

	if _, remaining := s.codesStatus(token); remaining != len(codes) {
		t.Errorf("remaining %d, want all %d", remaining, len(codes))
	}
	if n := s.count(DefaultEnrollmentsCollection); n != enrollments {
		t.Errorf("an enrollment token was issued although the hook refused")
	}

	refuse = false
	s.mustRedeem("alice@example.com", codes[0])
}

func TestRecoveryRoutesAccessControl(t *testing.T) {
	s := newTestServer(t, withRecovery)
	_, token, auth, codes := s.recoveryUser("alice@example.com")

	if status, body := s.generateCodes("", s.stepUp(auth, token)); status != http.StatusUnauthorized {
		t.Errorf("recovery-codes without a session: status %d, body %s; want 401", status, body)
	}
	if status, body := s.get("/api/passkeys/members/recovery-codes/status", ""); status != http.StatusUnauthorized {
		t.Errorf("recovery-codes/status without a session: status %d, body %s; want 401", status, body)
	}

	// A collection without passkeys has no recovery either.
	status, body := s.post("/api/passkeys/partners/recovery/redeem", "", map[string]any{"identity": "alice@example.com", "code": codes[0]})
	if status != http.StatusNotFound {
		t.Errorf("redeem in another collection: status %d, body %s; want 404", status, body)
	}

	// The step-up of another user does not generate codes.
	_, bobToken := s.newRecord("members", "bob@example.com")
	bobAuth := passkeystest.New()
	s.register(bobAuth, bobToken, "Phone")

	status, body = s.generateCodes(token, s.stepUp(bobAuth, bobToken))
	wantStepUpRequired(t, status, body)

	s.mustRedeem("alice@example.com", codes[0])
}

// Without the option there are no recovery routes and no Argon2id.
func TestRecoveryRoutesAreOffByDefault(t *testing.T) {
	s := newTestServer(t, nil)
	_, token := s.newRecord("members", "alice@example.com")

	if status, _ := s.generateCodes(token, strings.Repeat("A", 43)); status != http.StatusNotFound {
		t.Errorf("recovery-codes: status %d, want 404", status)
	}
	if status, _ := s.get("/api/passkeys/members/recovery-codes/status", token); status != http.StatusNotFound {
		t.Errorf("recovery-codes/status: status %d, want 404", status)
	}
	if status, _ := s.redeem("alice@example.com", "000000-00000-00000"); status != http.StatusNotFound {
		t.Errorf("recovery/redeem: status %d, want 404", status)
	}
	if s.module.hasher != nil {
		t.Error("the Argon2id hasher was started although recovery codes are off")
	}
}

func TestRecoveryCodesUseTheDefaultParameters(t *testing.T) {
	cfg := testConfig("members").withDefaults()

	m, err := newModule(newTestApp(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m.argon2id != recovery.DefaultArgon2idParams {
		t.Errorf("argon2id = %+v, want the documented default %+v", m.argon2id, recovery.DefaultArgon2idParams)
	}
}

// Security invariant 17 for recovery codes.
func TestRecoveryCodesAreNotLogged(t *testing.T) {
	s, capture := newLoggedServer(t, withRecovery)
	_, _, _, codes := s.recoveryUser("alice@example.com")

	s.mustRedeem("alice@example.com", codes[0])

	for _, attempt := range [][2]string{
		{"alice@example.com", codes[0]},
		{"alice@example.com", otherVerifier(codes[1])},
		{"nobody@example.com", codes[2]},
		{"alice@example.com", codes[3] + "0"},
	} {
		status, body := s.redeem(attempt[0], attempt[1])
		wantRecoveryFailed(t, status, body)
	}

	rows, err := s.app.FindAllRecords(DefaultRecoveryCodesCollection)
	if err != nil || len(rows) != len(codes) {
		t.Fatalf("rows = %d, %v", len(rows), err)
	}

	logged := capture.String()
	if !strings.Contains(logged, "recovery code refused") || !strings.Contains(logged, reasonRecoveryWrongCode) {
		t.Fatalf("the refusals were not logged, so this test proves nothing:\n%s", logged)
	}

	for _, code := range codes {
		for name, value := range map[string]string{
			"code":                 code,
			"code without hyphens": strings.ReplaceAll(code, "-", ""),
			"verifier":             code[7:],
			"first verifier half":  code[7:12],
			"second verifier half": code[13:],
		} {
			if strings.Contains(logged, value) {
				t.Errorf("the log contains the %s of a recovery code", name)
			}
		}
	}

	for _, row := range rows {
		if strings.Contains(logged, row.GetString(store.FieldCodeHash)) {
			t.Error("the log contains the hash of a recovery code")
		}
	}

	if strings.Contains(logged, "nobody@example.com") {
		t.Error("the log contains the identity of a refused request")
	}
}
