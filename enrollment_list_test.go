package passkeys

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

func TestListEnrollments(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	bob, _ := s.newRecord("members", "bob@example.com")

	if listed, err := s.module.ListEnrollments(s.app, alice); err != nil || listed == nil || len(listed) != 0 {
		t.Fatalf("ListEnrollments without enrollments = %v, %v; want an empty list", listed, err)
	}

	open := s.issue(alice, func(r *EnrollmentRequest) {
		r.Purpose = "invite"
		r.CreatedBy = "admin0000000001"
		r.Meta = map[string]any{"k": "v"}
		r.BindToFirstDevice = Bool(true)
	})
	used := s.issue(alice, func(r *EnrollmentRequest) { r.Purpose = "reset" })
	revoked := s.issue(alice, nil)
	s.issue(bob, nil)

	if status, body := s.enroll(passkeystest.New(), used.Token); status != http.StatusOK {
		t.Fatalf("enroll: status %d, body %s", status, body)
	}
	if err := s.module.RevokeEnrollment(s.app, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	listed, err := s.module.ListEnrollments(s.app, alice)
	if err != nil || len(listed) != 3 {
		t.Fatalf("ListEnrollments = %d, %v; want alice's 3", len(listed), err)
	}

	// Oldest first.
	for i, want := range []string{open.ID, used.ID, revoked.ID} {
		if listed[i].ID != want {
			t.Fatalf("enrollment %d = %s, want %s", i, listed[i].ID, want)
		}
	}

	now := time.Now()

	first := listed[0]
	if first.Purpose != "invite" || first.CreatedBy != "admin0000000001" || first.Meta["k"] != "v" || !first.BindToFirstDevice {
		t.Errorf("open enrollment = %+v", first)
	}
	// The database keeps milliseconds.
	if !first.ExpiresAt.Equal(open.ExpiresAt.Truncate(time.Millisecond)) || time.Since(first.CreatedAt) > time.Minute || first.CreatedAt.IsZero() {
		t.Errorf("open enrollment: ExpiresAt %s, CreatedAt %s", first.ExpiresAt, first.CreatedAt)
	}
	if !first.Usable(now) || !first.ConsumedAt.IsZero() || !first.RevokedAt.IsZero() {
		t.Errorf("open enrollment is not usable: %+v", first)
	}
	if first.Usable(first.ExpiresAt) {
		t.Errorf("an enrollment is usable at the moment it expires")
	}

	if second := listed[1]; second.Usable(now) || second.ConsumedAt.IsZero() || !second.RevokedAt.IsZero() || second.Purpose != "reset" {
		t.Errorf("used enrollment = %+v", second)
	}
	if third := listed[2]; third.Usable(now) || third.RevokedAt.IsZero() || !third.ConsumedAt.IsZero() {
		t.Errorf("revoked enrollment = %+v", third)
	}

	// Nothing in the view is the token.
	for _, enrollment := range listed {
		for _, issued := range []*IssuedEnrollment{open, used, revoked} {
			if strings.Contains(enrollment.ID+enrollment.Purpose+enrollment.CreatedBy, issued.Token) {
				t.Errorf("the view of %s holds a token", enrollment.ID)
			}
		}
	}
}

// Security invariant 10: after RevokeEnrollments none of the user's tokens
// works, and nobody else's is touched.
func TestRevokeEnrollments(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	bob, _ := s.newRecord("members", "bob@example.com")

	invite := s.issue(alice, nil)
	reset := s.issue(alice, func(r *EnrollmentRequest) { r.Purpose = "reset" })
	started := s.issue(alice, func(r *EnrollmentRequest) { r.Purpose = "reset" })
	bobs := s.issue(bob, nil)

	// A registration that is under way when its token is revoked.
	phone := passkeystest.New()
	pending := s.mustEnrollOptions(started.Token)

	n, err := s.module.RevokeEnrollments(s.app, alice, "reset")
	if err != nil || n != 2 {
		t.Fatalf("RevokeEnrollments(reset) = %d, %v; want 2", n, err)
	}

	if got := s.enrollmentStatus(reset.Token); got != invalidStatus {
		t.Errorf("status of a revoked token = %s", got)
	}
	if status, _ := s.enrollVerify(started.Token, s.attest(phone, pending, testOrigin)); status != http.StatusBadRequest {
		t.Errorf("register/verify with a token revoked meanwhile: status %d, want 400", status)
	}
	if got := s.enrollmentStatus(invite.Token); got == invalidStatus {
		t.Errorf("a token with another purpose was revoked")
	}

	n, err = s.module.RevokeEnrollments(s.app, alice)
	if err != nil || n != 1 {
		t.Fatalf("RevokeEnrollments = %d, %v; want 1", n, err)
	}
	if status, _ := s.enrollOptions(invite.Token, nil); status != http.StatusBadRequest {
		t.Errorf("register/options with a revoked token: status %d, want 400", status)
	}

	if n, err := s.module.RevokeEnrollments(s.app, alice); err != nil || n != 0 {
		t.Errorf("a second RevokeEnrollments = %d, %v; want 0", n, err)
	}

	if status, body := s.enroll(passkeystest.New(), bobs.Token); status != http.StatusOK {
		t.Errorf("bob's token after revoking alice's: status %d, body %s", status, body)
	}

	listed, err := s.module.ListEnrollments(s.app, alice)
	if err != nil || len(listed) != 3 {
		t.Fatalf("ListEnrollments = %d, %v; want 3", len(listed), err)
	}
	for _, enrollment := range listed {
		if enrollment.Usable(time.Now()) || enrollment.RevokedAt.IsZero() {
			t.Errorf("enrollment %s is not revoked", enrollment.ID)
		}
	}
}

// The rule "a new link ends the earlier ones": revoking and issuing in one
// transaction either both happen or neither does.
func TestRevokeEnrollmentsInTransaction(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")

	old := s.issue(alice, nil)

	replace := func(fail error) (*IssuedEnrollment, error) {
		var issued *IssuedEnrollment

		err := s.app.RunInTransaction(func(txApp core.App) error {
			if _, err := s.module.RevokeEnrollments(txApp, alice); err != nil {
				return err
			}

			var err error

			issued, err = s.module.IssueEnrollment(txApp, EnrollmentRequest{Record: alice, Purpose: "invite"})
			if err != nil {
				return err
			}

			return fail
		})

		return issued, err
	}

	errFailed := errors.New("the rest of the transaction failed")

	lost, err := replace(errFailed)
	if !errors.Is(err, errFailed) {
		t.Fatalf("transaction: %v", err)
	}
	if got := s.enrollmentStatus(old.Token); got == invalidStatus {
		t.Errorf("the old token was revoked by a transaction that was rolled back")
	}
	if got := s.enrollmentStatus(lost.Token); got != invalidStatus {
		t.Errorf("a token issued in a rolled back transaction works: %s", got)
	}

	fresh, err := replace(nil)
	if err != nil {
		t.Fatalf("transaction: %v", err)
	}
	if got := s.enrollmentStatus(old.Token); got != invalidStatus {
		t.Errorf("the old token still works: %s", got)
	}
	if got := s.enrollmentStatus(fresh.Token); got == invalidStatus {
		t.Errorf("the new token does not work")
	}

	listed, err := s.module.ListEnrollments(s.app, alice)
	if err != nil {
		t.Fatalf("ListEnrollments: %v", err)
	}

	usable := 0
	for _, enrollment := range listed {
		if enrollment.Usable(time.Now()) {
			usable++
		}
	}
	if len(listed) != 2 || usable != 1 {
		t.Errorf("enrollments = %d, usable = %d; want 2 and 1", len(listed), usable)
	}
}

func TestEnrollmentListingInvalidCall(t *testing.T) {
	s := newTestServer(t, nil)
	alice, _ := s.newRecord("members", "alice@example.com")
	partner, _ := s.newRecord("partners", "carol@example.com")

	issued := s.issue(alice, nil)

	records := map[string]*core.Record{
		"nil record":                  nil,
		"unsaved record":              core.NewRecord(alice.Collection()),
		"collection without passkeys": partner,
	}

	for name, record := range records {
		t.Run(name, func(t *testing.T) {
			if listed, err := s.module.ListEnrollments(s.app, record); !errors.Is(err, ErrInvalidEnrollmentRequest) || listed != nil {
				t.Errorf("ListEnrollments = %v, %v; want ErrInvalidEnrollmentRequest", listed, err)
			}
			if n, err := s.module.RevokeEnrollments(s.app, record); !errors.Is(err, ErrInvalidEnrollmentRequest) || n != 0 {
				t.Errorf("RevokeEnrollments = %d, %v; want ErrInvalidEnrollmentRequest", n, err)
			}
		})
	}

	if _, err := s.module.ListEnrollments(nil, alice); !errors.Is(err, ErrInvalidEnrollmentRequest) {
		t.Errorf("ListEnrollments with a nil app: %v", err)
	}
	if _, err := s.module.RevokeEnrollments(nil, alice); !errors.Is(err, ErrInvalidEnrollmentRequest) {
		t.Errorf("RevokeEnrollments with a nil app: %v", err)
	}

	if got := s.enrollmentStatus(issued.Token); got == invalidStatus {
		t.Errorf("an invalid call revoked a token")
	}
}
