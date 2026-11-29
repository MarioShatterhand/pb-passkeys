package store_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// newEnrollment stores an enrollment for a made-up user with the given limit
// of attempts.
func newEnrollment(t testing.TB, app core.App, tokenHash string, maxAttempts int) *core.Record {
	t.Helper()

	record, err := store.CreateEnrollment(app, names, store.NewEnrollment{
		CollectionRef: membersRef,
		RecordRef:     "user00000000001",
		TokenHash:     tokenHash,
		Purpose:       "invite",
		ExpiresAt:     time.Now().Add(time.Hour),
		MaxAttempts:   maxAttempts,
		Meta:          map[string]any{"k": "v"},
	})
	if err != nil {
		t.Fatalf("CreateEnrollment: %v", err)
	}

	return record
}

func setDate(t testing.TB, app core.App, record *core.Record, field string, moment time.Time) {
	t.Helper()

	value, err := types.ParseDateTime(moment)
	if err != nil {
		t.Fatalf("date: %v", err)
	}

	record.Set(field, value)

	if err := app.Save(record); err != nil {
		t.Fatalf("save: %v", err)
	}
}

func TestEnrollmentLookup(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	created := newEnrollment(t, app, "hash-1", 3)

	found, err := store.FindEnrollmentByTokenHash(app, names, "hash-1")
	if err != nil || found.Id != created.Id {
		t.Fatalf("by hash: %v, %v", found, err)
	}

	var meta map[string]any
	if err := found.UnmarshalJSONField(store.FieldMeta, &meta); err != nil || meta["k"] != "v" {
		t.Errorf("meta = %v, %v", meta, err)
	}

	byID, err := store.FindEnrollment(app, names, created.Id)
	if err != nil || byID.Id != created.Id {
		t.Errorf("by ID: %v, %v", byID, err)
	}

	for _, hash := range []string{"", "hash-2"} {
		if _, err := store.FindEnrollmentByTokenHash(app, names, hash); !errors.Is(err, store.ErrEnrollmentNotFound) {
			t.Errorf("hash %q: %v, want ErrEnrollmentNotFound", hash, err)
		}
	}
	for _, id := range []string{"", "nosuchenrollmt1"} {
		if _, err := store.FindEnrollment(app, names, id); !errors.Is(err, store.ErrEnrollmentNotFound) {
			t.Errorf("ID %q: %v, want ErrEnrollmentNotFound", id, err)
		}
	}
}

// The states of an enrollment: issued, then used, revoked or expired. Only an
// issued one is usable, and no operation brings another state back to it.
func TestEnrollmentStates(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	now := time.Now()

	issued := newEnrollment(t, app, "issued", 3)

	expired := newEnrollment(t, app, "expired", 3)
	setDate(t, app, expired, store.FieldExpiresAt, now.Add(-time.Second))

	revoked := newEnrollment(t, app, "revoked", 3)
	if err := store.RevokeEnrollment(app, names, revoked.Id); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}

	used := newEnrollment(t, app, "used", 3)
	if _, err := store.ConsumeEnrollment(app, names, used.Id); err != nil {
		t.Fatalf("ConsumeEnrollment: %v", err)
	}

	states := []struct {
		name   string
		record *core.Record
		want   error
	}{
		{"issued", issued, nil},
		{"expired", expired, store.ErrEnrollmentExpired},
		{"revoked", revoked, store.ErrEnrollmentRevoked},
		{"used", used, store.ErrEnrollmentConsumed},
	}

	for _, state := range states {
		t.Run(state.name, func(t *testing.T) {
			current, err := store.FindEnrollment(app, names, state.record.Id)
			if err != nil {
				t.Fatalf("find: %v", err)
			}

			if err := store.EnrollmentUsable(current, time.Now()); !errors.Is(err, state.want) {
				t.Errorf("EnrollmentUsable = %v, want %v", err, state.want)
			}

			if state.want == nil {
				return
			}

			// Nothing can be done with a token that is not usable.
			if err := store.ReserveEnrollmentAttempt(app, names, current.Id); !errors.Is(err, state.want) {
				t.Errorf("ReserveEnrollmentAttempt = %v, want %v", err, state.want)
			}
			if _, err := store.ConsumeEnrollment(app, names, current.Id); !errors.Is(err, state.want) {
				t.Errorf("ConsumeEnrollment = %v, want %v", err, state.want)
			}

			// Revoking and failing attempts never make it usable again.
			if err := store.RevokeEnrollment(app, names, current.Id); err != nil {
				t.Errorf("RevokeEnrollment: %v", err)
			}
			if _, err := store.FailEnrollmentAttempt(app, names, current.Id); err != nil {
				t.Errorf("FailEnrollmentAttempt: %v", err)
			}

			after, err := store.FindEnrollment(app, names, current.Id)
			if err != nil {
				t.Fatalf("find: %v", err)
			}
			if err := store.EnrollmentUsable(after, time.Now()); err == nil {
				t.Errorf("the enrollment became usable again")
			}

			// A used token is not relabelled as revoked.
			if errors.Is(state.want, store.ErrEnrollmentConsumed) && !after.GetDateTime(store.FieldRevokedAt).IsZero() {
				t.Errorf("a used enrollment was marked revoked")
			}
		})
	}

	// The moment of expiry itself is already too late.
	current, _ := store.FindEnrollment(app, names, issued.Id)
	if err := store.EnrollmentUsable(current, current.GetDateTime(store.FieldExpiresAt).Time()); !errors.Is(err, store.ErrEnrollmentExpired) {
		t.Errorf("at the moment of expiry: %v, want ErrEnrollmentExpired", err)
	}
}

func TestEnrollmentAttempts(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	enrollment := newEnrollment(t, app, "hash-1", 2)

	attempts := func() int {
		t.Helper()

		record, err := store.FindEnrollment(app, names, enrollment.Id)
		if err != nil {
			t.Fatalf("find: %v", err)
		}

		return record.GetInt(store.FieldAttempts)
	}

	// A check that passes gives its attempt back.
	if err := store.ReserveEnrollmentAttempt(app, names, enrollment.Id); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if got := attempts(); got != 1 {
		t.Fatalf("attempts while a check runs = %d, want 1", got)
	}
	if err := store.ReleaseEnrollmentAttempt(app, names, enrollment.Id); err != nil {
		t.Fatalf("release: %v", err)
	}
	if got := attempts(); got != 0 {
		t.Fatalf("attempts after a passed check = %d, want 0", got)
	}

	// The first failure counts and does not revoke.
	if err := store.ReserveEnrollmentAttempt(app, names, enrollment.Id); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if revoked, err := store.FailEnrollmentAttempt(app, names, enrollment.Id); err != nil || revoked {
		t.Fatalf("first failure: revoked %v, %v", revoked, err)
	}

	// The second reaches the limit.
	if err := store.ReserveEnrollmentAttempt(app, names, enrollment.Id); err != nil {
		t.Fatalf("reserve: %v", err)
	}

	// While it runs, no further check may start.
	if err := store.ReserveEnrollmentAttempt(app, names, enrollment.Id); !errors.Is(err, store.ErrEnrollmentRevoked) {
		t.Errorf("reserve beyond the limit: %v, want ErrEnrollmentRevoked", err)
	}

	if revoked, err := store.FailEnrollmentAttempt(app, names, enrollment.Id); err != nil || !revoked {
		t.Fatalf("second failure: revoked %v, %v; want a revocation", revoked, err)
	}
	if got := attempts(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}

	record, _ := store.FindEnrollment(app, names, enrollment.Id)
	if err := store.EnrollmentUsable(record, time.Now()); !errors.Is(err, store.ErrEnrollmentRevoked) {
		t.Errorf("after the limit: %v, want ErrEnrollmentRevoked", err)
	}
}

// Security invariant 22 at the level of the store.
func TestEnrollmentConcurrentConsume(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	enrollment := newEnrollment(t, app, "hash-1", 3)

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

			err := app.RunInTransaction(func(txApp core.App) error {
				_, err := store.ConsumeEnrollment(txApp, names, enrollment.Id)
				return err
			})

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				success++
			case !errors.Is(err, store.ErrEnrollmentConsumed):
				other = append(other, err)
			}
		}()
	}

	close(start)
	wg.Wait()

	if success != 1 {
		t.Errorf("successful uses = %d, want exactly 1", success)
	}
	if len(other) > 0 {
		t.Errorf("unexpected errors: %v", other)
	}
}

func TestChallengeKeepsItsEnrollment(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	c := loginChallenge("challenge-1")
	c.Type = store.ChallengeRegistration
	c.RecordRef = "user00000000001"
	c.EnrollmentRef = "enrollment00001"
	mustSave(t, app, c)

	plain := loginChallenge("challenge-2")
	plain.Type = store.ChallengeRegistration
	mustSave(t, app, plain)

	got, err := store.ConsumeChallenge(app, names, "challenge-1", store.ChallengeRegistration, membersRef, nil)
	if err != nil || got.EnrollmentRef != "enrollment00001" {
		t.Errorf("enrollmentRef = %v, %v", got, err)
	}

	got, err = store.ConsumeChallenge(app, names, "challenge-2", store.ChallengeRegistration, membersRef, nil)
	if err != nil || got.EnrollmentRef != "" {
		t.Errorf("enrollmentRef of a plain challenge = %v, %v", got, err)
	}
}

func TestDeleteOwnedRows(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	newEnrollment(t, app, "hash-1", 3)
	newEnrollment(t, app, "hash-2", 3)

	other, err := store.CreateEnrollment(app, names, store.NewEnrollment{
		CollectionRef: membersRef, RecordRef: "user00000000002", TokenHash: "hash-3",
		Purpose: "invite", ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 3,
	})
	if err != nil {
		t.Fatalf("CreateEnrollment: %v", err)
	}

	for i, owner := range []string{"user00000000001", "user00000000001", "user00000000002"} {
		code := newRecord(t, app, names.RecoveryCodes)
		code.Set(store.FieldCollectionRef, membersRef)
		code.Set(store.FieldRecordRef, owner)
		code.Set(store.FieldSelector, string(rune('A'+i)))
		code.Set(store.FieldCodeHash, "placeholder")

		if err := app.Save(code); err != nil {
			t.Fatalf("save code: %v", err)
		}
	}

	if n, err := store.DeleteEnrollmentsOf(app, names, membersRef, "user00000000001"); err != nil || n != 2 {
		t.Errorf("DeleteEnrollmentsOf = %d, %v; want 2", n, err)
	}
	if n, err := store.DeleteRecoveryCodesOf(app, names, membersRef, "user00000000001"); err != nil || n != 2 {
		t.Errorf("DeleteRecoveryCodesOf = %d, %v; want 2", n, err)
	}

	// The same record ID in another collection is another user.
	if n, err := store.DeleteEnrollmentsOf(app, names, "othercollection", "user00000000002"); err != nil || n != 0 {
		t.Errorf("DeleteEnrollmentsOf for another collection = %d, %v; want 0", n, err)
	}

	if _, err := store.FindEnrollment(app, names, other.Id); err != nil {
		t.Errorf("the other user's enrollment is gone: %v", err)
	}
	if n := countRows(t, app, names.RecoveryCodes); n != 1 {
		t.Errorf("recovery codes left = %d, want 1", n)
	}
}

// Security invariant 24 at the level of the store: an enrollment is bound
// once and never again.
func TestBindEnrollment(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	enrollment := newEnrollment(t, app, "hash-1", 3)

	if _, err := store.BindEnrollment(app, names, enrollment.Id, ""); err == nil {
		t.Errorf("an empty binding hash was accepted")
	}

	const callers = 16

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		winner []string
		other  []error
	)

	start := make(chan struct{})

	for i := range callers {
		wg.Add(1)

		go func() {
			defer wg.Done()
			<-start

			hash := fmt.Sprintf("binding-%d", i)
			bound, err := store.BindEnrollment(app, names, enrollment.Id, hash)

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				other = append(other, err)
			} else if bound {
				winner = append(winner, hash)
			}
		}()
	}

	close(start)
	wg.Wait()

	if len(winner) != 1 || len(other) != 0 {
		t.Fatalf("bound %d times, errors %v; want exactly one binding", len(winner), other)
	}

	record, err := store.FindEnrollment(app, names, enrollment.Id)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if record.GetString(store.FieldBindingHash) != winner[0] || record.GetDateTime(store.FieldBoundAt).IsZero() {
		t.Errorf("stored binding = %q, want %q with a time", record.GetString(store.FieldBindingHash), winner[0])
	}

	// A token that can no longer be used is not bound either.
	revoked := newEnrollment(t, app, "hash-2", 3)
	if err := store.RevokeEnrollment(app, names, revoked.Id); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}
	if bound, err := store.BindEnrollment(app, names, revoked.Id, "binding-x"); !errors.Is(err, store.ErrEnrollmentRevoked) || bound {
		t.Errorf("binding a revoked enrollment: %v, %v", bound, err)
	}
}

// Security invariant 10 at the level of the store: revoking a user's
// enrollments leaves none of them usable, and touches nothing else.
func TestListAndRevokeEnrollmentsOf(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	const owner = "user00000000001"

	create := func(hash, recordRef, purpose string) *core.Record {
		t.Helper()

		record, err := store.CreateEnrollment(app, names, store.NewEnrollment{
			CollectionRef: membersRef, RecordRef: recordRef, TokenHash: hash,
			Purpose: purpose, ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 3,
		})
		if err != nil {
			t.Fatalf("CreateEnrollment: %v", err)
		}

		return record
	}

	invite := create("hash-1", owner, "invite")
	reset := create("hash-2", owner, "reset")
	used := create("hash-3", owner, "invite")
	expired := create("hash-4", owner, "invite")
	revokedBefore := create("hash-5", owner, "invite")
	other := create("hash-6", "user00000000002", "invite")

	setDate(t, app, used, store.FieldConsumedAt, time.Now().Add(-time.Minute))
	setDate(t, app, expired, store.FieldExpiresAt, time.Now().Add(-time.Minute))

	longAgo := time.Now().Add(-time.Hour)
	setDate(t, app, revokedBefore, store.FieldRevokedAt, longAgo)

	listed, err := store.ListEnrollments(app, names, membersRef, owner)
	if err != nil || len(listed) != 5 {
		t.Fatalf("ListEnrollments = %d rows, %v; want 5", len(listed), err)
	}
	for _, record := range listed {
		if record.Id == other.Id {
			t.Errorf("the list holds another user's enrollment")
		}
	}

	// The same record ID in another collection is another user.
	if listed, err := store.ListEnrollments(app, names, "othercollection", owner); err != nil || len(listed) != 0 {
		t.Errorf("ListEnrollments for another collection = %d rows, %v; want 0", len(listed), err)
	}

	usable := func(id string) error {
		t.Helper()

		record, err := store.FindEnrollment(app, names, id)
		if err != nil {
			t.Fatalf("FindEnrollment: %v", err)
		}

		return store.EnrollmentUsable(record, time.Now())
	}

	// Limited to a purpose that only one usable enrollment has.
	if n, err := store.RevokeEnrollmentsOf(app, names, membersRef, owner, []string{"reset", "nothing"}); err != nil || n != 1 {
		t.Fatalf("RevokeEnrollmentsOf(reset) = %d, %v; want 1", n, err)
	}
	if err := usable(reset.Id); !errors.Is(err, store.ErrEnrollmentRevoked) {
		t.Errorf("reset: %v, want ErrEnrollmentRevoked", err)
	}
	if err := usable(invite.Id); err != nil {
		t.Errorf("invite after revoking another purpose: %v", err)
	}

	// Without purposes: everything that is still usable, and only that.
	if n, err := store.RevokeEnrollmentsOf(app, names, membersRef, owner, nil); err != nil || n != 1 {
		t.Fatalf("RevokeEnrollmentsOf = %d, %v; want 1", n, err)
	}
	if err := usable(invite.Id); !errors.Is(err, store.ErrEnrollmentRevoked) {
		t.Errorf("invite: %v, want ErrEnrollmentRevoked", err)
	}

	// Used, expired and already revoked enrollments keep their state.
	if err := usable(used.Id); !errors.Is(err, store.ErrEnrollmentConsumed) {
		t.Errorf("used: %v, want ErrEnrollmentConsumed", err)
	}
	if err := usable(expired.Id); !errors.Is(err, store.ErrEnrollmentExpired) {
		t.Errorf("expired: %v, want ErrEnrollmentExpired", err)
	}

	again, err := store.FindEnrollment(app, names, revokedBefore.Id)
	if err != nil || time.Since(again.GetDateTime(store.FieldRevokedAt).Time()) < 30*time.Minute {
		t.Errorf("an enrollment revoked earlier was revoked again (%v)", err)
	}

	if err := usable(other.Id); err != nil {
		t.Errorf("another user's enrollment: %v", err)
	}

	if n, err := store.RevokeEnrollmentsOf(app, names, membersRef, owner, nil); err != nil || n != 0 {
		t.Errorf("a second RevokeEnrollmentsOf = %d, %v; want 0", n, err)
	}
}
