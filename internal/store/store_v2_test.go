package store_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

func TestSecondMigrationCreatesClosedCollections(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	if err := store.Check(app, names); err != nil {
		t.Fatalf("Check: %v", err)
	}

	for _, name := range []string{names.StepUps, names.RecoveryCodes, names.Enrollments} {
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			t.Fatalf("collection %s: %v", name, err)
		}

		for rule, got := range map[string]*string{
			"list": collection.ListRule, "view": collection.ViewRule, "create": collection.CreateRule,
			"update": collection.UpdateRule, "delete": collection.DeleteRule,
		} {
			if got != nil {
				t.Errorf("%s %s rule = %q, want nil (superusers only)", name, rule, *got)
			}
		}
	}

	for collection, field := range map[string]string{
		names.StepUps:       store.FieldTokenHash,
		names.Enrollments:   store.FieldTokenHash,
		names.RecoveryCodes: store.FieldSelector,
	} {
		c, err := app.FindCollectionByNameOrId(collection)
		if err != nil {
			t.Fatalf("collection %s: %v", collection, err)
		}
		if !hasIndex(c, "UNIQUE", field) {
			t.Errorf("%s has no unique index on %s: %v", collection, field, c.Indexes)
		}
	}
}

// An installation created by version 0.1 gets the new collections and the new
// field, and keeps its data.
func TestUpgradeFromFirstSchema(t *testing.T) {
	app := newApp(t)
	defer app.Cleanup()

	if err := store.MigrateToV1(app, names); err != nil {
		t.Fatalf("first schema: %v", err)
	}

	challenges, err := app.FindCollectionByNameOrId(names.Challenges)
	if err != nil {
		t.Fatalf("challenges collection: %v", err)
	}
	if challenges.Fields.GetByName(store.FieldEnrollmentRef) != nil {
		t.Fatal("the first schema already has enrollmentRef; the test does not exercise an upgrade")
	}
	if _, err := app.FindCollectionByNameOrId(names.Enrollments); err == nil {
		t.Fatal("the first schema already has the enrollments collection")
	}

	// The first schema alone is not enough for this version.
	if err := store.Check(app, names); !errors.Is(err, store.ErrCollection) {
		t.Fatalf("Check on the first schema: err = %v, want ErrCollection", err)
	}

	member := newMember(t, app, "alice@example.com")
	credential := newCredential(t, app, member, "cred-1")
	mustSave(t, app, loginChallenge("pending-1"))

	if err := store.Migrate(app, names); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if err := store.Check(app, names); err != nil {
		t.Fatalf("Check after the upgrade: %v", err)
	}

	challenges, err = app.FindCollectionByNameOrId(names.Challenges)
	if err != nil {
		t.Fatalf("challenges collection: %v", err)
	}
	if challenges.Fields.GetByName(store.FieldEnrollmentRef) == nil {
		t.Error("enrollmentRef was not added to the challenges collection")
	}

	// Data written before the upgrade is intact and usable.
	found, err := store.FindCredential(app, names, member.Collection().Id, "cred-1")
	if err != nil || found.Id != credential.Id {
		t.Errorf("credential after the upgrade = %v, %v", found, err)
	}
	if _, err := store.ConsumeChallenge(app, names, "pending-1", store.ChallengeLogin, membersRef, nil); err != nil {
		t.Errorf("challenge stored before the upgrade cannot be used: %v", err)
	}

	if n := countMigrationRows(t, app); n != 2 {
		t.Errorf("rows in _migrations for the module = %d, want 2", n)
	}

	// Running it again changes nothing.
	if err := store.Migrate(app, names); err != nil {
		t.Fatalf("second run: %v", err)
	}
}

func TestNewCollectionsHaveNoAPIAccess(t *testing.T) {
	bodies := map[string]string{
		names.StepUps:       `{"collectionRef":"x","recordRef":"y","credentialRef":"z","tokenHash":"h","expiresAt":"2030-01-01 00:00:00.000Z"}`,
		names.RecoveryCodes: `{"collectionRef":"x","recordRef":"y","selector":"ABCDEF","codeHash":"h"}`,
		names.Enrollments:   `{"collectionRef":"x","recordRef":"y","tokenHash":"h","purpose":"invite","expiresAt":"2030-01-01 00:00:00.000Z"}`,
	}

	for collection, body := range bodies {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			for _, signedIn := range []bool{false, true} {
				name := collection + " " + method + " as guest"
				if signedIn {
					name = collection + " " + method + " as signed-in user"
				}

				t.Run(name, func(t *testing.T) {
					app := newMigratedApp(t)

					headers := map[string]string{"Content-Type": "application/json"}
					if signedIn {
						headers["Authorization"] = authToken(t, newMember(t, app, "alice@example.com"))
					}

					(&tests.ApiScenario{
						Method:          method,
						URL:             "/api/collections/" + collection + "/records",
						Body:            strings.NewReader(body),
						Headers:         headers,
						TestAppFactory:  func(testing.TB) *tests.TestApp { return app },
						ExpectedStatus:  http.StatusForbidden,
						ExpectedContent: []string{`"status":403`},
						AfterTestFunc: func(t testing.TB, app *tests.TestApp, _ *http.Response) {
							if n := countRows(t, app, collection); n != 0 {
								t.Errorf("%s rows = %d, want 0", collection, n)
							}
						},
					}).Test(t)
				})
			}
		}
	}
}

func TestTokenHashesAndSelectorsAreUnique(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	later, err := types.ParseDateTime(time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("date: %v", err)
	}

	build := map[string]func() *core.Record{
		names.StepUps: func() *core.Record {
			r := newRecord(t, app, names.StepUps)
			r.Set(store.FieldCollectionRef, "c")
			r.Set(store.FieldRecordRef, "r")
			r.Set(store.FieldCredentialRef, "cred")
			r.Set(store.FieldTokenHash, "same-hash")
			r.Set(store.FieldExpiresAt, later)
			return r
		},
		names.Enrollments: func() *core.Record {
			r := newRecord(t, app, names.Enrollments)
			r.Set(store.FieldCollectionRef, "c")
			r.Set(store.FieldRecordRef, "r")
			r.Set(store.FieldTokenHash, "same-hash")
			r.Set(store.FieldPurpose, "invite")
			r.Set(store.FieldExpiresAt, later)
			return r
		},
		names.RecoveryCodes: func() *core.Record {
			r := newRecord(t, app, names.RecoveryCodes)
			r.Set(store.FieldCollectionRef, "c")
			r.Set(store.FieldRecordRef, "r")
			r.Set(store.FieldSelector, "ABCDEF")
			r.Set(store.FieldCodeHash, "hash")
			return r
		},
	}

	for collection, newRow := range build {
		if err := app.Save(newRow()); err != nil {
			t.Fatalf("%s: first row: %v", collection, err)
		}
		if err := app.Save(newRow()); err == nil {
			t.Errorf("%s: a second row with the same unique value was saved", collection)
		}
	}
}

func TestCleanup(t *testing.T) {
	app := newMigratedApp(t)
	defer app.Cleanup()

	at := func(d time.Duration) types.DateTime {
		dt, err := types.ParseDateTime(time.Now().Add(d))
		if err != nil {
			t.Fatalf("date: %v", err)
		}

		return dt
	}

	// Challenges: one expired, one valid.
	expired := loginChallenge("expired-1")
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	mustSave(t, app, expired)
	mustSave(t, app, loginChallenge("valid-1"))

	// Step-ups: one expired, one valid.
	for hash, expiry := range map[string]time.Duration{"stepup-expired": -time.Minute, "stepup-valid": time.Minute} {
		r := newRecord(t, app, names.StepUps)
		r.Set(store.FieldCollectionRef, "c")
		r.Set(store.FieldRecordRef, "r")
		r.Set(store.FieldCredentialRef, "cred")
		r.Set(store.FieldTokenHash, hash)
		r.Set(store.FieldExpiresAt, at(expiry))
		if err := app.Save(r); err != nil {
			t.Fatalf("save step-up: %v", err)
		}
	}

	// Enrollments: kept for audit after expiry, removed after the retention.
	for hash, expiry := range map[string]time.Duration{
		"enrollment-valid":            time.Hour,
		"enrollment-expired-recently": -time.Hour,
		"enrollment-past-retention":   -store.EnrollmentRetention - time.Hour,
	} {
		r := newRecord(t, app, names.Enrollments)
		r.Set(store.FieldCollectionRef, "c")
		r.Set(store.FieldRecordRef, "r")
		r.Set(store.FieldTokenHash, hash)
		r.Set(store.FieldPurpose, "invite")
		r.Set(store.FieldExpiresAt, at(expiry))
		if err := app.Save(r); err != nil {
			t.Fatalf("save enrollment: %v", err)
		}
	}

	// Recovery codes have no expiry and are never cleaned up.
	code := newRecord(t, app, names.RecoveryCodes)
	code.Set(store.FieldCollectionRef, "c")
	code.Set(store.FieldRecordRef, "r")
	code.Set(store.FieldSelector, "ABCDEF")
	code.Set(store.FieldCodeHash, "hash")
	code.Set(store.FieldUsedAt, at(-365*24*time.Hour))
	if err := app.Save(code); err != nil {
		t.Fatalf("save recovery code: %v", err)
	}

	result, err := store.Cleanup(app, names)
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if result != (store.CleanupResult{Challenges: 1, StepUps: 1, Enrollments: 1}) {
		t.Errorf("result = %+v, want one row removed from each of the three collections", result)
	}

	for collection, want := range map[string]int{
		names.Challenges: 1, names.StepUps: 1, names.Enrollments: 2, names.RecoveryCodes: 1,
	} {
		if n := countRows(t, app, collection); n != want {
			t.Errorf("%s rows after cleanup = %d, want %d", collection, n, want)
		}
	}

	again, err := store.Cleanup(app, names)
	if err != nil || again != (store.CleanupResult{}) {
		t.Errorf("second cleanup = %+v, %v; want nothing removed", again, err)
	}
}

func newRecord(t testing.TB, app core.App, collection string) *core.Record {
	t.Helper()

	c, err := app.FindCollectionByNameOrId(collection)
	if err != nil {
		t.Fatalf("collection %s: %v", collection, err)
	}

	return core.NewRecord(c)
}
