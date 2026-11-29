package passkeys

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// newTestApp starts an in-process PocketBase with a temporary data directory
// and adds two collections the tests rely on: the auth collection "members"
// and the base collection "notes".
func newTestApp(t *testing.T) *tests.TestApp {
	t.Helper()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatalf("NewTestApp: %v", err)
	}
	t.Cleanup(app.Cleanup)

	if err := app.Save(core.NewAuthCollection("members")); err != nil {
		t.Fatalf("create auth collection: %v", err)
	}
	if err := app.Save(core.NewBaseCollection("notes")); err != nil {
		t.Fatalf("create base collection: %v", err)
	}

	return app
}

func testConfig(collections ...string) Config {
	return Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: collections,
	}
}

// serve triggers PocketBase's serve event the way apis.Serve does, without
// opening a listener, and returns the error that would abort startup.
func serve(app core.App) error {
	router, err := apis.NewRouter(app)
	if err != nil {
		return err
	}

	event := new(core.ServeEvent)
	event.App = app
	event.Router = router

	return app.OnServe().Trigger(event, func(e *core.ServeEvent) error { return e.Next() })
}

func TestRegister(t *testing.T) {
	app := newTestApp(t)

	m, err := Register(app, testConfig("members"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	cfg := m.Config()
	if cfg.RoutePrefix != DefaultRoutePrefix || cfg.ChallengeTTL != DefaultChallengeTTL {
		t.Errorf("Config() does not carry defaults: %+v", cfg)
	}

	// The returned configuration is a copy.
	cfg.AuthCollections[0] = "changed"
	if m.Config().AuthCollections[0] != "members" {
		t.Error("Config() exposes the module's internal slices")
	}

	if err := serve(app); err != nil {
		t.Fatalf("startup failed with a valid configuration: %v", err)
	}
}

func TestRegisterRejectsInvalidConfig(t *testing.T) {
	app := newTestApp(t)

	cfg := testConfig("members")
	cfg.RPOrigins = []string{"http://example.com"}

	m, err := Register(app, cfg)
	if err == nil {
		t.Fatal("Register accepted an http origin")
	}
	if m != nil {
		t.Error("Register returned a module together with an error")
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("error does not wrap ErrInvalidConfig: %v", err)
	}

	// A rejected configuration must not leave a startup hook behind.
	if err := serve(app); err != nil {
		t.Errorf("startup failed after a rejected Register: %v", err)
	}
}

func TestRegisterNilApp(t *testing.T) {
	if _, err := Register(nil, testConfig("members")); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("Register(nil) error = %v, want ErrInvalidConfig", err)
	}
}

func TestMustRegisterPanics(t *testing.T) {
	app := newTestApp(t)

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("MustRegister did not panic on an invalid configuration")
		}
		if err, ok := r.(error); !ok || !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("panic value = %v, want an error wrapping ErrInvalidConfig", r)
		}
	}()

	MustRegister(app, Config{})
}

func TestMustRegisterReturnsModule(t *testing.T) {
	app := newTestApp(t)

	if m := MustRegister(app, testConfig("members")); m == nil {
		t.Fatal("MustRegister returned nil")
	}
}

// Security invariant 19 (docs/security.md): the module refuses to serve
// passkey routes for the superusers collection.
func TestSuperusersCollectionRejected(t *testing.T) {
	app := newTestApp(t)

	t.Run("by name, at Register", func(t *testing.T) {
		_, err := Register(app, testConfig(core.CollectionNameSuperusers))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Register error = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("by ID, at startup", func(t *testing.T) {
		superusers, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
		if err != nil {
			t.Fatalf("find superusers collection: %v", err)
		}

		// The collection ID is a valid collection identifier, so the static check cannot catch it.
		m := mustModule(t, app, testConfig(superusers.Id))

		err = m.checkCollections(app)
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "superusers collection") {
			t.Fatalf("checkCollections error = %v, want the superusers error", err)
		}
	})
}

func TestStartupFailsForBadCollections(t *testing.T) {
	tests := []struct {
		name       string
		collection string
		want       string
	}{
		{"missing collection", "nobody", `collection "nobody" does not exist`},
		{"base collection", "notes", `"notes" is not an auth collection`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newTestApp(t)

			if _, err := Register(app, testConfig("members", tt.collection)); err != nil {
				t.Fatalf("Register: %v", err)
			}

			err := serve(app)
			if err == nil {
				t.Fatal("startup succeeded, want an error")
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("error does not wrap ErrInvalidConfig: %v", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestStartupWarnings(t *testing.T) {
	has := func(warnings []string, part string) bool {
		for _, w := range warnings {
			if strings.Contains(w, part) {
				return true
			}
		}

		return false
	}

	t.Run("rate limiting disabled", func(t *testing.T) {
		app := newTestApp(t)
		setRateLimits(t, app, false)
		m := mustModule(t, app, testConfig("members"))

		if w := m.startupWarnings(app); !has(w, "rate limiting is disabled") {
			t.Errorf("no warning about disabled rate limiting: %q", w)
		}
	})

	t.Run("rate limiting enabled without a matching rule", func(t *testing.T) {
		app := newTestApp(t)
		setRateLimits(t, app, true, core.RateLimitRule{Label: "/api/collections/", MaxRequests: 10, Duration: 60})
		m := mustModule(t, app, testConfig("members"))

		if w := m.startupWarnings(app); !has(w, "no PocketBase rate limit rule covers") {
			t.Errorf("no warning about the missing rule: %q", w)
		}
	})

	t.Run("rate limiting covers the prefix", func(t *testing.T) {
		app := newTestApp(t)
		setRateLimits(t, app, true, core.RateLimitRule{Label: "POST /api/passkeys/", MaxRequests: 10, Duration: 60})
		m := mustModule(t, app, testConfig("members"))

		if w := m.startupWarnings(app); len(w) != 0 {
			t.Errorf("unexpected warnings: %q", w)
		}
	})

	t.Run("MFA enabled", func(t *testing.T) {
		app := newTestApp(t)
		setRateLimits(t, app, true, core.RateLimitRule{Label: "/api/", MaxRequests: 100, Duration: 60})

		members, err := app.FindCollectionByNameOrId("members")
		if err != nil {
			t.Fatalf("find collection: %v", err)
		}
		members.MFA.Enabled = true
		members.OTP.Enabled = true // PocketBase requires two auth methods for MFA
		if err := app.Save(members); err != nil {
			t.Fatalf("enable MFA: %v", err)
		}

		m := mustModule(t, app, testConfig("members"))

		w := m.startupWarnings(app)
		if len(w) != 1 || !has(w, `collection "members" has MFA enabled`) {
			t.Errorf("warnings = %q, want exactly the MFA warning", w)
		}
	})
}

func TestRateLimitCovers(t *testing.T) {
	const prefix = "/api/passkeys"

	tests := []struct {
		label string
		want  bool
	}{
		{"/", true},
		{"/api/", true},
		{"/api/passkeys/", true},
		{"POST /api/passkeys/", true},
		{"/api/passkeys/members/login/", true},
		{"POST /api/passkeys/members/login/verify", true},
		{"/api/passkeys", false}, // exact path of the prefix itself, which has no route
		{"/api/collections/", false},
		{"/api/passkeys-other/", false},
		{"*:auth", false},
		{"members:create", false},
	}

	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			rules := []core.RateLimitRule{{Label: tt.label, MaxRequests: 1, Duration: 1}}

			if got := rateLimitCovers(rules, prefix); got != tt.want {
				t.Errorf("rateLimitCovers(%q) = %v, want %v", tt.label, got, tt.want)
			}
		})
	}

	if rateLimitCovers(nil, prefix) {
		t.Error("rateLimitCovers(nil) = true, want false")
	}
}

func setRateLimits(t *testing.T, app core.App, enabled bool, rules ...core.RateLimitRule) {
	t.Helper()

	settings := app.Settings()
	settings.RateLimits.Enabled = enabled
	settings.RateLimits.Rules = rules

	if err := app.Save(settings); err != nil {
		t.Fatalf("save settings: %v", err)
	}
}

func TestStartupCreatesOwnCollections(t *testing.T) {
	app := newTestApp(t)

	cfg := testConfig("members")
	cfg.Collections = CollectionNames{Credentials: "pk_credentials"} // the other keeps its default

	if _, err := Register(app, cfg); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if _, err := app.FindCollectionByNameOrId("pk_credentials"); err == nil {
		t.Fatal("collections were created before the server started")
	}

	// Two starts: the second must find everything in place.
	for range 2 {
		if err := serve(app); err != nil {
			t.Fatalf("startup failed: %v", err)
		}
	}

	for _, name := range []string{"pk_credentials", DefaultChallengesCollection} {
		if _, err := app.FindCollectionByNameOrId(name); err != nil {
			t.Errorf("collection %q was not created: %v", name, err)
		}
	}
}

// The names of the module's collections are fixed after the first start
// (docs/open-questions.md). A changed name must stop the server instead of
// silently starting with new, empty collections.
func TestStartupFailsWhenOwnCollectionsWereRenamedInConfig(t *testing.T) {
	app := newTestApp(t)

	// What a first start with the default names leaves behind.
	if err := store.Migrate(app, mustModule(t, app, testConfig("members")).names); err != nil {
		t.Fatalf("first start: %v", err)
	}

	cfg := testConfig("members")
	cfg.Collections = CollectionNames{Credentials: "renamed_credentials", Challenges: "renamed_challenges"}

	if _, err := Register(app, cfg); err != nil {
		t.Fatalf("Register: %v", err)
	}

	err := serve(app)
	if err == nil {
		t.Fatal("startup succeeded with renamed collections")
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("error does not wrap ErrInvalidConfig: %v", err)
	}
	if !strings.Contains(err.Error(), `"renamed_credentials" is missing`) {
		t.Errorf("error does not name the missing collection: %v", err)
	}
	if _, findErr := app.FindCollectionByNameOrId("renamed_credentials"); findErr == nil {
		t.Error("a collection was created under the new name")
	}
}

func TestStartupSchedulesChallengeCleanup(t *testing.T) {
	app := newTestApp(t)

	if _, err := Register(app, testConfig("members")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := serve(app); err != nil {
		t.Fatalf("startup failed: %v", err)
	}

	names := mustModule(t, app, testConfig("members")).names

	expired := store.Challenge{
		Value:         "expired-1",
		Type:          store.ChallengeLogin,
		CollectionRef: "col-members",
		SessionData:   map[string]string{"challenge": "expired-1"},
		ExpiresAt:     time.Now().Add(-time.Minute),
	}
	if err := store.SaveChallenge(app, names, expired, 10); err != nil {
		t.Fatalf("SaveChallenge: %v", err)
	}

	var ran bool

	for _, job := range app.Cron().Jobs() {
		if job.Id() == cleanupJobID {
			job.Run()
			ran = true
		}
	}
	if !ran {
		t.Fatal("the cleanup job is not scheduled")
	}

	n, err := app.CountRecords(names.Challenges)
	if err != nil {
		t.Fatalf("count challenges: %v", err)
	}
	if n != 0 {
		t.Errorf("challenges after cleanup = %d, want 0", n)
	}
}

// mustModule builds a Module without binding it to the app's serve event.
func mustModule(t *testing.T, app core.App, cfg Config) *Module {
	t.Helper()

	m, err := newModule(app, cfg.withDefaults())
	if err != nil {
		t.Fatalf("newModule: %v", err)
	}

	return m
}

// setSignIn switches password and one-time-password sign-in of the members collection.
func setSignIn(t *testing.T, app core.App, password, otp bool) {
	t.Helper()

	members, err := app.FindCollectionByNameOrId("members")
	if err != nil {
		t.Fatalf("find members: %v", err)
	}

	members.PasswordAuth.Enabled = password
	members.OTP.Enabled = otp

	if err := app.Save(members); err != nil {
		t.Fatalf("save members: %v", err)
	}
}

func TestPasswordlessMode(t *testing.T) {
	tests := []struct {
		name          string
		mode          PasswordlessMode
		password, otp bool
		wantStartErr  string // substring of the startup error; empty for a clean start
		wantWarning   string // substring of a startup warning; empty for none about sign-in
	}{
		{name: "off ignores password sign-in", mode: PasswordlessOff, password: true, otp: true},
		{name: "warn about password", mode: PasswordlessWarn, password: true, wantWarning: "still allows sign-in by password although"},
		{name: "warn about one-time password", mode: PasswordlessWarn, otp: true, wantWarning: "still allows sign-in by one-time password although"},
		{name: "warn about both", mode: PasswordlessWarn, password: true, otp: true, wantWarning: "sign-in by password and one-time password"},
		{name: "warn is silent when both are off", mode: PasswordlessWarn},
		{name: "enforce refuses password", mode: PasswordlessEnforce, password: true, wantStartErr: `collection "members" still allows sign-in by password;`},
		{name: "enforce refuses one-time password", mode: PasswordlessEnforce, otp: true, wantStartErr: "still allows sign-in by one-time password;"},
		{name: "enforce refuses both", mode: PasswordlessEnforce, password: true, otp: true, wantStartErr: "sign-in by password and one-time password;"},
		{name: "enforce starts when both are off", mode: PasswordlessEnforce},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newTestApp(t)
			setSignIn(t, app, tt.password, tt.otp)
			setRateLimits(t, app, true, core.RateLimitRule{Label: "/api/", MaxRequests: 100, Duration: 60})

			cfg := testConfig("members")
			cfg.Passwordless = tt.mode

			if _, err := Register(app, cfg); err != nil {
				t.Fatalf("Register: %v", err)
			}

			err := serve(app)

			switch {
			case tt.wantStartErr == "" && err != nil:
				t.Fatalf("startup failed: %v", err)
			case tt.wantStartErr != "" && err == nil:
				t.Fatal("startup succeeded, want an error")
			case tt.wantStartErr != "":
				if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), tt.wantStartErr) {
					t.Errorf("error = %v, want ErrInvalidConfig containing %q", err, tt.wantStartErr)
				}

				return
			}

			warnings := mustModule(t, app, cfg).startupWarnings(app)

			var about []string
			for _, w := range warnings {
				if strings.Contains(w, "sign-in") {
					about = append(about, w)
				}
			}

			switch {
			case tt.wantWarning == "" && len(about) > 0:
				t.Errorf("unexpected warnings: %q", about)
			case tt.wantWarning != "" && (len(about) != 1 || !strings.Contains(about[0], tt.wantWarning)):
				t.Errorf("warnings = %q, want one containing %q", about, tt.wantWarning)
			}

			// The module reports; it never changes the collection.
			members, err := app.FindCollectionByNameOrId("members")
			if err != nil {
				t.Fatalf("find members: %v", err)
			}
			if members.PasswordAuth.Enabled != tt.password || members.OTP.Enabled != tt.otp {
				t.Errorf("the module changed the collection's sign-in settings")
			}
		})
	}
}

// A program that does not serve gets the module's collections from Migrate.
func TestMigrateWithoutServing(t *testing.T) {
	app := newTestApp(t)

	cfg := testConfig("members")
	cfg.StepUp.ForCredentialDelete = StepUpDeleteAnyCredential

	module, err := Register(app, cfg)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	members, err := app.FindCollectionByNameOrId("members")
	if err != nil {
		t.Fatalf("find members: %v", err)
	}

	alice := core.NewRecord(members)
	alice.SetEmail("alice@example.com")
	alice.SetRandomPassword()

	if err := app.Save(alice); err != nil {
		t.Fatalf("create alice: %v", err)
	}

	request := EnrollmentRequest{Record: alice, Purpose: "invite"}

	if _, err := module.IssueEnrollment(app, request); err == nil {
		t.Fatal("IssueEnrollment worked before the module's collections existed")
	}

	// Twice: the second call must find everything in place.
	for range 2 {
		if err := module.Migrate(app); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
	}

	for _, name := range []string{
		DefaultCredentialsCollection, DefaultChallengesCollection, DefaultStepUpsCollection,
		DefaultRecoveryCodesCollection, DefaultEnrollmentsCollection,
	} {
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			t.Fatalf("collection %q was not created: %v", name, err)
		}

		// As after a start: with the step-up for deleting on, no collection
		// of the module can be deleted from through the API.
		if collection.DeleteRule != nil {
			t.Errorf("collection %q has delete rule %q, want nil", name, *collection.DeleteRule)
		}
	}

	issued, err := module.IssueEnrollment(app, request)
	if err != nil || issued.Token == "" {
		t.Fatalf("IssueEnrollment after Migrate: %v", err)
	}

	listed, err := module.ListEnrollments(app, alice)
	if err != nil || len(listed) != 1 {
		t.Errorf("ListEnrollments = %d, %v; want 1", len(listed), err)
	}

	// A later start finds a database it accepts, and keeps the token.
	if err := serve(app); err != nil {
		t.Fatalf("startup after Migrate: %v", err)
	}
	if err := module.Migrate(app); err != nil {
		t.Errorf("Migrate after the start: %v", err)
	}

	listed, err = module.ListEnrollments(app, alice)
	if err != nil || len(listed) != 1 {
		t.Errorf("ListEnrollments after the start = %d, %v; want 1", len(listed), err)
	}
}

// Migrate fails for the reasons a start fails for.
func TestMigrateRejected(t *testing.T) {
	t.Run("nil app", func(t *testing.T) {
		module := mustModule(t, newTestApp(t), testConfig("members"))

		if err := module.Migrate(nil); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Migrate(nil) = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("auth collection missing", func(t *testing.T) {
		app := newTestApp(t)
		module := mustModule(t, app, testConfig("nosuchcollection"))

		if err := module.Migrate(app); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Migrate = %v, want ErrInvalidConfig", err)
		}
		if _, err := app.FindCollectionByNameOrId(DefaultCredentialsCollection); err == nil {
			t.Errorf("collections were created although the configuration does not fit")
		}
	})

	t.Run("own collections renamed in the configuration", func(t *testing.T) {
		app := newTestApp(t)

		if err := mustModule(t, app, testConfig("members")).Migrate(app); err != nil {
			t.Fatalf("Migrate: %v", err)
		}

		cfg := testConfig("members")
		cfg.Collections = CollectionNames{Enrollments: "pk_enrollments"}

		if err := mustModule(t, app, cfg).Migrate(app); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Migrate with a changed name = %v, want ErrInvalidConfig", err)
		}
	})
}
