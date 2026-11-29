package passkeys

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/hook"

	"github.com/MarioShatterhand/pb-passkeys/internal/ceremony"
	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// The cron job that removes expired challenges.
const (
	cleanupJobID    = "pbPasskeysCleanup"
	cleanupSchedule = "*/5 * * * *" // every 5 minutes
)

// Module is the handle returned by [Register]. It gives access to the
// effective configuration and, in later versions, to hooks and the Go API.
type Module struct {
	app        core.App
	cfg        Config
	names      store.Names
	ceremonies *ceremony.Service

	onRegistrationOptions  *hook.Hook[*RegistrationOptionsEvent]
	onCredentialRegistered *hook.Hook[*CredentialRegisteredEvent]
	onBeforeLogin          *hook.Hook[*BeforeLoginEvent]
	onLoginFailed          *hook.Hook[*LoginFailedEvent]
	onSignCountAnomaly     *hook.Hook[*SignCountAnomalyEvent]
	onCredentialDeleted    *hook.Hook[*CredentialDeletedEvent]
	onEnrollmentVerify     *hook.Hook[*EnrollmentVerifyEvent]
	onEnrollmentCompleted  *hook.Hook[*EnrollmentCompletedEvent]
	onBindingMismatch      *hook.Hook[*EnrollmentBindingMismatchEvent]

	onRecoveryCodesGenerated *hook.Hook[*RecoveryCodesGeneratedEvent]
	onRecoveryCodeRedeemed   *hook.Hook[*RecoveryCodeRedeemedEvent]
	onRecoveryCodeRejected   *hook.Hook[*RecoveryCodeRejectedEvent]

	// argon2id is what new recovery codes are hashed with. hasher is nil
	// until the server starts, and stays nil when recovery codes are off.
	argon2id recovery.Argon2idParams
	hasher   *recovery.Hasher
}

// Register validates cfg and attaches the module to app. Call it once, before
// app.Start().
//
// Problems that can be found without a database (malformed relying party ID,
// insecure origins, unsupported options) are returned immediately, wrapped in
// [ErrInvalidConfig]. Problems that depend on the database (a collection in
// AuthCollections that does not exist or is not an auth collection, one of
// the module's own collections missing after the first start) are detected
// when the server starts, after migrations have run, and make startup fail
// with an error that also wraps [ErrInvalidConfig].
//
// On the first start the module creates its own collections, named in
// Config.Collections. A program that uses the module without starting the
// server creates them with [Module.Migrate].
func Register(app core.App, cfg Config) (*Module, error) {
	if app == nil {
		return nil, fmt.Errorf("%w: app is nil", ErrInvalidConfig)
	}

	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	m, err := newModule(app, cfg)
	if err != nil {
		return nil, err
	}

	m.bindCredentialHooks()

	app.OnServe().BindFunc(func(e *core.ServeEvent) error {
		// PocketBase has applied the application's migrations by now, so the
		// configured auth collections exist if they ever will.
		if err := m.prepareDatabase(e.App); err != nil {
			return err
		}

		names := m.names

		if err := m.startHasher(); err != nil {
			return err
		}

		// Expired rows are already unusable; the job only frees the space.
		cleanup := func() {
			if _, err := store.Cleanup(app, names); err != nil {
				app.Logger().Error("passkeys: cleanup of expired rows failed", "error", err.Error())
			}
		}
		if err := e.App.Cron().Add(cleanupJobID, cleanupSchedule, cleanup); err != nil {
			return fmt.Errorf("passkeys: schedule cleanup: %w", err)
		}

		for _, warning := range m.startupWarnings(e.App) {
			e.App.Logger().Warn("passkeys: " + warning)
		}

		m.bindRoutes(e)

		return e.Next()
	})

	return m, nil
}

// Migrate brings the database to the state the module needs: it checks the
// configured auth collections, creates the module's own collections if this
// installation does not have them yet, and checks that they are the module's.
// It does to the database exactly what the start of the server does, and
// fails for the same reasons, with errors that wrap [ErrInvalidConfig] when
// the configuration does not fit the database.
//
// A program that serves does not need it: the module migrates when the
// server starts. It is for programs that use the Go API of the module
// without serving, such as a console command or a batch job, where on a
// database that no server has started on yet the module's collections do not
// exist and [Module.IssueEnrollment] fails. PocketBase applies the
// application's own migrations only when it serves too, so such a program
// calls app.RunAllMigrations() first when the auth collections come from
// migrations.
//
// It is safe to call any number of times, before or after the server started.
func (m *Module) Migrate(app core.App) error {
	if app == nil {
		return fmt.Errorf("%w: app is nil", ErrInvalidConfig)
	}

	return m.prepareDatabase(app)
}

// prepareDatabase runs the steps of a start that only touch the database.
func (m *Module) prepareDatabase(app core.App) error {
	if err := m.checkCollections(app); err != nil {
		return err
	}

	if err := store.Migrate(app, m.names); err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}
	if err := store.Check(app, m.names); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return m.syncDeleteRule(app)
}

// newModule builds a Module from a validated configuration with defaults applied.
func newModule(app core.App, cfg Config) (*Module, error) {
	userVerification := map[UserVerification]ceremony.UserVerification{
		UVRequired:    ceremony.UVRequired,
		UVPreferred:   ceremony.UVPreferred,
		UVDiscouraged: ceremony.UVDiscouraged,
	}[cfg.UserVerification]

	ceremonies, err := ceremony.New(ceremony.Config{
		RPID:             cfg.RPID,
		RPDisplayName:    cfg.RPDisplayName,
		RPOrigins:        cfg.RPOrigins,
		UserVerification: userVerification,
		Algorithms:       cfg.Algorithms,
		Timeout:          cfg.Timeout,
		ChallengeTTL:     cfg.ChallengeTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return &Module{
		app: app,
		cfg: cfg,
		names: store.Names{
			Credentials:   cfg.Collections.Credentials,
			Challenges:    cfg.Collections.Challenges,
			StepUps:       cfg.Collections.StepUps,
			RecoveryCodes: cfg.Collections.RecoveryCodes,
			Enrollments:   cfg.Collections.Enrollments,
		},
		ceremonies:             ceremonies,
		onRegistrationOptions:  &hook.Hook[*RegistrationOptionsEvent]{},
		onCredentialRegistered: &hook.Hook[*CredentialRegisteredEvent]{},
		onBeforeLogin:          &hook.Hook[*BeforeLoginEvent]{},
		onLoginFailed:          &hook.Hook[*LoginFailedEvent]{},
		onSignCountAnomaly:     &hook.Hook[*SignCountAnomalyEvent]{},
		onCredentialDeleted:    &hook.Hook[*CredentialDeletedEvent]{},
		onEnrollmentVerify:     &hook.Hook[*EnrollmentVerifyEvent]{},
		onEnrollmentCompleted:  &hook.Hook[*EnrollmentCompletedEvent]{},
		onBindingMismatch:      &hook.Hook[*EnrollmentBindingMismatchEvent]{},

		onRecoveryCodesGenerated: &hook.Hook[*RecoveryCodesGeneratedEvent]{},
		onRecoveryCodeRedeemed:   &hook.Hook[*RecoveryCodeRedeemedEvent]{},
		onRecoveryCodeRejected:   &hook.Hook[*RecoveryCodeRejectedEvent]{},

		argon2id: recovery.DefaultArgon2idParams,
	}, nil
}

// MustRegister is like [Register] but panics if the configuration is invalid.
// It is meant for use in main, where a wrong configuration should stop the
// program.
func MustRegister(app core.App, cfg Config) *Module {
	m, err := Register(app, cfg)
	if err != nil {
		panic(err)
	}

	return m
}

// Config returns the effective configuration: the one passed to [Register]
// with defaults applied.
func (m *Module) Config() Config {
	cfg := m.cfg
	cfg.RPOrigins = append([]string(nil), cfg.RPOrigins...)
	cfg.AuthCollections = append([]string(nil), cfg.AuthCollections...)
	cfg.Algorithms = append([]int(nil), cfg.Algorithms...)

	return cfg
}

// checkCollections verifies the parts of the configuration that depend on the database.
func (m *Module) checkCollections(app core.App) error {
	var errs []error

	for _, name := range m.cfg.AuthCollections {
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("AuthCollections: collection %q does not exist", name))
			continue
		}

		switch {
		case !collection.IsAuth():
			errs = append(errs, fmt.Errorf("AuthCollections: %q is not an auth collection", name))
		case collection.Name == core.CollectionNameSuperusers:
			// Reached when the collection was given by ID instead of by name.
			errs = append(errs, fmt.Errorf("AuthCollections: %q is the superusers collection, which is not allowed", name))
		case m.cfg.Passwordless == PasswordlessEnforce && len(otherSignInMethods(collection)) > 0:
			//nolint:staticcheck // the message starts with the name of the Config field, like every other configuration error
			errs = append(errs, fmt.Errorf(
				"Passwordless: collection %q still allows sign-in by %s; turn it off in the collection's settings or use PasswordlessWarn",
				collection.Name, strings.Join(otherSignInMethods(collection), " and "),
			))
		}
	}

	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("%w: %w", ErrInvalidConfig, errors.Join(errs...))
}

// startupWarnings returns human-readable notes about settings that are valid
// but probably not what the operator wants.
func (m *Module) startupWarnings(app core.App) []string {
	var warnings []string

	for _, name := range m.cfg.AuthCollections {
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}

		if methods := otherSignInMethods(collection); m.cfg.Passwordless == PasswordlessWarn && len(methods) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"collection %q still allows sign-in by %s although passwordless mode is requested",
				collection.Name, strings.Join(methods, " and "),
			))
		}

		if collection.MFA.Enabled {
			warnings = append(warnings, fmt.Sprintf(
				"collection %q has MFA enabled: PocketBase will ask for a second authentication method after a passkey login; "+
					"a passkey with user verification is already two factors, so consider turning MFA off for this collection",
				collection.Name,
			))
		}
	}

	limits := app.Settings().RateLimits

	switch {
	case !limits.Enabled:
		warnings = append(warnings, fmt.Sprintf(
			"PocketBase rate limiting is disabled: add rate limit rules for %q before exposing the server, the login routes are public",
			m.cfg.RoutePrefix+"/",
		))
	case !rateLimitCovers(limits.Rules, m.cfg.RoutePrefix):
		warnings = append(warnings, fmt.Sprintf(
			"no PocketBase rate limit rule covers %q: add one, the login routes are public",
			m.cfg.RoutePrefix+"/",
		))
	}

	return warnings
}

// otherSignInMethods lists the knowledge-based sign-in methods a collection
// still has enabled. Passwordless mode is about these two; OAuth2 is a
// separate decision of the application and is left alone.
func otherSignInMethods(collection *core.Collection) []string {
	var methods []string

	if collection.PasswordAuth.Enabled {
		methods = append(methods, "password")
	}
	if collection.OTP.Enabled {
		methods = append(methods, "one-time password")
	}

	return methods
}

// rateLimitCovers reports whether at least one rule applies to routes under prefix.
//
// A PocketBase rule label is a tag, an exact path, or a path prefix ending in
// "/", optionally preceded by an HTTP method ("POST /api/passkeys/").
func rateLimitCovers(rules []core.RateLimitRule, prefix string) bool {
	base := prefix + "/"

	for _, rule := range rules {
		label := rule.Label
		if i := strings.IndexByte(label, ' '); i >= 0 {
			label = label[i+1:]
		}

		if !strings.HasPrefix(label, "/") {
			continue // a tag, not a path
		}

		// A broader prefix rule ("/", "/api/") covers all our routes; a rule
		// below our prefix covers at least some of them.
		if strings.HasSuffix(label, "/") && strings.HasPrefix(base, label) {
			return true
		}
		if strings.HasPrefix(label, base) {
			return true
		}
	}

	return false
}
