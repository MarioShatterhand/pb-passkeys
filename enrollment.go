package passkeys

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/hook"

	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// Errors of the enrollment API.
var (
	// ErrInvalidEnrollmentRequest is wrapped by the errors that
	// [Module.IssueEnrollment] and the other enrollment functions return for
	// a request they cannot accept.
	ErrInvalidEnrollmentRequest = errors.New("passkeys: invalid enrollment request")

	// ErrEnrollmentNotFound is returned by [Module.RevokeEnrollment] for an
	// ID that does not exist.
	ErrEnrollmentNotFound = errors.New("passkeys: enrollment not found")

	// ErrEnrollmentVerificationFailed is what an [Module.OnEnrollmentVerify]
	// handler returns when the application's own check did not pass. Any
	// error returned by a handler counts as a failed attempt; this one exists
	// so that handlers do not have to invent their own.
	ErrEnrollmentVerificationFailed = errors.New("passkeys: enrollment verification failed")
)

// EnrollmentRequest describes an enrollment token to issue.
type EnrollmentRequest struct {
	// Record is the user the token lets someone register a passkey for. It
	// must be a saved record of one of Config.AuthCollections.
	Record *core.Record

	// Purpose says what the token is for, for example "invite" or
	// "admin_reset". The module does not interpret it; it is passed to hooks
	// and returned by the status route. Required, at most 64 characters.
	Purpose string

	// TTL is the lifetime of the token. Zero means Config.Enrollment.DefaultTTL.
	// At most 30 days.
	TTL time.Duration

	// MaxAttempts is how many failed checks by [Module.OnEnrollmentVerify]
	// handlers revoke the token. Zero means Config.Enrollment.DefaultMaxAttempts.
	MaxAttempts int

	// RevokeExisting makes a successful enrollment delete the user's other
	// passkeys and recovery codes and sign the user out everywhere, by
	// rotating the record's token key. Use it for a reset after a lost
	// device, not for an invitation.
	RevokeExisting bool

	// CreatedBy is an optional reference to whoever issued the token, for
	// audit. The module stores it and passes it to hooks.
	CreatedBy string

	// Meta is optional application data for hooks, stored with the token and
	// never returned to clients. It must be JSON-serializable. Do not put a
	// plaintext secret in it; store a hash.
	Meta map[string]any

	// BindToFirstDevice makes the token work only in the browser that uses
	// it first: that browser gets a binding secret, once, and every later
	// request with the token must send it. A forwarded or intercepted link
	// is then useless in another browser, unless it gets there first. A user
	// who loses the secret (another browser, a closed tab) needs a new
	// token. Nil means Config.Enrollment.BindToFirstDevice; see [Bool].
	BindToFirstDevice *bool
}

// Bool returns a pointer to v, for optional settings such as
// EnrollmentRequest.BindToFirstDevice.
func Bool(v bool) *bool { return &v }

// IssuedEnrollment is the result of [Module.IssueEnrollment].
type IssuedEnrollment struct {
	// ID identifies the enrollment, for [Module.RevokeEnrollment] and for
	// audit. It is not a secret.
	ID string

	// Token is the secret to deliver to the user. This is the only time it
	// is available: the module stores a hash. Never log it, and never put it
	// in the path or query string of a URL; a link should carry it in the
	// fragment (https://example.com/enroll#token=...).
	Token string

	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time
}

// Enrollment is the view of an enrollment that hooks and
// [Module.ListEnrollments] give. It never holds the token.
type Enrollment struct {
	// ID identifies the enrollment.
	ID string

	// Purpose, CreatedBy and Meta are what the application passed to
	// [Module.IssueEnrollment].
	Purpose   string
	CreatedBy string
	Meta      map[string]any

	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time

	// Attempts is the number of failed checks so far; at MaxAttempts the
	// token is revoked.
	Attempts    int
	MaxAttempts int

	// RevokeExisting tells whether a successful enrollment replaces the
	// user's other passkeys.
	RevokeExisting bool

	// BindToFirstDevice tells whether the token works only in the browser
	// that used it first. BoundAt is when that first use happened; it is the
	// zero time while the token is not bound.
	BindToFirstDevice bool
	BoundAt           time.Time

	// CreatedAt is when the token was issued.
	CreatedAt time.Time

	// ConsumedAt is when a passkey was registered with the token, and
	// RevokedAt is when the token was revoked, by the application or because
	// MaxAttempts was reached. Each is the zero time when that did not happen.
	ConsumedAt time.Time
	RevokedAt  time.Time
}

// Usable reports whether the token can still be used at the given moment: it
// was not used, not revoked and has not expired.
func (e *Enrollment) Usable(now time.Time) bool {
	return e.ConsumedAt.IsZero() && e.RevokedAt.IsZero() && now.Before(e.ExpiresAt)
}

// RequestInfo is what the module tells a hook about a request that it
// refused: enough to show the attempt to an administrator, and nothing that
// the client sent as a secret.
type RequestInfo struct {
	// Time is when the request was handled.
	Time time.Time

	// IP is the client address as PocketBase sees it, which depends on the
	// trusted proxy settings.
	IP string

	// UserAgent is the User-Agent header, cut to 256 bytes. It is chosen by
	// the client: escape it before showing it.
	UserAgent string
}

// EnrollmentBindingMismatchEvent is passed to the
// [Module.OnEnrollmentBindingMismatch] hook.
type EnrollmentBindingMismatchEvent struct {
	hook.Event

	// App is the application.
	App core.App

	// Record is the user the token was issued for.
	Record *core.Record

	// Enrollment is the token that was presented.
	Enrollment *Enrollment

	// Request describes the refused request.
	Request RequestInfo
}

// EnrollmentVerifyEvent is passed to the [Module.OnEnrollmentVerify] hook.
type EnrollmentVerifyEvent struct {
	hook.Event
	*core.RequestEvent

	// Record is the user the token was issued for.
	Record *core.Record

	// Enrollment is the token being presented.
	Enrollment *Enrollment

	// Extra is the "extra" object of the request body: whatever the client
	// sent for the application's own check, for example a code received
	// through another channel. It comes from an unauthenticated client; do
	// not log it.
	Extra map[string]any
}

// EnrollmentCompletedEvent is passed to the [Module.OnEnrollmentCompleted] hook.
type EnrollmentCompletedEvent struct {
	hook.Event

	// App is the transaction the enrollment was completed in.
	App core.App

	// Request is the HTTP request that finished the registration.
	Request *core.RequestEvent

	// Record is the user who enrolled.
	Record *core.Record

	// Enrollment is the token that was used.
	Enrollment *Enrollment

	// Credential is the saved record of the new passkey.
	Credential *core.Record
}

// OnEnrollmentVerify fires when a registration is started with an enrollment
// token, before the token is accepted. It is where an application checks a
// factor of its own, such as a code sent through another channel.
//
// Returning an error instead of calling e.Next() refuses the request and
// counts as a failed attempt; when Enrollment.MaxAttempts is reached the
// token is revoked. Without a handler every valid token is accepted.
func (m *Module) OnEnrollmentVerify() *hook.Hook[*EnrollmentVerifyEvent] {
	return m.onEnrollmentVerify
}

// OnEnrollmentCompleted fires after a passkey was registered with an
// enrollment token, inside the same database transaction and after
// [Module.OnCredentialRegistered]. Returning an error instead of calling
// e.Next() rolls everything back, and the token stays usable.
func (m *Module) OnEnrollmentCompleted() *hook.Hook[*EnrollmentCompletedEvent] {
	return m.onEnrollmentCompleted
}

// OnEnrollmentBindingMismatch fires when a token that is bound to a browser
// was presented without its binding secret or with a wrong one: somebody else
// has the link, or the user opened it in another browser. The request is
// refused whatever the handlers do, and it does not count as a failed
// attempt. A handler can show the attempt to an administrator or revoke the
// token with [Module.RevokeEnrollment]. An error returned by a handler is
// only logged.
func (m *Module) OnEnrollmentBindingMismatch() *hook.Hook[*EnrollmentBindingMismatchEvent] {
	return m.onBindingMismatch
}

// IssueEnrollment creates an enrollment token: the right to register a
// passkey for a user without being signed in. It is the building block for
// invitations and for account recovery by an administrator. How the token
// reaches the user is up to the application.
//
// app is the application or, inside a transaction, the transaction: pass the
// txApp when the token is issued together with other changes, for example
// with the creation of the user record.
//
// The user record needs a password even when nobody will ever use one,
// because PocketBase requires it; set it with Record.SetRandomPassword.
func (m *Module) IssueEnrollment(app core.App, req EnrollmentRequest) (*IssuedEnrollment, error) {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidEnrollmentRequest, fmt.Sprintf(format, args...))
	}

	switch {
	case app == nil:
		return nil, invalid("app is nil")
	case req.Record == nil || req.Record.IsNew():
		return nil, invalid("Record must be a saved record")
	case !m.isPasskeyCollection(req.Record.Collection()):
		return nil, invalid("collection %q is not in Config.AuthCollections", req.Record.Collection().Name)
	}

	purpose := strings.TrimSpace(req.Purpose)
	if purpose == "" || utf8.RuneCountInString(purpose) > store.MaxPurposeLength {
		return nil, invalid("Purpose must have 1 to %d characters", store.MaxPurposeLength)
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = m.cfg.Enrollment.DefaultTTL
	}
	if ttl < 0 || ttl > maxEnrollmentTTL {
		return nil, invalid("TTL %s is out of range (0, %s]", ttl, maxEnrollmentTTL)
	}

	maxAttempts := req.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = m.cfg.Enrollment.DefaultMaxAttempts
	}
	if maxAttempts < 0 || maxAttempts > maxEnrollmentAttempts {
		return nil, invalid("MaxAttempts %d is out of range [1, %d]", maxAttempts, maxEnrollmentAttempts)
	}

	bind := m.cfg.Enrollment.BindToFirstDevice
	if req.BindToFirstDevice != nil {
		bind = *req.BindToFirstDevice
	}

	token, err := recovery.NewToken()
	if err != nil {
		return nil, err
	}

	expiresAt := time.Now().Add(ttl)

	record, err := store.CreateEnrollment(app, m.names, store.NewEnrollment{
		CollectionRef:  req.Record.Collection().Id,
		RecordRef:      req.Record.Id,
		TokenHash:      token.Hash(),
		Purpose:        purpose,
		ExpiresAt:      expiresAt,
		MaxAttempts:    maxAttempts,
		RevokeExisting: req.RevokeExisting,
		CreatedBy:      req.CreatedBy,
		Meta:           req.Meta,

		BindToFirstDevice: bind,
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: issue enrollment: %w", err)
	}

	return &IssuedEnrollment{
		ID:        record.Id,
		Token:     token.Reveal(),
		ExpiresAt: record.GetDateTime(store.FieldExpiresAt).Time(),
	}, nil
}

// RevokeEnrollment makes an enrollment token unusable. id is the ID returned
// by [Module.IssueEnrollment]. Revoking a token that was already used or
// revoked changes nothing. An unknown ID gives [ErrEnrollmentNotFound].
//
// A registration that is in progress with the token cannot finish after this.
func (m *Module) RevokeEnrollment(app core.App, id string) error {
	err := store.RevokeEnrollment(app, m.names, id)
	if errors.Is(err, store.ErrEnrollmentNotFound) {
		return ErrEnrollmentNotFound
	}
	if err != nil {
		return fmt.Errorf("passkeys: revoke enrollment: %w", err)
	}

	return nil
}

// ListEnrollments returns the enrollments of a user, oldest first: those that
// can still be used and those that were used, revoked or have expired, until
// the cleanup job removes them. [Enrollment.Usable] tells them apart. The
// tokens themselves cannot be listed; the module stores only hashes.
//
// Enrollment.Meta is what the application stored with the token and may hold
// data that must not be shown to anyone, such as the hash of an extra factor.
func (m *Module) ListEnrollments(app core.App, record *core.Record) ([]*Enrollment, error) {
	if err := m.checkEnrollmentOwner(app, record); err != nil {
		return nil, err
	}

	records, err := store.ListEnrollments(app, m.names, record.Collection().Id, record.Id)
	if err != nil {
		return nil, fmt.Errorf("passkeys: list enrollments: %w", err)
	}

	views := make([]*Enrollment, 0, len(records))
	for _, r := range records {
		views = append(views, enrollmentView(r))
	}

	return views, nil
}

// RevokeEnrollments makes every enrollment token of a user that can still be
// used unusable and returns how many it revoked. With purposes, only tokens
// issued with one of them are revoked; without, all are, including the token
// from a redeemed recovery code ([PurposeRecoveryCode]).
//
// The tokens are found and revoked in one transaction. To replace a user's
// open tokens by a new one, call it and [Module.IssueEnrollment] with the
// same transaction as app, so that at no moment two of them work.
//
// A registration that is in progress with a revoked token cannot finish.
func (m *Module) RevokeEnrollments(app core.App, record *core.Record, purposes ...string) (int, error) {
	if err := m.checkEnrollmentOwner(app, record); err != nil {
		return 0, err
	}

	revoked, err := store.RevokeEnrollmentsOf(app, m.names, record.Collection().Id, record.Id, purposes)
	if err != nil {
		return 0, fmt.Errorf("passkeys: revoke enrollments: %w", err)
	}

	return revoked, nil
}

// checkEnrollmentOwner refuses a call that is not about a saved user of one
// of the configured auth collections.
func (m *Module) checkEnrollmentOwner(app core.App, record *core.Record) error {
	if app == nil || record == nil || record.IsNew() || !m.isPasskeyCollection(record.Collection()) {
		return fmt.Errorf("%w: record must be a saved record of one of Config.AuthCollections", ErrInvalidEnrollmentRequest)
	}

	return nil
}

// RevokeAllCredentials removes every passkey and recovery code of a user and
// signs the user out everywhere, in one transaction. Signing out works by
// rotating the record's token key, which also invalidates the user's pending
// verification, password-reset, email-change and file tokens. record gets the
// new token key.
//
// Afterwards the user can only come back with an enrollment token (or with
// another sign-in method, if the collection has one). [Module.OnCredentialDeleted]
// does not fire.
func (m *Module) RevokeAllCredentials(app core.App, record *core.Record) error {
	if err := m.checkEnrollmentOwner(app, record); err != nil {
		return err
	}

	return app.RunInTransaction(func(txApp core.App) error {
		fresh, err := m.revokeAll(txApp, record)
		if err != nil {
			return fmt.Errorf("passkeys: revoke credentials: %w", err)
		}

		record.SetTokenKey(fresh.TokenKey())

		return nil
	})
}

// revokeAll deletes a user's passkeys and recovery codes and rotates the
// token key, inside the given transaction. It works on a fresh copy of the
// record, which it returns: a token issued from that copy is the first one
// valid after the rotation.
func (m *Module) revokeAll(txApp core.App, record *core.Record) (*core.Record, error) {
	collectionRef := record.Collection().Id

	fresh, err := txApp.FindRecordById(collectionRef, record.Id)
	if err != nil {
		return nil, err
	}

	if _, err := store.DeleteCredentialsOf(txApp, m.names, collectionRef, fresh.Id); err != nil {
		return nil, err
	}
	if _, err := store.DeleteRecoveryCodesOf(txApp, m.names, collectionRef, fresh.Id); err != nil {
		return nil, err
	}
	// A step-up made with a passkey that no longer exists proves nothing.
	if _, err := store.DeleteStepUpsOf(txApp, m.names, collectionRef, fresh.Id); err != nil {
		return nil, err
	}

	fresh.RefreshTokenKey()

	if err := txApp.Save(fresh); err != nil {
		return nil, err
	}

	return fresh, nil
}

// enrollmentView builds the hook view of an enrollment record.
func enrollmentView(record *core.Record) *Enrollment {
	view := &Enrollment{
		ID:             record.Id,
		Purpose:        record.GetString(store.FieldPurpose),
		CreatedBy:      record.GetString(store.FieldCreatedBy),
		ExpiresAt:      record.GetDateTime(store.FieldExpiresAt).Time(),
		Attempts:       record.GetInt(store.FieldAttempts),
		MaxAttempts:    record.GetInt(store.FieldMaxAttempts),
		RevokeExisting: record.GetBool(store.FieldRevokeExisting),

		BindToFirstDevice: record.GetBool(store.FieldBindToFirstDevice),
		BoundAt:           record.GetDateTime(store.FieldBoundAt).Time(),

		CreatedAt:  record.GetDateTime(store.FieldCreated).Time(),
		ConsumedAt: record.GetDateTime(store.FieldConsumedAt).Time(),
		RevokedAt:  record.GetDateTime(store.FieldRevokedAt).Time(),
	}

	_ = record.UnmarshalJSONField(store.FieldMeta, &view.Meta)

	return view
}

// findEnrollment returns the usable enrollment a client-presented token
// belongs to. Every reason for not finding one is an error that
// [isEnrollmentFault] recognizes; the client must not learn which.
func (m *Module) findEnrollment(app core.App, collection *core.Collection, presented string) (*core.Record, error) {
	token, ok := recovery.ParseToken(presented)
	if !ok {
		return nil, store.ErrEnrollmentNotFound
	}

	record, err := store.FindEnrollmentByTokenHash(app, m.names, token.Hash())
	if err != nil {
		return nil, err
	}

	// A token works only on the routes of the collection it was issued for.
	if !token.Matches(record.GetString(store.FieldTokenHash)) ||
		record.GetString(store.FieldCollectionRef) != collection.Id {
		return nil, store.ErrEnrollmentNotFound
	}

	if err := store.EnrollmentUsable(record, time.Now()); err != nil {
		return nil, err
	}

	return record, nil
}

// errBindingMismatch means a bound enrollment token came without its binding
// secret or with a wrong one.
var errBindingMismatch = errors.New("enrollment token is bound to another browser")

// maxUserAgentLength is how much of a User-Agent header is passed to hooks.
const maxUserAgentLength = 256

// checkBinding enforces the binding of an enrollment token to the browser
// that used it first. It returns nil for a token without that option, for a
// token that is not bound yet, and for a bound token that came with its
// secret. Otherwise it fires OnEnrollmentBindingMismatch and returns
// errBindingMismatch.
func (m *Module) checkBinding(e *core.RequestEvent, enrollment, record *core.Record, presented string) error {
	if !enrollment.GetBool(store.FieldBindToFirstDevice) {
		return nil
	}

	bindingHash := enrollment.GetString(store.FieldBindingHash)
	if bindingHash == "" {
		return nil
	}

	if secret, ok := recovery.ParseToken(presented); ok && secret.Matches(bindingHash) {
		return nil
	}

	m.bindingMismatch(e, enrollment, record)

	return errBindingMismatch
}

// bindOnFirstUse binds an enrollment token with the binding option that is
// not bound yet, and returns the binding secret for the response; this is the
// only time the secret exists in plaintext. It returns "" for a token that
// needs no binding now: one without the option, or one that checkBinding
// already accepted as bound.
//
// When a concurrent request bound the token first, this one has lost: it is
// treated like any other request without the secret.
func (m *Module) bindOnFirstUse(e *core.RequestEvent, enrollment, record *core.Record) (string, error) {
	if !enrollment.GetBool(store.FieldBindToFirstDevice) || enrollment.GetString(store.FieldBindingHash) != "" {
		return "", nil
	}

	secret, err := recovery.NewToken()
	if err != nil {
		return "", err
	}

	bound, err := store.BindEnrollment(e.App, m.names, enrollment.Id, secret.Hash())
	if err != nil {
		return "", err
	}
	if !bound {
		m.bindingMismatch(e, enrollment, record)

		return "", errBindingMismatch
	}

	return secret.Reveal(), nil
}

// bindingMismatch tells the application about a refused use of a bound token.
// Only allow-listed request data is passed on.
func (m *Module) bindingMismatch(e *core.RequestEvent, enrollment, record *core.Record) {
	userAgent := e.Request.UserAgent()
	if len(userAgent) > maxUserAgentLength {
		userAgent = userAgent[:maxUserAgentLength]
	}

	// The row is read again: it may have been bound since it was loaded.
	if current, err := store.FindEnrollment(e.App, m.names, enrollment.Id); err == nil {
		enrollment = current
	}

	err := m.onBindingMismatch.Trigger(&EnrollmentBindingMismatchEvent{
		App:        e.App,
		Record:     record,
		Enrollment: enrollmentView(enrollment),
		Request: RequestInfo{
			Time:      time.Now(),
			IP:        e.RealIP(),
			UserAgent: userAgent,
		},
	})
	if err != nil {
		e.App.Logger().Warn("passkeys: binding mismatch hook returned an error", "error", err.Error())
	}
}

// isEnrollmentFault reports whether err means the presented enrollment token
// cannot be used.
func isEnrollmentFault(err error) bool {
	return errors.Is(err, errBindingMismatch) ||
		errors.Is(err, store.ErrEnrollmentNotFound) ||
		errors.Is(err, store.ErrEnrollmentExpired) ||
		errors.Is(err, store.ErrEnrollmentConsumed) ||
		errors.Is(err, store.ErrEnrollmentRevoked)
}

// verifyBinding is checkBinding for register/verify, where a token with the
// binding option must already be bound: the options request bound it.
func (m *Module) verifyBinding(e *core.RequestEvent, enrollment, record *core.Record, presented string) error {
	if enrollment.GetBool(store.FieldBindToFirstDevice) && enrollment.GetString(store.FieldBindingHash) == "" {
		return errBindingMismatch
	}

	return m.checkBinding(e, enrollment, record, presented)
}
