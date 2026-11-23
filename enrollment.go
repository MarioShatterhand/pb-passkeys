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
	// ErrInvalidEnrollmentRequest is wrapped by the errors [Module.IssueEnrollment]
	// returns for a request it cannot accept.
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
}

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

// Enrollment is the view of an enrollment that hooks get.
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
	if app == nil || record == nil || record.IsNew() || !m.isPasskeyCollection(record.Collection()) {
		return fmt.Errorf("%w: record must be a saved record of one of Config.AuthCollections", ErrInvalidEnrollmentRequest)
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

// isEnrollmentFault reports whether err means the presented enrollment token
// cannot be used.
func isEnrollmentFault(err error) bool {
	return errors.Is(err, store.ErrEnrollmentNotFound) ||
		errors.Is(err, store.ErrEnrollmentExpired) ||
		errors.Is(err, store.ErrEnrollmentConsumed) ||
		errors.Is(err, store.ErrEnrollmentRevoked)
}
