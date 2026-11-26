package passkeys

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/ceremony"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// Messages returned by the registration routes. They are deliberately few:
// the reason for a refused response goes to the server log, not to the client.
// In particular an enrollment token that is unknown, expired, used or revoked
// always gets msgRegisterFailed.
const (
	msgRegisterFailed  = "Failed to register the passkey."
	msgCredentialLimit = "The passkey limit for this account is reached."
	msgTooManyPending  = "Too many passkey requests in progress. Try again later."
)

var (
	errCredentialExists = errors.New("credential id is already registered")
	errCredentialLimit  = errors.New("credential limit reached")
)

// optionsBody is the request body of register/options. A signed-in user
// sends none.
type optionsBody struct {
	// EnrollmentToken starts the registration for the user the token was
	// issued for, instead of for a signed-in user.
	EnrollmentToken string `json:"enrollmentToken"`

	// BindingSecret is required once the enrollment token is bound to a browser.
	BindingSecret string `json:"bindingSecret"`

	// StepUpToken is what a signed-in user who already has a passkey sends,
	// unless Config.StepUp.SkipForNewCredential is set.
	StepUpToken string `json:"stepUpToken"`

	// Extra is passed to the OnEnrollmentVerify hook.
	Extra map[string]any `json:"extra"`
}

// verifyBody is the request body of the verify routes.
type verifyBody struct {
	// Credential is the PublicKeyCredential the browser returned, in its JSON form.
	Credential json.RawMessage `json:"credential"`

	// Name is an optional label for a new passkey.
	Name string `json:"name"`

	// EnrollmentToken is the token the registration was started with, if any.
	EnrollmentToken string `json:"enrollmentToken"`

	// BindingSecret is required when the enrollment token is bound to a browser.
	BindingSecret string `json:"bindingSecret"`
}

// handleRegisterOptions starts a registration ceremony, for the signed-in
// user or for the user an enrollment token was issued for.
func (m *Module) handleRegisterOptions(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	var body optionsBody

	bindErr := e.BindBody(&body)
	if bindErr == nil && body.EnrollmentToken != "" {
		return m.enrollmentOptions(e, collection, body)
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}
	if bindErr != nil {
		return e.BadRequestError(msgRegisterFailed, nil)
	}

	// A session token alone is enough for the first passkey only: otherwise
	// whoever steals a session could add a passkey of their own and keep the
	// account. The step-up is used up here; the challenge issued below then
	// carries the permission to register/verify.
	if !m.cfg.StepUp.SkipForNewCredential {
		count, err := store.CountCredentials(e.App, m.names, collection.Id, record.Id)
		if err != nil {
			return e.InternalServerError("", err)
		}

		if count > 0 {
			if _, err := m.requireStepUp(e, e.App, collection, record, body.StepUpToken); err != nil {
				return err
			}
		}
	}

	return m.startRegistration(e, collection, record, nil)
}

// enrollmentOptions starts a registration with an enrollment token. The
// route is public: the token is the authorization.
func (m *Module) enrollmentOptions(e *core.RequestEvent, collection *core.Collection, body optionsBody) error {
	enrollment, record, err := m.enrollmentAndUser(e.App, collection, body.EnrollmentToken)
	if err != nil {
		return m.enrollmentRefused(e, collection, err)
	}

	// A bound token without its secret is refused before the application's
	// check, and is not an attempt.
	if err := m.checkBinding(e, enrollment, record, body.BindingSecret); err != nil {
		return m.enrollmentRefused(e, collection, err)
	}

	// Without a handler there is nothing to verify and nothing to count.
	if m.onEnrollmentVerify.Length() > 0 {
		// The attempt is counted before the application's check runs, so that
		// parallel requests cannot get more guesses than the limit allows.
		if err := store.ReserveEnrollmentAttempt(e.App, m.names, enrollment.Id); err != nil {
			return m.enrollmentRefused(e, collection, err)
		}

		hookErr := m.onEnrollmentVerify.Trigger(&EnrollmentVerifyEvent{
			RequestEvent: e,
			Record:       record,
			Enrollment:   enrollmentView(enrollment),
			Extra:        body.Extra,
		})
		if hookErr != nil {
			revoked, err := store.FailEnrollmentAttempt(e.App, m.names, enrollment.Id)
			if err != nil {
				return e.InternalServerError("", err)
			}

			e.App.Logger().Debug("passkeys: enrollment verification failed",
				"collection", collection.Name,
				"record", record.Id,
				"enrollment", enrollment.Id,
				"revoked", revoked,
			)

			return m.failure(e, asHookError(hookErr), msgRegisterFailed)
		}

		if err := store.ReleaseEnrollmentAttempt(e.App, m.names, enrollment.Id); err != nil {
			return e.InternalServerError("", err)
		}
	}

	return m.startRegistration(e, collection, record, enrollment)
}

// startRegistration issues the options and stores the challenge. enrollment
// is nil for a signed-in user.
func (m *Module) startRegistration(e *core.RequestEvent, collection *core.Collection, record, enrollment *core.Record) error {
	user, err := m.ceremonyUser(e.App, record)
	if err != nil {
		return e.InternalServerError("", err)
	}

	event := &RegistrationOptionsEvent{
		RequestEvent:    e,
		Record:          record,
		UserName:        user.Name,
		UserDisplayName: user.DisplayName,
	}

	challenge := store.Challenge{
		Type:          store.ChallengeRegistration,
		CollectionRef: collection.Id,
		RecordRef:     record.Id,
	}

	if enrollment != nil {
		event.Enrollment = enrollmentView(enrollment)
		challenge.EnrollmentRef = enrollment.Id

		// The existing passkeys are about to be removed: they neither count
		// towards the limit nor stop an authenticator that holds one of them
		// from being enrolled again.
		if enrollment.GetBool(store.FieldRevokeExisting) {
			user.Credentials = nil
		}
	}

	if len(user.Credentials) >= m.cfg.MaxCredentialsPerUser {
		return e.BadRequestError(msgCredentialLimit, nil)
	}

	err = m.onRegistrationOptions.Trigger(event, func(event *RegistrationOptionsEvent) error {
		user.Name, user.DisplayName = event.UserName, event.UserDisplayName

		started, err := m.ceremonies.BeginRegistration(user)
		if err != nil {
			return e.InternalServerError("", err)
		}

		challenge.Value = started.Challenge
		challenge.SessionData = started.Session
		challenge.ExpiresAt = started.ExpiresAt

		err = store.SaveChallenge(e.App, m.names, challenge, m.cfg.MaxPendingChallenges)
		if errors.Is(err, store.ErrTooManyChallenges) {
			return e.TooManyRequestsError(msgTooManyPending, nil)
		}
		if err != nil {
			return e.InternalServerError("", err)
		}

		if enrollment == nil {
			return e.JSON(http.StatusOK, started.Options)
		}

		// Binding is the last step that can fail: the secret exists only in
		// this response, so it must not be issued for a request that is then
		// refused. A challenge left behind by a lost race is harmless, since
		// register/verify asks for the secret as well.
		bindingSecret, err := m.bindOnFirstUse(e, enrollment, record)
		if err != nil {
			return m.enrollmentRefused(e, collection, err)
		}
		if bindingSecret == "" {
			return e.JSON(http.StatusOK, started.Options)
		}

		options := map[string]json.RawMessage{}
		if err := json.Unmarshal(started.Options, &options); err != nil {
			return e.InternalServerError("", err)
		}

		secret, err := json.Marshal(bindingSecret)
		if err != nil {
			return e.InternalServerError("", err)
		}

		options["bindingSecret"] = secret

		return e.JSON(http.StatusOK, options)
	})
	if err != nil {
		return m.failure(e, asHookError(err), msgRegisterFailed)
	}

	return nil
}

// handleRegisterVerify finishes a registration ceremony and stores the new
// passkey. A signed-in user gets the credential record back. With an
// enrollment token the answer is PocketBase's auth response: the user is
// signed in.
func (m *Module) handleRegisterVerify(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	var (
		body       verifyBody
		record     *core.Record
		enrollment *core.Record
	)

	bindErr := e.BindBody(&body)
	if bindErr == nil && body.EnrollmentToken != "" {
		enrollment, record, err = m.enrollmentAndUser(e.App, collection, body.EnrollmentToken)
		if err == nil {
			err = m.verifyBinding(e, enrollment, record, body.BindingSecret)
		}
		if err != nil {
			return m.enrollmentRefused(e, collection, err)
		}
	} else {
		record, err = m.routeUser(e, collection)
		if err != nil {
			return err
		}
	}

	if bindErr != nil || len(body.Credential) == 0 {
		return e.BadRequestError(msgRegisterFailed, nil)
	}

	name := strings.TrimSpace(body.Name)
	if utf8.RuneCountInString(name) > store.MaxCredentialNameLength {
		return e.BadRequestError("The passkey name is too long.", nil)
	}

	enrollmentID := ""
	if enrollment != nil {
		enrollmentID = enrollment.Id
	}

	credential, err := m.verifyRegistration(e, collection, record, enrollmentID, body.Credential)
	if err != nil {
		if isClientFault(err) {
			m.debugReason(e, "registration refused", collection, record.Id, err)
			return e.BadRequestError(msgRegisterFailed, nil)
		}

		return e.InternalServerError("", err)
	}

	var saved *core.Record

	err = e.App.RunInTransaction(func(txApp core.App) error {
		var used *Enrollment

		if enrollment != nil {
			// Checked again and used up here, together with the write of the
			// credential: of two registrations started with one token, only
			// the first to get here succeeds.
			consumed, err := store.ConsumeEnrollment(txApp, m.names, enrollment.Id)
			if err != nil {
				return err
			}

			used = enrollmentView(consumed)

			if used.RevokeExisting {
				// From here on record is the copy with the new token key, so
				// the auth token issued below is the first one valid after
				// the rotation.
				if record, err = m.revokeAll(txApp, record); err != nil {
					return err
				}
			}
		}

		// The unique index would refuse a duplicate as well; checking first
		// gives a clear reason for the log.
		exists, err := store.CredentialIDExists(txApp, m.names, encodeBytes(credential.ID))
		if err != nil {
			return err
		}
		if exists {
			return errCredentialExists
		}

		// Checked again here, inside the transaction: two registrations may
		// have been started while the user was one below the limit.
		count, err := store.CountCredentials(txApp, m.names, collection.Id, record.Id)
		if err != nil {
			return err
		}
		if count >= m.cfg.MaxCredentialsPerUser {
			return errCredentialLimit
		}

		credentials, err := txApp.FindCachedCollectionByNameOrId(m.names.Credentials)
		if err != nil {
			return err
		}

		saved = core.NewRecord(credentials)
		fillCredentialRecord(saved, record, credential, name)

		if err := txApp.Save(saved); err != nil {
			return err
		}

		err = m.onCredentialRegistered.Trigger(&CredentialRegisteredEvent{
			App:        txApp,
			Request:    e,
			Record:     record,
			Credential: saved,
		})
		if err != nil || used == nil {
			return asHookError(err)
		}

		return asHookError(m.onEnrollmentCompleted.Trigger(&EnrollmentCompletedEvent{
			App:        txApp,
			Request:    e,
			Record:     record,
			Enrollment: used,
			Credential: saved,
		}))
	})

	switch {
	case errors.Is(err, errCredentialExists), isEnrollmentFault(err):
		m.debugReason(e, "registration refused", collection, record.Id, err)
		return e.BadRequestError(msgRegisterFailed, nil)
	case errors.Is(err, errCredentialLimit):
		return e.BadRequestError(msgCredentialLimit, nil)
	case err != nil:
		return m.failure(e, err, msgRegisterFailed)
	}

	if enrollment == nil {
		return e.JSON(http.StatusOK, saved)
	}

	// PocketBase issues the token and applies the collection's auth rule and
	// MFA, exactly as after a passkey login.
	return apis.RecordAuthResponse(e, record, AuthMethod, nil)
}

// verifyRegistration finds the ceremony the response belongs to, uses its
// challenge up, and verifies the response. enrollmentID is the enrollment the
// request presented, or empty for a signed-in user.
func (m *Module) verifyRegistration(e *core.RequestEvent, collection *core.Collection, record *core.Record, enrollmentID string, response []byte) (*ceremony.Credential, error) {
	challenge, err := ceremony.ChallengeOf(response)
	if err != nil {
		return nil, err
	}

	var session ceremony.Session

	stored, err := store.ConsumeChallenge(e.App, m.names, challenge, store.ChallengeRegistration, collection.Id, &session)
	if err != nil {
		return nil, err
	}

	// A registration challenge belongs to the user it was issued to, and to
	// the way it was started: a challenge issued for an enrollment token
	// cannot be finished without that token, nor the other way round.
	if stored.RecordRef != record.Id || stored.EnrollmentRef != enrollmentID {
		return nil, store.ErrChallengeMismatch
	}

	user, err := m.ceremonyUser(e.App, record)
	if err != nil {
		return nil, err
	}

	return m.ceremonies.FinishRegistration(user, session, response)
}

// enrollmentAndUser resolves a presented enrollment token to its usable
// enrollment and the user it was issued for.
func (m *Module) enrollmentAndUser(app core.App, collection *core.Collection, presented string) (enrollment, record *core.Record, err error) {
	enrollment, err = m.findEnrollment(app, collection, presented)
	if err != nil {
		return nil, nil, err
	}

	record, err = app.FindRecordById(collection, enrollment.GetString(store.FieldRecordRef))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, store.ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	return enrollment, record, nil
}

// enrollmentRefused answers a request whose enrollment token cannot be used.
// The response is the same whatever the reason.
func (m *Module) enrollmentRefused(e *core.RequestEvent, collection *core.Collection, err error) error {
	if !isEnrollmentFault(err) {
		return e.InternalServerError("", err)
	}

	m.debugReason(e, "enrollment token refused", collection, "", err)

	return e.BadRequestError(msgRegisterFailed, nil)
}
