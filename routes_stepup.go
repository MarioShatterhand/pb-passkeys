package passkeys

import (
	"errors"
	"net/http"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/internal/ceremony"
	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// Messages of the step-up routes and of the routes that ask for a step-up.
const (
	// msgStepUpFailed is the one answer for every refused step-up ceremony.
	msgStepUpFailed = "Failed to confirm with a passkey."

	// msgStepUpRequired is the one answer for a request that needs a step-up
	// token and came without one, or with one that is unknown, used, expired
	// or somebody else's. Clients react to it by running a step-up.
	msgStepUpRequired = "This action must be confirmed with a passkey."
)

var errStepUpWrongUser = errors.New("step-up token belongs to another user")

// handleStepUpOptions starts a step-up: a fresh passkey assertion by the
// signed-in user, asked for before a sensitive action.
func (m *Module) handleStepUpOptions(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}

	user, err := m.ceremonyUser(e.App, record)
	if err != nil {
		return e.InternalServerError("", err)
	}

	started, err := m.ceremonies.BeginStepUp(user)
	if errors.Is(err, ceremony.ErrNoCredentials) {
		return e.BadRequestError(msgStepUpFailed, nil)
	}
	if err != nil {
		return e.InternalServerError("", err)
	}

	err = store.SaveChallenge(e.App, m.names, store.Challenge{
		Value:         started.Challenge,
		Type:          store.ChallengeStepUp,
		CollectionRef: collection.Id,
		RecordRef:     record.Id,
		SessionData:   started.Session,
		ExpiresAt:     started.ExpiresAt,
	}, m.cfg.MaxPendingChallenges)
	if errors.Is(err, store.ErrTooManyChallenges) {
		return e.TooManyRequestsError(msgTooManyPending, nil)
	}
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, started.Options)
}

// handleStepUpVerify finishes a step-up and answers with a single-use token
// that the client passes on with the sensitive request.
func (m *Module) handleStepUpVerify(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}

	var body verifyBody
	if err := e.BindBody(&body); err != nil || len(body.Credential) == 0 {
		return e.BadRequestError(msgStepUpFailed, nil)
	}

	credential, err := m.verifyStepUp(e, collection, record, body.Credential)
	if err != nil {
		if isClientFault(err) || errors.Is(err, errSignCountRejected) {
			m.debugReason(e, "step-up refused", collection, record.Id, err)
			return e.BadRequestError(msgStepUpFailed, nil)
		}

		return e.InternalServerError("", err)
	}

	token, err := recovery.NewToken()
	if err != nil {
		return e.InternalServerError("", err)
	}

	expiresAt := time.Now().Add(m.cfg.StepUp.TTL)

	err = store.SaveStepUp(e.App, m.names, store.StepUp{
		CollectionRef: collection.Id,
		RecordRef:     record.Id,
		CredentialRef: credential.Id,
		TokenHash:     token.Hash(),
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		return e.InternalServerError("", err)
	}

	expires, err := types.ParseDateTime(expiresAt)
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, map[string]any{
		"stepUpToken": token.Reveal(),
		"expiresAt":   expires,
	})
}

// verifyStepUp finds the ceremony the response belongs to, uses its challenge
// up, verifies the assertion against the passkeys of the signed-in user, and
// returns the record of the passkey that signed.
func (m *Module) verifyStepUp(e *core.RequestEvent, collection *core.Collection, record *core.Record, response []byte) (*core.Record, error) {
	challenge, err := ceremony.ChallengeOf(response)
	if err != nil {
		return nil, err
	}

	var session ceremony.Session

	stored, err := store.ConsumeChallenge(e.App, m.names, challenge, store.ChallengeStepUp, collection.Id, &session)
	if err != nil {
		return nil, err
	}

	// A step-up challenge belongs to the user it was issued to.
	if stored.RecordRef != record.Id {
		return nil, store.ErrChallengeMismatch
	}

	user, err := m.ceremonyUser(e.App, record)
	if err != nil {
		return nil, err
	}

	// The assertion must come from a passkey of this very user: another
	// account's passkey, however valid, is refused here.
	result, err := m.ceremonies.FinishStepUp(user, session, response)
	if err != nil {
		return nil, err
	}

	credential, err := store.FindCredential(e.App, m.names, collection.Id, encodeBytes(result.Credential.ID))
	if err != nil {
		return nil, err
	}
	if credential.GetString(store.FieldRecordRef) != record.Id {
		return nil, store.ErrCredentialNotFound
	}

	if err := m.acceptAssertion(e, record, credential, result); err != nil {
		return nil, err
	}

	return credential, nil
}

// requireStepUp uses up the step-up token a request presented and checks that
// it was issued to the signed-in user. It returns the step-up, which names
// the passkey that signed. When the token is missing or not acceptable, the
// returned error is the response for the client.
//
// app is where the token is deleted: pass the transaction when the step-up
// must be used up together with the action it permits.
func (m *Module) requireStepUp(e *core.RequestEvent, app core.App, collection *core.Collection, record *core.Record, presented string) (*store.StepUp, error) {
	stepUp, err := m.consumeStepUp(app, collection, record, presented)
	if err == nil {
		return stepUp, nil
	}

	if !isStepUpFault(err) {
		return nil, e.InternalServerError("", err)
	}

	m.debugReason(e, "step-up token refused", collection, record.Id, err)

	return nil, e.ForbiddenError(msgStepUpRequired, nil)
}

func (m *Module) consumeStepUp(app core.App, collection *core.Collection, record *core.Record, presented string) (*store.StepUp, error) {
	token, ok := recovery.ParseToken(presented)
	if !ok {
		return nil, store.ErrStepUpNotFound
	}

	stepUp, err := store.ConsumeStepUp(app, m.names, token.Hash())
	if err != nil {
		return nil, err
	}

	if !token.Matches(stepUp.TokenHash) || stepUp.CollectionRef != collection.Id || stepUp.RecordRef != record.Id {
		return nil, errStepUpWrongUser
	}

	return stepUp, nil
}

// isStepUpFault reports whether err means the presented step-up token cannot
// be used.
func isStepUpFault(err error) bool {
	return errors.Is(err, store.ErrStepUpNotFound) ||
		errors.Is(err, store.ErrStepUpExpired) ||
		errors.Is(err, errStepUpWrongUser)
}
