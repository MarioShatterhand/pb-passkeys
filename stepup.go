package passkeys

import (
	"errors"
	"fmt"
	"time"

	"github.com/pocketbase/pocketbase/core"
)

// ErrStepUpRequired is returned by [Module.ConsumeStepUp] when the presented
// step-up token cannot be accepted: it is missing, malformed, unknown,
// already used, expired, or was issued to another user. The reasons are not
// told apart on purpose, so that an application cannot pass the difference on
// to a client by accident.
var ErrStepUpRequired = errors.New("passkeys: step-up required")

// StepUp is an accepted step-up: the proof that a user has just confirmed
// with one of their passkeys.
type StepUp struct {
	// CredentialRecordID is the ID of the record in the credentials
	// collection of the passkey that signed. The passkey may have been
	// deleted since.
	CredentialRecordID string

	// ExpiresAt is when the token would have stopped working. The moment of
	// the confirmation is ExpiresAt minus Config.StepUp.TTL.
	ExpiresAt time.Time
}

// ConsumeStepUp uses up a step-up token and reports whether it proves that
// record has just confirmed with a passkey. It lets an application require
// that confirmation in routes of its own, the way the module does before it
// adds or deletes a passkey: the client runs step-up/options and
// step-up/verify and sends the stepUpToken it got in the JSON body of the
// application's request, never in a URL.
//
// record is the signed-in user, normally e.Auth of the request. token is what
// the client sent. Every token that cannot be accepted gives
// [ErrStepUpRequired], to which a route should answer the way the module's
// own routes do: 403 without saying more. Any other error is a failure of
// the call itself, not a statement about the token.
//
// A token works once. It is deleted when it is presented, whoever presents it
// and whether or not it is accepted, and of several concurrent calls with the
// same token at most one succeeds. A token is not tied to an action: one that
// a client got for an application route is also accepted by the module's
// routes, and the other way round, until one of them uses it up.
//
// app is the application or a transaction. With a transaction the deletion is
// part of it, so the token is used up exactly when the action it permits
// takes effect; if the transaction is rolled back, the token is still there.
// A route that wants a refused token to stay used up must not roll back
// because of the refusal.
func (m *Module) ConsumeStepUp(app core.App, record *core.Record, token string) (*StepUp, error) {
	if app == nil || record == nil || record.IsNew() || !m.isPasskeyCollection(record.Collection()) {
		return nil, errors.New("passkeys: consume step-up: record must be a saved record of one of Config.AuthCollections")
	}

	stepUp, err := m.consumeStepUp(app, record.Collection(), record, token)
	if err != nil {
		if isStepUpFault(err) {
			return nil, ErrStepUpRequired
		}

		return nil, fmt.Errorf("passkeys: consume step-up: %w", err)
	}

	return &StepUp{
		CredentialRecordID: stepUp.CredentialRef,
		ExpiresAt:          stepUp.ExpiresAt,
	}, nil
}
