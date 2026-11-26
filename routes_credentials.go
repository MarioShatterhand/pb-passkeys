package passkeys

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// deleteBody is the body of credentials/delete.
type deleteBody struct {
	// ID is the record ID of the passkey in the credentials collection.
	ID string `json:"id"`

	StepUpToken string `json:"stepUpToken"`
}

// syncDeleteRule opens or closes the delete rule of the credentials
// collection to match StepUp.ForCredentialDelete. It runs on every start, so
// changing the option and restarting is all it takes, in either direction.
func (m *Module) syncDeleteRule(app core.App) error {
	closed := m.cfg.StepUp.ForCredentialDelete != StepUpDeleteOff

	changed, err := store.SyncCredentialsDeleteRule(app, m.names, closed)
	if err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}

	switch {
	case changed && closed:
		app.Logger().Info(
			"passkeys: closed the delete rule of the credentials collection: deleting a passkey needs a step-up and goes through credentials/delete",
			"collection", m.names.Credentials,
		)
	case changed:
		app.Logger().Info(
			"passkeys: reopened the delete rule of the credentials collection: users delete their own passkeys through the collection API",
			"collection", m.names.Credentials,
		)
	}

	return nil
}

// handleCredentialDelete deletes one passkey of the signed-in user after a
// step-up. It is the only way for a user to delete a passkey when
// StepUp.ForCredentialDelete is on.
//
// Everything runs in one transaction: the step-up token is used up, the
// passkey is checked to belong to the user, the rules are applied, the
// passkey is deleted and OnCredentialDeleted fires. PocketBase serializes
// write transactions, so two requests cannot both pass the "last passkey"
// check, and one step-up token cannot delete two passkeys.
func (m *Module) handleCredentialDelete(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}

	var body deleteBody
	if err := e.BindBody(&body); err != nil || body.ID == "" {
		return e.BadRequestError(msgDeleteFailed, nil)
	}

	// A refusal is kept apart from a failure. A refused request still
	// commits, so that the step-up token it presented stays used up; a
	// failure rolls everything back.
	var refusal error

	err = e.App.RunInTransaction(func(txApp core.App) error {
		stepUp, err := m.requireStepUp(e, txApp, collection, record, body.StepUpToken)
		if err != nil {
			refusal = err
			return nil
		}

		// A passkey of somebody else gets the same answer as one that does
		// not exist.
		credential, err := txApp.FindRecordById(m.names.Credentials, body.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil ||
			credential.GetString(store.FieldCollectionRef) != collection.Id ||
			credential.GetString(store.FieldRecordRef) != record.Id {
			refusal = e.NotFoundError("", nil)
			return nil
		}

		// Signing with another passkey also shows that the user still has one
		// that works.
		if m.cfg.StepUp.ForCredentialDelete == StepUpDeleteOtherCredential && stepUp.CredentialRef == credential.Id {
			refusal = e.ForbiddenError(msgStepUpOtherCredential, nil)
			return nil
		}

		if !m.cfg.AllowDeleteLastCredential {
			count, err := store.CountCredentials(txApp, m.names, collection.Id, record.Id)
			if err != nil {
				return err
			}
			if count <= 1 {
				refusal = e.BadRequestError(msgLastCredential, nil)
				return nil
			}
		}

		if err := txApp.Delete(credential); err != nil {
			return err
		}

		return asHookError(m.onCredentialDeleted.Trigger(&CredentialDeletedEvent{
			App:        txApp,
			Request:    e,
			Record:     record,
			Credential: credential,
		}))
	})
	if err != nil {
		return m.failure(e, err, msgDeleteFailed)
	}
	if refusal != nil {
		return refusal
	}

	return e.NoContent(http.StatusNoContent)
}
