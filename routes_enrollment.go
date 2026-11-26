package passkeys

import (
	"net/http"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// statusBody is the request body of enrollment/status.
type statusBody struct {
	Token string `json:"token"`

	// BindingSecret is required once the token is bound to a browser.
	BindingSecret string `json:"bindingSecret"`
}

// handleEnrollmentStatus tells whether an enrollment token can still be used,
// so that a page can say "this link has expired" before it asks for a passkey.
//
// It never uses the token up: looking is not using. Every token that cannot
// be used gets the same answer, whether it is unknown, expired, used, revoked,
// issued for another collection or bound to another browser.
//
// For a token with the binding option, the first call binds it and returns
// the binding secret, once.
func (m *Module) handleEnrollmentStatus(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	var body statusBody
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("", nil)
	}

	var bindingSecret string

	enrollment, record, err := m.enrollmentAndUser(e.App, collection, body.Token)
	if err == nil {
		err = m.checkBinding(e, enrollment, record, body.BindingSecret)
	}
	if err == nil {
		bindingSecret, err = m.bindOnFirstUse(e, enrollment, record)
	}
	if isEnrollmentFault(err) {
		return e.JSON(http.StatusOK, map[string]any{"valid": false})
	}
	if err != nil {
		return e.InternalServerError("", err)
	}

	status := map[string]any{
		"valid":     true,
		"purpose":   enrollment.GetString(store.FieldPurpose),
		"expiresAt": enrollment.GetDateTime(store.FieldExpiresAt),
	}
	if bindingSecret != "" {
		status["bindingSecret"] = bindingSecret
	}

	return e.JSON(http.StatusOK, status)
}
