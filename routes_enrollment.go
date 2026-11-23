package passkeys

import (
	"net/http"

	"github.com/pocketbase/pocketbase/core"

	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// statusBody is the request body of enrollment/status.
type statusBody struct {
	Token string `json:"token"`
}

// handleEnrollmentStatus tells whether an enrollment token can still be used,
// so that a page can say "this link has expired" before it asks for a passkey.
//
// It never changes the token: looking is not using. Every token that cannot
// be used gets the same answer, whether it is unknown, expired, used, revoked
// or issued for another collection.
func (m *Module) handleEnrollmentStatus(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	var body statusBody
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("", nil)
	}

	enrollment, _, err := m.enrollmentAndUser(e.App, collection, body.Token)
	if isEnrollmentFault(err) {
		return e.JSON(http.StatusOK, map[string]any{"valid": false})
	}
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, map[string]any{
		"valid":     true,
		"purpose":   enrollment.GetString(store.FieldPurpose),
		"expiresAt": enrollment.GetDateTime(store.FieldExpiresAt),
	})
}
