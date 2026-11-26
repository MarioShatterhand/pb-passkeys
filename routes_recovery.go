package passkeys

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/dbutils"
	"github.com/pocketbase/pocketbase/tools/hook"
	"github.com/pocketbase/pocketbase/tools/types"

	"github.com/MarioShatterhand/pb-passkeys/internal/recovery"
	"github.com/MarioShatterhand/pb-passkeys/internal/store"
)

// PurposeRecoveryCode is the purpose of the enrollment token that a redeemed
// recovery code is exchanged for. Hooks see it in Enrollment.Purpose.
const PurposeRecoveryCode = "recovery_code"

// Messages of the recovery code routes.
const (
	// msgRecoveryFailed is the one answer for every refused redeem: unknown
	// user, unknown code, wrong code, used code.
	msgRecoveryFailed = "Failed to redeem the recovery code."

	msgRecoveryCodesFailed = "Failed to generate recovery codes."
)

// Why a recovery code was refused, for [RecoveryCodeRejectedEvent]. These
// never reach the client.
const (
	reasonRecoveryMalformed   = "malformed request"
	reasonRecoveryUnknownUser = "unknown user"
	reasonRecoveryUnknownCode = "unknown code"
	reasonRecoveryWrongCode   = "wrong code"
	reasonRecoveryUsedCode    = "code already used"
)

// maxIdentityLength bounds the identity sent to recovery/redeem.
const maxIdentityLength = 255

// selectorRetries is how often a set of new codes is generated again because
// one of its selectors was taken. With 30 random bits per selector a single
// retry is already rare.
const selectorRetries = 3

// RecoveryCodesGeneratedEvent is passed to the
// [Module.OnRecoveryCodesGenerated] hook. It does not carry the codes.
type RecoveryCodesGeneratedEvent struct {
	hook.Event

	// App is the transaction the codes were stored in.
	App core.App

	// Request is the HTTP request that generated the codes.
	Request *core.RequestEvent

	// Record is the user the codes belong to.
	Record *core.Record

	// Count is the number of codes in the new set.
	Count int
}

// RecoveryCodeRedeemedEvent is passed to the [Module.OnRecoveryCodeRedeemed] hook.
type RecoveryCodeRedeemedEvent struct {
	hook.Event

	// App is the transaction the code was used in.
	App core.App

	// Request is the HTTP request that redeemed the code. Its sender is not
	// signed in.
	Request *core.RequestEvent

	// Record is the user whose code was redeemed.
	Record *core.Record

	// Remaining is the number of unused codes the user has left.
	Remaining int

	// EnrollmentID identifies the enrollment token the code was exchanged
	// for, for [Module.RevokeEnrollment] and for audit.
	EnrollmentID string
}

// RecoveryCodeRejectedEvent is passed to the [Module.OnRecoveryCodeRejected] hook.
type RecoveryCodeRejectedEvent struct {
	hook.Event
	*core.RequestEvent

	// Collection is the auth collection of the route.
	Collection *core.Collection

	// Record is the user named by the identity in the request, or nil when
	// there is no such user.
	Record *core.Record

	// Reason says why the code was refused. It is meant for logs and
	// alerting and must not be shown to the client.
	Reason string
}

// OnRecoveryCodesGenerated fires after a user replaced their recovery codes
// with a new set, inside the same database transaction. Returning an error
// instead of calling e.Next() rolls the change back and the user keeps the
// old set.
func (m *Module) OnRecoveryCodesGenerated() *hook.Hook[*RecoveryCodesGeneratedEvent] {
	return m.onRecoveryCodesGenerated
}

// OnRecoveryCodeRedeemed fires after a recovery code was exchanged for an
// enrollment token, inside the same database transaction. Returning an error
// instead of calling e.Next() rolls it back and the code stays unused. This
// is the place to tell the user that a code was used and how many are left.
func (m *Module) OnRecoveryCodeRedeemed() *hook.Hook[*RecoveryCodeRedeemedEvent] {
	return m.onRecoveryCodeRedeemed
}

// OnRecoveryCodeRejected fires for every refused attempt to redeem a recovery
// code. The client always gets the same generic answer; this hook is where
// the reason is available, for alerting or for a log line that tools such as
// fail2ban can read. An error returned by a handler is only logged.
func (m *Module) OnRecoveryCodeRejected() *hook.Hook[*RecoveryCodeRejectedEvent] {
	return m.onRecoveryCodeRejected
}

// startHasher prepares Argon2id for recovery codes. It runs at startup, and
// only when recovery codes are on, because it computes the dummy hash, which
// takes as long as one verification.
func (m *Module) startHasher() error {
	if !m.cfg.RecoveryCodes.Enabled {
		return nil
	}

	hasher, err := recovery.NewHasher(m.argon2id, m.cfg.RecoveryCodes.MaxConcurrentHashes)
	if err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}

	m.hasher = hasher

	return nil
}

// handleRecoveryCodesGenerate gives the signed-in user a new set of recovery
// codes after a step-up. The codes are in the response and nowhere else: the
// database gets their hashes. The previous set stops working.
func (m *Module) handleRecoveryCodesGenerate(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}

	var body struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError(msgRecoveryCodesFailed, nil)
	}

	// The step-up is used up before the hashing starts. Hashing takes a
	// moment and must not run inside a write transaction, which would hold
	// up every other write of the application.
	if _, err := m.requireStepUp(e, e.App, collection, record, body.StepUpToken); err != nil {
		return err
	}

	for range selectorRetries {
		codes, rows, err := m.newRecoveryCodes(e)
		if err != nil {
			return e.InternalServerError("", err)
		}

		err = e.App.RunInTransaction(func(txApp core.App) error {
			if err := store.ReplaceRecoveryCodes(txApp, m.names, collection.Id, record.Id, rows); err != nil {
				return err
			}

			return asHookError(m.onRecoveryCodesGenerated.Trigger(&RecoveryCodesGeneratedEvent{
				App:     txApp,
				Request: e,
				Record:  record,
				Count:   len(rows),
			}))
		})
		if errors.Is(err, store.ErrSelectorTaken) {
			continue
		}
		if err != nil {
			return m.failure(e, err, msgRecoveryCodesFailed)
		}

		return e.JSON(http.StatusOK, map[string]any{"codes": codes})
	}

	return e.InternalServerError("", errors.New("passkeys: no free recovery code selectors"))
}

// newRecoveryCodes generates a set of codes and returns them twice: as the
// text for the response and as the rows to store.
func (m *Module) newRecoveryCodes(e *core.RequestEvent) ([]string, []store.NewRecoveryCode, error) {
	count := m.cfg.RecoveryCodes.Count
	shown := make([]string, 0, count)
	rows := make([]store.NewRecoveryCode, 0, count)
	taken := map[string]bool{}

	for len(rows) < count {
		code, err := recovery.NewCode()
		if err != nil {
			return nil, nil, err
		}
		if taken[code.Selector()] {
			continue
		}

		hash, err := m.hasher.Hash(e.Request.Context(), code)
		if err != nil {
			return nil, nil, err
		}

		taken[code.Selector()] = true
		shown = append(shown, code.Reveal())
		rows = append(rows, store.NewRecoveryCode{Selector: code.Selector(), CodeHash: hash})
	}

	return shown, rows, nil
}

// handleRecoveryCodesStatus tells the signed-in user how many recovery codes
// they have and how many are unused. Nothing else about the codes can be read.
func (m *Module) handleRecoveryCodesStatus(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	record, err := m.routeUser(e, collection)
	if err != nil {
		return err
	}

	total, remaining, err := store.CountRecoveryCodes(e.App, m.names, collection.Id, record.Id)
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, map[string]any{"total": total, "remaining": remaining})
}

// handleRecoveryRedeem exchanges a recovery code for a short-lived enrollment
// token. It never signs anyone in: the token only lets its holder register a
// new passkey.
//
// The route is public, so every refusal looks the same and costs the same:
// one Argon2id hash, against the stored hash when the identity and the
// selector lead to one, and against a dummy otherwise. Only a request that
// is not well-formed is refused before the hash; whether it is well-formed
// does not depend on anything the server knows.
func (m *Module) handleRecoveryRedeem(e *core.RequestEvent) error {
	collection, err := m.routeCollection(e)
	if err != nil {
		return err
	}

	var body struct {
		Identity string `json:"identity"`
		Code     string `json:"code"`
	}
	if err := e.BindBody(&body); err != nil {
		return m.recoveryRejected(e, collection, nil, reasonRecoveryMalformed)
	}

	identity := strings.TrimSpace(body.Identity)
	code, ok := recovery.ParseCode(body.Code)

	if !ok || identity == "" || len(identity) > maxIdentityLength {
		return m.recoveryRejected(e, collection, nil, reasonRecoveryMalformed)
	}

	user, err := findByIdentity(e.App, collection, identity)
	if err != nil {
		return e.InternalServerError("", err)
	}

	row, err := store.FindRecoveryCode(e.App, m.names, code.Selector())
	if err != nil && !errors.Is(err, store.ErrRecoveryCodeNotFound) {
		return e.InternalServerError("", err)
	}

	var (
		storedHash string
		reason     string
	)

	switch {
	case user == nil:
		reason = reasonRecoveryUnknownUser
	case row == nil ||
		row.GetString(store.FieldCollectionRef) != collection.Id ||
		row.GetString(store.FieldRecordRef) != user.Id:
		// A code of somebody else is an unknown code for this user.
		reason = reasonRecoveryUnknownCode
	default:
		storedHash = row.GetString(store.FieldCodeHash)
	}

	// The one hash of this request. With no stored hash it runs against the dummy.
	matches, err := m.hasher.Verify(e.Request.Context(), code, storedHash)
	if err != nil {
		// The client went away while waiting for a free slot.
		return e.BadRequestError(msgRecoveryFailed, nil)
	}

	switch {
	case reason != "":
	case !matches:
		reason = reasonRecoveryWrongCode
	case !row.GetDateTime(store.FieldUsedAt).IsZero():
		reason = reasonRecoveryUsedCode
	}

	if reason != "" {
		return m.recoveryRejected(e, collection, user, reason)
	}

	var issued *IssuedEnrollment

	err = e.App.RunInTransaction(func(txApp core.App) error {
		// Checked again here, under the write lock: of two requests with the
		// same code only one gets past this line.
		if err := store.UseRecoveryCode(txApp, m.names, row.Id); err != nil {
			return err
		}

		var err error

		issued, err = m.IssueEnrollment(txApp, EnrollmentRequest{
			Record:  user,
			Purpose: PurposeRecoveryCode,
			TTL:     m.cfg.RecoveryCodes.EnrollmentTTL,
			// A recovery code adds a passkey; it does not remove the others.
			RevokeExisting: false,
		})
		if err != nil {
			return err
		}

		_, remaining, err := store.CountRecoveryCodes(txApp, m.names, collection.Id, user.Id)
		if err != nil {
			return err
		}

		return asHookError(m.onRecoveryCodeRedeemed.Trigger(&RecoveryCodeRedeemedEvent{
			App:          txApp,
			Request:      e,
			Record:       user,
			Remaining:    remaining,
			EnrollmentID: issued.ID,
		}))
	})
	if errors.Is(err, store.ErrRecoveryCodeUsed) || errors.Is(err, store.ErrRecoveryCodeNotFound) {
		return m.recoveryRejected(e, collection, user, reasonRecoveryUsedCode)
	}
	if err != nil {
		return m.failure(e, err, msgRecoveryFailed)
	}

	expires, err := types.ParseDateTime(issued.ExpiresAt)
	if err != nil {
		return e.InternalServerError("", err)
	}

	return e.JSON(http.StatusOK, map[string]any{
		"enrollmentToken": issued.Token,
		"expiresAt":       expires,
	})
}

// recoveryRejected fires OnRecoveryCodeRejected, logs the reason, and returns
// the generic error. Neither the identity nor any part of the code is logged.
func (m *Module) recoveryRejected(e *core.RequestEvent, collection *core.Collection, record *core.Record, reason string) error {
	recordID := ""
	if record != nil {
		recordID = record.Id
	}

	e.App.Logger().Debug("passkeys: recovery code refused",
		"reason", reason,
		"collection", collection.Name,
		"record", recordID,
	)

	hookErr := m.onRecoveryCodeRejected.Trigger(&RecoveryCodeRejectedEvent{
		RequestEvent: e,
		Collection:   collection,
		Record:       record,
		Reason:       reason,
	})
	if hookErr != nil {
		e.App.Logger().Warn("passkeys: recovery code rejected hook returned an error", "error", hookErr.Error())
	}

	return e.BadRequestError(msgRecoveryFailed, nil)
}

// findByIdentity returns the record of an auth collection that the identity
// names, or nil. What counts as an identity is the collection's own setting,
// the same fields PocketBase accepts for a password login (the email by
// default). A field without a unique index is skipped: it cannot name one
// record.
func findByIdentity(app core.App, collection *core.Collection, identity string) (*core.Record, error) {
	for _, field := range collection.PasswordAuth.IdentityFields {
		index, ok := dbutils.FindSingleColumnUniqueIndex(collection.Indexes, field)
		if !ok {
			continue
		}

		var expr dbx.Expression = dbx.HashExp{field: identity}
		if strings.EqualFold(index.Columns[0].Collate, "nocase") {
			expr = dbx.NewExp("[["+field+"]] = {:identity} COLLATE NOCASE", dbx.Params{"identity": identity})
		}

		record := &core.Record{}

		err := app.RecordQuery(collection).AndWhere(expr).Limit(1).One(record)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("passkeys: find record by %s: %w", field, err)
		}

		return record, nil
	}

	return nil, nil
}
