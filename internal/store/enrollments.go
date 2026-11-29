package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

// Errors about enrollments. A client must never be told which one applied.
var (
	// ErrEnrollmentNotFound means no enrollment matches the lookup.
	ErrEnrollmentNotFound = errors.New("store: enrollment not found")

	// ErrEnrollmentExpired means the enrollment's lifetime is over.
	ErrEnrollmentExpired = errors.New("store: enrollment expired")

	// ErrEnrollmentConsumed means the enrollment was already used.
	ErrEnrollmentConsumed = errors.New("store: enrollment already used")

	// ErrEnrollmentRevoked means the enrollment was revoked, by the
	// application or by reaching its limit of failed attempts.
	ErrEnrollmentRevoked = errors.New("store: enrollment revoked")
)

// NewEnrollment describes an enrollment to create.
type NewEnrollment struct {
	CollectionRef  string
	RecordRef      string
	TokenHash      string
	Purpose        string
	ExpiresAt      time.Time
	MaxAttempts    int
	RevokeExisting bool
	CreatedBy      string
	Meta           map[string]any

	// BindToFirstDevice makes the enrollment usable only by the browser
	// that used it first, see [BindEnrollment].
	BindToFirstDevice bool
}

// CreateEnrollment stores a new enrollment and returns its record.
func CreateEnrollment(app core.App, names Names, n NewEnrollment) (*core.Record, error) {
	expiresAt, err := types.ParseDateTime(n.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("store: enrollment expiry: %w", err)
	}

	collection, err := app.FindCachedCollectionByNameOrId(names.Enrollments)
	if err != nil {
		return nil, fmt.Errorf("store: enrollments collection: %w", err)
	}

	record := core.NewRecord(collection)
	record.Set(FieldCollectionRef, n.CollectionRef)
	record.Set(FieldRecordRef, n.RecordRef)
	record.Set(FieldTokenHash, n.TokenHash)
	record.Set(FieldPurpose, n.Purpose)
	record.Set(FieldExpiresAt, expiresAt)
	record.Set(FieldAttempts, 0)
	record.Set(FieldMaxAttempts, n.MaxAttempts)
	record.Set(FieldRevokeExisting, n.RevokeExisting)
	record.Set(FieldCreatedBy, n.CreatedBy)
	record.Set(FieldBindToFirstDevice, n.BindToFirstDevice)
	if n.Meta != nil {
		record.Set(FieldMeta, n.Meta)
	}

	if err := app.Save(record); err != nil {
		return nil, fmt.Errorf("store: save enrollment: %w", err)
	}

	return record, nil
}

// FindEnrollmentByTokenHash returns the enrollment whose token has the given
// hash, in whatever state it is. Check it with [EnrollmentUsable].
func FindEnrollmentByTokenHash(app core.App, names Names, tokenHash string) (*core.Record, error) {
	if tokenHash == "" {
		return nil, ErrEnrollmentNotFound
	}

	record, err := app.FindFirstRecordByData(names.Enrollments, FieldTokenHash, tokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: find enrollment: %w", err)
	}

	return record, nil
}

// FindEnrollment returns the enrollment with the given record ID.
func FindEnrollment(app core.App, names Names, id string) (*core.Record, error) {
	if id == "" {
		return nil, ErrEnrollmentNotFound
	}

	record, err := app.FindRecordById(names.Enrollments, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: find enrollment: %w", err)
	}

	return record, nil
}

// EnrollmentUsable reports why an enrollment can no longer be used, or nil if
// it still can.
func EnrollmentUsable(record *core.Record, now time.Time) error {
	switch {
	case !record.GetDateTime(FieldConsumedAt).IsZero():
		return ErrEnrollmentConsumed
	case !record.GetDateTime(FieldRevokedAt).IsZero():
		return ErrEnrollmentRevoked
	case !now.Before(record.GetDateTime(FieldExpiresAt).Time()):
		return ErrEnrollmentExpired
	}

	return nil
}

// ReserveEnrollmentAttempt counts one verification attempt against a usable
// enrollment before the application's check runs. Counting first, and giving
// the attempt back with [ReleaseEnrollmentAttempt] when the check passes,
// means that requests sent in parallel cannot get more guesses than the limit
// allows: each must reserve its attempt in a transaction of its own.
//
// It returns the reason when the enrollment is not usable, and
// [ErrEnrollmentRevoked] when no attempt is left.
func ReserveEnrollmentAttempt(app core.App, names Names, id string) error {
	return app.RunInTransaction(func(txApp core.App) error {
		record, err := FindEnrollment(txApp, names, id)
		if err != nil {
			return err
		}

		if err := EnrollmentUsable(record, time.Now()); err != nil {
			return err
		}

		if record.GetInt(FieldAttempts) >= record.GetInt(FieldMaxAttempts) {
			return ErrEnrollmentRevoked
		}

		record.Set(FieldAttempts, record.GetInt(FieldAttempts)+1)

		return saveEnrollment(txApp, record)
	})
}

// ReleaseEnrollmentAttempt gives back an attempt reserved with
// [ReserveEnrollmentAttempt] after the application's check passed.
func ReleaseEnrollmentAttempt(app core.App, names Names, id string) error {
	return app.RunInTransaction(func(txApp core.App) error {
		record, err := FindEnrollment(txApp, names, id)
		if err != nil {
			return err
		}

		if attempts := record.GetInt(FieldAttempts); attempts > 0 {
			record.Set(FieldAttempts, attempts-1)
		}

		return saveEnrollment(txApp, record)
	})
}

// FailEnrollmentAttempt makes a reserved attempt count for good after the
// application's check failed. When the limit is reached the enrollment is
// revoked; revoked reports whether this call did that.
func FailEnrollmentAttempt(app core.App, names Names, id string) (revoked bool, err error) {
	err = app.RunInTransaction(func(txApp core.App) error {
		record, err := FindEnrollment(txApp, names, id)
		if err != nil {
			return err
		}

		if record.GetInt(FieldAttempts) < record.GetInt(FieldMaxAttempts) ||
			EnrollmentUsable(record, time.Now()) != nil {
			return nil
		}

		record.Set(FieldRevokedAt, types.NowDateTime())
		revoked = true

		return saveEnrollment(txApp, record)
	})

	return revoked, err
}

// RevokeEnrollment marks an enrollment revoked so that it can no longer be
// used. Revoking an enrollment that was already used or revoked changes
// nothing.
func RevokeEnrollment(app core.App, names Names, id string) error {
	return app.RunInTransaction(func(txApp core.App) error {
		record, err := FindEnrollment(txApp, names, id)
		if err != nil {
			return err
		}

		if !record.GetDateTime(FieldConsumedAt).IsZero() || !record.GetDateTime(FieldRevokedAt).IsZero() {
			return nil
		}

		record.Set(FieldRevokedAt, types.NowDateTime())

		return saveEnrollment(txApp, record)
	})
}

// ListEnrollments returns the enrollments of one user, oldest first, in
// whatever state: a row is kept after use, revocation or expiry until the
// cleanup job removes it.
func ListEnrollments(app core.App, names Names, collectionRef, recordRef string) ([]*core.Record, error) {
	records := []*core.Record{}

	err := app.RecordQuery(names.Enrollments).
		AndWhere(ownerExp(collectionRef, recordRef)).
		OrderBy("[["+FieldCreated+"]] ASC", "[[id]] ASC").
		All(&records)
	if err != nil {
		return nil, fmt.Errorf("store: list enrollments: %w", err)
	}

	return records, nil
}

// RevokeEnrollmentsOf revokes the enrollments of one user that can still be
// used and returns how many it revoked. With purposes, only enrollments with
// one of them are revoked. Finding and revoking run in one transaction, so no
// enrollment that existed when the call started stays usable.
func RevokeEnrollmentsOf(app core.App, names Names, collectionRef, recordRef string, purposes []string) (int, error) {
	revoked := 0

	err := app.RunInTransaction(func(txApp core.App) error {
		revoked = 0

		records, err := ListEnrollments(txApp, names, collectionRef, recordRef)
		if err != nil {
			return err
		}

		now := time.Now()

		for _, record := range records {
			if EnrollmentUsable(record, now) != nil {
				continue
			}
			if len(purposes) > 0 && !slices.Contains(purposes, record.GetString(FieldPurpose)) {
				continue
			}

			record.Set(FieldRevokedAt, types.NowDateTime())

			if err := saveEnrollment(txApp, record); err != nil {
				return err
			}

			revoked++
		}

		return nil
	})
	if err != nil {
		return 0, err
	}

	return revoked, nil
}

// ConsumeEnrollment reads the enrollment again, checks that it is still
// usable and marks it used. Call it inside the transaction that stores the
// new credential: write transactions are serialized, so of two registrations
// started with one token only the first to get here succeeds.
func ConsumeEnrollment(txApp core.App, names Names, id string) (*core.Record, error) {
	record, err := FindEnrollment(txApp, names, id)
	if err != nil {
		return nil, err
	}

	if err := EnrollmentUsable(record, time.Now()); err != nil {
		return nil, err
	}

	record.Set(FieldConsumedAt, types.NowDateTime())

	if err := saveEnrollment(txApp, record); err != nil {
		return nil, err
	}

	return record, nil
}

// BindEnrollment ties a usable enrollment that is not bound yet to a binding
// secret, of which bindingHash is the SHA-256. It reports whether this call
// did the binding: false means the enrollment was bound already, by an
// earlier or a concurrent call, and is left as it was. An enrollment is bound
// once and never again. Check and write run in one transaction, so of several
// concurrent first uses exactly one binds.
func BindEnrollment(app core.App, names Names, id, bindingHash string) (bound bool, err error) {
	if bindingHash == "" {
		return false, errors.New("store: empty binding hash")
	}

	err = app.RunInTransaction(func(txApp core.App) error {
		record, err := FindEnrollment(txApp, names, id)
		if err != nil {
			return err
		}

		if err := EnrollmentUsable(record, time.Now()); err != nil {
			return err
		}

		if record.GetString(FieldBindingHash) != "" {
			return nil
		}

		record.Set(FieldBindingHash, bindingHash)
		record.Set(FieldBoundAt, types.NowDateTime())
		bound = true

		return saveEnrollment(txApp, record)
	})
	if err != nil {
		return false, err
	}

	return bound, nil
}

func saveEnrollment(app core.App, record *core.Record) error {
	if err := app.Save(record); err != nil {
		return fmt.Errorf("store: save enrollment: %w", err)
	}

	return nil
}

// DeleteRecoveryCodesOf removes every recovery code of one user and returns
// how many were removed.
func DeleteRecoveryCodesOf(app core.App, names Names, collectionRef, recordRef string) (int, error) {
	return deleteOwned(app, names.RecoveryCodes, collectionRef, recordRef)
}

// DeleteEnrollmentsOf removes every enrollment of one user, in whatever
// state, and returns how many were removed. It is for the deletion of the
// user record itself.
func DeleteEnrollmentsOf(app core.App, names Names, collectionRef, recordRef string) (int, error) {
	return deleteOwned(app, names.Enrollments, collectionRef, recordRef)
}

// deleteOwned deletes the records of a collection that belong to one user.
func deleteOwned(app core.App, collection, collectionRef, recordRef string) (int, error) {
	records, err := app.FindAllRecords(collection, ownerExp(collectionRef, recordRef))
	if err != nil {
		return 0, fmt.Errorf("store: list %s: %w", collection, err)
	}

	deleted := 0

	for _, record := range records {
		if err := app.Delete(record); err != nil {
			return deleted, fmt.Errorf("store: delete from %s: %w", collection, err)
		}

		deleted++
	}

	return deleted, nil
}
