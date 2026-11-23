package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

// EnrollmentRetention is how long an enrollment row is kept after it
// expired, whether it was used, revoked or neither. Until then it is there
// for audit; it cannot be used again.
const EnrollmentRetention = 30 * 24 * time.Hour

// CleanupResult counts the rows removed by [Cleanup].
type CleanupResult struct {
	Challenges  int
	StepUps     int
	Enrollments int
}

// Cleanup removes rows that can no longer be used: expired challenges,
// expired step-up tokens, and enrollments past their retention. It frees
// space only; expiry itself is enforced when a row is used. A failure in one
// collection does not stop the others.
func Cleanup(app core.App, names Names) (CleanupResult, error) {
	var (
		result CleanupResult
		errs   []error
	)

	now := time.Now()

	var err error

	if result.Challenges, err = deleteWhereBefore(app, names.Challenges, FieldExpiresAt, now); err != nil {
		errs = append(errs, err)
	}
	if result.StepUps, err = deleteWhereBefore(app, names.StepUps, FieldExpiresAt, now); err != nil {
		errs = append(errs, err)
	}
	if result.Enrollments, err = deleteWhereBefore(app, names.Enrollments, FieldExpiresAt, now.Add(-EnrollmentRetention)); err != nil {
		errs = append(errs, err)
	}

	return result, errors.Join(errs...)
}

// deleteWhereBefore deletes the records of a collection whose date field is
// at or before the given moment and returns how many were deleted.
func deleteWhereBefore(app core.App, collection, field string, moment time.Time) (int, error) {
	limit, err := types.ParseDateTime(moment)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup of %s: %w", collection, err)
	}

	records, err := app.FindAllRecords(collection, dbx.NewExp(
		"[["+field+"]] <= {:limit}", dbx.Params{"limit": limit.String()},
	))
	if err != nil {
		return 0, fmt.Errorf("store: cleanup of %s: %w", collection, err)
	}

	deleted := 0

	for _, record := range records {
		if err := app.Delete(record); err != nil {
			return deleted, fmt.Errorf("store: cleanup of %s: %w", collection, err)
		}

		deleted++
	}

	return deleted, nil
}
