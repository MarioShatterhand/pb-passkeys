package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

// Errors about recovery codes. A client must never be told which one applied.
var (
	// ErrRecoveryCodeNotFound means no recovery code has that selector.
	ErrRecoveryCodeNotFound = errors.New("store: recovery code not found")

	// ErrRecoveryCodeUsed means the recovery code was already redeemed.
	ErrRecoveryCodeUsed = errors.New("store: recovery code already used")

	// ErrSelectorTaken means a new recovery code has the selector of an
	// existing one. The caller generates new codes and tries again.
	ErrSelectorTaken = errors.New("store: recovery code selector is taken")
)

// NewRecoveryCode is one code of a set to store: its public selector and the
// hash of its secret verifier. The code itself is never stored.
type NewRecoveryCode struct {
	Selector string
	CodeHash string
}

// ReplaceRecoveryCodes deletes every recovery code of a user and stores a
// new set, in one transaction: at no moment does the user have two sets.
//
// It returns [ErrSelectorTaken], and changes nothing, when one of the new
// selectors is in use by another code.
func ReplaceRecoveryCodes(app core.App, names Names, collectionRef, recordRef string, codes []NewRecoveryCode) error {
	return app.RunInTransaction(func(txApp core.App) error {
		collection, err := txApp.FindCachedCollectionByNameOrId(names.RecoveryCodes)
		if err != nil {
			return fmt.Errorf("store: recovery codes collection: %w", err)
		}

		if _, err := DeleteRecoveryCodesOf(txApp, names, collectionRef, recordRef); err != nil {
			return err
		}

		for _, code := range codes {
			_, err := txApp.FindFirstRecordByData(names.RecoveryCodes, FieldSelector, code.Selector)
			if err == nil {
				return ErrSelectorTaken
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("store: look up selector: %w", err)
			}

			record := core.NewRecord(collection)
			record.Set(FieldCollectionRef, collectionRef)
			record.Set(FieldRecordRef, recordRef)
			record.Set(FieldSelector, code.Selector)
			record.Set(FieldCodeHash, code.CodeHash)

			if err := txApp.Save(record); err != nil {
				return fmt.Errorf("store: save recovery code: %w", err)
			}
		}

		return nil
	})
}

// FindRecoveryCode returns the recovery code with the given selector, used or
// not, or [ErrRecoveryCodeNotFound].
func FindRecoveryCode(app core.App, names Names, selector string) (*core.Record, error) {
	if selector == "" {
		return nil, ErrRecoveryCodeNotFound
	}

	record, err := app.FindFirstRecordByData(names.RecoveryCodes, FieldSelector, selector)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecoveryCodeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: find recovery code: %w", err)
	}

	return record, nil
}

// UseRecoveryCode marks a recovery code as used. The check and the update
// run in one transaction, so of two concurrent requests with the same code
// only one succeeds; the other gets [ErrRecoveryCodeUsed]. Pass a transaction
// as app to make the use part of a larger operation.
//
// A used code stays in the table until the user generates a new set, so that
// the user can be told how many codes are left.
func UseRecoveryCode(app core.App, names Names, id string) error {
	return app.RunInTransaction(func(txApp core.App) error {
		record, err := txApp.FindRecordById(names.RecoveryCodes, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRecoveryCodeNotFound
		}
		if err != nil {
			return fmt.Errorf("store: find recovery code: %w", err)
		}

		if !record.GetDateTime(FieldUsedAt).IsZero() {
			return ErrRecoveryCodeUsed
		}

		usedAt, err := types.ParseDateTime(time.Now())
		if err != nil {
			return fmt.Errorf("store: recovery code use time: %w", err)
		}

		record.Set(FieldUsedAt, usedAt)

		if err := txApp.Save(record); err != nil {
			return fmt.Errorf("store: mark recovery code used: %w", err)
		}

		return nil
	})
}

// CountRecoveryCodes returns how many recovery codes a user has in the
// current set and how many of them are still unused.
func CountRecoveryCodes(app core.App, names Names, collectionRef, recordRef string) (total, remaining int, err error) {
	records, err := app.FindAllRecords(names.RecoveryCodes, ownerExp(collectionRef, recordRef))
	if err != nil {
		return 0, 0, fmt.Errorf("store: list recovery codes: %w", err)
	}

	for _, record := range records {
		if record.GetDateTime(FieldUsedAt).IsZero() {
			remaining++
		}
	}

	return len(records), remaining, nil
}
