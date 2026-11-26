package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

// Errors returned by [ConsumeStepUp]. A client is not told which one applied.
var (
	// ErrStepUpNotFound means no step-up token has that hash. It was never
	// issued, was already used, or was removed after expiring.
	ErrStepUpNotFound = errors.New("store: step-up token not found")

	// ErrStepUpExpired means the token existed but its lifetime is over.
	ErrStepUpExpired = errors.New("store: step-up token expired")
)

// StepUp is the stored proof that a signed-in user has just made a passkey
// assertion.
type StepUp struct {
	// CollectionRef and RecordRef name the user who made the assertion.
	CollectionRef string
	RecordRef     string

	// CredentialRef is the record ID of the passkey that signed.
	CredentialRef string

	// TokenHash is the SHA-256 of the token handed to the client.
	TokenHash string

	// ExpiresAt is the moment after which the token can no longer be used.
	ExpiresAt time.Time
}

// SaveStepUp stores a new step-up token.
func SaveStepUp(app core.App, names Names, s StepUp) error {
	expiresAt, err := types.ParseDateTime(s.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: step-up expiry: %w", err)
	}

	collection, err := app.FindCachedCollectionByNameOrId(names.StepUps)
	if err != nil {
		return fmt.Errorf("store: step-ups collection: %w", err)
	}

	record := core.NewRecord(collection)
	record.Set(FieldCollectionRef, s.CollectionRef)
	record.Set(FieldRecordRef, s.RecordRef)
	record.Set(FieldCredentialRef, s.CredentialRef)
	record.Set(FieldTokenHash, s.TokenHash)
	record.Set(FieldExpiresAt, expiresAt)

	if err := app.Save(record); err != nil {
		return fmt.Errorf("store: save step-up: %w", err)
	}

	return nil
}

// ConsumeStepUp looks up the step-up token with the given hash, deletes it
// and returns it.
//
// A step-up token is single-use: it is deleted as soon as it is presented,
// whoever presents it and whether or not it turns out to be acceptable.
// Lookup and deletion run in one transaction, so of two concurrent requests
// with the same token at most one gets it; the other gets [ErrStepUpNotFound].
// Pass a transaction as app to make the deletion part of a larger operation.
//
// After deletion the token is rejected with [ErrStepUpExpired] if its
// lifetime is over. Whether it belongs to the right user is for the caller
// to check.
func ConsumeStepUp(app core.App, names Names, tokenHash string) (*StepUp, error) {
	if tokenHash == "" {
		return nil, ErrStepUpNotFound
	}

	var record *core.Record

	err := app.RunInTransaction(func(txApp core.App) error {
		found, err := txApp.FindFirstRecordByData(names.StepUps, FieldTokenHash, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrStepUpNotFound
		}
		if err != nil {
			return fmt.Errorf("store: find step-up: %w", err)
		}

		if err := txApp.Delete(found); err != nil {
			return fmt.Errorf("store: delete step-up: %w", err)
		}

		record = found

		return nil
	})
	if err != nil {
		return nil, err
	}

	s := &StepUp{
		CollectionRef: record.GetString(FieldCollectionRef),
		RecordRef:     record.GetString(FieldRecordRef),
		CredentialRef: record.GetString(FieldCredentialRef),
		TokenHash:     record.GetString(FieldTokenHash),
		ExpiresAt:     record.GetDateTime(FieldExpiresAt).Time(),
	}

	if !time.Now().Before(s.ExpiresAt) {
		return nil, ErrStepUpExpired
	}

	return s, nil
}

// DeleteStepUpsOf removes every step-up token of one user and returns how
// many were removed.
func DeleteStepUpsOf(app core.App, names Names, collectionRef, recordRef string) (int, error) {
	return deleteOwned(app, names.StepUps, collectionRef, recordRef)
}
