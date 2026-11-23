package store

import (
	"github.com/pocketbase/pocketbase/core"
)

// Fields added in the second schema version. Secrets are never stored: every
// field that derives from one holds a hash and is named *Hash.
const (
	// FieldEnrollmentRef links a registration challenge to the enrollment
	// token it was started with.
	FieldEnrollmentRef = "enrollmentRef"

	// FieldCredentialRef is the record ID of the credential that produced a step-up.
	FieldCredentialRef = "credentialRef"

	// FieldTokenHash is the SHA-256 of a single-use token.
	FieldTokenHash = "tokenHash"

	// Recovery codes.
	FieldSelector = "selector"
	FieldCodeHash = "codeHash"
	FieldUsedAt   = "usedAt"

	// Enrollments.
	FieldPurpose           = "purpose"
	FieldAttempts          = "attempts"
	FieldMaxAttempts       = "maxAttempts"
	FieldRevokeExisting    = "revokeExisting"
	FieldCreatedBy         = "createdBy"
	FieldConsumedAt        = "consumedAt"
	FieldRevokedAt         = "revokedAt"
	FieldBindToFirstDevice = "bindToFirstDevice"
	FieldBindingHash       = "bindingHash"
	FieldBoundAt           = "boundAt"
	FieldMeta              = "meta"
)

// MaxPurposeLength is the longest purpose label of an enrollment.
const MaxPurposeLength = 64

// newStepUpsCollection builds the collection of step-up tokens: proof that a
// signed-in user has just made a passkey assertion. No API access.
func newStepUpsCollection(name string) *core.Collection {
	c := core.NewBaseCollection(name)
	closeToAPI(c)

	c.Fields.Add(
		&core.TextField{Name: FieldCollectionRef, Required: true},
		&core.TextField{Name: FieldRecordRef, Required: true},
		// The passkey that signed. Deleting a passkey can require that the
		// step-up came from a different one.
		&core.TextField{Name: FieldCredentialRef, Required: true},
		&core.TextField{Name: FieldTokenHash, Required: true, Hidden: true, Max: 64},
		&core.DateField{Name: FieldExpiresAt, Required: true},
		&core.AutodateField{Name: FieldCreated, OnCreate: true},
	)

	c.AddIndex("idx_"+name+"_tokenHash", true, FieldTokenHash, "")
	c.AddIndex("idx_"+name+"_expiresAt", false, FieldExpiresAt, "")

	return c
}

// newRecoveryCodesCollection builds the collection of recovery codes. A code
// has a public selector, which finds the row, and a secret verifier, of which
// only a slow hash is stored. No API access.
func newRecoveryCodesCollection(name string) *core.Collection {
	c := core.NewBaseCollection(name)
	closeToAPI(c)

	c.Fields.Add(
		&core.TextField{Name: FieldCollectionRef, Required: true},
		&core.TextField{Name: FieldRecordRef, Required: true},
		&core.TextField{Name: FieldSelector, Required: true, Max: 16},
		// A PHC-formatted Argon2id hash of the verifier.
		&core.TextField{Name: FieldCodeHash, Required: true, Hidden: true, Max: 255},
		&core.DateField{Name: FieldUsedAt},
		&core.AutodateField{Name: FieldCreated, OnCreate: true},
	)

	c.AddIndex("idx_"+name+"_selector", true, FieldSelector, "")
	c.AddIndex("idx_"+name+"_owner", false, FieldCollectionRef+", "+FieldRecordRef, "")

	return c
}

// newEnrollmentsCollection builds the collection of enrollment tokens: the
// right to register a passkey for a user without being signed in. No API
// access; applications issue them through the Go API.
func newEnrollmentsCollection(name string) *core.Collection {
	c := core.NewBaseCollection(name)
	closeToAPI(c)

	zero := 0.0

	c.Fields.Add(
		&core.TextField{Name: FieldCollectionRef, Required: true},
		&core.TextField{Name: FieldRecordRef, Required: true},
		&core.TextField{Name: FieldTokenHash, Required: true, Hidden: true, Max: 64},
		&core.TextField{Name: FieldPurpose, Required: true, Max: MaxPurposeLength},
		&core.DateField{Name: FieldExpiresAt, Required: true},
		// Failed verifications by the application; at maxAttempts the token is revoked.
		&core.NumberField{Name: FieldAttempts, OnlyInt: true, Min: &zero},
		&core.NumberField{Name: FieldMaxAttempts, OnlyInt: true, Min: &zero},
		&core.BoolField{Name: FieldRevokeExisting},
		&core.TextField{Name: FieldCreatedBy, Max: 255},
		// A row is kept after use or revocation, for audit, until cleanup removes it.
		&core.DateField{Name: FieldConsumedAt},
		&core.DateField{Name: FieldRevokedAt},
		&core.BoolField{Name: FieldBindToFirstDevice},
		&core.TextField{Name: FieldBindingHash, Hidden: true, Max: 64},
		&core.DateField{Name: FieldBoundAt},
		// Application data for hooks. Hidden: it may hold hashes of extra factors.
		&core.JSONField{Name: FieldMeta, Hidden: true, MaxSize: 65536},
		&core.AutodateField{Name: FieldCreated, OnCreate: true},
		&core.AutodateField{Name: FieldUpdated, OnCreate: true, OnUpdate: true},
	)

	c.AddIndex("idx_"+name+"_tokenHash", true, FieldTokenHash, "")
	c.AddIndex("idx_"+name+"_expiresAt", false, FieldExpiresAt, "")
	c.AddIndex("idx_"+name+"_owner", false, FieldCollectionRef+", "+FieldRecordRef, "")

	return c
}

// closeToAPI sets every API rule to nil, which means superusers only.
func closeToAPI(c *core.Collection) {
	c.ListRule = nil
	c.ViewRule = nil
	c.CreateRule = nil
	c.UpdateRule = nil
	c.DeleteRule = nil
}
