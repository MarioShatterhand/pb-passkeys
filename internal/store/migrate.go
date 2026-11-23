package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/pocketbase/pocketbase/core"
)

// The keys under which the module's migrations are recorded in PocketBase's
// _migrations table. Each must be unique among all migrations of the
// application and must never change. They run in this order.
const (
	// migrationInit creates the credentials and challenges collections.
	migrationInit = "pb_passkeys_0001_init"

	// migrationRecovery creates the step-up, recovery code and enrollment
	// collections and links challenges to enrollments.
	migrationRecovery = "pb_passkeys_0002_recovery"
)

// Migrate creates the module's collections if this installation has not
// created them yet. It is safe to call on every start.
//
// The migration runs through PocketBase's migrations runner and is recorded
// in the same _migrations table as the application's migrations, but it is
// kept in a list of its own instead of the global core.AppMigrations. There
// are two reasons. The migration depends on the configured collection names,
// and a process-wide list cannot hold a different configuration per app
// instance. And a migration in the global list can be reverted with
// "migrate down", which would delete every registered passkey.
//
// The records in _migrations are what tell a first start (create the
// collections) from a later one (a missing collection is an error, see
// [Check]). If that record is lost while the collections still exist, the
// migration finds them and leaves them as they are.
func Migrate(app core.App, names Names) error {
	var list core.MigrationsList

	list.Register(func(txApp core.App) error {
		return createCollections(txApp,
			newCredentialsCollection(names.Credentials),
			newChallengesCollection(names.Challenges),
		)
	}, nil, migrationInit)

	list.Register(func(txApp core.App) error {
		err := createCollections(txApp,
			newStepUpsCollection(names.StepUps),
			newRecoveryCodesCollection(names.RecoveryCodes),
			newEnrollmentsCollection(names.Enrollments),
		)
		if err != nil {
			return err
		}

		// Added by a migration rather than to the collection definition, so
		// that a new installation and an upgraded one go through the same steps.
		return addField(txApp, names.Challenges, &core.TextField{Name: FieldEnrollmentRef})
	}, nil, migrationRecovery)

	if _, err := core.NewMigrationsRunner(app, list).Up(); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}

	return nil
}

// createCollections creates each collection that does not exist yet.
func createCollections(app core.App, collections ...*core.Collection) error {
	for _, collection := range collections {
		_, err := app.FindCollectionByNameOrId(collection.Name)
		if err == nil {
			continue // already there; Check decides whether it is usable
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("look up collection %q: %w", collection.Name, err)
		}

		if err := app.Save(collection); err != nil {
			return fmt.Errorf("create collection %q: %w", collection.Name, err)
		}
	}

	return nil
}

// addField adds a field to an existing collection unless it is already
// there. A missing collection is left to Check to report.
func addField(app core.App, collectionName string, field core.Field) error {
	collection, err := app.FindCollectionByNameOrId(collectionName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up collection %q: %w", collectionName, err)
	}

	if collection.Fields.GetByName(field.GetName()) != nil {
		return nil
	}

	collection.Fields.Add(field)

	if err := app.Save(collection); err != nil {
		return fmt.Errorf("add field %q to collection %q: %w", field.GetName(), collectionName, err)
	}

	return nil
}
