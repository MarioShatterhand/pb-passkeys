package store

import (
	"fmt"

	"github.com/pocketbase/pocketbase/core"
)

// MigrateToV1 applies only the first migration, leaving the database as
// version 0.1 of the module created it. Tests use it to exercise an upgrade.
func MigrateToV1(app core.App, names Names) error {
	var list core.MigrationsList

	list.Register(func(txApp core.App) error {
		return createCollections(txApp,
			newCredentialsCollection(names.Credentials),
			newChallengesCollection(names.Challenges),
		)
	}, nil, migrationInit)

	if _, err := core.NewMigrationsRunner(app, list).Up(); err != nil {
		return fmt.Errorf("store: migrate to v1: %w", err)
	}

	return nil
}
