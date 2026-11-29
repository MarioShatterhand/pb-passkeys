# pb-passkeys

> Passkey (WebAuthn) authentication for [PocketBase](https://pocketbase.io), as a Go module you add to your own PocketBase build.
>
> **Status: 0.2, the first release.** The Go module is complete for the scope of this version: registration and login with passkeys, enrollment tokens (invitations and resets), step-up and recovery codes, all covered by tests. The TypeScript client is planned for 0.3; until then a browser talks to the routes directly. Before 1.0 the API may change between minor versions; such changes are listed under **Breaking** in the [changelog](CHANGELOG.md). Feedback via issues is welcome.

pb-passkeys is an independent, community project. It is **not affiliated with or endorsed by PocketBase** or its author.

## What it does

| Feature | Status |
|---|---|
| Register a passkey as a signed-in user (Android, Windows Hello, iCloud Keychain, password managers, security keys such as YubiKey) | built |
| Sign in with a passkey, without typing a username | built |
| The **standard PocketBase auth response** (token + record) after a passkey login, so the official JS/Dart SDKs, API rules and realtime keep working unchanged | built |
| Many passkeys per account; users list, rename and delete their own through the normal PocketBase collection API | built |
| Hooks for the application's own rules (refuse a login, audit a new passkey, react to a suspicious authenticator) | built |
| One-time recovery codes, stored only as Argon2id hashes; a code gives the right to register a new passkey, never a session | built, off by default (`RecoveryCodes.Enabled`) |
| **Enrollment tokens**: a generic, single-use primitive for invitations, admin-assisted account recovery and "lost all my keys" flows, with hooks so your app can add its own checks | works, with optional binding of a token to the first browser that opens it |
| Optional passkey-only (passwordless) mode: a startup check that password and one-time-password sign-in are off | built |
| Package `passkeystest`: a software authenticator that produces real WebAuthn responses, so your Go tests run whole ceremonies against your own hooks and routes without a browser | built |
| A small, dependency-free TypeScript client for the official `pocketbase` JS SDK | planned for 0.3 |

A user's first passkey is added either while they are signed in by another method, or with an enrollment token your application issues (`pk.IssueEnrollment`) and delivers as a link.

## What it deliberately does not do

- It does not decide *who* may recover an account or *how* a person is verified. It gives you the primitive and the hooks.
- It does not send emails, block countries or provide an admin UI. Your app does that, using the hooks.
- It does not touch PocketBase superuser (`_superusers`) authentication.

See [docs/architecture.md](docs/architecture.md) for the exact module boundary.

## Quick look (subject to change before 1.0)

```go
package main

import (
	"log"

	"github.com/pocketbase/pocketbase"
	passkeys "github.com/MarioShatterhand/pb-passkeys"
)

func main() {
	app := pocketbase.New()

	passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}
```

The Go part above works today. The TypeScript client below is planned for 0.3; until then a browser talks to the routes directly (see [docs/api.md](docs/api.md)).

```ts
import PocketBase from "pocketbase";
import { passkeys } from "pb-passkeys";

const pb = new PocketBase("https://example.com");
const pk = passkeys(pb, { collection: "users" });

await pk.login();            // discoverable credential, no email needed
console.log(pb.authStore.record);
```

## Install

```sh
go get github.com/MarioShatterhand/pb-passkeys@v0.2.0
```

| pb-passkeys | PocketBase | Go | go-webauthn |
|---|---|---|---|
| 0.2.x | 0.40.x (from v0.40.6) | 1.27+ | 0.18.x |

The policy behind the table is in [docs/versioning.md](docs/versioning.md).

## Testing your application

Import `github.com/MarioShatterhand/pb-passkeys/passkeystest` in your Go tests. It plays the browser and the authenticator: it answers the options of `register/options`, `login/options` and `step-up/options` with responses the module verifies for real. See [docs/api.md](docs/api.md#testing-an-application-that-uses-the-module) and the runnable example of the package.

## Requirements

- PocketBase used **as a Go framework** (a custom `main.go`). The prebuilt PocketBase binary cannot load Go modules. We plan to publish prebuilt "PocketBase + pb-passkeys" binaries for people who do not want to write Go (see [docs/versioning.md](docs/versioning.md)).
- HTTPS (WebAuthn requires a secure context; `localhost` is allowed for development).

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Module boundary, components, data model, ceremonies |
| [docs/api.md](docs/api.md) | Go configuration, HTTP routes, hooks, TS client |
| [docs/security.md](docs/security.md) | Threat model and security invariants |
| [docs/versioning.md](docs/versioning.md) | Roadmap, PocketBase compatibility policy |
| [docs/open-questions.md](docs/open-questions.md) | Assumptions to verify and open decisions |

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Report vulnerabilities privately, see [SECURITY.md](SECURITY.md). Please do not open public issues for security problems.

## License

[MIT](LICENSE)
