# API and configuration

Status: sections 1 to 4 describe the Go module as it is built and tested. Sections 5 and 6, the TypeScript client and the example application, are the design for 0.3 and are not built yet. Breaking changes are allowed until 1.0 but must be listed in `CHANGELOG.md`.

## 1. Go configuration

```go
pk := passkeys.MustRegister(app, passkeys.Config{
	// Relying party
	RPID:          "example.com",                 // required; registrable domain, no scheme/port
	RPDisplayName: "Example",                     // required
	RPOrigins:     []string{"https://example.com"}, // required; exact origins
	// Android apps using Credential Manager send "android:apk-key-hash:<base64url sha256>".
	// Add them here and publish /.well-known/assetlinks.json on the RP ID domain.

	AuthCollections: []string{"users"},           // auth collections that get passkey routes

	// Ceremony policy
	UserVerification: passkeys.UVRequired,     // Required (default) | Preferred | Discouraged
	// Discoverable credentials (resident keys) are always required in v0.x; see open-questions.md (decision 3).
	Attestation:      "none",                     // only "none" in v0.x
	Algorithms:       nil,                        // default: AlgES256, AlgEdDSA, AlgRS256
	ChallengeTTL:     5 * time.Minute,
	Timeout:          2 * time.Minute,            // hint sent to the browser
	MaxPendingChallenges: 10000,                  // cap on unexpired challenges; above it public ceremonies get 429

	// Step-up (fresh passkey assertion before sensitive actions)
	StepUp: passkeys.StepUpConfig{
		TTL:              5 * time.Minute,         // lifetime of a stepUpToken
		SkipForNewCredential: false,               // false (default): adding a passkey when one exists needs step-up
		ForCredentialDelete: passkeys.StepUpDeleteOff, // Off (default) | AnyCredential | OtherCredential
	},

	// Credentials
	MaxCredentialsPerUser: 10,
	AllowDeleteLastCredential: false,             // default false: prevents self-lockout
	SignCountPolicy: passkeys.SignCountWarn,   // Warn (default) | Reject | Ignore

	// Recovery
	RecoveryCodes: passkeys.RecoveryCodesConfig{
		Enabled: true,                             // default false
		Count:   8,
		EnrollmentTTL: 15 * time.Minute,           // token returned after redeeming a code
		MaxConcurrentHashes: 2,                    // global cap on parallel Argon2id verifications
	},
	Enrollment: passkeys.EnrollmentConfig{
		DefaultTTL:         24 * time.Hour,
		DefaultMaxAttempts: 3,
		BindToFirstDevice:  false,                 // default for tokens that do not set it; see architecture.md 5.3
	},

	// Mode
	Passwordless: passkeys.PasswordlessOff,    // Off (default) | Warn | Enforce

	// Routing and storage
	RoutePrefix: "/api/passkeys",                 // routes: {prefix}/{collection}/...
	Collections: passkeys.CollectionNames{},   // zero value = defaults from architecture.md; fixed after the first start
})
```

Validation happens in two steps. Every error wraps `passkeys.ErrInvalidConfig` and lists all problems found, not only the first.

`Register` returns an error (and `MustRegister` panics) for everything that can be checked without a database:

- `RPID` is empty, has a scheme, port or path, is not lower case, or is an IP address;
- an origin is not `scheme://host[:port]`, uses `http` on anything other than `localhost` or a loopback address, or its host is neither `RPID` nor one of its subdomains;
- `AuthCollections` is empty or names `_superusers`;
- an option has an unsupported value (attestation other than `none`, an unknown algorithm, `Timeout` longer than `ChallengeTTL`, `ChallengeTTL` above one hour, a malformed `RoutePrefix`, a collection name starting with `_`).

Startup fails, when the server begins to serve and after migrations ran, for everything that needs the database:

- a configured auth collection does not exist, is not an auth collection, or is the superusers collection given by ID;
- `Passwordless: Enforce` and password or one-time-password sign-in is enabled on a configured collection (`Warn` only logs it; OAuth2 is not checked);
- one of the module's own collections (`Collections`) is missing, which happens when the names were changed after the first start.

All fields of the configuration block above are accepted, validated and in effect.

Lifetimes and counts have upper bounds, so that a typo cannot turn a short-lived secret into a long-lived one: `StepUp.TTL` at most 1 hour, `RecoveryCodes.EnrollmentTTL` at most 24 hours, `Enrollment.DefaultTTL` at most 30 days, `RecoveryCodes.Count` at most 32, `Enrollment.DefaultMaxAttempts` at most 20.

It logs a warning, without failing, when a configured auth collection has PocketBase MFA enabled (a passkey login would then require a second method), and when PocketBase rate limiting is off or has no rule that covers `RoutePrefix`.

A helper `passkeys.ConfigFromEnv(prefix string)` may be added for people who prefer environment variables (`PB_PASSKEYS_RP_ID`, `PB_PASSKEYS_RP_ORIGINS`, ...). It does not exist yet.

## 2. HTTP routes

All bodies are JSON. WebAuthn binary fields use base64url (WebAuthn L3 JSON serialization). `{c}` is the auth collection name or ID.

Request and response shapes of the ceremony routes:

- `*/options` routes answer with the bare options object (`PublicKeyCredentialCreationOptions` or `PublicKeyCredentialRequestOptions` in JSON form), ready for `PublicKeyCredential.parseCreationOptionsFromJSON()` / `parseRequestOptionsFromJSON()`.
- `*/verify` routes take `{ "credential": <PublicKeyCredential.toJSON()>, ... }`. The wrapper leaves room for the fields that travel with the response: `name` (an optional label, at most 64 characters) on registration, and tokens in later versions. The server finds the ceremony by the challenge inside the credential's client data, so there is no ceremony ID to pass around.
- `register/verify` answers with the new record of `passkey_credentials`, as the collection API would return it. When the registration was made with an enrollment token, the answer is the standard PocketBase auth response instead (`{ token, record }`), so the user is signed in.
- `step-up/options` answers with request options whose `allowCredentials` lists the passkeys of the signed-in user. `step-up/verify` takes `{ "credential": ... }` and answers `{ "stepUpToken": "...", "expiresAt": "..." }`. It does not issue a session.
- A signed-in user who already has a passkey sends `{ "stepUpToken": "..." }` to `register/options` (unless `StepUp.SkipForNewCredential` is set). The token is used up there; `register/verify` needs none, because the challenge it answers was issued only after the step-up.
- With an enrollment token, `register/options` takes `{ "enrollmentToken": "...", "extra": { ... } }` and `register/verify` takes `enrollmentToken` next to `credential`. No `Authorization` header is needed; if one is sent it is ignored. `extra` is optional and is handed to `OnEnrollmentVerify`.
- For a token with `bindToFirstDevice`, the first successful `enrollment/status` or `register/options` call returns a `bindingSecret`, once: as a member of the status answer, or as an extra top-level member of the options object (`parseCreationOptionsFromJSON` ignores it). Every later `enrollment/status`, `register/options` and `register/verify` call with that token must send `bindingSecret` in its body. `register/options` binds only when it succeeds, so a request refused for another reason does not lose the secret.
- `enrollment/status` takes `{ "token": "..." }` and answers 200 with `{ "valid": true, "purpose": "...", "expiresAt": "..." }`, or with exactly `{ "valid": false }` for every token that cannot be used, a bound token without its secret included.

Status codes of the login routes: 404 for a collection that has no passkey routes, 429 when too many ceremonies are pending, and one generic 400 (`Failed to authenticate.`) for every failed login, whatever the reason. After a valid assertion the answer is PocketBase's own: 200 with the standard auth response, 403 when the record does not satisfy the collection's auth rule, or 401 with an `mfaId` when the collection has MFA enabled.

Status codes of the registration routes: 401 without a token, 403 for a token of another collection (including superusers), 404 for a collection that has no passkey routes, 429 when too many ceremonies are pending, and one generic 400 (`Failed to register the passkey.`) for every refused response. A request that needs a step-up token and has none, or one that is unknown, used, expired or another user's, gets 403 `This action must be confirmed with a passkey.`; a client reacts to it by running a step-up. A presented step-up token is used up even when it is refused.

Status codes of the step-up routes: 401, 403 and 404 as for registration, 429 when too many ceremonies are pending, and one generic 400 (`Failed to confirm with a passkey.`) for every refused ceremony, including a user who has no passkey. A request with an enrollment token gets that same 400 whether the token is unknown, expired, used, revoked, issued for another collection, bound to another browser, or refused by `OnEnrollmentVerify`. After a successful enrollment the answer is PocketBase's own, as after a login: 200, 403 when the record does not satisfy the collection's auth rule, or 401 with an `mfaId` when the collection has MFA enabled (the passkey is registered and the token used up in all three cases).

Secrets (enrollment tokens, binding secrets, step-up tokens, recovery codes) are only ever sent in JSON bodies, never in a path or query string, because URLs are written to PocketBase request logs and proxy access logs.

| Method & path | Auth | Purpose |
|---|---|---|
| `POST {prefix}/{c}/register/options` | user token (+ `stepUpToken`, see below) **or** `enrollmentToken` (+ `bindingSecret` when the token is bound) | Start registration; may return `bindingSecret` (first use of a token with `bindToFirstDevice`) |
| `POST {prefix}/{c}/register/verify` | same as above | Finish registration; returns the credential, or an auth response when an enrollment token was used |
| `POST {prefix}/{c}/login/options` | public | Start a discoverable login |
| `POST {prefix}/{c}/login/verify` | public | Finish login; returns the **standard PocketBase auth response** |
| `POST {prefix}/{c}/step-up/options` | user token | Start a step-up assertion for the signed-in user |
| `POST {prefix}/{c}/step-up/verify` | user token | Finish step-up; `{ stepUpToken, expiresAt }` |
| `POST {prefix}/{c}/recovery-codes` | user token + `stepUpToken` | `{ stepUpToken }` → `{ codes: [...] }`: a new set; plaintext codes returned **once**; old codes deleted |
| `GET  {prefix}/{c}/recovery-codes/status` | user token | `{ total, remaining }` only |
| `POST {prefix}/{c}/recovery/redeem` | public | `{ identity, code }` → `{ enrollmentToken, expiresAt }`; never a session token |
| `POST {prefix}/{c}/enrollment/status` | public | `{ token, bindingSecret? }` → `{ valid, purpose, expiresAt, bindingSecret? }`; never consumes; `bindingSecret` is returned only when this call binds the token |
| `POST {prefix}/{c}/credentials/delete` | user token + `stepUpToken` | `{ id, stepUpToken }` → 204; `id` is the record ID in the credentials collection; the route exists only when `StepUp.ForCredentialDelete` is not `Off` |

The three recovery routes exist only when `RecoveryCodes.Enabled` is set. A code looks like `SSSSSS-VVVVV-VVVVV` (Crockford base32); `recovery/redeem` accepts it in lower case, without the hyphens or with spaces, and reads `O` as `0` and `I` or `L` as `1`. The `identity` is a value of one of the identity fields of the auth collection, the ones PocketBase accepts for a password login (the email by default), compared the way the collection's unique index compares it. Every refused redeem gets 400 `Failed to redeem the recovery code.`, whether the user, the code or its secret part was wrong or the code was used before. The enrollment token is then used with `register/options` and `register/verify` like any other; its purpose is `recovery_code` (`passkeys.PurposeRecoveryCode`), it lives for `RecoveryCodes.EnrollmentTTL`, and it adds a passkey without removing the existing ones.

Listing and renaming credentials use the normal collection API on `passkey_credentials` (`pb.collection("passkey_credentials").getFullList()`), governed by the default rules in architecture.md. Deleting does too, unless `StepUp.ForCredentialDelete` is on, in which case the collection delete rule is `null` and `credentials/delete` is the only way for a user (superusers can still delete through the collection API).

`credentials/delete` answers 403 `This action must be confirmed with a passkey.` when the step-up token is missing or not usable, 403 `This action must be confirmed with a different passkey.` when `OtherCredential` is set and the step-up was signed by the passkey to be deleted, 404 when the passkey does not exist or belongs to someone else, and 400 for the last passkey unless `AllowDeleteLastCredential` is set. A step-up token is used up by the request that presents it, also when that request is refused.

The module sets the delete rule on every start and logs when it changes it: with the option on the rule becomes `null`; with the option `Off` a `null` rule is put back to the default owner rule, and any other rule is left as the application wrote it. To keep deletion closed to users while the option is `Off`, use a rule that never matches or a hook, not `null`.

Two rules apply to these collection API calls beyond the API rules:

- An update may contain only `name`. A request that names any other field is refused with 403, even a hidden field that PocketBase would silently drop.
- Deleting a user's last passkey is refused with 400 unless `AllowDeleteLastCredential` is set. Superusers are exempt from both rules.

When a user record is deleted, its passkeys are deleted with it in the same transaction.

### Error responses

Errors use PocketBase's standard error shape (`{ status, message, data }`). Public endpoints return **the same generic 400** for "no such user", "wrong code", "unknown credential" and "verification failed", so they cannot be used to enumerate accounts. Detailed reasons go only to the server log at debug level and to hooks.

### Rate limiting

The module does not implement a per-IP limiter. Rate limiting the public routes is **required** for a production deployment, not optional: `login/*` creates a database row per call and `recovery/redeem` runs Argon2id. The docs give recommended PocketBase rate limit rules for `{prefix}/*` (e.g. 10 requests/min per IP for `login/*`, `recovery/*`, `enrollment/*`), and the module logs a startup warning when rate limiting is off or no rule covers the prefix. PocketBase rule labels match an exact path or a path prefix ending in `/` (for example `POST /api/passkeys/users/login/`); there are no wildcards inside a path, so finer rules are written per collection. Limits are counted per client IP as PocketBase sees it, so trusted proxy headers must be configured correctly behind a reverse proxy.

Independent of per-IP limits, two global caps protect the server from distributed floods: `MaxPendingChallenges` and `RecoveryCodes.MaxConcurrentHashes`.

### Step-up

Sensitive actions require a fresh passkey assertion: generating recovery codes always, adding a credential when one already exists unless `StepUp.SkipForNewCredential` is set, and deleting a credential if `StepUp.ForCredentialDelete` is `AnyCredential` or `OtherCredential`. With `OtherCredential`, the assertion must come from a credential other than the one being deleted. The client calls `step-up/options` and `step-up/verify` with the user's token and passes the resulting one-time `stepUpToken` in the body of the sensitive request. The step-up assertion must come from a credential of the same signed-in user, and it is subject to the same `UserVerification` and `SignCountPolicy` as a login. A step-up token is single-use, lives for `StepUp.TTL`, and is deleted when the user's passkeys are revoked or the user record is deleted. Registration with an enrollment token needs no step-up: the token is the authorization. PocketBase JWTs carry only `exp`, no issued-at claim, so the module cannot use token age for "recent login" checks.

## 3. Go API

```go
// Enrollment tokens: the generic recovery/invitation primitive.
tok, err := pk.IssueEnrollment(app, passkeys.EnrollmentRequest{
	Record:         userRecord,          // saved *core.Record of one of AuthCollections
	Purpose:        "admin_reset",       // free-form string, passed to hooks; required
	TTL:            24 * time.Hour,      // 0 = Config.Enrollment.DefaultTTL
	MaxAttempts:    3,                   // 0 = Config.Enrollment.DefaultMaxAttempts
	RevokeExisting: true,                // delete old credentials + codes, rotate tokenKey
	CreatedBy:      adminRecord.Id,
	BindToFirstDevice: passkeys.Bool(true), // nil = Config.Enrollment.BindToFirstDevice
	Meta:           map[string]any{"phoneCodeHash": h},
})
// tok.Token is plaintext, returned only here. tok.ExpiresAt, tok.ID.

pk.RevokeEnrollment(app, tok.ID)           // ErrEnrollmentNotFound for an unknown ID
pk.ListEnrollments(app, userRecord)        // []*Enrollment, oldest first, in every state; e.Usable(time.Now())
pk.RevokeEnrollments(app, userRecord)      // revokes every usable token of the user; returns how many
pk.RevokeEnrollments(app, userRecord, "admin_reset") // only tokens with one of the given purposes
pk.RevokeAllCredentials(app, userRecord)   // also deletes codes, rotates tokenKey
pk.ListCredentials(userRecord)             // records of passkey_credentials, oldest first

// Step-up in the application's own routes.
stepUp, err := pk.ConsumeStepUp(app, userRecord, token) // ErrStepUpRequired for every token that is not acceptable
// stepUp.CredentialRecordID: the passkey that signed. stepUp.ExpiresAt.

passkeys.CredentialKind(credRecord)        // KindSynced | KindDevice | KindSecurityKey | KindUnknown; display only

pk.Migrate(app)                            // only for programs that use this API without serving, see below
```

The enrollment functions take the application as their first argument, the way PocketBase's own helpers do. Inside a transaction pass the transaction (`txApp`), so that the token is issued together with the other changes, for example with the creation of the invited user:

```go
err := app.RunInTransaction(func(txApp core.App) error {
	user := core.NewRecord(users)
	user.SetEmail("alice@example.com")
	user.SetRandomPassword() // PocketBase requires a password; nobody needs to know this one

	if err := txApp.Save(user); err != nil {
		return err
	}

	tok, err = pk.IssueEnrollment(txApp, passkeys.EnrollmentRequest{Record: user, Purpose: "invite"})
	return err
})
// deliver https://example.com/enroll#token=<tok.Token>
```

`RevokeExisting` and `RevokeAllCredentials` sign the user out by rotating the record's `tokenKey`. Deleting a user record deletes its enrollment tokens and recovery codes with it.

`ListEnrollments` returns the same `Enrollment` view that hooks get, with `CreatedAt`, `ConsumedAt` and `RevokedAt` (zero when that did not happen); `Usable(now)` is true for a token that was not used, not revoked and has not expired. Used, revoked and expired tokens stay in the list until the cleanup job removes them. The tokens themselves cannot be listed, only their IDs. `Meta` is what the application stored and may hold data that must not be displayed.

`RevokeEnrollments` without purposes also revokes the token from a redeemed recovery code (`passkeys.PurposeRecoveryCode`). For the rule "a new link ends the earlier ones", revoke and issue in one transaction, so that at no moment two tokens work:

```go
err := app.RunInTransaction(func(txApp core.App) error {
	if _, err := pk.RevokeEnrollments(txApp, user, "admin_reset"); err != nil {
		return err
	}

	tok, err = pk.IssueEnrollment(txApp, passkeys.EnrollmentRequest{Record: user, Purpose: "admin_reset"})
	return err
})
```

### Using the Go API without serving

The module creates its collections when the server starts. A program that uses the Go API without serving (a console command, a batch job) and runs on a database that no server has started on yet has no such collections, and `IssueEnrollment` fails. Such a program calls `Migrate` first:

```go
app.RootCmd.AddCommand(&cobra.Command{
	Use: "invite [email]",
	RunE: func(cmd *cobra.Command, args []string) error {
		// PocketBase applies the application's own migrations only when it
		// serves as well; needed when the auth collections come from migrations.
		if err := app.RunAllMigrations(); err != nil {
			return err
		}
		if err := pk.Migrate(app); err != nil {
			return err
		}

		// ... pk.IssueEnrollment(app, ...)
		return nil
	},
})
```

`Migrate` does to the database what the start of the server does and fails for the same reasons (section 1, "Startup fails"). It is safe to call any number of times, before or after a start. A program that serves does not need it.

### Step-up in routes of the application

`ConsumeStepUp` lets a route of the application ask for the same confirmation the module asks for before it adds or deletes a passkey. The client runs `step-up/options` and `step-up/verify` and sends the `stepUpToken` in the JSON body of the application's request (never in the path or query string):

```go
se.Router.POST("/api/app/sign-out-everywhere", func(e *core.RequestEvent) error {
	var body struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("", nil)
	}

	_, err := pk.ConsumeStepUp(e.App, e.Auth, body.StepUpToken)
	if errors.Is(err, passkeys.ErrStepUpRequired) {
		return e.ForbiddenError("This action must be confirmed with a passkey.", nil)
	}
	if err != nil {
		return e.InternalServerError("", err)
	}

	// ... the action
	return e.NoContent(http.StatusNoContent)
}).Bind(apis.RequireAuth("users"))
```

- `ErrStepUpRequired` covers a token that is missing, malformed, unknown, already used, expired or issued to another user. The reasons are not told apart. Any other error means the call itself failed (for example a record that is not a saved record of one of `AuthCollections`) and says nothing about the token.
- A token works once and is deleted when it is presented, also when it is refused. An action that must stay open for a while after one confirmation (for example a page that may be viewed for five minutes) needs state of the application's own: consume the token once and remember the moment.
- A token is not tied to an action. One that a client got for a route of the application is also accepted by the module's routes, and the other way round, until one of them uses it up.
- With a transaction as `app`, the token is deleted as part of it: a rollback leaves the token usable. A route that wants a refused token to stay used up must not roll back because of the refusal.
- `StepUp.CredentialRecordID` is the record ID of the passkey that signed, for rules such as "confirm with a different passkey than the one this action is about".

### Testing an application that uses the module

Package `passkeystest` is a software authenticator: it stands in for the browser and the authenticator and produces real WebAuthn responses with ES256 signatures. With it an application tests its own hooks and routes in Go, against the module's actual verification, without a browser.

A test starts PocketBase in-process (`tests.NewTestApp`), registers the module the way the application does, builds the HTTP handler, and then for every ceremony passes the options of the server to the authenticator and its answer back:

```go
phone := passkeystest.New()

// options: the decoded answer of register/options
attestation, err := phone.Create(passkeystest.CreateOptions{
	RPID:       options.RP.ID,
	Origin:     "https://example.com", // one of Config.RPOrigins
	Challenge:  options.Challenge,     // as it appears in the JSON
	UserHandle: userHandle,            // options.User.ID, base64url-decoded
})
// POST register/verify with {"credential": attestation.JSON, "name": "Phone"}

// options: the decoded answer of login/options or step-up/options
assertion, err := phone.Get(passkeystest.GetOptions{
	RPID:      options.RPID,
	Origin:    "https://example.com",
	Challenge: options.Challenge,
})
// POST login/verify or step-up/verify with {"credential": assertion.JSON}
```

The example of the package (`passkeystest/example_test.go`, shown by `go doc` and on pkg.go.dev) is a complete, runnable version: a registration and a login over the module's routes.

- One `Authenticator` is one device. It keeps the passkeys it created, so the same value must be used for the registration and the later logins of a user.
- The exported fields (`UserVerified`, `BackupEligible`, `BackupState`, `ZeroSignCount`, `Attachment`, `Transports`, ...) and `SetSignCount` shape the next responses, also into ones the server must refuse: a response without user verification, a sign counter that runs behind (a cloned authenticator), a synced passkey.
- Credentials are ES256 with `none` attestation.
- The package is for tests only: private keys live in memory, and nothing in it is a client for a real authenticator.

## 4. Hooks

All hooks are `*hook.Hook[*Event]` from `github.com/pocketbase/pocketbase/tools/hook`. Handlers must call `e.Next()`; returning an error aborts the operation and the client gets a generic error. A handler that wants the client to see a specific status and message returns a PocketBase API error (for example `e.ForbiddenError(...)`), which is passed through unchanged. Hooks that run inside a transaction carry the transaction as `e.App`; database work done through it is rolled back together with the operation. PocketBase writes the error message and data of failed requests to its request log, so errors returned from hooks and handlers must never contain a secret.

| Hook | When | Typical use |
|---|---|---|
| `OnRegistrationOptions` | Before options are returned, also for an enrollment (`e.Enrollment` is then set); `e.UserName` and `e.UserDisplayName` can be changed | Custom limits, the label shown by the authenticator |
| `OnCredentialRegistered` | After a credential is stored (in transaction) | Notify the user, audit log |
| `OnBeforeLogin` | Assertion verified and the credential's counter saved, before the token is issued | Block disabled accounts, geo rules |
| `OnLoginFailed` | Any failed login; `e.Reason` says why, `e.Record` is set when the user is known | Alerting, fail2ban log line |
| `OnSignCountAnomaly` | Sign counter did not increase for a credential that reports one; fires under `Warn` and `Reject`, with `e.Rejected` telling which | Alert, flag the credential for review |
| `OnCredentialDeleted` | After a passkey was deleted through the collection API or `credentials/delete` (in transaction); not for passkeys removed together with their user record | Notify the user |
| `OnRecoveryCodesGenerated` | After a new set replaced the old one (in transaction); `e.Count`, never the codes | Notify the user |
| `OnRecoveryCodeRedeemed` | After a code was exchanged for an enrollment token (in transaction); `e.Remaining`, `e.EnrollmentID` | Notify the user, alert when few remain |
| `OnRecoveryCodeRejected` | Any refused redeem; `e.Reason` says why, `e.Record` is set when the identity names a user. The request is refused whatever the handler does | Alerting, fail2ban log line |
| `OnEnrollmentVerify` | In `register/options`, before an enrollment token is accepted; `e.Extra` holds client data. Any returned error counts as a failed attempt | Check a phone code from `e.Enrollment.Meta` |
| `OnEnrollmentBindingMismatch` | A bound token was used without its binding secret; `e.Request` holds allow-listed request data (`Time`, `IP`, `UserAgent` cut to 256 bytes). The request is refused whatever the handler does; an error it returns is only logged | Show the attempt to an administrator, revoke the token |
| `OnEnrollmentCompleted` | After successful enrollment (in transaction, after `OnCredentialRegistered`) | Notify the user or an administrator, audit |

Example of an application-specific factor, which stays in the application:

```go
pk.OnEnrollmentVerify().BindFunc(func(e *passkeys.EnrollmentVerifyEvent) error {
	if e.Enrollment.Purpose == "admin_reset" {
		code, _ := e.Extra["phoneCode"].(string)
		if !checkPhoneCode(e.Enrollment.Meta, code) {
			return passkeys.ErrEnrollmentVerificationFailed // counts as a failed attempt
		}
	}
	return e.Next()
})
```

## 5. TypeScript client (`client/`)

Planned for 0.3, not built yet. Until then a browser talks to the routes of section 2 directly.

- No runtime dependencies. `pocketbase` JS SDK is a peer dependency; all requests go through `pb.send()`, and logins end with `pb.authStore.save(token, record)`.
- Uses `PublicKeyCredential.parseCreationOptionsFromJSON` / `toJSON()` when available, with a small base64url fallback.
- Typed errors: `PasskeyCancelledError` (user dismissed the dialog), `PasskeyNotSupportedError`, `PasskeyServerError`.

```ts
const pk = passkeys(pb, { collection: "users" });

await pk.isSupported();                         // boolean
await pk.register({ name: "Phone" });          // signed-in user adds a passkey
await pk.login();                               // modal
await pk.login({ mediation: "conditional" });   // autofill in an <input autocomplete="username webauthn">
const codes = await pk.generateRecoveryCodes(); // runs step-up first
const status = await pk.enrollmentStatus(enrollmentToken); // token read from location.hash
const { enrollmentToken } = await pk.redeemRecoveryCode(identity, code);
await pk.enroll(enrollmentToken, { name: "New phone", extra: { phoneCode } });
await pk.deleteCredential(id);                  // runs step-up first when the server requires it
credentialKind(record);                         // same rules as the Go helper; display only
```

The client stores a `bindingSecret` it receives in `sessionStorage` (keyed by a hash of the token) and sends it automatically on later `enrollmentStatus` and `enroll` calls for the same token.

## 6. Example application (`examples/minimal`)

Planned for 0.3, not built yet.

A `main.go` with one auth collection and a single static HTML page: sign up by invitation, add a second passkey, log in, generate and use a recovery code. It is the target of the Playwright E2E tests and doubles as living documentation. It must not grow into a product.
