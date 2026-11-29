# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## Unreleased

### Added
- A weekly CI run against the newest PocketBase release that opens an issue when the tests fail, and Dependabot for the other Go dependencies and the GitHub Actions.

## 0.2.0 - 2026-11-29

The first release. It contains the Go module; the TypeScript client and the example application are planned for 0.3. The scope called 0.1 in `docs/versioning.md` was built on the way and is part of this release.

Requires PocketBase 0.40.x (from v0.40.6), Go 1.27 or newer and go-webauthn 0.18.x.

### Added

Setup and storage:

- Go module `github.com/MarioShatterhand/pb-passkeys` (package `passkeys`), pinned to PocketBase v0.40.6 and go-webauthn v0.18.2. `golang.org/x/crypto` is a direct dependency: its `argon2` package hashes recovery codes.
- `passkeys.Register` and `MustRegister` with `Config`: defaults, validation of the relying party settings and options, and startup checks of the configured auth collections.
- The module creates its collections on the first start: `passkey_credentials` (with API rules that let users list, rename and delete only their own passkeys) and `passkey_challenges`, `passkey_step_ups`, `passkey_recovery_codes` and `passkey_enrollments` (no API access). Startup fails when the collection names in the configuration were changed afterwards.
- `Module.Migrate`: creates the module's collections for a program that uses the Go API without starting the server, such as a console command. Otherwise they are created when the server starts.
- Ceremony challenges are single use with atomic consumption, bound to ceremony type and collection, and capped by `MaxPendingChallenges`. A cleanup job removes expired challenges and step-up tokens, and enrollments 30 days past their expiry.
- `Passwordless` (`Off` / `Warn` / `Enforce`): at startup the module warns about, or refuses to start with, a configured collection that still allows password or one-time-password sign-in.

Registration, login and management of passkeys:

- Routes `POST {prefix}/{collection}/register/options` and `register/verify`: a signed-in user can add a passkey. Hooks `OnRegistrationOptions` and `OnCredentialRegistered`.
- Routes `POST {prefix}/{collection}/login/options` and `login/verify`: login with a discoverable passkey, answered with the standard PocketBase auth response. Hooks `OnBeforeLogin`, `OnLoginFailed` and `OnSignCountAnomaly`; `SignCountPolicy` is applied.
- Managing passkeys through the collection API: only the name can be changed, the last passkey cannot be deleted unless `AllowDeleteLastCredential` is set, and the `OnCredentialDeleted` hook fires on deletion. A user's passkeys are deleted together with the user record.
- `passkeys.CredentialKind` (`synced`, `device`, `security_key`, `unknown`) and `Module.ListCredentials`.

Enrollment tokens:

- Enrollment tokens: `Module.IssueEnrollment`, `RevokeEnrollment` and `RevokeAllCredentials`; `register/options` and `register/verify` accept an `enrollmentToken` instead of a session and answer a finished enrollment with the standard PocketBase auth response; `POST {prefix}/{collection}/enrollment/status` tells whether a token is usable without using it. Hooks `OnEnrollmentVerify` (failed checks are counted and revoke the token at its limit) and `OnEnrollmentCompleted`. `RevokeExisting` replaces the user's passkeys and recovery codes and ends their sessions. A user's enrollment tokens and recovery codes are deleted together with the user record.
- `Module.ListEnrollments` and `Module.RevokeEnrollments`: an application can show a user's enrollment tokens and revoke the usable ones, all or by purpose, without reading the module's collection. `Enrollment` gets `CreatedAt`, `ConsumedAt`, `RevokedAt` and `Usable`.
- Binding of an enrollment token to the first browser that uses it (`EnrollmentRequest.BindToFirstDevice`, default from `Config.Enrollment.BindToFirstDevice`): the binding secret is returned once and required afterwards; a request without it is refused, is not counted as an attempt and fires `OnEnrollmentBindingMismatch` with the time, IP and user agent of the request.

Step-up:

- Routes `POST {prefix}/{collection}/step-up/options` and `step-up/verify` let a signed-in user confirm with a fresh passkey assertion and return a single-use `stepUpToken` (`StepUp.TTL`, default 5 minutes). A signed-in user who already has a passkey must send one to `register/options`; `StepUp.SkipForNewCredential` turns that off.
- Step-up for deleting a passkey (`StepUp.ForCredentialDelete`: `AnyCredential` or `OtherCredential`): `POST {prefix}/{collection}/credentials/delete` with `{ id, stepUpToken }` becomes the only way for a user to delete a passkey. The module closes the delete rule of the credentials collection at startup and reopens it when the option is turned off again, logging each change.
- `Module.ConsumeStepUp` and `ErrStepUpRequired`: an application can require a step-up in routes of its own. The call uses up a `stepUpToken`, accepts it only for the user it was issued to, and returns the passkey that signed.

Recovery codes:

- Recovery codes (`RecoveryCodes.Enabled`): `POST {prefix}/{collection}/recovery-codes` gives a signed-in user a new set after a step-up and shows the codes once; `GET recovery-codes/status` tells how many are left; the public `POST recovery/redeem` exchanges `{ identity, code }` for a short-lived enrollment token (purpose `recovery_code`), never for a session. Only Argon2id hashes are stored, every refused redeem gets the same answer after exactly one hash, and `RecoveryCodes.MaxConcurrentHashes` caps the hashes running at once. Hooks `OnRecoveryCodesGenerated`, `OnRecoveryCodeRedeemed` and `OnRecoveryCodeRejected`.
- Recovery codes are hashed with Argon2id at 32 MiB, t=3, p=1, a set chosen from a measurement on a small VPS (123 ms per verification). `BenchmarkArgon2id` in `internal/recovery` repeats the measurement; `docs/security.md` tells how to run it on the target machine and how to read the result.

Testing and project:

- Package `passkeystest`: a software authenticator for tests (ES256, `none` attestation) that produces real WebAuthn registration and assertion responses. It is public, so that applications can test their own hooks and routes against real ceremonies.
- Documentation: architecture, API, threat model with the tests behind every security invariant, versioning policy, and the assumptions about PocketBase and go-webauthn that were verified in source (`docs/`).
- Secret scanning with gitleaks: pre-commit hook in `.githooks/` and a CI workflow.
- Code of Conduct: Contributor Covenant 3.0.
