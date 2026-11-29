# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## Unreleased

### Added
- Design documents: architecture, API, threat model, versioning, open questions.
- Design: step-up ceremony routes and `passkey_step_ups` collection; recovery codes with selector + verifier (one Argon2id check per redeem); global caps `MaxPendingChallenges` and `RecoveryCodes.MaxConcurrentHashes`; `OnSignCountAnomaly` hook.
- Design: optional step-up for deleting a credential (`StepUp.ForCredentialDelete`: `Off` / `AnyCredential` / `OtherCredential`) with a `credentials/delete` route.
- Design: optional binding of an enrollment token to the first browser that uses it (`bindToFirstDevice`) and the `OnEnrollmentBindingMismatch` hook.
- Design: `authenticatorAttachment` stored with each credential; `CredentialKind` helper (`synced` / `device` / `security_key` / `unknown`) for display.
- Go module `github.com/MarioShatterhand/pb-passkeys` (package `passkeys`), pinned to PocketBase v0.40.6 and go-webauthn v0.18.2. No functionality yet.
- Secret scanning with gitleaks: pre-commit hook in `.githooks/` and a CI workflow.
- `passkeys.Register` and `MustRegister` with `Config`: defaults, validation of the relying party settings and options, and startup checks of the configured auth collections. The module does not serve any route yet.
- The module creates its collections `passkey_credentials` and `passkey_challenges` on the first start, with API rules that let users list, rename and delete only their own passkeys. Startup fails when the collection names in the configuration were changed afterwards.
- Storage for ceremony challenges: single use with atomic consumption, bound to ceremony type and collection, a cap on pending challenges, and a cleanup job for expired ones.
- Collections `passkey_step_ups`, `passkey_recovery_codes` and `passkey_enrollments`, created by a second migration that also upgrades a database made by the first one. None has API access. The cleanup job now also removes expired step-up tokens and enrollments 30 days past their expiry.
- Enrollment tokens: `Module.IssueEnrollment`, `RevokeEnrollment` and `RevokeAllCredentials`; `register/options` and `register/verify` accept an `enrollmentToken` instead of a session and answer a finished enrollment with the standard PocketBase auth response; `POST {prefix}/{collection}/enrollment/status` tells whether a token is usable without using it. Hooks `OnEnrollmentVerify` (failed checks are counted and revoke the token at its limit) and `OnEnrollmentCompleted`. `RevokeExisting` replaces the user's passkeys and recovery codes and ends their sessions. A user's enrollment tokens and recovery codes are deleted together with the user record.
- Binding of an enrollment token to the first browser that uses it (`EnrollmentRequest.BindToFirstDevice`, default from `Config.Enrollment.BindToFirstDevice`): the binding secret is returned once and required afterwards; a request without it is refused, is not counted as an attempt and fires `OnEnrollmentBindingMismatch` with the time, IP and user agent of the request.
- Step-up: routes `POST {prefix}/{collection}/step-up/options` and `step-up/verify` let a signed-in user confirm with a fresh passkey assertion and return a single-use `stepUpToken` (`StepUp.TTL`, default 5 minutes). A signed-in user who already has a passkey must send one to `register/options`; `StepUp.SkipForNewCredential` turns that off. This changes the behaviour of adding a second passkey compared with earlier unreleased code.
- Step-up for deleting a passkey (`StepUp.ForCredentialDelete`: `AnyCredential` or `OtherCredential`): `POST {prefix}/{collection}/credentials/delete` with `{ id, stepUpToken }` becomes the only way for a user to delete a passkey. The module closes the delete rule of the credentials collection at startup and reopens it when the option is turned off again, logging each change.
- `Module.ConsumeStepUp` and `ErrStepUpRequired`: an application can require a step-up in routes of its own. The call uses up a `stepUpToken`, accepts it only for the user it was issued to, and returns the passkey that signed.
- `Module.ListEnrollments` and `Module.RevokeEnrollments`: an application can show a user's enrollment tokens and revoke the usable ones, all or by purpose, without reading the module's collection. `Enrollment` gets `CreatedAt`, `ConsumedAt`, `RevokedAt` and `Usable`.
- `Module.Migrate`: creates the module's collections for a program that uses the Go API without starting the server, such as a console command. Until now they were created only when the server started.
- Recovery codes (`RecoveryCodes.Enabled`): `POST {prefix}/{collection}/recovery-codes` gives a signed-in user a new set after a step-up and shows the codes once; `GET recovery-codes/status` tells how many are left; the public `POST recovery/redeem` exchanges `{ identity, code }` for a short-lived enrollment token (purpose `recovery_code`), never for a session. Only Argon2id hashes are stored, every refused redeem gets the same answer after exactly one hash, and `RecoveryCodes.MaxConcurrentHashes` caps the hashes running at once. Hooks `OnRecoveryCodesGenerated`, `OnRecoveryCodeRedeemed` and `OnRecoveryCodeRejected`.
- `BenchmarkArgon2id` in `internal/recovery` measures the Argon2id parameters of recovery codes (32 MiB, t=3, p=1), a heavier set and a lighter one; `docs/security.md` tells how to run it on the target machine and how to read the result.
- Configuration for 0.2: `StepUp`, `RecoveryCodes`, `Enrollment` and the names of three more collections are accepted and validated; the features follow. `Passwordless` (`Off` / `Warn` / `Enforce`) is in effect: at startup the module warns about, or refuses to start with, a configured collection that still allows password or one-time-password sign-in.
- Managing passkeys through the collection API: only the name can be changed, the last passkey cannot be deleted unless `AllowDeleteLastCredential` is set, and the `OnCredentialDeleted` hook fires on deletion. A user's passkeys are deleted together with the user record.
- `passkeys.CredentialKind` (`synced`, `device`, `security_key`, `unknown`) and `Module.ListCredentials`.
- Routes `POST {prefix}/{collection}/login/options` and `login/verify`: login with a discoverable passkey, answered with the standard PocketBase auth response. Hooks `OnBeforeLogin`, `OnLoginFailed` and `OnSignCountAnomaly`; `SignCountPolicy` is applied.
- Routes `POST {prefix}/{collection}/register/options` and `register/verify`: a signed-in user can add a passkey. Hooks `OnRegistrationOptions` and `OnCredentialRegistered`.
- `internal/ceremony`: registration and discoverable login ceremonies on top of go-webauthn, with the configured user verification policy, algorithms and challenge lifetime.
- Package `passkeystest`: a software authenticator for tests (ES256, `none` attestation) that produces real WebAuthn registration and assertion responses. It is public, so that applications can test their own hooks and routes against real ceremonies.
- Design: PocketBase MFA behaviour is kept for passkey logins (MFA should be off for passkey collections); the names of the module's collections are fixed after the first start.
- Design: assumptions about PocketBase v0.40.6 and go-webauthn v0.18.2 verified in source and recorded in `docs/open-questions.md`; the challenge lifetime is set on the go-webauthn session explicitly; passwordless users get `Record.SetRandomPassword()`.

### Removed
- `deps.go`, the build-tagged file that pinned dependencies before any code imported them. `golang.org/x/crypto` is an indirect dependency again until recovery codes use it.

### Changed
- Design: recovery codes are hashed with Argon2id at 32 MiB, t=3, p=1 instead of 64 MiB. On a small VPS the 64 MiB set took 353 ms per verification, the new one 123 ms.
- `golang.org/x/crypto` is a direct dependency: its `argon2` package hashes recovery codes.
- Project renamed from the working name `pocketauthn` to `pb-passkeys`.
- Design: enrollment status moved from `GET .../enrollment/{token}` to `POST .../enrollment/status`; secrets are never sent in URLs.
- Design: non-discoverable login with `identity` removed from v0.x (account enumeration); `ResidentKey` is `Required` only.
- Design: `Passwordless` is a three-value setting (`Off` / `Warn` / `Enforce`) everywhere.
