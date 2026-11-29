// Package passkeys adds passkey (WebAuthn) authentication to PocketBase
// applications that use PocketBase as a Go framework.
//
// [Register] attaches the module to an application. When the server starts,
// the module creates its own collections and serves its routes under
// Config.RoutePrefix for every collection in Config.AuthCollections:
//
//   - registration of a passkey by a signed-in user, and login with a
//     discoverable passkey, answered with the standard PocketBase auth
//     response;
//   - step-up: a fresh passkey confirmation before a sensitive action, which
//     an application can also require in its own routes with
//     [Module.ConsumeStepUp];
//   - enrollment tokens ([Module.IssueEnrollment]): the single-use right to
//     register a passkey without being signed in, the building block for
//     invitations and account recovery;
//   - one-time recovery codes, off by default.
//
// The module is generic. Who may recover an account, how a person is
// verified and what gets recorded or sent are decisions of the application,
// which it makes in hooks such as [Module.OnBeforeLogin],
// [Module.OnEnrollmentVerify] and [Module.OnCredentialRegistered].
//
// WebAuthn verification is done by github.com/go-webauthn/webauthn. Tests of
// an application can run real ceremonies against the module with the software
// authenticator in the passkeystest package.
//
// The HTTP routes, the configuration and the hooks are described in
// docs/api.md of the repository, the threat model and the security invariants
// in docs/security.md.
package passkeys
