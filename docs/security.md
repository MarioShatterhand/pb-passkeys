# Threat model and security invariants

This module sits on the login path. A bug here is an account takeover. This document lists what we defend against, the invariants the code must keep, and what is explicitly the deploying application's job. Every invariant marked **(T)** must have an automated test before 1.0.

## 1. Assets

1. The ability to obtain a PocketBase auth token for a user.
2. The set of credentials bound to an account (adding one is equivalent to permanent access).
3. Recovery codes and enrollment tokens (each is a path to item 2).
4. Privacy: whether an account exists, which authenticators a user owns.

## 2. Trust assumptions

- TLS terminates correctly and the RP ID domain is controlled by the deployer.
- go-webauthn correctly implements WebAuthn verification. We track its releases and advisories, and we add regression tests for any bypass reported upstream.
- The PocketBase superuser is trusted. A superuser can always edit the database; this module does not try to protect against them (see section 6).
- The user's authenticator and platform (Google Password Manager, Windows Hello, iCloud Keychain, security key) are trusted for user verification.

## 3. Attackers

| Attacker | Capability |
|---|---|
| A1 Remote anonymous | Calls any public route, at volume, from many IPs |
| A2 Phisher | Runs a look-alike domain and relays traffic |
| A3 Signed-in user | Has a valid token for their own account and calls the API directly |
| A4 XSS on the RP origin | Runs script in a victim's session |
| A5 Link interceptor | Reads messages that carry enrollment links (messenger, email) |
| A6 Database reader | Gets a copy of the SQLite file or a backup |
| A7 Malicious contribution | Submits a PR or a compromised dependency |

## 4. Threats and mitigations

| # | Threat | Mitigation | Invariant |
|---|---|---|---|
| 1 | Phishing / relay (A2) | Origin and RP ID hash checked by go-webauthn against an exact allow-list; no wildcards | Origin not in `RPOrigins` is rejected **(T)** |
| 2 | Challenge replay | Challenges stored server-side, consumed atomically on first use, TTL 5 min, bound to ceremony type (`registration`/`login`/`step_up`), collection and (for registration and step-up) user | Second use of a challenge fails, including two concurrent uses **(T)**; a challenge cannot finish a ceremony of another type **(T)** |
| 3 | Credential ID takeover | `credentialId` unique index; registration of an existing ID is rejected even for the same user | **(T)** |
| 4 | Assertion for another user | On login, `userHandle` is required and must match the credential's owner; the credential must belong to the route's collection | Missing or mismatched `userHandle` rejected **(T)**; credential of collection A cannot log in through collection B **(T)** |
| 5 | Weak user verification | UV required by default; the UV flag is checked server-side, not only requested | UV=0 rejected when policy is Required **(T)** |
| 6 | Cloned authenticator | Sign count stored. Synced passkeys always report 0, so default policy is **warn and fire `OnSignCountAnomaly`**, not reject. `Reject` available for security-key-only deployments | Counter regression triggers the configured policy and the hook **(T)** |
| 7 | Account enumeration (A1) | Discoverable login needs no identity; no identity-based login in v0.x; public endpoints return one generic error and similar timing; `recovery/redeem` verifies a dummy hash for unknown users or selectors | Same status/body for unknown vs known user **(T)**. A record that fails the collection's auth rule gets PocketBase's 403, but only after a valid assertion by one of its own passkeys, so this tells nothing to someone who does not hold the passkey; `recovery/redeem` runs one Argon2id verification on every path **(T)** |
| 8 | Brute force of recovery codes (A1) | 50-bit verifier, Argon2id hashes, required rate limits, generic errors, `OnRecoveryCodeRejected` hook for fail2ban/CrowdSec | Used code cannot be reused **(T)** |
| 9 | Recovery code used as a login bypass | Redeeming a code yields only a short-lived enrollment token, never an auth token | **(T)** |
| 10 | Enrollment link leaked (A5) | Token is 256-bit random, stored as SHA-256 hash, single use, TTL, attempt limit, optional app factor via `OnEnrollmentVerify`; viewing status never consumes it | Expired/consumed/revoked tokens rejected **(T)**; `maxAttempts` failed hooks revoke the token **(T)** |
| 11 | Signed-in attacker adds a credential (A3 with stolen token, A4) | Step-up assertion required for recovery codes and, by default, for additional credentials (turned off with `StepUp.SkipForNewCredential`); the step-up assertion must come from the same user's credential; `OnCredentialRegistered` lets the app notify the user | Without step-up the request fails **(T)**; a step-up token of user A is rejected for user B **(T)**; an assertion by user B's credential cannot produce a step-up token for user A **(T)** |
| 12 | User edits stored credential data (A3) | `create` rule `null`; on update only `name` is writable, enforced in a Go hook as well as by rules: the hook refuses a request that names any other field and also checks that no other field changed | Changing `publicKey`/`recordRef` through the API fails **(T)** |
| 13 | Self-lockout | Deleting the last credential is refused unless explicitly allowed; check and delete in one transaction | **(T)**, including two concurrent deletes of the last two credentials |
| 14 | Stale sessions after reset | `revokeExisting` deletes credentials and codes and rotates the user's `tokenKey` in one transaction | Old token rejected after reset **(T)**. Rotation also invalidates the user's pending verification, password-reset, email-change and file tokens, which share the key |
| 15 | Database leak (A6) | Only public keys, hashes and non-secret metadata are stored; no plaintext codes or tokens | Schema review in CI (test asserts no plaintext columns) |
| 16 | CSRF | JSON bodies, bearer tokens in `Authorization` header, no cookies set by the module | — |
| 17 | Secrets in logs | Tokens, codes, `sessionData` and raw client data never logged; log fields are allow-listed (reason, collection, record ID); the reason comes from go-webauthn's error with the one part that quotes challenges removed; errors returned to PocketBase carry no secret in their message or data (PocketBase logs both for failed requests); secrets travel only in JSON bodies, never in URL paths or query strings (PocketBase and proxies log URLs); enrollment links put the token in the URL fragment | Log capture test **(T)**: whole ceremonies, successful and refused, run with every log line captured at debug level, PocketBase's request log included; no route takes a secret as a path or query parameter **(T)** |
| 18 | Timing attacks on comparisons | Hash comparisons use `crypto/subtle` | Code review rule |
| 19 | Superuser takeover via passkeys | Module refuses to register routes for `_superusers` | Startup error **(T)** |
| 20 | Supply chain (A7) | Minimal dependencies (PocketBase, go-webauthn, `golang.org/x/crypto`); `govulncheck` and Dependabot in CI; actions pinned by SHA; signed tags; two-person review for `ceremony/`, `recovery/`, `store/` once there are two maintainers | — |
| 21 | Resource exhaustion on public routes (A1) | `login/options` writes a row and `recovery/redeem` runs Argon2id. Per-IP rate limits are required; a global cap on pending challenges (`MaxPendingChallenges`, 429 above it); Argon2id behind a global concurrency limit; one hash per redeem thanks to the selector | Above the cap, `login/options` returns 429 and writes nothing **(T)**; parallel redeems never exceed `MaxConcurrentHashes` **(T)** |
| 22 | Enrollment token used twice in parallel | Registration challenge bound to the enrollment; `register/verify` re-checks and consumes the enrollment in the same transaction | Two ceremonies started with one token: only the first to finish succeeds **(T)** |
| 23 | Synced credential swapped for a device-bound one, or the reverse | The backup-eligible (BE) flag is fixed at registration; an assertion with a different BE value is rejected | **(T)**. Enforced by go-webauthn as long as the module stores the flag and passes it back with the credential |
| 24 | Forwarded or intercepted enrollment link used on another device (A5) | Optional `bindToFirstDevice`: the first use binds the token to a 256-bit secret kept in that browser's `sessionStorage` (stored as SHA-256); later calls without it fail and fire `OnEnrollmentBindingMismatch`; never re-bound. Does not help when the attacker opens the link first; then the legitimate user's attempt is what the hook reports | Bound token without the secret, or with a wrong one, is rejected with the generic error and does not change `attempts` **(T)**; the binding secret is returned only once **(T)**; binding happens once under concurrent first calls **(T)** |
| 25 | Credential removed with a stolen session token (A3, A4) | Optional `StepUp.ForCredentialDelete`; with `OtherCredential` the step-up must come from a different credential of the same user, which also proves that another key still works | With the option on, collection API delete fails and `credentials/delete` without a valid step-up fails **(T)**; with `OtherCredential`, a step-up signed by the credential being deleted is rejected **(T)** |
| 26 | Authenticator type trusted for security | `authenticatorAttachment`, `transports` and the AAGUID are unsigned client hints under `none` attestation; `CredentialKind` is display only | Code review rule: no policy branches on these fields |
| 27 | Sensitive action of the application done with a stolen session token (A3, A4) | `Module.ConsumeStepUp` lets a route of the application require the same step-up as the module's routes: the token is single-use, deleted when presented whoever presents it, expiring, and accepted only for the user it was issued to; every refusal is the one error `ErrStepUpRequired`. A step-up token is not tied to an action: until it is used, it is accepted by any route of the module or of the application that asks for one, so a client must not hold one longer than the action it was made for | A token is accepted once, also under concurrent calls **(T)**; an unknown, used, expired or another user's token is refused with the same error **(T)** |

### Tests for the invariants built so far

The code covers registration by a signed-in user, login, management of passkeys, enrollment tokens, step-up and recovery codes. The invariants of that scope and the tests that hold them:

| # | Invariant | Tests |
|---|---|---|
| 1 | Origin outside `RPOrigins` rejected | `ceremony`: `TestWrongOriginRejected`; routes: `TestRegisterVerifyRejected`, `TestLoginRejected` |
| 2 | Challenge single-use, also concurrently; bound to its ceremony type | `store`: `TestChallengeCannotBeUsedTwice`, `TestChallengeConcurrentUse`, `TestChallengeRejectedAndConsumed`; routes: `TestRegisterVerifyRejected`, `TestRegisterFailedAttemptConsumesChallenge`, `TestLoginRejected` |
| 3 | Existing credential ID rejected | `store`: `TestCredentialIDIsUnique`; routes: `TestRegisterExistingCredentialIDRejected` |
| 4 | User handle required and matching; credential bound to its collection | routes: `TestLoginRejected`, `TestLoginThroughAnotherCollectionRejected`; `store`: `TestCredentialQueries`; `ceremony`: `TestLoginLookup` |
| 5 | UV flag enforced when required | `ceremony`: `TestUserVerificationEnforced`; routes: `TestRegisterVerifyRejected`, `TestLoginRejected` |
| 6 | Counter regression triggers the policy and the hook | `ceremony`: `TestSignCount`; routes: `TestLoginSignCountPolicy` |
| 7 | Same answer for unknown and known credential or user; one Argon2id verification on every path of `recovery/redeem` | routes: `TestLoginDoesNotRevealWhetherCredentialExists`, `TestLoginRejected`, `TestRecoveryRedeemRefusalsAreUniform`; `recovery`: `TestHasher` |
| 8 | A recovery code works once, also in parallel; a new set ends the old one | routes: `TestRecoveryCodeIsSingleUse`, `TestRecoveryCodesGenerate`; `store`: `TestRecoveryCodesRoundTrip`, `TestRecoveryCodeConcurrentUse` |
| 9 | Redeeming a code gives an enrollment token only | routes: `TestRecoveryRedeem` |
| 10 | Expired, used and revoked enrollment tokens rejected with one answer; `maxAttempts` failed checks revoke, also under parallel requests; status never consumes | routes: `TestEnrollmentInvalidTokensLookTheSame`, `TestRevokeEnrollments`, `TestRevokeEnrollmentsInTransaction`, `TestEnrollmentVerifyHook`, `TestEnrollmentAttemptLimitUnderConcurrency`, `TestEnrollmentStatusNeverConsumes`; `store`: `TestEnrollmentStates`, `TestListAndRevokeEnrollmentsOf`, `TestEnrollmentAttempts` |
| 11 | Additional passkey needs a step-up; step-up token single-use (also concurrently), expiring and bound to its user; another account's passkey cannot produce one | routes: `TestSecondPasskeyNeedsStepUp`, `TestStepUpTokenConcurrentUse`, `TestStepUpRejected`, `TestStepUpCeremony`; `ceremony`: `TestStepUpRejected`; `store`: `TestStepUpRoundTrip`, `TestStepUpExpired`, `TestStepUpConcurrentUse`, `TestRecoveryCodesGenerate`, `TestRecoveryRoutesAccessControl` |
| 12 | Only the name of a credential can be changed through the API | routes: `TestCredentialFieldsCannotBeChangedThroughAPI`, `TestRenameCredential`; `store`: `TestCredentialsAPIRules` |
| 13 | Last credential cannot be deleted, also concurrently | routes: `TestDeleteCredential`, `TestDeleteLastTwoCredentialsConcurrently` |
| 14 | Old session token rejected after a reset | routes: `TestEnrollmentRevokeExisting`, `TestRevokeAllCredentials`, `TestEnrollmentCompletedHookCanRefuse` |
| 15 | No plaintext secrets in the schema | `store`: `TestSchemaHasNoPlaintextSecretFields` |
| 17 | No secrets in logs or URLs | routes: `TestLogsContainNoSecrets`, `TestLogsContainNoRecoverySecrets`, `TestEnrollmentSecretsAreNotLogged`, `TestBindingSecretsAreNotLogged`, `TestStepUpTokensAreNotLogged`, `TestRecoveryCodesAreNotLogged`, `TestRoutesTakeNoSecretsFromTheURL`; `ceremony`: `TestReason`; `recovery`: `TestTokenCannotBePrintedByAccident`, `TestCodeIsRedactedWhereverItIsPrinted` |
| 19 | No passkey routes for superusers | `TestSuperusersCollectionRejected`, `TestRegisterAccessControl`, `TestLoginRoutesAreScopedToConfiguredCollections` |
| 21 | Cap on pending challenges; parallel redeems never exceed `MaxConcurrentHashes` | `store`: `TestPendingChallengesCap`, `TestPendingChallengesCapUnderConcurrency`; routes: `TestLoginPendingChallengesCap`, `TestRegisterPendingChallengesCap`, `TestRecoveryRedeemConcurrencyLimit`; `recovery`: `TestHasherConcurrencyLimit` |
| 22 | One enrollment token completes one registration, also in parallel; a challenge is bound to the token it was started with | routes: `TestEnrollmentTokenUsedOnlyOnce`, `TestEnrollmentChallengeIsBoundToItsToken`; `store`: `TestEnrollmentConcurrentConsume` |
| 23 | Backup-eligible flag cannot change | `ceremony`: `TestBackupEligibleChangeRejected`; routes: `TestLoginRejected` |
| 24 | Bound token refused without its secret, without counting an attempt; secret returned once; one binding under concurrent first calls | routes: `TestEnrollmentBindingThroughStatus`, `TestEnrollmentBindingThroughOptions`, `TestEnrollmentBindingWaitsForASuccessfulRequest`, `TestEnrollmentBindingUnderConcurrency`, `TestEnrollmentBindingMismatchHook`, `TestBindingSecretsAreNotLogged`; `store`: `TestBindEnrollment` |
| 25 | With the option on, a user cannot delete a passkey without a step-up, through the collection API or the route; `OtherCredential` refuses a step-up signed by the passkey being deleted; the rule follows the option between starts | routes: `TestDeleteCredentialNeedsStepUp`, `TestDeleteCredentialWithOtherCredential`, `TestDeleteCredentialOfAnotherUser`, `TestDeleteLastCredentialWithStepUp`, `TestDeleteCredentialConcurrentUse`, `TestDeleteRuleFollowsTheOption` |
| 27 | `ConsumeStepUp` accepts a token once, also concurrently, and only from its user; one error for every refusal | routes: `TestConsumeStepUp`, `TestConsumeStepUpRefused`, `TestConsumeStepUpConcurrentUse`, `TestConsumeStepUpInTransaction`, `TestConsumeStepUpInvalidCall` |

"routes" are the tests of the root package, which run whole ceremonies over HTTP against an in-process PocketBase.

## 5. Cryptographic parameters

- Random values: `crypto/rand` only.
- Enrollment and step-up tokens: 32 bytes, base64url; stored as SHA-256 (high entropy, so a slow hash is not needed).
- Recovery codes: 16 characters of Crockford base32, shown as `SSSSSS-VVVVV-VVVVV`. The first 6 characters are the **selector** (30 bits, stored in plaintext with a unique index, regenerated on collision; it only locates the row and is not secret). The last 10 characters are the **verifier** (50 bits), stored as Argon2id `m=32 MiB, t=3, p=1`, PHC-encoded. The set was chosen from a measurement on a small VPS, where it takes about 120 ms per verification; see "Measuring the cost of Argon2id" below.
- Dummy hash for unknown users or selectors: computed once at startup with the same parameters, so the failure path costs the same as a real check.
- Algorithms accepted from authenticators: ES256, EdDSA, RS256.

## 6. Out of scope (the deploying application's responsibility)

- Verifying a person's identity before issuing an enrollment token, and guarding against a malicious administrator. The module provides the audit hooks; the app decides what to record and who gets notified.
- CSP, XSS prevention and security headers on the RP origin. XSS on the origin defeats any WebAuthn deployment.
- Network controls (geo-blocking, WAF, fail2ban), backups, server hardening.
- Account recovery that does not go through this module (e.g. leaving email OTP enabled).

## 7. Before 1.0

- Independent review of the ceremony, recovery and storage code by someone other than the author.
- Fuzz tests for all JSON decoders on public routes (`go test -fuzz`).
- Property tests for the enrollment token state machine (issued → consumed | expired | revoked).
- Concurrency tests (`-race`, parallel requests) for every "single use" invariant: challenges, enrollment tokens, step-up tokens, recovery codes, last-credential delete.

## Measuring the cost of Argon2id

Redeeming a recovery code runs one Argon2id hash on a public route, so its cost has to fit the machine that serves it. The repository ships a benchmark of the default parameters, a heavier set and a lighter one:

```sh
go test -run '^$' -bench Argon2id -benchmem ./internal/recovery
```

Run it on the production machine, or on one of the same size. Without Go on that machine, build the benchmark elsewhere and copy one file:

```sh
GOOS=linux GOARCH=amd64 go test -c -o argon2id.test ./internal/recovery   # GOARCH=arm64 for ARM servers
./argon2id.test -test.run '^$' -test.bench Argon2id -test.benchmem          # on the server
```

Each line of the output is one set of parameters:

```
BenchmarkArgon2id/m=32MiB/t=3/p=1-2    9    122778820 ns/op    33556832 B/op    31 allocs/op
```

`ns/op` is the time of one verification and `B/op` the memory it allocates, which is the `m` value plus a little. The line above is the default set on a small VPS (2 vCPU, "Intel Core Processor (Haswell, no TSX)", Go 1.27.4). The same run gave 353 ms for 64 MiB, t=3 and 46 ms for 19 MiB, t=2; a desktop core (Intel Core Ultra 7 265KF) needs 80, 35 and 14 ms. The 64 MiB set was the first choice of the design and was replaced by 32 MiB because of this measurement.

How to read the result:

- **Time.** Aim for at most about 300 ms per verification. A legitimate user redeems a code once in a long while, so more is tolerable for them; the limit is about how long a flood of requests keeps a CPU busy. Requests beyond `RecoveryCodes.MaxConcurrentHashes` wait in a queue, and on a single vCPU two verifications at once each take about twice the measured time.
- **Memory.** The peak is `m` times `RecoveryCodes.MaxConcurrentHashes` on top of what the application uses anyway: 64 MiB with the defaults. If that does not fit, lower `MaxConcurrentHashes` to 1 before lowering `m`.
- **Which set.** The verifier of a recovery code has 50 bits, so the hash is what makes a stolen database slow to search, and memory is the parameter that costs an attacker most. The default suits a small server. `m=19 MiB, t=2, p=1` is the lowest set OWASP recommends for Argon2id; nothing below it should be used. The parameters are a constant of the module in this version; if the default is too slow on your hardware, open an issue with the output of the benchmark.

The parameters are stored with each hash in its PHC string, so a change applies to codes generated afterwards and existing codes keep working.
