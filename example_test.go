package passkeys_test

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/pocketbase/pocketbase"
	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"

	passkeys "github.com/MarioShatterhand/pb-passkeys"
)

// A minimal main function: PocketBase with passkeys for the "users" collection.
func ExampleRegister() {
	app := pocketbase.New()

	_, err := passkeys.Register(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})
	if err != nil {
		log.Fatal(err)
	}

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}

// MustRegister is the form for a main function: a wrong configuration stops
// the program. The returned module gives access to the hooks.
func ExampleMustRegister() {
	app := pocketbase.New()

	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com", "https://app.example.com"},
		AuthCollections: []string{"users"},

		// Optional settings; the values shown are not the defaults.
		MaxCredentialsPerUser: 5,
		SignCountPolicy:       passkeys.SignCountReject,
	})

	_ = pk.Config() // the effective configuration, with defaults applied

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}

// A handler that refuses passkey logins of suspended accounts. Returning a
// plain error gives the client the generic "Failed to authenticate." answer;
// the reason is only logged.
func ExampleModule_OnBeforeLogin() {
	app := pocketbase.New()
	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	pk.OnBeforeLogin().BindFunc(func(e *passkeys.BeforeLoginEvent) error {
		if e.Record.GetBool("suspended") {
			return errors.New("account is suspended")
		}

		return e.Next()
	})
}

// A handler that writes an audit entry in the same transaction as the new
// passkey: if the entry cannot be saved, the registration is rolled back.
func ExampleModule_OnCredentialRegistered() {
	app := pocketbase.New()
	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	pk.OnCredentialRegistered().BindFunc(func(e *passkeys.CredentialRegisteredEvent) error {
		audit, err := e.App.FindCollectionByNameOrId("audit_log")
		if err != nil {
			return err
		}

		entry := core.NewRecord(audit)
		entry.Set("user", e.Record.Id)
		entry.Set("action", "passkey_registered")
		entry.Set("passkey", e.Credential.Id)

		// e.App is the transaction of the registration.
		if err := e.App.Save(entry); err != nil {
			return err
		}

		return e.Next()
	})
}

// Showing a user which of their passkeys is which.
func ExampleCredentialKind() {
	label := func(credential *core.Record) string {
		switch passkeys.CredentialKind(credential) {
		case passkeys.KindSynced:
			return "Synced passkey"
		case passkeys.KindDevice:
			return "This device"
		case passkeys.KindSecurityKey:
			return "Security key"
		default:
			return "Passkey"
		}
	}

	fmt.Println(label(nil))
	// Output: Passkey
}

// An invitation: the application creates the user and a token in one
// transaction and delivers the token as a link. The token goes into the URL
// fragment, which browsers do not send to servers.
func ExampleModule_IssueEnrollment() {
	app := pocketbase.New()

	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	invite := func(email string) (link string, err error) {
		err = app.RunInTransaction(func(txApp core.App) error {
			users, err := txApp.FindCollectionByNameOrId("users")
			if err != nil {
				return err
			}

			user := core.NewRecord(users)
			user.SetEmail(email)
			user.SetRandomPassword() // required by PocketBase; nobody needs to know it

			if err := txApp.Save(user); err != nil {
				return err
			}

			issued, err := pk.IssueEnrollment(txApp, passkeys.EnrollmentRequest{
				Record:  user,
				Purpose: "invite",
			})
			if err != nil {
				return err
			}

			link = "https://example.com/enroll#token=" + issued.Token

			return nil
		})

		return link, err
	}

	_ = invite
}

// An application-specific factor stays in the application: here a code that
// was sent to the user through another channel when the token was issued.
func ExampleModule_OnEnrollmentVerify() {
	app := pocketbase.New()

	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	// checkCode compares the code with the hash kept in the token's Meta.
	checkCode := func(meta map[string]any, code string) bool { return false }

	pk.OnEnrollmentVerify().BindFunc(func(e *passkeys.EnrollmentVerifyEvent) error {
		if e.Enrollment.Purpose == "admin_reset" {
			code, _ := e.Extra["code"].(string)
			if !checkCode(e.Enrollment.Meta, code) {
				return passkeys.ErrEnrollmentVerificationFailed // counts as a failed attempt
			}
		}

		return e.Next()
	})
}

// Recovery codes are off until they are enabled. The hooks are where the
// application tells the user what happened to their codes, and where failed
// attempts become visible.
func ExampleModule_OnRecoveryCodeRedeemed() {
	app := pocketbase.New()

	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
		RecoveryCodes:   passkeys.RecoveryCodesConfig{Enabled: true},
	})

	// notify sends a message to the user through the application's own channel.
	notify := func(email, message string) {}

	pk.OnRecoveryCodeRedeemed().BindFunc(func(e *passkeys.RecoveryCodeRedeemedEvent) error {
		notify(e.Record.Email(), fmt.Sprintf("A recovery code was used. %d are left.", e.Remaining))

		return e.Next()
	})

	pk.OnRecoveryCodeRejected().BindFunc(func(e *passkeys.RecoveryCodeRejectedEvent) error {
		// One line per refused attempt, for tools that ban by log.
		e.App.Logger().Warn("recovery code refused", "ip", e.RealIP(), "reason", e.Reason)

		return e.Next()
	})
}

// A route of the application that must be confirmed with a passkey. The
// client runs step-up/options and step-up/verify first and sends the token it
// got in the JSON body.
func ExampleModule_ConsumeStepUp() {
	app := pocketbase.New()

	pk := passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"users"},
	})

	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		se.Router.POST("/api/app/sign-out-everywhere", func(e *core.RequestEvent) error {
			var body struct {
				StepUpToken string `json:"stepUpToken"`
			}
			if err := e.BindBody(&body); err != nil {
				return e.BadRequestError("", nil)
			}

			// Inside the transaction the token is used up together with the action.
			err := e.App.RunInTransaction(func(txApp core.App) error {
				if _, err := pk.ConsumeStepUp(txApp, e.Auth, body.StepUpToken); err != nil {
					return err
				}

				return pk.RevokeAllCredentials(txApp, e.Auth)
			})
			if errors.Is(err, passkeys.ErrStepUpRequired) {
				return e.ForbiddenError("This action must be confirmed with a passkey.", nil)
			}
			if err != nil {
				return e.InternalServerError("", err)
			}

			return e.NoContent(http.StatusNoContent)
		}).Bind(apis.RequireAuth("users"))

		return se.Next()
	})
}
