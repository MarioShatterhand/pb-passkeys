package passkeystest_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"

	passkeys "github.com/MarioShatterhand/pb-passkeys"
	"github.com/MarioShatterhand/pb-passkeys/passkeystest"
)

// A test of an application that uses the module: an in-process PocketBase,
// the module's routes, and the authenticator in the place of the browser. A
// signed-in user registers a passkey and then signs in with it.
func Example() {
	app, err := tests.NewTestApp()
	if err != nil {
		log.Fatal(err)
	}
	defer app.Cleanup()

	if err := app.Save(core.NewAuthCollection("members")); err != nil {
		log.Fatal(err)
	}

	// The application under test registers the module and its own hooks
	// and routes here.
	passkeys.MustRegister(app, passkeys.Config{
		RPID:            "example.com",
		RPDisplayName:   "Example",
		RPOrigins:       []string{"https://example.com"},
		AuthCollections: []string{"members"},
	})

	// Start the application the way "serve" does, without a listener.
	router, err := apis.NewRouter(app)
	if err != nil {
		log.Fatal(err)
	}

	serveEvent := new(core.ServeEvent)
	serveEvent.App = app
	serveEvent.Router = router

	var handler http.Handler

	err = app.OnServe().Trigger(serveEvent, func(e *core.ServeEvent) error {
		mux, err := e.Router.BuildMux()
		handler = mux

		return err
	})
	if err != nil {
		log.Fatal(err)
	}

	post := func(path, authToken string, body any) []byte {
		encoded, err := json.Marshal(body)
		if err != nil {
			log.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
		req.Header.Set("Content-Type", "application/json")
		if authToken != "" {
			req.Header.Set("Authorization", authToken)
		}

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			log.Fatalf("%s: status %d, body %s", path, rec.Code, rec.Body)
		}

		return rec.Body.Bytes()
	}

	members, err := app.FindCollectionByNameOrId("members")
	if err != nil {
		log.Fatal(err)
	}

	alice := core.NewRecord(members)
	alice.SetEmail("alice@example.com")
	alice.SetRandomPassword()

	if err := app.Save(alice); err != nil {
		log.Fatal(err)
	}

	authToken, err := alice.NewAuthToken()
	if err != nil {
		log.Fatal(err)
	}

	phone := passkeystest.New()

	// Registration: the options of the server go to the authenticator, its
	// answer goes back as "credential".
	var creation struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(post("/api/passkeys/members/register/options", authToken, nil), &creation); err != nil {
		log.Fatal(err)
	}

	userHandle, err := base64.RawURLEncoding.DecodeString(creation.User.ID)
	if err != nil {
		log.Fatal(err)
	}

	attestation, err := phone.Create(passkeystest.CreateOptions{
		RPID:       creation.RP.ID,
		Origin:     "https://example.com",
		Challenge:  creation.Challenge,
		UserHandle: userHandle,
	})
	if err != nil {
		log.Fatal(err)
	}

	post("/api/passkeys/members/register/verify", authToken, map[string]any{
		"credential": json.RawMessage(attestation.JSON),
		"name":       "Phone",
	})

	// Login: no auth token and no username, the passkey says who signs in.
	var request struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	}
	if err := json.Unmarshal(post("/api/passkeys/members/login/options", "", nil), &request); err != nil {
		log.Fatal(err)
	}

	assertion, err := phone.Get(passkeystest.GetOptions{
		RPID:      request.RPID,
		Origin:    "https://example.com",
		Challenge: request.Challenge,
	})
	if err != nil {
		log.Fatal(err)
	}

	var signedIn struct {
		Token  string `json:"token"`
		Record struct {
			ID string `json:"id"`
		} `json:"record"`
	}

	body := post("/api/passkeys/members/login/verify", "", map[string]any{
		"credential": json.RawMessage(assertion.JSON),
	})
	if err := json.Unmarshal(body, &signedIn); err != nil {
		log.Fatal(err)
	}

	fmt.Println("signed in as alice:", signedIn.Record.ID == alice.Id && signedIn.Token != "")

	// Output:
	// signed in as alice: true
}
