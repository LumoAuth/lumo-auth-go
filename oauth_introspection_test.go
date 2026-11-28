package lumoauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

func TestIntrospect(t *testing.T) {
	ctx := context.Background()
	auth := ClientAuth{ClientID: "api-app", ClientSecret: "s3cret", ClientAuthMethod: ClientSecretBasic}

	t.Run("an active token", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{
			"active": true, "scope": "reports:read openid", "client_id": "web-app", "sub": "user-7",
			"username": "ada@acme.com", "exp": 1_900_000_000, "iat": 1_899_999_000, "iss": "https://lumo/orgs/acme-corp/api/v1",
			"aud": []string{"api-app", "https://api.example.com/"}, "token_type": "Bearer",
			"act": map[string]any{"sub": "agent_agt_1"}, "cnf": map[string]any{"jkt": "thumb"}, "org_id": "org_1",
		}})
		info, err := client.Auth.Introspect(ctx, "tok-1", IntrospectOptions{TokenTypeHint: "access_token", ClientAuth: auth})
		if err != nil {
			t.Fatalf("Introspect: %v", err)
		}
		if !info.Active || info.Subject != "user-7" || info.Username != "ada@acme.com" || info.Expires != 1_900_000_000 ||
			!info.Audience.Contains("https://api.example.com/") || info.Act.Subject != "agent_agt_1" ||
			info.Confirmation.JKT != "thumb" || info.Raw["org_id"] != "org_1" || len(info.Scopes()) != 2 {
			t.Errorf("info = %+v", info)
		}
		call := stub.recorded()[0]
		if call.Path != "/orgs/acme-corp/api/v1/oauth/introspect" || call.Form.Get("token") != "tok-1" ||
			call.Form.Get("token_type_hint") != "access_token" || call.Form.Has("client_secret") {
			t.Errorf("request = %s %v", call.Path, call.Form)
		}
		if call.Headers.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("api-app:s3cret")) ||
			call.Headers.Get("X-API-Key") != "" {
			t.Errorf("headers = %v", call.Headers)
		}
	})

	t.Run("an inactive token is a result, not an error", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"active": false}})
		info, err := client.Auth.Introspect(ctx, "old", IntrospectOptions{ClientAuth: auth})
		if err != nil || info.Active {
			t.Fatalf("info %+v err %v", info, err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"active": false}})
		if _, err := client.Auth.Introspect(ctx, "", IntrospectOptions{ClientAuth: auth}); !errors.Is(err, ErrValidation) {
			t.Errorf("no token: %v", err)
		}
		if _, err := client.Auth.Introspect(ctx, "t", IntrospectOptions{ClientAuth: ClientAuth{ClientID: "spa"}}); !errors.Is(err, ErrValidation) {
			t.Errorf("a public client: %v", err)
		}
		if len(stub.recorded()) != 0 {
			t.Error("nothing may be sent")
		}
		client, _, _ = newOAuthStub(t, oauthError(401, "invalid_client"))
		if _, err := client.Auth.Introspect(ctx, "t", IntrospectOptions{ClientAuth: auth}); !errors.Is(err, ErrAuthentication) {
			t.Errorf("invalid_client: %v", err)
		}
		client, _, _ = newOAuthStub(t, stubAnswer{200, map[string]any{"scope": "x"}})
		if _, err := client.Auth.Introspect(ctx, "t", IntrospectOptions{ClientAuth: auth}); !errors.Is(err, ErrValidation) {
			t.Errorf("an answer without active: %v", err)
		}
	})
}

func TestRegisterClient(t *testing.T) {
	ctx := context.Background()
	answer := map[string]any{
		"client_id": "lumo_3f9a", "client_secret": "cs-1", "client_id_issued_at": 1_800_000_000,
		"client_name": "Acme field app", "redirect_uris": []string{"https://field.acme.com/cb"},
		"registration_access_token": "rat-1", "registration_client_uri": "https://lumo/orgs/acme-corp/api/v1/connect/register/lumo_3f9a",
		"token_endpoint_auth_method": "client_secret_basic", "grant_types": []string{"authorization_code"},
	}
	type seen struct {
		path    string
		method  string
		headers http.Header
		body    map[string]any
	}

	record := func(t *testing.T, opts ...Option) (*Client, *[]seen) {
		var calls []seen
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			calls = append(calls, seen{r.URL.Path, r.Method, r.Header.Clone(), body})
			status := 201
			if r.Method == http.MethodGet {
				status = 200
			}
			writeJSON(w, status, answer)
		}, opts...)
		return client, &calls
	}
	metadata := ClientMetadata{
		ClientName: "Acme field app", RedirectURIs: []string{"https://field.acme.com/cb"},
		TokenEndpointAuthMethod: "client_secret_basic", Extra: map[string]any{"software_id": "field-1"},
	}

	t.Run("with an initial access token, which is the only credential", func(t *testing.T) {
		client, calls := record(t)
		registered, err := client.Auth.RegisterClient(ctx, metadata, RegisterClientOptions{InitialAccessToken: "iat-1"})
		if err != nil {
			t.Fatalf("RegisterClient: %v", err)
		}
		call := (*calls)[0]
		if call.path != "/orgs/acme-corp/api/v1/connect/register" || call.method != http.MethodPost ||
			call.headers.Get("Authorization") != "Bearer iat-1" || call.headers.Get("X-API-Key") != "" {
			t.Errorf("request = %s %s %v", call.method, call.path, call.headers)
		}
		if call.body["client_name"] != "Acme field app" || call.body["software_id"] != "field-1" || call.body["jwks"] != nil {
			t.Errorf("body = %v", call.body)
		}
		if registered.ClientID != "lumo_3f9a" || registered.ClientSecret != "cs-1" || registered.RegistrationAccessToken != "rat-1" ||
			registered.ClientName != "Acme field app" || registered.Raw["registration_client_uri"] == nil {
			t.Errorf("registered = %+v", registered)
		}
		if text := fmt.Sprint(registered); text != "RegisteredClient{ClientID: lumo_3f9a, ClientName: Acme field app}" {
			t.Errorf("printed as %q: secrets must not be printed", text)
		}
	})

	t.Run("without one, the API key and never a bearer token", func(t *testing.T) {
		client, calls := record(t)
		if _, err := client.Auth.RegisterClient(ctx, metadata, RegisterClientOptions{}); err != nil {
			t.Fatal(err)
		}
		if h := (*calls)[0].headers; h.Get("X-API-Key") != "lmk_test_key" || h.Get("Authorization") != "" {
			t.Errorf("headers = %v", h)
		}
		userClient, calls := record(t, WithAPIKey(""), WithAccessToken("user-token"))
		if _, err := userClient.Auth.RegisterClient(ctx, metadata, RegisterClientOptions{}); err != nil {
			t.Fatal(err)
		}
		if h := (*calls)[0].headers; h.Get("Authorization") != "" || h.Get("X-API-Key") != "" {
			t.Errorf("a user token must not be sent as an initial access token: %v", h)
		}
	})

	t.Run("Extra may not repeat a field", func(t *testing.T) {
		client, calls := record(t)
		bad := metadata
		bad.Extra = map[string]any{"client_name": "x"}
		if _, err := client.Auth.RegisterClient(ctx, bad, RegisterClientOptions{}); !errors.Is(err, ErrValidation) || len(*calls) != 0 {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("GetClientConfiguration sends the registration access token alone", func(t *testing.T) {
		client, calls := record(t)
		got, err := client.Auth.GetClientConfiguration(ctx, "lumo_3f9a", "rat-1")
		if err != nil || got.ClientID != "lumo_3f9a" {
			t.Fatalf("got %+v err %v", got, err)
		}
		call := (*calls)[0]
		if call.method != http.MethodGet || call.path != "/orgs/acme-corp/api/v1/connect/register/lumo_3f9a" ||
			call.headers.Get("Authorization") != "Bearer rat-1" || call.headers.Get("X-API-Key") != "" {
			t.Errorf("request = %s %s %v", call.method, call.path, call.headers)
		}
		if _, err := client.Auth.GetClientConfiguration(ctx, "lumo_3f9a", ""); !errors.Is(err, ErrValidation) {
			t.Errorf("no token: %v", err)
		}
	})

	t.Run("refused metadata keeps the server's code", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 400, map[string]any{"error": "invalid_client_metadata", "error_description": "grant_types: password is not allowed"})
		})
		_, err := client.Auth.RegisterClient(ctx, metadata, RegisterClientOptions{})
		if ErrorCode(err) != "invalid_client_metadata" {
			t.Errorf("err = %v", err)
		}
	})
}
