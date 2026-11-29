package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"
)

// paymentDetails is an RFC 9396 request with a member the SDK does not know.
func paymentDetails() []map[string]any {
	return []map[string]any{{
		"type":             "payment_initiation",
		"actions":          []any{"initiate"},
		"locations":        []any{"https://bank.example.com/payments"},
		"instructedAmount": map[string]any{"currency": "EUR", "amount": "123.50"},
	}}
}

// detailsFrom decodes a JSON-string parameter.
func detailsFrom(t *testing.T, value string) []map[string]any {
	t.Helper()
	var decoded []map[string]any
	if err := json.Unmarshal([]byte(value), &decoded); err != nil {
		t.Fatalf("authorization_details %q is not a JSON array: %v", value, err)
	}
	return decoded
}

func sameDetails(a, b []map[string]any) bool {
	ea, _ := json.Marshal(a)
	eb, _ := json.Marshal(b)
	return string(ea) == string(eb)
}

func TestAuthorizationDetailsInUserAuthorizations(t *testing.T) {
	ctx := context.Background()

	t.Run("authorization URL: a JSON string", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
		got, err := client.Auth.AuthorizationURL(AuthorizationURLParams{
			ClientID: "bank-app", RedirectURI: "https://app.example.com/cb", AuthorizationDetails: paymentDetails(),
		})
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := url.Parse(got)
		if !sameDetails(detailsFrom(t, parsed.Query().Get("authorization_details")), paymentDetails()) {
			t.Errorf("URL = %s", got)
		}
	})

	t.Run("PAR: a JSON string in the form", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{201, map[string]any{"request_uri": "urn:r", "expires_in": 60}})
		if _, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{
			RedirectURI: "https://app.example.com/cb", AuthorizationDetails: paymentDetails(),
		}, ClientAuth{ClientID: "bank-app", ClientSecret: "s"}); err != nil {
			t.Fatal(err)
		}
		if !sameDetails(detailsFrom(t, stub.recorded()[0].Form.Get("authorization_details")), paymentDetails()) {
			t.Errorf("form = %v", stub.recorded()[0].Form)
		}
	})

	t.Run("device authorization: a JSON string in the form", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{
			"device_code": "d", "user_code": "U", "verification_uri": "https://x/device", "expires_in": 600,
		}})
		if _, err := client.Auth.DeviceAuthorization(ctx, DeviceAuthorizationParams{
			ClientAuth: ClientAuth{ClientID: "tv-app"}, AuthorizationDetails: paymentDetails(),
		}); err != nil {
			t.Fatal(err)
		}
		if !sameDetails(detailsFrom(t, stub.recorded()[0].Form.Get("authorization_details")), paymentDetails()) {
			t.Errorf("form = %v", stub.recorded()[0].Form)
		}
	})

	t.Run("request object: a JSON array claim", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
		signer, _ := GenerateClientAssertionSigner("ES256", "k")
		object, err := client.Auth.CreateRequestObject(AuthorizationURLParams{
			ClientID: "bank-app", RedirectURI: "https://app.example.com/cb", AuthorizationDetails: paymentDetails(),
		}, RequestObjectOptions{Signer: signer})
		if err != nil {
			t.Fatal(err)
		}
		token, _ := parseCompactJWT(object)
		list, ok := token.claims["authorization_details"].([]any)
		if !ok || len(list) != 1 {
			t.Fatalf("authorization_details claim = %#v, want a JSON array", token.claims["authorization_details"])
		}
		encoded, _ := json.Marshal(list)
		if !sameDetails(detailsFrom(t, string(encoded)), paymentDetails()) {
			t.Errorf("claim = %s", encoded)
		}
	})

	t.Run("with a request_uri, details are refused next to it", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
		_, err := client.Auth.AuthorizationURL(AuthorizationURLParams{ClientID: "a", RequestURI: "urn:r", AuthorizationDetails: paymentDetails()})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("the shape is checked, the types are not", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{201, map[string]any{"request_uri": "urn:r"}})
		for name, details := range map[string][]map[string]any{
			"an entry without type":  {{"actions": []any{"read"}}},
			"an empty type":          {{"type": ""}},
			"a type that is no text": {{"type": 7}},
			"a nil entry":            {nil},
		} {
			_, err := client.Auth.AuthorizationURL(AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb", AuthorizationDetails: details})
			if !errors.Is(err, ErrValidation) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		// Any type name goes through: the server decides.
		if _, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb",
			AuthorizationDetails: []map[string]any{{"type": "urn:example:anything"}}}, ClientAuth{}); err != nil {
			t.Errorf("an unknown type: %v", err)
		}
		if len(stub.recorded()) != 1 {
			t.Errorf("%d requests, want 1", len(stub.recorded()))
		}
	})
}

func TestAuthorizationDetailsInWebAuth(t *testing.T) {
	granted := []map[string]any{{"type": "payment_initiation", "actions": []any{"initiate"}, "x-bank-id": "b-1"}}
	var codeForms []url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/acme-corp/api/v1/oauth/token":
			_ = r.ParseForm()
			codeForms = append(codeForms, r.PostForm)
			writeJSON(w, 200, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "authorization_details": granted})
		case r.URL.Path == "/orgs/acme-corp/api/v1/oauth/userinfo":
			writeJSON(w, 200, map[string]any{"sub": "user_1"})
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	auth, err := NewWebAuth(WebConfig{
		BaseURL: server.URL, Organization: "acme-corp", ClientID: "bank-app", ClientSecret: "s",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false), AuthorizationDetails: paymentDetails(),
	})
	if err != nil {
		t.Fatal(err)
	}
	location, cookies := login(t, auth)
	if !sameDetails(detailsFrom(t, location.Query().Get("authorization_details")), paymentDetails()) {
		t.Errorf("the sign-in redirect = %s", location)
	}
	rec := callback(auth, "code=c&state="+url.QueryEscape(location.Query().Get("state")), cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	tokens, _ := auth.Tokens(req)
	if tokens == nil || !sameDetails(tokens.AuthorizationDetails, granted) {
		t.Errorf("session tokens = %+v; the granted details (with unknown members) belong in the session", tokens)
	}

	if _, err := NewWebAuth(WebConfig{Organization: "acme-corp", ClientID: "c", SessionSecret: testSessionSecret,
		AuthorizationDetails: []map[string]any{{"actions": []any{"x"}}}}); !errors.Is(err, ErrConfig) {
		t.Errorf("an entry without type: err = %v, want a ConfigError", err)
	}
}

func TestAuthorizationDetailsInResults(t *testing.T) {
	granted := []map[string]any{{"type": "payment_initiation", "actions": []any{"initiate"}, "instructedAmount": map[string]any{"currency": "EUR"}}}

	t.Run("token response", func(t *testing.T) {
		var token TokenResponse
		raw, _ := json.Marshal(map[string]any{"access_token": "at", "authorization_details": granted})
		if err := json.Unmarshal(raw, &token); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(token.AuthorizationDetails, granted) {
			t.Errorf("TokenResponse.AuthorizationDetails = %#v", token.AuthorizationDetails)
		}
	})

	t.Run("introspection", func(t *testing.T) {
		var info TokenIntrospection
		raw, _ := json.Marshal(map[string]any{"active": true, "authorization_details": granted})
		if err := json.Unmarshal(raw, &info); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(info.AuthorizationDetails, granted) {
			t.Errorf("TokenIntrospection.AuthorizationDetails = %#v", info.AuthorizationDetails)
		}
	})

	t.Run("access token verifier", func(t *testing.T) {
		signer := newTestTokenSigner(t)
		token := signer.mint(t, map[string]any{"authorization_details": granted, "exp": time.Now().Add(time.Minute).Unix()}, nil)
		opts := signer.opts()
		claims, err := VerifyAccessToken(context.Background(), token, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(claims.AuthorizationDetails, granted) {
			t.Errorf("AccessTokenClaims.AuthorizationDetails = %#v", claims.AuthorizationDetails)
		}
	})
}

func TestAuthorizationDetailsInTokenRequests(t *testing.T) {
	ctx := context.Background()
	subset := []map[string]any{{"type": "payment_initiation", "actions": []any{"status"}}}

	client, stub, _ := newOAuthStub(t, tokenAnswer())
	if _, err := client.Auth.RefreshToken(ctx, RefreshTokenParams{RefreshToken: "rt", ClientID: "c", AuthorizationDetails: subset}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Auth.RefreshToken(ctx, RefreshTokenParams{RefreshToken: "rt", ClientID: "c", AuthorizationDetails: []map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Auth.RefreshToken(ctx, RefreshTokenParams{RefreshToken: "rt", ClientID: "c"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Auth.ExchangeCode(ctx, ExchangeCodeParams{Code: "code", ClientID: "c", AuthorizationDetails: subset}); err != nil {
		t.Fatal(err)
	}
	calls := stub.recorded()
	if !sameDetails(detailsFrom(t, calls[0].Form.Get("authorization_details")), subset) {
		t.Errorf("refresh with a subset: form = %v", calls[0].Form)
	}
	if calls[1].Form.Get("authorization_details") != "[]" {
		t.Errorf("refresh with an empty list must send [] (none): %v", calls[1].Form)
	}
	if calls[2].Form.Has("authorization_details") {
		t.Errorf("refresh without details must send nothing (the whole grant): %v", calls[2].Form)
	}
	if !sameDetails(detailsFrom(t, calls[3].Form.Get("authorization_details")), subset) {
		t.Errorf("code exchange with a subset: form = %v", calls[3].Form)
	}
	if _, err := client.Auth.RefreshToken(ctx, RefreshTokenParams{RefreshToken: "rt", ClientID: "c",
		AuthorizationDetails: []map[string]any{{"actions": []any{"status"}}}}); !errors.Is(err, ErrValidation) {
		t.Errorf("an entry without type: %v", err)
	}
}
