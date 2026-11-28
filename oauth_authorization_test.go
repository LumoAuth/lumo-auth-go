package lumoauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthorizationURLWithAPushedRequest(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})

	got, err := client.Auth.AuthorizationURL(AuthorizationURLParams{ClientID: "web-app", RequestURI: "urn:ietf:params:oauth:request_uri:abc"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(got)
	want := url.Values{"client_id": {"web-app"}, "request_uri": {"urn:ietf:params:oauth:request_uri:abc"}}
	if parsed.Path != "/orgs/acme-corp/api/v1/oauth/authorize" || parsed.Query().Encode() != want.Encode() {
		t.Errorf("URL = %s", got)
	}

	got, err = client.Auth.AuthorizationURL(AuthorizationURLParams{ClientID: "web-app", Request: "h.c.s"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ = url.Parse(got)
	if q := parsed.Query(); len(q) != 2 || q.Get("request") != "h.c.s" {
		t.Errorf("URL with a request object = %s", got)
	}

	for name, params := range map[string]AuthorizationURLParams{
		"request_uri with state":      {ClientID: "web-app", RequestURI: "urn:x", State: "s"},
		"request_uri with a redirect": {ClientID: "web-app", RequestURI: "urn:x", RedirectURI: "https://app/cb"},
		"both":                        {ClientID: "web-app", RequestURI: "urn:x", Request: "h.c.s"},
		"no client ID":                {RequestURI: "urn:x"},
	} {
		if _, err := client.Auth.AuthorizationURL(params); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	// The plain URL gains nonce, response_mode and resource.
	got, err = client.Auth.AuthorizationURL(AuthorizationURLParams{
		ClientID: "web-app", RedirectURI: "https://app.example.com/cb", Nonce: "n-1",
		ResponseMode: ResponseModeJWT, Resource: "https://api.example.com/",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ = url.Parse(got)
	if q := parsed.Query(); q.Get("nonce") != "n-1" || q.Get("response_mode") != "jwt" || q.Get("resource") != "https://api.example.com/" {
		t.Errorf("URL = %s", got)
	}
}

func TestPushAuthorizationRequest(t *testing.T) {
	ctx := context.Background()
	parAnswer := stubAnswer{201, map[string]any{"request_uri": "urn:ietf:params:oauth:request_uri:r1", "expires_in": 60}}

	t.Run("pushes the parameters with the client's credentials", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, parAnswer)
		pushed, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{
			RedirectURI: "https://app.example.com/cb", Scope: "openid profile", State: "st-1",
			CodeChallenge: "ch-1", ResponseMode: ResponseModeQueryJWT,
		}, ClientAuth{ClientID: "web-app", ClientSecret: "s3cret"})
		if err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		if pushed.RequestURI != "urn:ietf:params:oauth:request_uri:r1" || pushed.ExpiresIn != 60 {
			t.Errorf("answer = %+v", pushed)
		}
		call := stub.recorded()[0]
		if call.Path != "/orgs/acme-corp/api/v1/oauth/par" {
			t.Errorf("path = %q", call.Path)
		}
		want := url.Values{
			"response_type": {"code"}, "client_id": {"web-app"}, "client_secret": {"s3cret"},
			"redirect_uri": {"https://app.example.com/cb"}, "scope": {"openid profile"}, "state": {"st-1"},
			"code_challenge": {"ch-1"}, "code_challenge_method": {"S256"}, "response_mode": {"query.jwt"},
		}
		if call.Form.Encode() != want.Encode() {
			t.Errorf("form = %v\nwant %v", call.Form, want)
		}
		if call.Headers.Get("X-API-Key") != "" || call.Headers.Get(DPoPHeader) != "" {
			t.Errorf("headers = %v", call.Headers)
		}
	})

	t.Run("a public client sends its client_id", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, parAnswer)
		if _, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "spa", RedirectURI: "https://spa/cb"}, ClientAuth{}); err != nil {
			t.Fatal(err)
		}
		if form := stub.recorded()[0].Form; form.Get("client_id") != "spa" || form.Has("client_secret") {
			t.Errorf("form = %v", form)
		}
	})

	t.Run("a request object is pushed alone", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, parAnswer)
		if _, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "fapi-app", Request: "h.c.s"},
			ClientAuth{ClientID: "fapi-app", ClientSecret: "s"}); err != nil {
			t.Fatal(err)
		}
		want := url.Values{"request": {"h.c.s"}, "client_id": {"fapi-app"}, "client_secret": {"s"}}
		if form := stub.recorded()[0].Form; form.Encode() != want.Encode() {
			t.Errorf("form = %v", form)
		}
	})

	t.Run("with DPoP: a proof over the PAR endpoint and one nonce retry with a new assertion", func(t *testing.T) {
		dpop, err := NewDPoPSigner()
		if err != nil {
			t.Fatal(err)
		}
		signer, err := GenerateClientAssertionSigner("ES256", "k1")
		if err != nil {
			t.Fatal(err)
		}
		var calls []oauthCall
		client, server := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			calls = append(calls, oauthCall{Path: r.URL.Path, Form: r.PostForm, Headers: r.Header.Clone()})
			if len(calls) == 1 {
				w.Header().Set(DPoPNonceHeader, "nonce-1")
				writeJSON(w, 400, map[string]any{"error": "use_dpop_nonce"})
				return
			}
			writeJSON(w, 201, map[string]any{"request_uri": "urn:r", "expires_in": 60})
		}, WithDPoP(dpop))
		if _, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{RedirectURI: "https://app/cb"},
			ClientAuth{ClientID: "fapi-app", AssertionSigner: signer}); err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		if len(calls) != 2 {
			t.Fatalf("%d requests, want 2", len(calls))
		}
		proof, _ := decodeJWTPayload(calls[1].Headers.Get(DPoPHeader))
		if proof["htu"] != server.URL+"/orgs/acme-corp/api/v1/oauth/par" || proof["htm"] != "POST" || proof["nonce"] != "nonce-1" {
			t.Errorf("proof = %v", proof)
		}
		if calls[0].Form.Get("client_assertion") == calls[1].Form.Get("client_assertion") {
			t.Error("the retry must carry a new client assertion: each one works once")
		}
	})

	t.Run("refusals", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{201, map[string]any{"expires_in": 60}})
		for name, call := range map[string]func() error{
			"request_uri": func() error {
				_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", RequestURI: "urn:x"}, ClientAuth{})
				return err
			},
			"different client IDs": func() error {
				_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, ClientAuth{ClientID: "b"})
				return err
			},
			"request with parameters": func() error {
				_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", Request: "h.c.s", State: "x"}, ClientAuth{})
				return err
			},
			"no redirect": func() error {
				_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a"}, ClientAuth{})
				return err
			},
		} {
			if err := call(); !errors.Is(err, ErrValidation) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		if len(stub.recorded()) != 0 {
			t.Fatal("nothing may be sent for refused arguments")
		}
		_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, ClientAuth{})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("an answer without request_uri: err = %v", err)
		}
	})

	t.Run("invalid_client is an authentication error", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, oauthError(401, "invalid_client"))
		_, err := client.Auth.PushAuthorizationRequest(ctx, AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, ClientAuth{ClientSecret: "wrong"})
		if !errors.Is(err, ErrAuthentication) || ErrorCode(err) != "invalid_client" {
			t.Errorf("err = %v", err)
		}
	})
}

func TestCreateRequestObject(t *testing.T) {
	client, server := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
	signer, err := GenerateClientAssertionSigner("PS256", "fapi-key-1")
	if err != nil {
		t.Fatal(err)
	}
	object, err := client.Auth.CreateRequestObject(AuthorizationURLParams{
		ClientID: "fapi-app", RedirectURI: "https://app.example.com/cb", Scope: "openid accounts",
		State: "st", Nonce: "nn", CodeChallenge: "ch", ResponseMode: ResponseModeJWT,
		Extra: map[string]string{"acr_values": "urn:mace:incommon:iap:silver"},
	}, RequestObjectOptions{Signer: signer})
	if err != nil {
		t.Fatalf("CreateRequestObject: %v", err)
	}
	token, err := parseCompactJWT(object)
	if err != nil {
		t.Fatal(err)
	}
	if token.header["typ"] != RequestObjectTyp || token.header["alg"] != "PS256" || token.header["kid"] != "fapi-key-1" {
		t.Errorf("header = %v", token.header)
	}
	c := token.claims
	issuer := server.URL + "/orgs/acme-corp/api/v1"
	if c["iss"] != "fapi-app" || c["aud"] != issuer || c["client_id"] != "fapi-app" || c["response_type"] != "code" ||
		c["redirect_uri"] != "https://app.example.com/cb" || c["scope"] != "openid accounts" || c["state"] != "st" ||
		c["nonce"] != "nn" || c["code_challenge_method"] != "S256" || c["response_mode"] != "jwt" ||
		c["acr_values"] != "urn:mace:incommon:iap:silver" {
		t.Errorf("claims = %v", c)
	}
	iat, _ := jsonInt64(c["iat"])
	nbf, _ := jsonInt64(c["nbf"])
	exp, _ := jsonInt64(c["exp"])
	if nbf != iat || exp-iat != 300 || c["jti"] == "" {
		t.Errorf("iat %d nbf %d exp %d jti %v", iat, nbf, exp, c["jti"])
	}
	jwk, _ := signer.PublicJWK()
	publicKey, _ := jwk.PublicKey()
	signature, _ := b64urlDecode(token.parts[2])
	if !verifyJWS("PS256", []byte(token.parts[0]+"."+token.parts[1]), signature, publicKey) {
		t.Error("the signature does not verify with the public key")
	}

	edSigner, _ := GenerateClientAssertionSigner("EdDSA", "ed")
	for name, call := range map[string]func() (string, error){
		"no signer": func() (string, error) {
			return client.Auth.CreateRequestObject(AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, RequestObjectOptions{})
		},
		"EdDSA": func() (string, error) {
			return client.Auth.CreateRequestObject(AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, RequestObjectOptions{Signer: edSigner})
		},
		"a lifetime over 10 minutes": func() (string, error) {
			return client.Auth.CreateRequestObject(AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb"}, RequestObjectOptions{Signer: signer, Lifetime: time.Hour})
		},
		"request_uri": func() (string, error) {
			return client.Auth.CreateRequestObject(AuthorizationURLParams{ClientID: "a", RedirectURI: "https://a/cb", RequestURI: "urn:x"}, RequestObjectOptions{Signer: signer})
		},
	} {
		if _, err := call(); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// jarmFixture is a client whose test server serves the organization's
// discovery document and key set, and an issuer of response JWTs.
type jarmFixture struct {
	client   *Client
	signer   *testTokenSigner
	issuer   string
	jwksHits *atomic.Int32
}

func newJARMFixture(t *testing.T) *jarmFixture {
	t.Helper()
	signer := newTestTokenSigner(t)
	hits := &atomic.Int32{}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orgs/acme-corp/api/v1/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": server.URL + "/orgs/acme-corp/api/v1", "jwks_uri": server.URL + "/orgs/acme-corp/api/v1/.well-known/jwks.json"})
		case "/orgs/acme-corp/api/v1/.well-known/jwks.json":
			hits.Add(1)
			writeJSON(w, 200, signer.jwks)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	client, err := New(WithBaseURL(server.URL), WithOrgID("acme-corp"), WithoutCredential())
	if err != nil {
		t.Fatal(err)
	}
	return &jarmFixture{client: client, signer: signer, issuer: server.URL + "/orgs/acme-corp/api/v1", jwksHits: hits}
}

// response mints a JARM response; nil values remove a claim or header.
func (f *jarmFixture) response(t *testing.T, claims map[string]any, header map[string]any) string {
	t.Helper()
	full := map[string]any{
		"iss": f.issuer, "aud": "web-app", "code": "code-1", "state": "st-1",
		"exp": time.Now().Add(10 * time.Minute).Unix(), "iat": time.Now().Unix(),
		// The access-token defaults of the test signer do not belong here.
		"sub": nil, "jti": nil, "scope": nil, "is_agent": nil, "capabilities": nil, "client_id": nil, "nbf": nil,
	}
	for k, v := range claims {
		full[k] = v
	}
	head := map[string]any{"typ": "JWT"}
	for k, v := range header {
		head[k] = v
	}
	return f.signer.mint(t, full, head)
}

func TestVerifyAuthorizationResponse(t *testing.T) {
	ctx := context.Background()

	t.Run("a valid response gives its code, state and issuer", func(t *testing.T) {
		f := newJARMFixture(t)
		response, err := f.client.Auth.VerifyAuthorizationResponse(ctx, f.response(t, nil, nil),
			AuthorizationResponseOptions{ClientID: "web-app", ExpectedState: "st-1"})
		if err != nil {
			t.Fatalf("VerifyAuthorizationResponse: %v", err)
		}
		if response.Code != "code-1" || response.State != "st-1" || response.Issuer != f.issuer || response.Error != "" {
			t.Errorf("response = %+v", response)
		}
		// The keys are cached on the client.
		if _, err := f.client.Auth.VerifyAuthorizationResponse(ctx, f.response(t, nil, nil), AuthorizationResponseOptions{ClientID: "web-app"}); err != nil {
			t.Fatal(err)
		}
		if f.jwksHits.Load() != 1 {
			t.Errorf("the key set was fetched %d times, want 1", f.jwksHits.Load())
		}
	})

	t.Run("an error response is returned with a nil error", func(t *testing.T) {
		f := newJARMFixture(t)
		jwt := f.response(t, map[string]any{"code": nil, "error": "access_denied", "error_description": "The user denied the request"}, nil)
		response, err := f.client.Auth.VerifyAuthorizationResponse(ctx, jwt, AuthorizationResponseOptions{ClientID: "web-app"})
		if err != nil || response.Error != "access_denied" || response.Code != "" || response.ErrorDescription == "" {
			t.Fatalf("response %+v, err %v", response, err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		f := newJARMFixture(t)
		other := newTestTokenSigner(t)
		forged := other.mint(t, map[string]any{"iss": f.issuer, "aud": "web-app", "code": "c", "sub": nil}, map[string]any{"typ": "JWT"})
		unsigned := strings.Join(strings.Split(f.response(t, nil, map[string]any{"alg": "none"}), ".")[:2], ".") + ".c2ln"
		cases := map[string]struct {
			jwt    string
			opts   AuthorizationResponseOptions
			reason string
		}{
			"another issuer":         {f.response(t, map[string]any{"iss": "https://evil.example/orgs/acme-corp/api/v1"}, nil), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedIssuer},
			"another audience":       {f.response(t, map[string]any{"aud": "other-app"}, nil), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedAudience},
			"expired":                {f.response(t, map[string]any{"exp": time.Now().Add(-5 * time.Minute).Unix()}, nil), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedExpired},
			"no exp":                 {f.response(t, map[string]any{"exp": nil}, nil), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedExpired},
			"alg none":               {unsigned, AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedAlgorithm},
			"HS256":                  {f.response(t, nil, map[string]any{"alg": "HS256"}), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedAlgorithm},
			"an access token":        {f.response(t, nil, map[string]any{"typ": "at+jwt"}), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedType},
			"another key":            {forged, AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedSignature},
			"an unknown kid":         {f.response(t, nil, map[string]any{"kid": "nope"}), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedUnknownKey},
			"another state":          {f.response(t, nil, nil), AuthorizationResponseOptions{ClientID: "web-app", ExpectedState: "st-2"}, TokenRejectedState},
			"neither code nor error": {f.response(t, map[string]any{"code": nil}, nil), AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedMalformed},
			"not a JWT":              {"abc", AuthorizationResponseOptions{ClientID: "web-app"}, TokenRejectedMalformed},
		}
		for name, tc := range cases {
			_, err := f.client.Auth.VerifyAuthorizationResponse(ctx, tc.jwt, tc.opts)
			if RejectionReason(err) != tc.reason {
				t.Errorf("%s: err = %v (reason %q), want %q", name, err, RejectionReason(err), tc.reason)
			}
		}
		if _, err := f.client.Auth.VerifyAuthorizationResponse(ctx, f.response(t, nil, nil), AuthorizationResponseOptions{}); !errors.Is(err, ErrConfig) {
			t.Errorf("no client ID: err = %v", err)
		}
		// Unknown kids are refetched at most once per interval.
		if hits := f.jwksHits.Load(); hits > 2 {
			t.Errorf("the key set was fetched %d times", hits)
		}
	})

	t.Run("keys can be supplied", func(t *testing.T) {
		f := newJARMFixture(t)
		_, err := f.client.Auth.VerifyAuthorizationResponse(ctx, f.response(t, nil, nil),
			AuthorizationResponseOptions{ClientID: "web-app", JWKS: f.signer.jwks})
		if err != nil || f.jwksHits.Load() != 0 {
			t.Fatalf("err %v, %d fetches", err, f.jwksHits.Load())
		}
	})
}

func TestExchangeCodeWithClientAuth(t *testing.T) {
	ctx := context.Background()
	signer, err := GenerateClientAssertionSigner("ES256", "fapi-key")
	if err != nil {
		t.Fatal(err)
	}
	client, stub, _ := newOAuthStub(t, tokenAnswer())
	auth := &ClientAuth{ClientID: "fapi-app", AssertionSigner: signer}
	if _, err := client.Auth.ExchangeCode(ctx, ExchangeCodeParams{Code: "c1", RedirectURI: "https://app/cb", CodeVerifier: "v", ClientAuth: auth}); err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if _, err := client.Auth.RefreshToken(ctx, RefreshTokenParams{RefreshToken: "rt", ClientAuth: auth}); err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
	calls := stub.recorded()
	code, refresh := calls[0].Form, calls[1].Form
	if code.Get("grant_type") != "authorization_code" || code.Get("code") != "c1" || code.Get("code_verifier") != "v" ||
		code.Get("client_id") != "fapi-app" || code.Get("client_assertion_type") != ClientAssertionType || code.Has("client_secret") {
		t.Errorf("code form = %v", code)
	}
	if refresh.Get("grant_type") != "refresh_token" || refresh.Get("client_assertion") == "" || refresh.Get("client_assertion") == code.Get("client_assertion") {
		t.Errorf("refresh form = %v", refresh)
	}
	if _, err := client.Auth.ExchangeCode(ctx, ExchangeCodeParams{Code: "c", ClientSecret: "s", ClientAuth: auth}); !errors.Is(err, ErrValidation) {
		t.Errorf("ClientSecret next to ClientAuth: %v", err)
	}
}
