package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fapiServer stands in for LumoAuth for a FAPI web app: PAR, token,
// UserInfo, revocation, and the discovery document and keys for JARM.
type fapiServer struct {
	t      *testing.T
	server *httptest.Server
	signer *testTokenSigner
	dpop   *DPoPSigner

	mu         sync.Mutex
	par        []oauthCall
	token      []oauthCall
	userinfo   []oauthCall
	revoke     []oauthCall
	expiresIn  int
	tokenCount int
}

func newFAPIServer(t *testing.T, dpop *DPoPSigner) *fapiServer {
	s := &fapiServer{t: t, signer: newTestTokenSigner(t), dpop: dpop, expiresIn: 3600}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "/orgs/acme-corp/api/v1"
		_ = r.ParseForm()
		call := oauthCall{Path: r.URL.Path, Form: r.PostForm, Headers: r.Header.Clone()}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case base + "/oauth/par":
			s.par = append(s.par, call)
			writeJSON(w, 201, map[string]any{"request_uri": "urn:ietf:params:oauth:request_uri:fapi-1", "expires_in": 60})
		case base + "/oauth/token":
			s.token = append(s.token, call)
			s.tokenCount++
			writeJSON(w, 200, map[string]any{
				"access_token": s.accessToken(), "token_type": "DPoP", "expires_in": s.expiresIn,
				"refresh_token": "refresh-1", "id_token": "id-1", "scope": "openid profile",
			})
		case base + "/oauth/userinfo":
			s.userinfo = append(s.userinfo, call)
			writeJSON(w, 200, map[string]any{"sub": "user_1", "email": "ada@acme.com"})
		case base + "/oauth/revoke":
			s.revoke = append(s.revoke, call)
			w.WriteHeader(http.StatusOK)
		case base + "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": s.issuer(), "jwks_uri": s.server.URL + base + "/.well-known/jwks.json"})
		case base + "/.well-known/jwks.json":
			writeJSON(w, 200, s.signer.jwks)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *fapiServer) issuer() string { return s.server.URL + "/orgs/acme-corp/api/v1" }

// accessToken is a JWT-shaped token bound to the DPoP key, when there is one.
func (s *fapiServer) accessToken() string {
	claims := map[string]any{"n": s.tokenCount}
	if s.dpop != nil {
		claims["cnf"] = map[string]any{"jkt": s.dpop.Thumbprint()}
	}
	encoded, _ := json.Marshal(claims)
	return b64url([]byte(`{"alg":"RS256","typ":"at+jwt"}`)) + "." + b64url(encoded) + ".sig"
}

// response mints the JARM answer of an authorization.
func (s *fapiServer) response(state string) string {
	return s.signer.mint(s.t, map[string]any{
		"iss": s.issuer(), "aud": "fapi-web", "code": "code-1", "state": state, "exp": time.Now().Add(5 * time.Minute).Unix(),
		"sub": nil, "jti": nil, "scope": nil, "is_agent": nil, "capabilities": nil, "client_id": nil, "nbf": nil,
	}, map[string]any{"typ": "JWT"})
}

func fapiWebConfig(s *fapiServer, signer *ClientAssertionSigner) WebConfig {
	return WebConfig{
		BaseURL: s.server.URL, Organization: "acme-corp", ClientID: "fapi-web",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false), Scope: "openid profile offline_access",
		ClientAuth:          &ClientAuth{AssertionSigner: signer},
		RequestObjectSigner: signer,
		DPoP:                s.dpop,
		UsePAR:              true,
		ResponseMode:        ResponseModeJWT,
	}
}

// assertionClaims checks one request's private_key_jwt fields and returns
// the assertion's claims.
func assertionClaims(t *testing.T, s *fapiServer, call oauthCall, what string) map[string]any {
	t.Helper()
	if call.Form.Get("client_id") != "fapi-web" || call.Form.Get("client_assertion_type") != ClientAssertionType ||
		call.Form.Has("client_secret") || call.Headers.Get("Authorization") != "" {
		t.Errorf("%s: client authentication = %v / %v", what, call.Form, call.Headers.Get("Authorization"))
	}
	claims, err := decodeJWTPayload(call.Form.Get("client_assertion"))
	if err != nil {
		t.Fatalf("%s: no client assertion: %v", what, err)
	}
	if claims["iss"] != "fapi-web" || claims["aud"] != s.issuer() {
		t.Errorf("%s: assertion claims = %v", what, claims)
	}
	return claims
}

func TestWebAuthFAPIEndToEnd(t *testing.T) {
	dpop, err := NewDPoPSigner()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := GenerateClientAssertionSigner("PS256", "fapi-web-1")
	if err != nil {
		t.Fatal(err)
	}
	s := newFAPIServer(t, dpop)
	auth, err := NewWebAuth(fapiWebConfig(s, signer))
	if err != nil {
		t.Fatalf("NewWebAuth: %v", err)
	}

	// Sign-in: a signed request object, pushed with an assertion and a proof.
	location, cookies := login(t, auth)
	if q := location.Query(); len(q) != 2 || q.Get("request_uri") != "urn:ietf:params:oauth:request_uri:fapi-1" {
		t.Errorf("redirect = %s", location)
	}
	if len(s.par) != 1 {
		t.Fatalf("%d pushed requests", len(s.par))
	}
	pushed := s.par[0]
	if pushed.Form.Has("redirect_uri") || pushed.Form.Has("state") {
		t.Errorf("the parameters belong in the request object: %v", pushed.Form)
	}
	object, err := parseCompactJWT(pushed.Form.Get("request"))
	if err != nil {
		t.Fatalf("no request object: %v", err)
	}
	if object.header["typ"] != RequestObjectTyp || object.header["alg"] != "PS256" || object.header["kid"] != "fapi-web-1" ||
		object.claims["redirect_uri"] != "http://app.example.com/auth/callback" || object.claims["response_mode"] != "jwt" ||
		object.claims["code_challenge"] == nil || object.claims["aud"] != s.issuer() {
		t.Errorf("request object = %v %v", object.header, object.claims)
	}
	parAssertion := assertionClaims(t, s, pushed, "PAR")
	if proof, _ := decodeJWTPayload(pushed.Headers.Get(DPoPHeader)); proof["htu"] != s.issuer()+"/oauth/par" {
		t.Errorf("PAR DPoP proof = %v", proof)
	}

	// Callback: the signed answer, the code exchange with a new assertion
	// and a proof, UserInfo with the DPoP scheme.
	state, _ := object.claims["state"].(string)
	rec := callback(auth, "response="+url.QueryEscape(s.response(state)), cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d (%s)", rec.Code, rec.Body.String())
	}
	exchange := s.token[0]
	if exchange.Form.Get("grant_type") != "authorization_code" || exchange.Form.Get("code") != "code-1" || exchange.Form.Get("code_verifier") == "" {
		t.Errorf("code exchange = %v", exchange.Form)
	}
	if assertionClaims(t, s, exchange, "code exchange")["jti"] == parAssertion["jti"] {
		t.Error("each request needs a new assertion")
	}
	if proof, _ := decodeJWTPayload(exchange.Headers.Get(DPoPHeader)); proof["htu"] != s.issuer()+"/oauth/token" {
		t.Errorf("token DPoP proof = %v", proof)
	}
	info := s.userinfo[0]
	if scheme, token, _ := strings.Cut(info.Headers.Get("Authorization"), " "); scheme != DPoPTokenType || info.Headers.Get(DPoPHeader) == "" {
		t.Errorf("UserInfo got %q / proof %v", scheme, info.Headers.Get(DPoPHeader) != "")
	} else if proof, _ := decodeJWTPayload(info.Headers.Get(DPoPHeader)); proof["ath"] != DPoPAccessTokenHash(token) {
		t.Errorf("UserInfo proof = %v", proof)
	}

	session := rec.Result().Cookies()
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, cookie := range session {
		req.AddCookie(cookie)
	}
	tokens, err := auth.Tokens(req)
	if err != nil || tokens == nil || tokens.TokenType != "DPoP" || !DPoPBound(tokens.AccessToken) {
		t.Fatalf("session tokens = %+v, %v", tokens, err)
	}

	// A client for the signed-in user presents the bound token with a proof.
	userClient, err := auth.ClientForRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userClient.Auth.UserInfo(req.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if last := s.userinfo[len(s.userinfo)-1]; !strings.HasPrefix(last.Headers.Get("Authorization"), "DPoP ") || last.Headers.Get(DPoPHeader) == "" {
		t.Errorf("ClientForRequest sent %q", last.Headers.Get("Authorization"))
	}

	// Refresh: an assertion and a proof as well.
	s.mu.Lock()
	s.expiresIn = 1
	s.mu.Unlock()
	expired := *tokens
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	refreshReq := sessionWithTokens(t, auth, req, expired)
	if refreshed, err := auth.RefreshSession(httptest.NewRecorder(), refreshReq); err != nil || !refreshed {
		t.Fatalf("RefreshSession = %v, %v", refreshed, err)
	}
	refresh := s.token[len(s.token)-1]
	if refresh.Form.Get("grant_type") != "refresh_token" || refresh.Headers.Get(DPoPHeader) == "" {
		t.Errorf("refresh = %v", refresh.Form)
	}
	assertionClaims(t, s, refresh, "refresh")

	// Logout: the refresh token is revoked with an assertion.
	logout := httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/logout", nil)
	logout.Header.Set("Sec-Fetch-Site", "same-origin") // a link of the app itself
	for _, cookie := range session {
		logout.AddCookie(cookie)
	}
	auth.Router().ServeHTTP(httptest.NewRecorder(), logout)
	if len(s.revoke) != 1 {
		t.Fatalf("%d revocations", len(s.revoke))
	}
	if s.revoke[0].Form.Get("token") != "refresh-1" {
		t.Errorf("revocation = %v", s.revoke[0].Form)
	}
	assertionClaims(t, s, s.revoke[0], "revocation")
}

// sessionWithTokens stores tokens in a new session and returns a request
// that carries it.
func sessionWithTokens(t *testing.T, auth *WebAuth, from *http.Request, tokens SessionTokens) *http.Request {
	t.Helper()
	rec := httptest.NewRecorder()
	session := auth.session(from)
	session.Values[sessionKeyTokens] = mustEncode(tokens)
	if err := session.Save(from, rec); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	return req
}

func TestWebAuthPrivateKeyJWTWithoutPAR(t *testing.T) {
	signer, _ := GenerateClientAssertionSigner("ES256", "web-1")
	s := newFAPIServer(t, nil)
	auth, err := NewWebAuth(WebConfig{
		BaseURL: s.server.URL, Organization: "acme-corp", ClientID: "fapi-web",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false),
		ClientAuth: &ClientAuth{AssertionSigner: signer},
	})
	if err != nil {
		t.Fatal(err)
	}
	location, cookies := login(t, auth)
	if len(s.par) != 0 || location.Query().Get("redirect_uri") == "" {
		t.Errorf("a plain redirect was expected: %s", location)
	}
	rec := callback(auth, "code=code-1&state="+url.QueryEscape(location.Query().Get("state")), cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d (%s)", rec.Code, rec.Body.String())
	}
	assertionClaims(t, s, s.token[0], "code exchange")
	if scheme, _, _ := strings.Cut(s.userinfo[0].Headers.Get("Authorization"), " "); scheme != "Bearer" {
		t.Errorf("without DPoP, UserInfo gets a bearer token, not %q", scheme)
	}

	// A request object by value, without PAR.
	byValue, err := NewWebAuth(WebConfig{
		BaseURL: s.server.URL, Organization: "acme-corp", ClientID: "fapi-web",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false),
		ClientAuth: &ClientAuth{AssertionSigner: signer}, RequestObjectSigner: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	location, _ = login(t, byValue)
	if q := location.Query(); len(q) != 2 || q.Get("client_id") != "fapi-web" || q.Get("request") == "" {
		t.Errorf("redirect = %s", location)
	}
}

func TestWebAuthClientAuthValidation(t *testing.T) {
	signer, _ := GenerateClientAssertionSigner("ES256", "k")
	ed, _ := GenerateClientAssertionSigner("EdDSA", "k")
	base := func() WebConfig {
		return WebConfig{Organization: "acme-corp", ClientID: "fapi-web", SessionSecret: testSessionSecret}
	}
	cases := map[string]func(*WebConfig){
		"a secret next to ClientAuth": func(c *WebConfig) { c.ClientSecret = "s"; c.ClientAuth = &ClientAuth{AssertionSigner: signer} },
		"a single assertion":          func(c *WebConfig) { c.ClientAuth = &ClientAuth{ClientAssertion: "x.y.z"} },
		"another client ID":           func(c *WebConfig) { c.ClientAuth = &ClientAuth{ClientID: "other", AssertionSigner: signer} },
		"no credential":               func(c *WebConfig) { c.ClientAuth = &ClientAuth{} },
		"an EdDSA request object key": func(c *WebConfig) { c.RequestObjectSigner = ed },
	}
	for name, change := range cases {
		cfg := base()
		change(&cfg)
		if _, err := NewWebAuth(cfg); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: err = %v, want a ConfigError", name, err)
		}
	}
	cfg := base()
	cfg.ClientAuth = &ClientAuth{ClientID: "fapi-web", AssertionSigner: signer}
	if _, err := NewWebAuth(cfg); err != nil {
		t.Errorf("the same client ID in both places: %v", err)
	}
}

func TestRevokeWithClientAuth(t *testing.T) {
	signer, _ := GenerateClientAssertionSigner("ES256", "k")
	client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{}})
	err := client.Auth.Revoke(context.Background(), RevokeParams{Token: "rt", TokenTypeHint: "refresh_token", ClientAuth: &ClientAuth{ClientID: "fapi-web", AssertionSigner: signer}})
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	call := stub.recorded()[0]
	if call.Path != "/orgs/acme-corp/api/v1/oauth/revoke" || call.Form.Get("token") != "rt" || call.Form.Get("client_assertion") == "" ||
		call.Headers.Get("X-API-Key") != "" {
		t.Errorf("revocation = %s %v %v", call.Path, call.Form, call.Headers)
	}
	if err := client.Auth.Revoke(context.Background(), RevokeParams{Token: "rt", ClientSecret: "s", ClientAuth: &ClientAuth{ClientID: "a", AssertionSigner: signer}}); !errors.Is(err, ErrValidation) {
		t.Errorf("a secret next to ClientAuth: %v", err)
	}
}
