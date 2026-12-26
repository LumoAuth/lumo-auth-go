package lumoauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

// Regression tests of the security fixes. The tests of the options and
// limits that came with them are in security_options_test.go.

// The generated OpenAPI client gets its *http.Client from APIConfig and puts
// the credential on each request itself.
func TestAPIConfigClientKeepsTheCredentialOnARedirect(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhereHits.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(elsewhere.Close)
	lumo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/x", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(lumo.Close)

	for name, opts := range map[string][]Option{
		"platform host": {WithBaseURL(lumo.URL), WithOrgID("acme")},
		"custom domain": {WithCustomDomain(lumo.URL), WithOrgID("acme")},
	} {
		t.Run(name, func(t *testing.T) {
			own := &http.Client{}
			client, err := New(append(opts, WithAPIKey("lmk_test"), WithHTTPClient(own))...)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := client.APIConfig(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				req, _ := http.NewRequest(method, cfg.BaseURL+"/orgs/acme/api/v1/admin/users", strings.NewReader(`{"password":"pw"}`))
				for header, value := range cfg.DefaultHeader {
					req.Header.Set(header, value)
				}
				resp, err := cfg.HTTPClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusTemporaryRedirect {
					t.Errorf("%s: status = %d, want the 307 itself", method, resp.StatusCode)
				}
			}
			if own.CheckRedirect != nil || own.Transport != nil {
				t.Error("the caller's own *http.Client was changed")
			}
		})
	}
	if hits := elsewhereHits.Load(); hits != 0 {
		t.Errorf("the other origin got %d requests with the credential", hits)
	}
}

func TestDPoPProofKeyIsComparedBeforeItsSignature(t *testing.T) {
	signer := newTestTokenSigner(t)
	bound, _ := NewDPoPSigner()
	token := signer.mint(t, map[string]any{"cnf": map[string]any{"jkt": bound.Thumbprint()}}, nil)

	// A proof of another key, with a signature that does not verify.
	other, _ := NewDPoPSigner()
	proof, err := other.Proof("GET", testResource, WithProofAccessToken(token))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	opts := signer.opts()
	opts.DPoP = &DPoPRequest{Method: "GET", URL: testResource, Scheme: "DPoP",
		Proof: parts[0] + "." + parts[1] + "." + b64url(make([]byte, 64))}
	if _, err := VerifyAccessToken(context.Background(), token, opts); RejectionReason(err) != TokenRejectedDPoPBinding {
		t.Errorf("reason = %q (%v), want the binding to be checked first", RejectionReason(err), err)
	}
}

func TestRSAKeySizeLimits(t *testing.T) {
	key := func(bits int, exponent ...byte) *JWK {
		modulus := make([]byte, bits/8)
		modulus[0], modulus[len(modulus)-1] = 0x80, 1
		return &JWK{Kty: "RSA", N: b64url(modulus), E: b64url(exponent)}
	}
	for _, bits := range []int{2048, 4096, 8192} {
		if _, err := key(bits, 1, 0, 1).PublicKey(); err != nil {
			t.Errorf("%d bits: %v", bits, err)
		}
	}
	for _, bits := range []int{512, 1024, 2040, 8200, 65536, 400000} {
		if _, err := key(bits, 1, 0, 1).PublicKey(); !errors.Is(err, ErrValidation) {
			t.Errorf("%d bits: %v, want a validation error", bits, err)
		}
	}
	for _, exponent := range [][]byte{{0}, {1}, {0x80, 0, 0, 0}, {1, 0, 0, 0, 0, 0, 0, 0, 3}} {
		if _, err := key(2048, exponent...).PublicKey(); !errors.Is(err, ErrValidation) {
			t.Errorf("exponent %x: %v, want a validation error", exponent, err)
		}
	}
}

func TestVerifyAccessTokenRefusesABindingItCannotCheck(t *testing.T) {
	signer := newTestTokenSigner(t)
	for name, cnf := range map[string]any{
		"certificate": map[string]any{"x5t#S256": "abc"},
		"empty":       map[string]any{},
	} {
		token := signer.mint(t, map[string]any{"cnf": cnf}, nil)
		if _, err := VerifyAccessToken(context.Background(), token, signer.opts()); RejectionReason(err) != TokenRejectedDPoPBinding {
			t.Errorf("%s: %v, want %s", name, err, TokenRejectedDPoPBinding)
		}
	}
}

// With a server-side store the cookie from before the sign-in must not name
// the signed-in session.
func TestWebAuthGivesTheSessionANewIDAtSignIn(t *testing.T) {
	server := httptest.NewServer((&webAuthServer{t: t}).handler())
	t.Cleanup(server.Close)
	files := sessions.NewFilesystemStore(t.TempDir(), securecookie.GenerateRandomKey(32))
	files.MaxLength(0)

	for name, store := range map[string]sessions.Store{
		"ID made in Save": files,
		"ID made in New":  &eagerStore{entries: map[string]map[any]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			auth, err := NewWebAuth(WebConfig{BaseURL: server.URL, Organization: "acme-corp",
				ClientID: "web-client", ClientSecret: "web-secret", Store: store})
			if err != nil {
				t.Fatal(err)
			}
			login := httptest.NewRecorder()
			auth.Router().ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/login", nil))
			before := login.Result().Cookies()
			location, _ := url.Parse(login.Header().Get("Location"))

			callback := httptest.NewRequest(http.MethodGet,
				"http://app.example.com/auth/callback?code=c&state="+url.QueryEscape(location.Query().Get("state")), nil)
			for _, cookie := range before {
				callback.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			auth.Router().ServeHTTP(rec, callback)
			if rec.Code != http.StatusFound {
				t.Fatalf("callback status = %d (%s)", rec.Code, rec.Body)
			}

			if user, _ := auth.User(requestWith(before)); user != nil {
				t.Errorf("the cookie from before the sign-in is signed in as %s", user.Sub)
			}
			after := rec.Result().Cookies()
			if len(after) != 1 {
				t.Fatalf("the callback set %d cookies, want 1", len(after))
			}
			if user, err := auth.User(requestWith(after)); err != nil || user == nil || user.Sub != "user_1" {
				t.Errorf("the new cookie: user = %+v, %v", user, err)
			}
		})
	}
}

// eagerStore is a server-side store that gives a session its ID in New.
type eagerStore struct {
	mu      sync.Mutex
	last    int
	entries map[string]map[any]any
}

func (s *eagerStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	return sessions.GetRegistry(r).Get(s, name)
}

func (s *eagerStore) New(r *http.Request, name string) (*sessions.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session := sessions.NewSession(s, name)
	session.Options = &sessions.Options{Path: "/"}
	if cookie, err := r.Cookie(name); err == nil && s.entries[cookie.Value] != nil {
		session.ID = cookie.Value
		for key, value := range s.entries[cookie.Value] {
			session.Values[key] = value
		}
		return session, nil
	}
	s.last++
	session.ID, session.IsNew = fmt.Sprintf("id-%d", s.last), true
	return session, nil
}

func (s *eagerStore) Save(_ *http.Request, w http.ResponseWriter, session *sessions.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session.Options.MaxAge < 0 {
		delete(s.entries, session.ID)
	} else {
		values := map[any]any{}
		for key, value := range session.Values {
			values[key] = value
		}
		s.entries[session.ID] = values
	}
	http.SetCookie(w, sessions.NewCookie(session.Name(), session.ID, session.Options))
	return nil
}

func TestDelegationChainDropsAResultOfAnEarlierGrant(t *testing.T) {
	for name, change := range map[string]func(*DelegationChain){
		"revoked":        func(c *DelegationChain) { _ = c.Revoke(context.Background(), "s1") },
		"forgotten":      func(c *DelegationChain) { c.Forget("s1") },
		"another person": func(c *DelegationChain) { _ = c.SetUserToken("s1", "BOB") },
	} {
		t.Run(name, func(t *testing.T) {
			arrived, release := make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				subject := r.Form.Get("subject_token")
				if r.Form.Get("grant_type") != GrantTypeTokenExchange {
					writeJSON(w, 200, map[string]any{"access_token": "agent-token", "expires_in": 3600})
					return
				}
				if subject == "ALICE" {
					close(arrived)
					<-release
				}
				writeJSON(w, 200, map[string]any{"access_token": "delegated-for-" + subject, "expires_in": 900})
			}))
			t.Cleanup(server.Close)
			agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme", ClientID: "agt_1", ClientSecret: "s"})
			if err != nil {
				t.Fatal(err)
			}
			chain := NewDelegationChain(agent, "https://agent.example.com/callback")
			if err := chain.SetUserToken("s1", "ALICE"); err != nil {
				t.Fatal(err)
			}

			result := make(chan error, 1)
			go func() {
				_, err := chain.Exchange(context.Background(), "s1")
				result <- err
			}()
			<-arrived
			change(chain)
			close(release)
			if err := <-result; !errors.Is(err, ErrConfig) {
				t.Errorf("Exchange = %v, want a ConfigError", err)
			}
			if token, _ := chain.DelegatedToken(context.Background(), "s1"); strings.Contains(token, "ALICE") {
				t.Errorf("the session still gives the token %q", token)
			}
		})
	}
}

func TestDelegationChainRefreshDoesNotBringASessionBack(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") == "refresh_token" {
			close(arrived)
			<-release
		}
		writeJSON(w, 200, map[string]any{"access_token": "some-token", "expires_in": 3600})
	}))
	t.Cleanup(server.Close)
	agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme", ClientID: "agent-client", ClientSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	chain := NewDelegationChain(agent, "https://agent.example.com/callback")
	if err := chain.SetUserTokens("s1", &TokenResponse{AccessToken: "old", RefreshToken: "refresh", ExpiresIn: 3600}); err != nil {
		t.Fatal(err)
	}
	chain.userTokens["s1"].expiresAt = time.Now().Add(-time.Minute)

	result := make(chan error, 1)
	go func() {
		_, err := chain.Exchange(context.Background(), "s1")
		result <- err
	}()
	select {
	case <-arrived:
	case err := <-result:
		t.Fatalf("Exchange ended before the refresh: %v", err)
	}
	chain.Forget("s1")
	close(release)
	if err := <-result; !errors.Is(err, ErrConfig) {
		t.Errorf("Exchange = %v, want a ConfigError", err)
	}
	if chain.userTokens["s1"] != nil {
		t.Error("the refresh stored tokens for a session that was forgotten")
	}
}

func TestSkipCertValidationLeavesTheCallersClientAlone(t *testing.T) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	own := &http.Client{Transport: transport}
	client, err := New(WithBaseURL("https://localhost"), WithOrgID("acme"), WithAPIKey("k"),
		WithHTTPClient(own), WithSkipCertValidation())
	if err != nil {
		t.Fatal(err)
	}
	if own.Transport != transport || transport.TLSClientConfig.InsecureSkipVerify {
		t.Error("WithSkipCertValidation changed the caller's *http.Client")
	}
	used, ok := client.http.doer.Transport.(*http.Transport)
	if !ok || !used.TLSClientConfig.InsecureSkipVerify {
		t.Error("the SDK's own client should skip the validation")
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	const secret = "SEKRET-VALUE"
	client, err := New(WithBaseURL("https://localhost"), WithOrgID("acme"), WithClientCredentials("cid", secret), WithAPIKey(secret))
	if err != nil {
		t.Fatal(err)
	}
	apiConfig, err := client.APIConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keypair, _ := GenerateKeypair("k")
	auth := &ClientAuth{ClientID: "cid", ClientSecret: secret}
	values := map[string]any{
		"WebConfig":               WebConfig{ClientID: "cid", ClientSecret: secret, SessionSecret: secret, ClientAuth: auth},
		"ClientAuth":              *auth,
		"ClientAuth pointer":      auth,
		"TokenResponse":           &TokenResponse{AccessToken: secret, RefreshToken: secret, IDToken: secret},
		"SessionTokens":           &SessionTokens{AccessToken: secret, RefreshToken: secret, IDToken: secret},
		"AttestResult":            &AttestResult{AccessToken: secret, Raw: map[string]any{"access_token": secret}},
		"AttestParams":            AttestParams{AttestationToken: secret},
		"DelegationApplication":   DelegationApplication{ClientSecret: secret},
		"Client":                  client,
		"Client value":            *client,
		"Client.Auth":             client.Auth,
		"Client.Poppy":            client.Poppy,
		"APIConfig":               apiConfig,
		"Keypair":                 keypair,
		"McpToken":                McpToken{AccessToken: secret},
		"ApprovalResult":          ApprovalResult{Token: secret},
		"ExchangeCodeParams":      ExchangeCodeParams{Code: secret, CodeVerifier: secret, ClientSecret: secret, ClientAuth: auth},
		"RefreshTokenParams":      RefreshTokenParams{RefreshToken: secret, ClientSecret: secret},
		"ClientCredentialsParams": ClientCredentialsParams{ClientSecret: secret, ClientAssertion: secret},
		"TokenExchangeParams":     TokenExchangeParams{SubjectToken: secret, ActorToken: secret, ClientSecret: secret},
		"RevokeParams":            RevokeParams{Token: secret, ClientSecret: secret},
		"AAuthConfig":             AAuthConfig{PrivateKeyPEM: secret},
		"AAuthTokenResponse":      AAuthTokenResponse{AuthToken: secret, RefreshToken: secret, RequestToken: secret},
		"DeviceAuthorization":     DeviceAuthorizationResponse{DeviceCode: secret},
		"RegisteredClient":        RegisteredClient{ClientSecret: secret, RegistrationAccessToken: secret},
	}
	for name, value := range values {
		var log strings.Builder
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", value)
		for form, printed := range map[string]string{
			"%v": fmt.Sprintf("%v", value), "%+v": fmt.Sprintf("%+v", value), "%#v": fmt.Sprintf("%#v", value), "slog": log.String(),
		} {
			if strings.Contains(printed, secret) || strings.Contains(printed, "PRIVATE KEY") {
				t.Errorf("%s shows the secret with %s", name, form)
			}
		}
	}
	// Session stores and callers rely on the JSON form.
	if encoded, _ := json.Marshal(TokenResponse{AccessToken: secret}); !strings.Contains(string(encoded), secret) {
		t.Error("the JSON form must keep the token")
	}
	if got := fmt.Sprint(TokenResponse{AccessToken: secret, ExpiresIn: 60}); !strings.Contains(got, "AccessToken:[redacted]") || !strings.Contains(got, "ExpiresIn:60") {
		t.Errorf("printed as %q", got)
	}
}

func TestDotSegmentsAreRefusedAsPathParameters(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, map[string]any{})
	}))
	t.Cleanup(server.Close)
	client, err := New(WithBaseURL(server.URL), WithOrgID("acme"), WithAPIKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	dotOrg, err := New(WithBaseURL(server.URL), WithOrgID(".."), WithAPIKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"task":         func() error { return client.Jit.CompleteTask(ctx, "..") },
		"one dot":      func() error { return client.Jit.CompleteTask(ctx, ".") },
		"attributes":   func() error { _, err := client.Abac.ResourceAttributes(ctx, "document", ".."); return err },
		"organization": func() error { _, err := dotOrg.OrgPath("/x"); return err },
	} {
		if err := call(); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: %v, want a ValidationError", name, err)
		}
	}
	if err := client.Jit.CompleteTask(ctx, "a..b"); err != nil {
		t.Errorf("dots inside a value are fine: %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d requests were sent, want 1", hits.Load())
	}
}

func TestMCPTransportReadsMetadataOnlyFromTheServersOrigin(t *testing.T) {
	var hits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, map[string]any{})
	}))
	t.Cleanup(internal.Close)
	mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+internal.URL+`/admin"`)
		w.WriteHeader(401)
	}))
	t.Cleanup(mcp.Close)
	transport, err := NewMCPTransport(newMCPFixture(t, nil).agent, MCPTransportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Client().Get(mcp.URL + "/mcp"); !errors.Is(err, ErrValidation) {
		t.Errorf("err = %v, want a ValidationError", err)
	}
	if hits.Load() != 0 {
		t.Error("the transport sent a request to an address of another origin")
	}
}

func TestMCPTransportDoesNotLearnAParentResource(t *testing.T) {
	f := newMCPFixture(t, nil)
	f.metadata = map[string]any{"resource": f.mcp.URL, "authorization_servers": []string{f.lumo.URL + "/orgs/acme-corp/api/v1"}}
	transport, err := NewMCPTransport(f.agent, MCPTransportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Client().Post(f.mcp.URL+"/mcp", "application/json", strings.NewReader("{}")); !errors.Is(err, ErrValidation) ||
		!strings.Contains(err.Error(), "MCPTransportOptions.Resource") {
		t.Errorf("err = %v, want a ValidationError that names the option", err)
	}
	if len(f.exchanges) != 0 {
		t.Errorf("a token was requested for %v", f.exchanges)
	}

	configured, err := NewMCPTransport(f.agent, MCPTransportOptions{Resource: f.mcp.URL})
	if err != nil {
		t.Fatal(err)
	}
	if resp := f.post(t, configured, "/mcp", "{}"); resp.StatusCode != 200 {
		t.Errorf("with Resource set: status = %d", resp.StatusCode)
	}
}

// issuerServer serves an AAuth key set and counts the fetches.
type issuerServer struct {
	*httptest.Server
	hits   atomic.Int32
	status atomic.Int32
}

func newIssuerServer(t *testing.T, jwks *JWKS) *issuerServer {
	t.Helper()
	s := &issuerServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		if status := s.status.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		writeJSON(w, 200, jwks)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestVerifyAuthTokenKeepsTheKeys(t *testing.T) {
	keypair, _ := GenerateKeypair("issuer-key")
	agentKey, _ := GenerateKeypair("agent-key")
	key := mustEd25519(t, keypair)
	server := newIssuerServer(t, &keypair.JWKS)
	verify := func(kid string) error {
		token := signTestJWT(t, key, "auth+jwt", kid, map[string]any{
			"iss": server.URL, "aud": "https://api.example.com", "exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(), "jti": "j", "agent": "https://agent.example.com", "scope": "read",
			"cnf": map[string]any{"jwk": agentKey.JWK},
		})
		_, err := VerifyAuthToken(context.Background(), token, VerifyOptions{Issuer: server.URL, Resource: "https://api.example.com"})
		return err
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := verify("issuer-key"); err != nil {
				t.Errorf("a valid token: %v", err)
			}
		}()
	}
	wg.Wait()
	if hits := server.hits.Load(); hits != 1 {
		t.Errorf("%d fetches for 20 tokens, want 1", hits)
	}
	for range 5 {
		if err := verify("ghost"); err == nil {
			t.Error("a token with an unknown kid was accepted")
		}
	}
	if hits := server.hits.Load(); hits != 2 {
		t.Errorf("%d fetches after 5 unknown kids, want 2", hits)
	}
}

func TestJWKSCacheRemembersAFailedFetch(t *testing.T) {
	keypair, _ := GenerateKeypair("issuer-key")
	server := newIssuerServer(t, &keypair.JWKS)
	server.status.Store(400)
	cache := NewJWKSCache(server.URL, time.Hour, nil)
	for range 5 {
		if _, err := cache.Get(context.Background()); err == nil {
			t.Fatal("a failed fetch gave no error")
		}
	}
	if hits := server.hits.Load(); hits != 1 {
		t.Errorf("%d fetches, want 1 in 30 seconds", hits)
	}
}

func TestResponsesHaveASizeLimit(t *testing.T) {
	chunk := []byte(strings.Repeat(" ", 1<<20))
	var megabytes, status atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, `{"keys":[]`)
		for range megabytes.Load() {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, `}`)
	}))
	t.Cleanup(server.Close)
	client, err := New(WithBaseURL(server.URL), WithOrgID("acme"), WithAPIKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	get := func() error { return client.Do(ctx, http.MethodGet, "/x", nil, nil) }

	status.Store(200)
	megabytes.Store(2)
	if err := get(); err != nil {
		t.Errorf("an answer of 2 MiB: %v", err)
	}
	if _, err := NewJWKSCache(server.URL, 0, nil).Get(ctx); !errors.Is(err, ErrValidation) {
		t.Errorf("a key set of 2 MiB: %v, want a ValidationError", err)
	}
	megabytes.Store(33)
	if err := get(); !errors.Is(err, ErrValidation) {
		t.Errorf("an answer of 33 MiB: %v, want a ValidationError", err)
	}
	status.Store(404)
	var apiErr *APIError
	if err := get(); !errors.As(err, &apiErr) || apiErr.StatusCode != 404 {
		t.Errorf("a large 404: %v, want an APIError", err)
	}
}

func TestCredentialsWithControlCharactersAreRefused(t *testing.T) {
	t.Setenv(EnvAPIKey, "")
	base := []Option{WithBaseURL("https://localhost"), WithOrgID("acme")}
	for name, value := range map[string]string{"line break": "abc\r\nX: y", "null": "abc\x00", "not ASCII": "abc\u00e9", "blank": "  "} {
		for option, set := range map[string]Option{
			"WithAPIKey": WithAPIKey(value), "WithAccessToken": WithAccessToken(value),
		} {
			_, err := New(append(base, set)...)
			if !errors.Is(err, ErrConfig) {
				t.Errorf("%s, %s: %v, want a ConfigError", option, name, err)
			} else if strings.Contains(err.Error(), "abc") {
				t.Errorf("%s, %s: the error shows the value: %v", option, name, err)
			}
		}
	}
	if _, err := New(append(base, WithClientCredentials("cid", "abc\n"))...); !errors.Is(err, ErrConfig) {
		t.Errorf("client secret: %v, want a ConfigError", err)
	}
}

func TestAnEmptyTokenDoesNotFallBackToTheAPIKey(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, map[string]any{})
	}))
	t.Cleanup(server.Close)
	t.Setenv(EnvAPIKey, "lmk_service")
	base := []Option{WithBaseURL(server.URL), WithOrgID("acme")}
	if _, err := New(append(base, WithAccessToken(""))...); !errors.Is(err, ErrConfig) {
		t.Errorf("WithAccessToken(\"\"): %v, want a ConfigError", err)
	}
	for name, token := range map[string]string{"empty": "", "line break": "abc\nd"} {
		client, err := New(append(base, WithTokenProvider(func(context.Context) (string, error) { return token, nil }))...)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Do(context.Background(), http.MethodGet, "/x", nil, nil); err == nil || strings.Contains(err.Error(), "abc") {
			t.Errorf("%s token: %v, want an error without the value", name, err)
		}
		if _, err := client.APIConfig(context.Background()); err == nil {
			t.Errorf("%s token: APIConfig returned a configuration", name)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests were sent", hits.Load())
	}
}

func TestABlankSubjectIsRefused(t *testing.T) {
	client, err := New(WithBaseURL("http://127.0.0.1:1"), WithOrgID("acme"), WithAPIKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []*CheckOptions{{UserID: " "}, {AgentID: "\t"}} {
		if _, err := client.Permissions.Check(context.Background(), "document.edit", opts); !errors.Is(err, ErrValidation) {
			t.Errorf("%+v: %v, want a ValidationError", *opts, err)
		}
	}
}

func TestDetailsCoveredFailsClosed(t *testing.T) {
	approved := []map[string]any{{"type": "payment", "actions": []any{"read"}, "identifier": "a"}}
	for name, required := range map[string]map[string]any{
		"actions as text":      {"type": "payment", "actions": "send"},
		"actions of any type":  {"type": "payment", "actions": []any{map[string]any{"a": 1}}},
		"locations as object":  {"type": "payment", "locations": map[string]any{"a": 1}},
		"identifier as number": {"type": "payment", "identifier": 7},
	} {
		if detailsCovered(approved, []map[string]any{required}) {
			t.Errorf("%s: a malformed requirement counts as covered", name)
		}
	}
	if !detailsCovered(approved, []map[string]any{{"type": "payment", "actions": []any{"read"}, "locations": nil}}) {
		t.Error("a well-formed requirement should be covered")
	}
	if detailsCovered([]map[string]any{{"actions": []any{"read"}}}, []map[string]any{{"actions": []any{"read"}}}) {
		t.Error("a requirement without a type counts as covered")
	}
}

// signedAAuthRequest signs a request with the headers of SignRequest.
func signedAAuthRequest(t *testing.T, keypair *Keypair, target string, created int64) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.Header.Set("Authorization", "Bearer auth-token")
	headers, err := SignRequest(keypair.PrivateKeyPEM, http.MethodPost, target, SignOptions{Authorization: "Bearer auth-token", Created: created})
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return req
}

func TestProofOfPossessionWindowAndReplay(t *testing.T) {
	keypair, _ := GenerateKeypair("agent-key")
	claims := &AAuthClaims{}
	claims.Confirmation.JWK = keypair.JWK
	const target = "https://api.example.com/v1/data?page=2"
	now := time.Now().Unix()

	if err := claims.VerifyProofOfPossession(signedAAuthRequest(t, keypair, target, now-290), nil); err != nil {
		t.Errorf("290 seconds old: %v", err)
	}
	for name, created := range map[string]int64{"old": now - 310, "future": now + 60} {
		if err := claims.VerifyProofOfPossession(signedAAuthRequest(t, keypair, target, created), nil); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: %v, want a ValidationError", name, err)
		}
	}

	req := signedAAuthRequest(t, keypair, target, now)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if claims.VerifyProofOfPossession(req, nil) == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Errorf("the same request was accepted %d times, want 1", accepted.Load())
	}
}

func TestProofOfPossessionNeedsEveryComponent(t *testing.T) {
	keypair, _ := GenerateKeypair("agent-key")
	key := mustEd25519(t, keypair)
	claims := &AAuthClaims{}
	claims.Confirmation.JWK = keypair.JWK
	const target = "https://api.example.com/v1/data"
	nonce := 0
	verify := func(rawQuery string, omit string, extra ...string) error {
		req := signedAAuthRequest(t, keypair, target, 0)
		req.URL.RawQuery = rawQuery
		values := map[string]string{"@method": "POST", "@authority": "api.example.com", "@path": "/v1/data", "@query": "?" + rawQuery}
		var names, lines []string
		for _, name := range append(append([]string{}, AAuthCoveredComponents...), extra...) {
			if name == omit {
				continue
			}
			value, derived := values[name]
			if !derived {
				value = req.Header.Get(name)
			}
			names = append(names, `"`+name+`"`)
			lines = append(lines, `"`+name+`": `+value)
		}
		nonce++
		params := fmt.Sprintf(`(%s);created=%d;nonce="%s"`, strings.Join(names, " "), time.Now().Unix(), b64url([]byte(fmt.Sprintf("nonce-%012d", nonce))))
		lines = append(lines, `"@signature-params": `+params)
		req.Header.Set("Signature-Input", "sig1="+params)
		req.Header.Set("Signature", "sig1=:"+b64url(ed25519Sign(key, strings.Join(lines, "\n")))+":")
		return claims.VerifyProofOfPossession(req, nil)
	}
	if err := verify("", ""); err != nil {
		t.Fatalf("all components: %v", err)
	}
	if err := verify("a=1", "", "@query"); err != nil {
		t.Fatalf("all components and the query: %v", err)
	}
	for _, name := range AAuthCoveredComponents {
		if err := verify("", name); !errors.Is(err, ErrValidation) {
			t.Errorf("without %s: %v, want a ValidationError", name, err)
		}
	}
	if err := verify("a=1", ""); !errors.Is(err, ErrValidation) {
		t.Errorf("a query that is not covered: %v, want a ValidationError", err)
	}
}
