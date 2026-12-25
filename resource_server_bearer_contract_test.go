package lumoauth

// Conformance with sdk-contract/vectors/resource-server-bearer.json: the
// start-up check of RequireAccessToken and its answer to each request, with
// real ES256 tokens.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// es256Signer signs test tokens with a P-256 key.
type es256Signer struct {
	key *ecdsa.PrivateKey
	kid string
}

func newES256Signer(t *testing.T, kid string) *es256Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &es256Signer{key: key, kid: kid}
}

func (s *es256Signer) jwks(t *testing.T) *JWKS {
	t.Helper()
	jwk, err := jwkFromPublicKey(&s.key.PublicKey)
	if err != nil {
		t.Fatalf("jwkFromPublicKey: %v", err)
	}
	jwk.Kid, jwk.Use, jwk.Alg = s.kid, "sig", "ES256"
	return &JWKS{Keys: []JWK{jwk}}
}

// sign makes a compact JWS over the header and claims exactly as given.
func (s *es256Signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)
	input := b64url(headerJSON) + "." + b64url(claimsJSON)
	digest := sha256.Sum256([]byte(input))
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return input + "." + b64url(append(leftPad(r.Bytes(), 32), leftPad(sv.Bytes(), 32)...))
}

type bearerRequestCase struct {
	Name           string         `json:"name"`
	Change         map[string]any `json:"change"`
	Token          string         `json:"token"`
	Scheme         string         `json:"scheme"`
	Proof          *string        `json:"proof"`
	RequiredScopes []string       `json:"required_scopes"`
	JWKS           string         `json:"jwks"`
	Status         int            `json:"status"`
}

type bearerVector struct {
	StartupCases []struct {
		Audience *string `json:"audience"`
		Env      *string `json:"env_LUMOAUTH_AUDIENCE"`
		Result   string  `json:"result"`
	} `json:"startup_cases"`
	RequestCases struct {
		Audience   string              `json:"audience"`
		Issuer     string              `json:"issuer"`
		GoodHeader map[string]any      `json:"good_header"`
		GoodClaims map[string]any      `json:"good_claims"`
		Accepted   []bearerRequestCase `json:"accepted"`
		Refused    []bearerRequestCase `json:"refused"`
	} `json:"request_cases"`
}

func TestContractBearerStartup(t *testing.T) {
	var vector bearerVector
	loadVector(t, "resource-server-bearer.json", &vector)
	if len(vector.StartupCases) == 0 {
		t.Fatal("no startup cases")
	}
	signer := newES256Signer(t, "key-1")

	for index, tc := range vector.StartupCases {
		option, env := "", ""
		if tc.Audience != nil {
			option = *tc.Audience
		}
		if tc.Env != nil {
			env = *tc.Env
		}
		t.Setenv(EnvAudience, env)
		opts := AccessTokenVerifyOptions{Issuer: vector.RequestCases.Issuer, Resource: option, JWKS: signer.jwks(t)}
		protect, err := RequireAccessToken(opts)

		if strings.HasPrefix(tc.Result, "LumoAuthConfigError") {
			if !errors.Is(err, ErrConfig) || protect != nil {
				t.Errorf("case %d: err = %v, middleware set = %v; want a ConfigError and no middleware", index, err, protect != nil)
				continue
			}
			for _, needed := range []string{"Resource URI", "AccessTokenVerifyOptions.Resource", "LUMOAUTH_AUDIENCE"} {
				if !strings.Contains(err.Error(), needed) {
					t.Errorf("case %d: the message does not name %q: %s", index, needed, err)
				}
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d: %v", index, err)
			continue
		}
		// "starts; audience = X": a token for X passes and one for the other
		// value does not.
		want := strings.Fields(strings.TrimPrefix(tc.Result, "starts; audience = "))[0]
		for _, audience := range []string{option, env} {
			if audience == "" {
				continue
			}
			now := time.Now().Unix()
			token := signer.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "key-1"}, map[string]any{
				"iss": vector.RequestCases.Issuer, "aud": audience, "sub": "u1", "iat": now, "exp": now + 600,
			})
			request := httptest.NewRequest("GET", "/orders", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			recorder := httptest.NewRecorder()
			protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })).ServeHTTP(recorder, request)
			wantStatus := 401
			if audience == want {
				wantStatus = 200
			}
			if recorder.Code != wantStatus {
				t.Errorf("case %d: a token for %s got %d, want %d", index, audience, recorder.Code, wantStatus)
			}
		}
	}
}

func TestContractBearerRequests(t *testing.T) {
	var vector bearerVector
	loadVector(t, "resource-server-bearer.json", &vector)
	cases := vector.RequestCases
	if len(cases.Accepted) == 0 || len(cases.Refused) == 0 {
		t.Fatal("no request cases")
	}
	t.Setenv(EnvAudience, "")

	const publicOrigin = "https://api.acme.com"
	signer := newES256Signer(t, cases.GoodHeader["kid"].(string))
	otherSigner := newES256Signer(t, cases.GoodHeader["kid"].(string))
	proofKey, _ := NewDPoPSigner()
	otherProofKey, _ := NewDPoPSigner()

	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	run := func(t *testing.T, tc bearerRequestCase) {
		header := map[string]any{}
		for k, v := range cases.GoodHeader {
			header[k] = v
		}
		now := time.Now().Unix()
		claims := map[string]any{}
		for k, v := range cases.GoodClaims {
			claims[k] = v
		}
		claims["iat"], claims["exp"] = now, now+600
		tokenSigner := signer
		for path, value := range tc.Change {
			switch {
			case path == "signature":
				tokenSigner = otherSigner
			case strings.HasPrefix(path, "header."):
				header[strings.TrimPrefix(path, "header.")] = value
			case path == "claims.cnf":
				claims["cnf"] = map[string]any{"jkt": proofKey.Thumbprint()}
			case path == "claims.exp":
				claims["exp"] = now - 120
			case strings.HasPrefix(path, "claims."):
				name := strings.TrimPrefix(path, "claims.")
				if value == nil {
					delete(claims, name)
				} else {
					claims[name] = value
				}
			default:
				t.Fatalf("unknown change %q", path)
			}
		}
		token := tc.Token
		if token == "" {
			token = tokenSigner.sign(t, header, claims)
		}

		opts := AccessTokenVerifyOptions{
			Issuer: cases.Issuer, Resource: cases.Audience, JWKS: signer.jwks(t),
			RequiredScopes: tc.RequiredScopes, PublicOrigin: publicOrigin, ReplayCache: NewMemoryReplayCache(),
		}
		if tc.JWKS == "unreachable" {
			down := httptest.NewServer(http.NotFoundHandler())
			down.Close()
			opts.JWKS, opts.KeyCache = nil, NewAccessTokenKeyCache(down.URL, 0, nil)
		}
		protect, err := RequireAccessToken(opts)
		if err != nil {
			t.Fatalf("RequireAccessToken: %v", err)
		}
		var principal *AccessTokenClaims
		var raw string
		handler := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, _ = AccessTokenFromContext(r.Context())
			raw, _ = RawAccessTokenFromContext(r.Context())
			w.WriteHeader(200)
		}))

		const path = "/orders/7"
		scheme := tc.Scheme
		if scheme == "" {
			scheme = "Bearer"
		}
		proof := ""
		if tc.Proof != nil {
			var proofErr error
			switch *tc.Proof {
			case "valid", "the same jti again":
				proof, proofErr = proofKey.Proof("GET", publicOrigin+path, WithProofAccessToken(token))
			case "signed with another key":
				proof, proofErr = otherProofKey.Proof("GET", publicOrigin+path, WithProofAccessToken(token))
			case "htu of another path":
				proof, proofErr = proofKey.Proof("GET", publicOrigin+"/other", WithProofAccessToken(token))
			case "no ath":
				proof, proofErr = proofKey.Proof("GET", publicOrigin+path)
			default:
				t.Fatalf("unknown proof %q", *tc.Proof)
			}
			if proofErr != nil {
				t.Fatalf("Proof: %v", proofErr)
			}
		}
		send := func() *httptest.ResponseRecorder {
			// The request arrives at an internal address: the proof is
			// checked against the public origin, not against this host.
			request := httptest.NewRequest("GET", "http://10.0.0.7:8080"+path+"?page=2", nil)
			request.Header.Set("Authorization", scheme+" "+token)
			if proof != "" {
				request.Header.Set(DPoPHeader, proof)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			return recorder
		}
		recorder := send()
		if tc.Proof != nil && *tc.Proof == "the same jti again" {
			if recorder.Code != 200 {
				t.Fatalf("first use of the proof: %d %s", recorder.Code, recorder.Body)
			}
			principal = nil
			recorder = send()
		}

		if recorder.Code != tc.Status {
			t.Fatalf("status = %d, want %d (%s)", recorder.Code, tc.Status, recorder.Body)
		}
		answer := recorder.Body.String() + " " + strings.Join(recorder.Header().Values("WWW-Authenticate"), " ")
		if tc.Status != 200 && strings.Contains(answer, token) {
			t.Error("the answer repeats the token")
		}
		var body map[string]string
		_ = json.Unmarshal(recorder.Body.Bytes(), &body)
		switch tc.Status {
		case 200:
			if principal == nil || principal.Subject != claims["sub"] || principal.ClientID != "client_abc" ||
				!principal.HasScope("orders:read") || raw != token {
				t.Errorf("principal = %+v, raw token set = %v", principal, raw != "")
			}
		case 401:
			if principal != nil {
				t.Error("the handler ran")
			}
			challenge := recorder.Header().Get("WWW-Authenticate")
			if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, `error="invalid_token"`) {
				t.Errorf("challenge = %q", challenge)
			}
			if body["error"] != "invalid_token" || body["error_description"] != tokenInvalidDescription {
				t.Errorf("body = %v", body)
			}
			// No detail about the failed check: no claim value, no reason.
			for _, detail := range []string{"billing.acme.com", "orgs/other", "expired", "audience", "issuer", "signature", "replay", "ath", "htu", "typ", "alg"} {
				if strings.Contains(strings.ReplaceAll(answer, `algs="`, ""), detail) {
					t.Errorf("the answer says %q: %s", detail, answer)
				}
			}
		case 403:
			if principal != nil {
				t.Error("the handler ran")
			}
			challenge := recorder.Header().Get("WWW-Authenticate")
			wantScope := strings.Join(tc.RequiredScopes, " ")
			if !strings.Contains(challenge, `error="insufficient_scope"`) || !strings.Contains(challenge, `scope="`+wantScope+`"`) {
				t.Errorf("challenge = %q", challenge)
			}
			if body["error"] != "insufficient_scope" || body["scope"] != wantScope {
				t.Errorf("body = %v", body)
			}
		case 503:
			if principal != nil {
				t.Error("the handler ran")
			}
			if body["error"] != "temporarily_unavailable" || recorder.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("answer = %v %v", body, recorder.Header())
			}
		}
	}

	for _, tc := range cases.Accepted {
		t.Run("accepted/"+tc.Name, func(t *testing.T) { run(t, tc) })
	}
	for _, tc := range cases.Refused {
		t.Run("refused/"+tc.Name, func(t *testing.T) { run(t, tc) })
	}
	// The log never holds a token (three base64url parts joined by dots).
	if strings.Contains(logged.String(), "eyJ") {
		t.Errorf("the log holds token material: %s", logged.String())
	}
}

// A request without an Authorization header gets 401 with the challenge.
func TestBearerMiddlewareWithoutAToken(t *testing.T) {
	signer := newES256Signer(t, "key-1")
	protect, err := RequireAccessToken(AccessTokenVerifyOptions{OrgID: "acme", Resource: "https://api.acme.com", JWKS: signer.jwks(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, authorization := range []string{"", "Basic dXNlcjpwYXNz", "Bearer", "Bearer   "} {
		request := httptest.NewRequest("GET", "/orders", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		protect(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") })).ServeHTTP(recorder, request)
		if recorder.Code != 401 || !strings.HasPrefix(recorder.Header().Get("WWW-Authenticate"), `Bearer realm="https://api.acme.com"`) {
			t.Errorf("%q: %d %v", authorization, recorder.Code, recorder.Header())
		}
	}
}

// The organization comes from the options or from the environment, and a
// configuration that is not valid stops the middleware from being built.
func TestBearerMiddlewareConfiguration(t *testing.T) {
	for _, name := range []string{EnvAudience, EnvOrgID, EnvBaseURL, EnvCustomDomain, "LUMO_ORG_ID"} {
		t.Setenv(name, "")
	}
	signer := newES256Signer(t, "key-1")
	mint := func(issuer string) string {
		now := time.Now().Unix()
		return signer.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "key-1"}, map[string]any{
			"iss": issuer, "aud": "https://api.acme.com", "sub": "u1", "iat": now, "exp": now + 600,
			"roles": []string{"billing-admin"}, "agent_id": "agt_9",
		})
	}
	status := func(protect func(http.Handler) http.Handler, token string) int {
		request := httptest.NewRequest("GET", "/orders", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, _ := AccessTokenFromContext(r.Context())
			if !claims.HasRole("billing-admin") || claims.AgentID() != "agt_9" {
				t.Errorf("roles = %v, agent id = %q", claims.Roles, claims.AgentID())
			}
		})).ServeHTTP(recorder, request)
		return recorder.Code
	}

	// No organization at all.
	if _, err := RequireAccessToken(AccessTokenVerifyOptions{Resource: "https://api.acme.com"}); !errors.Is(err, ErrConfig) ||
		!strings.Contains(err.Error(), "LUMOAUTH_ORG_ID") {
		t.Errorf("no organization: %v", err)
	}

	// OrgID option with the default base URL.
	protect, err := RequireAccessToken(AccessTokenVerifyOptions{OrgID: "acme", Resource: "https://api.acme.com", JWKS: signer.jwks(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := status(protect, mint("https://app.lumoauth.dev/orgs/acme/api/v1")); got != 200 {
		t.Errorf("OrgID option: %d", got)
	}
	if got := status(protect, mint("https://app.lumoauth.dev/orgs/other/api/v1")); got != 401 {
		t.Errorf("another organization: %d", got)
	}

	// Everything from the environment.
	t.Setenv(EnvBaseURL, "https://eu.lumoauth.example/")
	t.Setenv(EnvOrgID, "northwind")
	t.Setenv(EnvAudience, "https://api.acme.com")
	protect, err = RequireAccessToken(AccessTokenVerifyOptions{JWKS: signer.jwks(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := status(protect, mint("https://eu.lumoauth.example/orgs/northwind/api/v1")); got != 200 {
		t.Errorf("environment: %d", got)
	}
	// The legacy organization name still works when the standard one is empty.
	t.Setenv(EnvOrgID, "")
	t.Setenv("LUMO_ORG_ID", "legacy-org")
	protect, err = RequireAccessToken(AccessTokenVerifyOptions{JWKS: signer.jwks(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := status(protect, mint("https://eu.lumoauth.example/orgs/legacy-org/api/v1")); got != 200 {
		t.Errorf("legacy organization name: %d", got)
	}
	// A custom domain from the environment.
	t.Setenv("LUMO_ORG_ID", "")
	t.Setenv(EnvCustomDomain, "auth.acme.com")
	protect, err = RequireAccessToken(AccessTokenVerifyOptions{JWKS: signer.jwks(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := status(protect, mint("https://auth.acme.com")); got != 200 {
		t.Errorf("custom domain from the environment: %d", got)
	}

	// Values that are not valid.
	base := AccessTokenVerifyOptions{OrgID: "acme", Resource: "https://api.acme.com", JWKS: signer.jwks(t)}
	for name, change := range map[string]func(*AccessTokenVerifyOptions){
		"a clock skew above 60 seconds": func(o *AccessTokenVerifyOptions) { o.ClockSkew = 61 * time.Second },
		"a public origin with a path":   func(o *AccessTokenVerifyOptions) { o.PublicOrigin = "https://api.acme.com/v1" },
		"a public origin without host":  func(o *AccessTokenVerifyOptions) { o.PublicOrigin = "api.acme.com" },
		"an empty required scope":       func(o *AccessTokenVerifyOptions) { o.RequiredScopes = []string{""} },
		"two scopes in one value":       func(o *AccessTokenVerifyOptions) { o.RequiredScopes = []string{"orders:read orders:write"} },
		"an invalid custom domain":      func(o *AccessTokenVerifyOptions) { o.OrgID, o.CustomDomain = "", "auth.acme.com/path" },
	} {
		opts := base
		change(&opts)
		if protect, err := RequireAccessToken(opts); !errors.Is(err, ErrConfig) || protect != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// VerifyAccessToken has the same limit on the clock skew.
	opts := base
	opts.ClockSkew = 5 * time.Minute
	if _, err := VerifyAccessToken(context.Background(), mint("https://app.lumoauth.dev/orgs/acme/api/v1"), opts); !errors.Is(err, ErrConfig) {
		t.Errorf("VerifyAccessToken with a long clock skew: %v", err)
	}
}

// A DPoP proof is accepted only within 60 seconds of its iat, and its jti
// is remembered for longer than the whole time in which it is accepted.
func TestDPoPProofWindow(t *testing.T) {
	s := newTestTokenSigner(t)
	signer, _ := NewDPoPSigner()
	token := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": signer.Thumbprint()}}, nil)
	verify := func(offset time.Duration) error {
		proof, _ := signerWithClock(t, signer, offset).Proof("POST", testResource, WithProofAccessToken(token))
		opts := s.opts()
		opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proof, Scheme: "DPoP"}
		_, err := VerifyAccessToken(context.Background(), token, opts)
		return err
	}
	for _, offset := range []time.Duration{0, -50 * time.Second, 50 * time.Second} {
		if err := verify(offset); err != nil {
			t.Errorf("a proof at %v: %v", offset, err)
		}
	}
	for _, offset := range []time.Duration{-70 * time.Second, 70 * time.Second, -5 * time.Minute} {
		if err := verify(offset); RejectionReason(err) != TokenRejectedDPoPProof {
			t.Errorf("a proof at %v: %v", offset, err)
		}
	}
	for _, maxAge := range []time.Duration{dpopProofWindow, dpopMaxAgeLimit} {
		if ttl := dpopReplayTTL(maxAge); ttl < maxAge+dpopProofWindow {
			t.Errorf("the jti is kept for %v, shorter than the %v in which a proof is accepted", ttl, maxAge+dpopProofWindow)
		}
	}
}
