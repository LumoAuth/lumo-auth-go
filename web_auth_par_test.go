package lumoauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// parJARMServer stands in for LumoAuth with PAR, the token endpoint,
// UserInfo, and the discovery document and keys for JARM.
type parJARMServer struct {
	t         *testing.T
	server    *httptest.Server
	signer    *testTokenSigner
	parForms  []url.Values
	codeForms []url.Values
}

func newPARJARMServer(t *testing.T) *parJARMServer {
	s := &parJARMServer{t: t, signer: newTestTokenSigner(t)}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "/orgs/acme-corp/api/v1"
		switch r.URL.Path {
		case base + "/oauth/par":
			_ = r.ParseForm()
			s.parForms = append(s.parForms, r.PostForm)
			writeJSON(w, 201, map[string]any{"request_uri": "urn:ietf:params:oauth:request_uri:pushed-1", "expires_in": 60})
		case base + "/oauth/token":
			_ = r.ParseForm()
			s.codeForms = append(s.codeForms, r.PostForm)
			writeJSON(w, 200, map[string]any{"access_token": "access-token", "id_token": "id-token", "token_type": "Bearer", "expires_in": 3600})
		case base + "/oauth/userinfo":
			writeJSON(w, 200, map[string]any{"sub": "user_1", "email": "ada@acme.com"})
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

func (s *parJARMServer) issuer() string { return s.server.URL + "/orgs/acme-corp/api/v1" }

// response mints the JARM answer of an authorization.
func (s *parJARMServer) response(claims map[string]any) string {
	full := map[string]any{
		"iss": s.issuer(), "aud": "web-client", "code": "auth-code", "exp": time.Now().Add(5 * time.Minute).Unix(),
		"sub": nil, "jti": nil, "scope": nil, "is_agent": nil, "capabilities": nil, "client_id": nil, "nbf": nil,
	}
	for k, v := range claims {
		full[k] = v
	}
	return s.signer.mint(s.t, full, map[string]any{"typ": "JWT"})
}

func (s *parJARMServer) webAuth(t *testing.T, cfg WebConfig) *WebAuth {
	t.Helper()
	cfg.BaseURL, cfg.Organization, cfg.ClientID, cfg.SessionSecret, cfg.CookieSecure = s.server.URL, "acme-corp", "web-client", testSessionSecret, Bool(false)
	auth, err := NewWebAuth(cfg)
	if err != nil {
		t.Fatalf("NewWebAuth: %v", err)
	}
	return auth
}

// login starts a sign-in and returns the redirect and the session cookies.
func login(t *testing.T, auth *WebAuth) (*url.URL, []*http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d (%s)", rec.Code, rec.Body.String())
	}
	location, _ := url.Parse(rec.Header().Get("Location"))
	return location, rec.Result().Cookies()
}

func callback(auth *WebAuth, query string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/callback?"+query, nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, req)
	return rec
}

func TestWebAuthUsePAR(t *testing.T) {
	s := newPARJARMServer(t)
	auth := s.webAuth(t, WebConfig{ClientSecret: "web-secret", UsePAR: true})

	location, cookies := login(t, auth)
	want := url.Values{"client_id": {"web-client"}, "request_uri": {"urn:ietf:params:oauth:request_uri:pushed-1"}}
	if location.Path != "/orgs/acme-corp/api/v1/oauth/authorize" || location.Query().Encode() != want.Encode() {
		t.Errorf("redirect = %s; it must carry only client_id and request_uri", location)
	}
	if len(s.parForms) != 1 {
		t.Fatalf("%d pushed requests", len(s.parForms))
	}
	pushed := s.parForms[0]
	if pushed.Get("client_secret") != "web-secret" || pushed.Get("redirect_uri") != "http://app.example.com/auth/callback" ||
		pushed.Get("code_challenge") == "" || pushed.Get("state") == "" || pushed.Get("response_type") != "code" {
		t.Errorf("pushed form = %v", pushed)
	}

	// The callback is the usual one.
	rec := callback(auth, "code=auth-code&state="+url.QueryEscape(pushed.Get("state")), cookies)
	if rec.Code != http.StatusFound || len(s.codeForms) != 1 || s.codeForms[0].Get("code_verifier") == "" {
		t.Fatalf("callback status = %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestWebAuthJARMCallback(t *testing.T) {
	s := newPARJARMServer(t)

	t.Run("a signed answer is verified and used", func(t *testing.T) {
		auth := s.webAuth(t, WebConfig{ClientSecret: "web-secret", ResponseMode: ResponseModeJWT})
		location, cookies := login(t, auth)
		if location.Query().Get("response_mode") != "jwt" {
			t.Fatalf("redirect = %s", location)
		}
		state := location.Query().Get("state")
		rec := callback(auth, "response="+url.QueryEscape(s.response(map[string]any{"state": state})), cookies)
		if rec.Code != http.StatusFound {
			t.Fatalf("callback status = %d (%s)", rec.Code, rec.Body.String())
		}
		if form := s.codeForms[len(s.codeForms)-1]; form.Get("code") != "auth-code" {
			t.Errorf("exchanged %v", form)
		}
	})

	t.Run("refused answers", func(t *testing.T) {
		auth := s.webAuth(t, WebConfig{ResponseMode: ResponseModeQueryJWT, UsePAR: true})
		_, cookies := login(t, auth)
		state := s.parForms[len(s.parForms)-1].Get("state")
		if s.parForms[len(s.parForms)-1].Get("response_mode") != "query.jwt" {
			t.Errorf("pushed = %v", s.parForms[len(s.parForms)-1])
		}
		before := len(s.codeForms)
		cases := map[string]struct {
			query string
			text  string
		}{
			"an unsigned answer": {"code=auth-code&state=" + url.QueryEscape(state), "not signed"},
			"another state":      {"response=" + url.QueryEscape(s.response(map[string]any{"state": "other"})), "state"},
			"another audience":   {"response=" + url.QueryEscape(s.response(map[string]any{"state": state, "aud": "other-client"})), "could not be verified"},
			"a forged signature": {"response=" + url.QueryEscape(newTestTokenSigner(t).mint(t, map[string]any{"iss": s.issuer(), "aud": "web-client", "state": state, "code": "x", "sub": nil}, map[string]any{"typ": "JWT"})), "could not be verified"},
			"a signed error":     {"response=" + url.QueryEscape(s.response(map[string]any{"state": state, "code": nil, "error": "access_denied"})), "access_denied"},
		}
		for name, tc := range cases {
			rec := callback(auth, tc.query, cookies)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.text) {
				t.Errorf("%s: status %d body %q", name, rec.Code, rec.Body.String())
			}
		}
		if len(s.codeForms) != before {
			t.Error("no refused answer may reach the token endpoint")
		}
	})

	t.Run("modes that cannot reach the callback with the session are refused", func(t *testing.T) {
		for _, mode := range []string{ResponseModeFormPostJWT, ResponseModeFragmentJWT, "form_post", "fragment"} {
			_, err := NewWebAuth(WebConfig{Organization: "acme-corp", ClientID: "c", SessionSecret: testSessionSecret, ResponseMode: mode})
			if !errors.Is(err, ErrConfig) {
				t.Errorf("%s: err = %v", mode, err)
			}
		}
	})
}
