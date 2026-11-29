package lumoauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// logoutRequest is a sign-out request with a signed-in session.
func logoutRequest(method string, cookies []*http.Cookie, headers map[string]string) *http.Request {
	req := httptest.NewRequest(method, "http://app.example.com/auth/logout", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

// stillSignedIn reports whether the session cookies still carry a user.
func stillSignedIn(t *testing.T, auth *WebAuth, cookies []*http.Cookie) bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	user, err := auth.User(req)
	return err == nil && user != nil
}

// signedOut reports whether the answer ends the session: a redirect that
// expires the session cookie.
func signedOut(rec *httptest.ResponseRecorder) bool {
	if rec.Code != http.StatusFound && rec.Code != http.StatusSeeOther {
		return false
	}
	for _, cookie := range rec.Result().Cookies() {
		if strings.HasPrefix(cookie.Name, "lumo_session") && cookie.MaxAge < 0 {
			return true
		}
	}
	return false
}

func TestWebAuthLogoutSameOriginGETSignsOut(t *testing.T) {
	for _, site := range []string{"same-origin", "none"} {
		t.Run(site, func(t *testing.T) {
			state := &webAuthServer{}
			auth, _ := newTestWebAuth(t, state)
			cookies := completeLogin(t, auth)
			rec := httptest.NewRecorder()
			auth.Router().ServeHTTP(rec, logoutRequest(http.MethodGet, cookies, map[string]string{"Sec-Fetch-Site": site}))
			if !signedOut(rec) || !strings.Contains(rec.Header().Get("Location"), "/oauth/logout?") {
				t.Fatalf("status %d, location %q", rec.Code, rec.Header().Get("Location"))
			}
			if len(state.revokeForms) != 1 {
				t.Errorf("%d revocations, want 1", len(state.revokeForms))
			}
		})
	}
}

func TestWebAuthLogoutCrossSiteGETAsksFirst(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"cross-site": {"Sec-Fetch-Site": "cross-site"},
		"same-site":  {"Sec-Fetch-Site": "same-site"},
		"no header":  {},
	} {
		t.Run(name, func(t *testing.T) {
			state := &webAuthServer{}
			auth, _ := newTestWebAuth(t, state)
			cookies := completeLogin(t, auth)
			rec := httptest.NewRecorder()
			auth.Router().ServeHTTP(rec, logoutRequest(http.MethodGet, cookies, headers))

			if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("status %d, content type %q: want the confirmation page", rec.Code, rec.Header().Get("Content-Type"))
			}
			body := rec.Body.String()
			if !strings.Contains(body, `<form method="post">`) || !strings.Contains(body, "<button") {
				t.Errorf("the page needs a form that posts to the same route: %s", body)
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
				rec.Header().Get("X-Frame-Options") != "DENY" ||
				!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Errorf("headers = %v", rec.Header())
			}
			// With no-referrer the browser posts the form with Origin: null.
			if rec.Header().Get("Referrer-Policy") != "same-origin" {
				t.Errorf("Referrer-Policy = %q, want same-origin (never no-referrer)", rec.Header().Get("Referrer-Policy"))
			}
			// Chromium checks form-action on every redirect after the form's
			// POST: a form-action would stop the redirect to LumoAuth's
			// end-session endpoint, and the LumoAuth session would stay.
			if strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action") {
				t.Errorf("the page must not restrict form-action: %q", rec.Header().Get("Content-Security-Policy"))
			}
			if len(rec.Result().Cookies()) != 0 || len(state.revokeForms) != 0 || rec.Header().Get("Location") != "" {
				t.Error("the page must change nothing: no cookie, no revocation, no redirect")
			}
			if !stillSignedIn(t, auth, cookies) {
				t.Error("the session must still be valid")
			}
		})
	}
}

func TestWebAuthLogoutPOST(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		signOut bool
	}{
		{"from the confirmation page", map[string]string{"Origin": "http://app.example.com", "Sec-Fetch-Site": "same-origin"}, true},
		{"same origin without Sec-Fetch-Site", map[string]string{"Origin": "http://app.example.com"}, true},
		{"no Origin, same-origin fetch", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{"behind a proxy", map[string]string{"Origin": "https://app.example.com", "X-Forwarded-Proto": "https"}, true},
		{"another site", map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, false},
		{"a sibling port", map[string]string{"Origin": "http://app.example.com:8080"}, false},
		{"Origin null", map[string]string{"Origin": "null"}, false},
		{"Origin null from a page of the app", map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}, true},
		{"Origin null from another site", map[string]string{"Origin": "null", "Sec-Fetch-Site": "cross-site"}, false},
		{"no Origin, cross-site", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{"neither header", map[string]string{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := &webAuthServer{}
			auth, _ := newTestWebAuth(t, state)
			cookies := completeLogin(t, auth)
			rec := httptest.NewRecorder()
			auth.Router().ServeHTTP(rec, logoutRequest(http.MethodPost, cookies, tc.headers))
			if tc.signOut {
				if !signedOut(rec) || len(state.revokeForms) != 1 {
					t.Fatalf("status %d, %d revocations: want a sign-out", rec.Code, len(state.revokeForms))
				}
				if rec.Code != http.StatusSeeOther {
					t.Errorf("a POST is answered with 303, got %d", rec.Code)
				}
				return
			}
			if rec.Code != http.StatusForbidden || len(state.revokeForms) != 0 || len(rec.Result().Cookies()) != 0 {
				t.Fatalf("status %d, %d revocations, cookies %v: want 403 and no change", rec.Code, len(state.revokeForms), rec.Result().Cookies())
			}
			if !stillSignedIn(t, auth, cookies) {
				t.Error("the session must still be valid")
			}
		})
	}
}

func TestWebAuthLogoutOtherMethods(t *testing.T) {
	auth, _ := newTestWebAuth(t, &webAuthServer{})
	rec := httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, logoutRequest(http.MethodPut, nil, map[string]string{"Sec-Fetch-Site": "same-origin"}))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST" {
		t.Errorf("status %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestWebAuthLogoutAllowedOrigins(t *testing.T) {
	state := &webAuthServer{t: t}
	server := httptest.NewServer(state.handler())
	t.Cleanup(server.Close)
	auth, err := NewWebAuth(WebConfig{
		BaseURL: server.URL, Organization: "acme-corp", ClientID: "web-client", ClientSecret: "web-secret",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false),
		LogoutAllowedOrigins: []string{"https://portal.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cookies := completeLogin(t, auth)

	// A GET from the trusted origin still asks: a navigation names no origin.
	rec := httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, logoutRequest(http.MethodGet, cookies, map[string]string{"Sec-Fetch-Site": "cross-site"}))
	if rec.Code != http.StatusOK || len(state.revokeForms) != 0 {
		t.Fatalf("cross-site GET: status %d", rec.Code)
	}
	// Another origin is still refused; the trusted one signs out.
	rec = httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, logoutRequest(http.MethodPost, cookies, map[string]string{"Origin": "https://evil.example"}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("another origin: status %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	auth.Router().ServeHTTP(rec, logoutRequest(http.MethodPost, cookies, map[string]string{"Origin": "https://portal.example.com", "Sec-Fetch-Site": "cross-site"}))
	if !signedOut(rec) || len(state.revokeForms) != 1 {
		t.Fatalf("the trusted origin: status %d, %d revocations", rec.Code, len(state.revokeForms))
	}

	for _, bad := range []string{"portal.example.com", "https://portal.example.com/path", "ftp://x", "*"} {
		_, err := NewWebAuth(WebConfig{Organization: "acme-corp", ClientID: "c", SessionSecret: testSessionSecret, LogoutAllowedOrigins: []string{bad}})
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%q: err = %v, want a ConfigError", bad, err)
		}
	}
}
