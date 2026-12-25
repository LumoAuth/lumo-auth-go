package lumoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// upstreamText is a text that only LumoAuth's answer holds.
const upstreamText = "wrong secret of web-client (trace 7f3a)"

type upstreamCase struct {
	Name     string `json:"name"`
	Upstream struct {
		Status       int               `json:"status"`
		Body         json.RawMessage   `json:"body"`
		Headers      map[string]string `json:"headers"`
		NetworkError bool              `json:"network_error"`
		Timeout      bool              `json:"timeout"`
	} `json:"upstream"`
	Credential        string            `json:"credential"`
	CallerStatus      any               `json:"caller_status"`
	CallerStatusOneOf []int             `json:"caller_status_one_of"`
	CallerHeaders     map[string]string `json:"caller_headers"`
}

func (tc upstreamCase) wants(status int) bool {
	if len(tc.CallerStatusOneOf) > 0 {
		for _, one := range tc.CallerStatusOneOf {
			if status == one {
				return true
			}
		}
		return false
	}
	if tc.CallerStatus == "pass" {
		return status == http.StatusOK
	}
	want, _ := tc.CallerStatus.(float64)
	return status == int(want)
}

type upstreamVector struct {
	ErrorBodies map[string]map[string]string `json:"error_bodies"`
	Cases       []upstreamCase               `json:"cases"`
}

func loadUpstreamVector(t *testing.T) upstreamVector {
	t.Helper()
	var vector upstreamVector
	loadVector(t, "upstream-failure.json", &vector)
	if len(vector.Cases) < 17 {
		t.Fatalf("the vector has %d cases", len(vector.Cases))
	}
	return vector
}

// answerWith plays LumoAuth's answer of a case.
func (tc upstreamCase) answerWith(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	switch {
	case tc.Upstream.NetworkError:
		panic(http.ErrAbortHandler)
	case tc.Upstream.Timeout:
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return
	}
	for name, value := range tc.Upstream.Headers {
		w.Header().Set(name, value)
	}
	var html string
	if json.Unmarshal(tc.Upstream.Body, &html) == nil && html != "" {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(tc.Upstream.Status)
		_, _ = io.WriteString(w, html)
		return
	}
	body := map[string]any{}
	if len(tc.Upstream.Body) > 0 {
		_ = json.Unmarshal(tc.Upstream.Body, &body)
	}
	if tc.Upstream.Status >= 400 {
		if body["error"] == nil {
			body["error"] = "upstream_code"
		}
		body["error_description"] = upstreamText
	}
	writeJSON(w, tc.Upstream.Status, body)
}

// captureLog collects what the default logger writes from warning level on.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(before) })
	return &logged
}

// assertUpstreamAnswer checks a 502 or 503: the code of the contract, no
// text of LumoAuth, and one line in the log without a credential.
func assertUpstreamAnswer(t *testing.T, vector upstreamVector, tc upstreamCase, rec *httptest.ResponseRecorder, logged string) {
	t.Helper()
	answer := rec.Body.String()
	for _, text := range []string{upstreamText, "upstream_code", "insufficient_scope"} {
		if strings.Contains(answer, text) {
			t.Errorf("the answer holds LumoAuth's %q: %s", text, answer)
		}
	}
	want := vector.ErrorBodies[strconv.Itoa(rec.Code)]
	if want == nil {
		return
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != want["error"] {
		t.Errorf("body = %s (%v), want the code %q", answer, err, want["error"])
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if got := rec.Header().Get("Retry-After"); got != tc.CallerHeaders["Retry-After"] {
		t.Errorf("Retry-After = %q, want %q", got, tc.CallerHeaders["Retry-After"])
	}
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Error("a 502 or 503 has a challenge")
	}
	if lines := strings.Count(logged, "\n"); lines != 1 {
		t.Errorf("%d log lines, want 1: %s", lines, logged)
	}
	for _, secret := range []string{"lmk_secret", "tok_secret", "web-secret", "access-token", "refresh-token", "auth-code"} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log holds the credential %q: %s", secret, logged)
		}
	}
}

// A handler that checks a permission and answers with WriteCheckError or
// WriteCallerCheckError gives the caller the status of the contract.
func TestContractUpstreamFailureOfACheck(t *testing.T) {
	vector := loadUpstreamVector(t)
	for _, tc := range vector.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			logged := captureLog(t)
			server := httptest.NewServer(http.HandlerFunc(tc.answerWith))
			defer server.Close()

			options := []Option{WithBaseURL(server.URL), WithOrgID("acme-corp"), WithTimeout(300 * time.Millisecond)}
			writeError := WriteCheckError
			if tc.Credential == "caller" {
				options = append(options, WithTokenProvider(func(context.Context) (string, error) { return "tok_secret", nil }))
				writeError = WriteCallerCheckError
			} else {
				options = append(options, WithAPIKey("lmk_secret"))
			}
			client, err := New(options...)
			if err != nil {
				t.Fatal(err)
			}

			ran := false
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ok, err := client.Permissions.Check(r.Context(), "document.edit", nil)
				if err != nil {
					writeError(w, r, err)
					return
				}
				if !ok {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				ran = true
			})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api.example.com/documents/1", nil))

			if !tc.wants(rec.Code) {
				t.Errorf("status = %d, want %v %v (%s)", rec.Code, tc.CallerStatus, tc.CallerStatusOneOf, rec.Body.String())
			}
			if ran != (tc.CallerStatus == "pass") {
				t.Errorf("the handler ran: %v", ran)
			}
			if rec.Code == http.StatusUnauthorized && !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer ") {
				t.Error("a 401 has no challenge")
			}
			assertUpstreamAnswer(t, vector, tc, rec, logged.String())
		})
	}
}

// The three requests of the sign-in routes: the pushed request, the token
// request and the userinfo request. Nobody is signed in after a failure.
func TestContractUpstreamFailureOfTheSignIn(t *testing.T) {
	vector := loadUpstreamVector(t)
	for _, step := range []string{"/oauth/par", "/oauth/token", "/oauth/userinfo"} {
		for _, tc := range vector.Cases {
			status := tc.Upstream.Status
			// A sign-in request names no subject, so 404 is a refused request.
			if tc.Credential != "application" || status == http.StatusNotFound || (status == 200 && string(tc.Upstream.Body) != `"<html>"`) {
				continue
			}
			t.Run(step+" "+tc.Name, func(t *testing.T) {
				logged := captureLog(t)
				state := &webAuthServer{t: t}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, step) {
						tc.answerWith(w, r)
						return
					}
					state.handler()(w, r)
				}))
				defer server.Close()
				auth, err := NewWebAuth(WebConfig{
					BaseURL: server.URL, Organization: "acme-corp", ClientID: "web-client", ClientSecret: "web-secret",
					SessionSecret: testSessionSecret, CookieSecure: Bool(false), UsePAR: step == "/oauth/par",
					HTTPClient: &http.Client{Timeout: 300 * time.Millisecond},
				})
				if err != nil {
					t.Fatal(err)
				}

				var rec *httptest.ResponseRecorder
				if step == "/oauth/par" {
					rec = httptest.NewRecorder()
					auth.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example.com/auth/login", nil))
				} else {
					location, cookies := login(t, auth)
					rec = callback(auth, "code=auth-code&state="+url.QueryEscape(location.Query().Get("state")), cookies)
					if len(rec.Result().Cookies()) != 0 {
						t.Error("a failed sign-in wrote the session")
					}
				}
				if !tc.wants(rec.Code) {
					t.Errorf("status = %d, want %v (%s)", rec.Code, tc.CallerStatus, rec.Body.String())
				}
				if rec.Header().Get("Location") != "" {
					t.Error("a failed sign-in redirects")
				}
				assertUpstreamAnswer(t, vector, tc, rec, logged.String())
			})
		}
	}
}

func signInWith(t *testing.T, answers map[string]func(http.ResponseWriter)) *httptest.ResponseRecorder {
	t.Helper()
	captureLog(t)
	state := &webAuthServer{t: t}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for suffix, answer := range answers {
			if strings.HasSuffix(r.URL.Path, suffix) {
				answer(w)
				return
			}
		}
		state.handler()(w, r)
	}))
	defer server.Close()
	auth, err := NewWebAuth(WebConfig{
		BaseURL: server.URL, Organization: "acme-corp", ClientID: "web-client", ClientSecret: "web-secret",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	location, cookies := login(t, auth)
	return callback(auth, "code=auth-code&state="+url.QueryEscape(location.Query().Get("state")), cookies)
}

func TestSignInCallbackAnswersThatNameNobody(t *testing.T) {
	cases := map[string]struct {
		path   string
		status int
		body   map[string]any
		want   int
		code   string
	}{
		"a refused code is 400":               {"/oauth/token", 400, map[string]any{"error": "invalid_grant", "error_description": upstreamText}, 400, "invalid_grant"},
		"a refused client is 502":             {"/oauth/token", 401, map[string]any{"error": "invalid_client", "error_description": upstreamText}, 502, "server_error"},
		"404 is 502":                          {"/oauth/token", 404, map[string]any{"error": "not_found"}, 502, "server_error"},
		"a token answer without a token":      {"/oauth/token", 200, map[string]any{"token_type": "Bearer"}, 502, "server_error"},
		"a userinfo answer without a subject": {"/oauth/userinfo", 200, map[string]any{"email": "ada@acme.com"}, 502, "server_error"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := signInWith(t, map[string]func(http.ResponseWriter){
				tc.path: func(w http.ResponseWriter) { writeJSON(w, tc.status, tc.body) },
			})
			var body map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != tc.want || body["error"] != tc.code {
				t.Errorf("answer = %d %s, want %d %s", rec.Code, rec.Body.String(), tc.want, tc.code)
			}
			if strings.Contains(rec.Body.String(), upstreamText) || len(rec.Result().Cookies()) != 0 {
				t.Errorf("answer = %s, cookies = %v", rec.Body.String(), rec.Result().Cookies())
			}
		})
	}
}

// A signed answer cannot be checked while the keys cannot be read: 503, and
// not the caller's 400.
func TestSignInCallbackWithoutKeys(t *testing.T) {
	for _, status := range []int{404, 500} {
		s := newPARJARMServer(t)
		auth := s.webAuth(t, WebConfig{ClientSecret: "web-secret", ResponseMode: ResponseModeJWT})
		location, cookies := login(t, auth)
		response := s.response(map[string]any{"state": location.Query().Get("state")})
		inner := s.server.Config.Handler
		s.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
				writeJSON(w, status, map[string]any{"error": upstreamText})
				return
			}
			inner.ServeHTTP(w, r)
		})
		logged := captureLog(t)
		rec := callback(auth, "response="+url.QueryEscape(response), cookies)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "temporarily_unavailable") ||
			strings.Contains(rec.Body.String(), upstreamText) || len(s.codeForms) != 0 {
			t.Errorf("answer = %d %s", rec.Code, rec.Body.String())
		}
		if strings.Count(logged.String(), "\n") != 1 {
			t.Errorf("log = %s", logged.String())
		}
	}
}

// A refresh answer without a token must not empty the session.
func TestRefreshAnswerWithoutATokenKeepsTheSession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"token_type": "Bearer"})
	}))
	defer server.Close()
	auth, err := NewWebAuth(WebConfig{
		BaseURL: server.URL, Organization: "acme-corp", ClientID: "web-client",
		SessionSecret: testSessionSecret, CookieSecure: Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := sessionWithTokens(t, auth, httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil), SessionTokens{
		AccessToken: "access-token", RefreshToken: "refresh-token", ExpiresAt: time.Now().Add(-time.Minute),
	})
	rec := httptest.NewRecorder()
	if refreshed, err := auth.RefreshSession(rec, req); refreshed || err == nil {
		t.Errorf("refreshed = %v, err = %v", refreshed, err)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("the session was written")
	}
}

// The SDK offers no cache of permission answers: two equal checks are two
// requests, and a revoked permission stops at the next check.
func TestContractPermissionAnswersAreNotKept(t *testing.T) {
	var vector struct {
		OfferedBy map[string]any `json:"offered_by"`
	}
	loadVector(t, "permission-cache.json", &vector)
	if offered, listed := vector.OfferedBy["go"]; !listed || offered != nil {
		t.Fatalf("the contract says that Go offers %v", offered)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		writeJSON(w, 200, map[string]any{"allowed": requests == 1})
	}))
	defer server.Close()
	client, err := New(WithBaseURL(server.URL), WithOrgID("acme-corp"), WithAPIKey("lmk_secret"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false} {
		ok, err := client.Permissions.Check(context.Background(), "document.edit", nil)
		if err != nil || ok != want {
			t.Errorf("check %d = %v, %v; want %v", i+1, ok, err, want)
		}
	}
	if requests != 2 {
		t.Errorf("%d requests, want 2", requests)
	}
}
