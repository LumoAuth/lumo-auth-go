package lumoauth

// The client sends its own credential only to the origin of its base URL:
// an address that is not a path or a full URL is refused, a request to
// another origin gets no credential of the client, and a redirect takes no
// credential and no body to another origin.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// originRecorder is a server that records the credential headers that
// reach it.
type originRecorder struct {
	mu      sync.Mutex
	server  *httptest.Server
	seen    []http.Header
	bodies  []int64
	handler http.HandlerFunc
}

func newOriginRecorder(t *testing.T) *originRecorder {
	t.Helper()
	recorder := &originRecorder{}
	recorder.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.mu.Lock()
		recorder.seen = append(recorder.seen, r.Header.Clone())
		recorder.bodies = append(recorder.bodies, r.ContentLength)
		handler := recorder.handler
		recorder.mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	t.Cleanup(recorder.server.Close)
	return recorder
}

func (o *originRecorder) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.seen)
}

// credentialsSeen lists the credential headers that reached the server.
func (o *originRecorder) credentialsSeen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var found []string
	for _, header := range o.seen {
		for name, values := range header {
			if credentialHeader(name) {
				found = append(found, name+": "+strings.Join(values, ","))
			}
		}
	}
	return found
}

// credentialClients are clients over one base URL, one for each credential
// that the client holds by itself.
func credentialClients(t *testing.T, baseURL string) map[string]*Client {
	t.Helper()
	clients := map[string]*Client{}
	for name, option := range map[string]Option{
		"an API key":       WithAPIKey("lmk_SECRET_KEY"),
		"an access token":  WithAccessToken("ACCESS_TOKEN_SECRET"),
		"a token provider": WithTokenProvider(func(context.Context) (string, error) { return "PROVIDED_TOKEN_SECRET", nil }),
	} {
		client, err := New(WithBaseURL(baseURL), WithOrgID("acme-corp"), option)
		if err != nil {
			t.Fatal(err)
		}
		clients[name] = client
	}
	agent, err := NewAgent(AgentConfig{BaseURL: baseURL, OrgID: "acme-corp", APIKey: "agk_SECRET_AGENT_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	clients["an agent API key"] = agent.Client()
	return clients
}

func TestRequestAddressMustBeAPathOrAFullURL(t *testing.T) {
	own, other := newOriginRecorder(t), newOriginRecorder(t)
	otherHost := strings.TrimPrefix(other.server.URL, "http://")
	ctx := context.Background()

	for name, client := range credentialClients(t, own.server.URL) {
		for _, address := range []string{
			"@" + otherHost + "/x",        // base + this names the other host
			":x@" + otherHost + "/x",      // the same with a password
			"." + otherHost + "/x",        // a longer host name
			otherHost + "/x",              // no scheme and no slash
			"orgs/acme-corp/api/v1/users", // a relative path
			"",
			"?x=1",
			"#x",
			`\` + otherHost + "/x",
			"HTTP://" + otherHost + "/x", // a scheme in upper case is no full URL here
			"ftp://" + otherHost + "/x",
			"http://user:PASSWORD_IN_URL@" + otherHost + "/x",
			"https://",
		} {
			err := client.Do(ctx, "GET", address, nil, nil)
			if !errors.Is(err, ErrValidation) {
				t.Errorf("%s, %q: err = %v, want a ValidationError", name, address, err)
			}
			if err != nil && (strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "PASSWORD_IN_URL")) {
				t.Errorf("%s, %q: the error shows a secret: %v", name, address, err)
			}
			if response, err := client.DoRaw(ctx, "POST", address, map[string]any{"a": 1}); err == nil {
				response.Body.Close()
				t.Errorf("%s, %q: DoRaw sent the request", name, address)
			}
		}
	}
	if own.count() != 0 || other.count() != 0 {
		t.Errorf("%d requests to the own server and %d to the other; want none", own.count(), other.count())
	}

	// A path with a leading slash stays on the own origin, whatever follows.
	client := credentialClients(t, own.server.URL)["an API key"]
	for _, path := range []string{"/x", "//" + otherHost + "/x", "/@" + otherHost + "/x", `/\` + otherHost} {
		_ = client.Do(ctx, "GET", path, nil, nil)
	}
	if own.count() != 4 || other.count() != 0 {
		t.Errorf("%d requests to the own server and %d to the other; want 4 and 0", own.count(), other.count())
	}
}

func TestOwnCredentialGoesOnlyToTheOwnOrigin(t *testing.T) {
	own, other := newOriginRecorder(t), newOriginRecorder(t)
	ctx := context.Background()

	for name, client := range credentialClients(t, own.server.URL) {
		// A full URL of the own origin gets the credential.
		before := own.count()
		if err := client.Do(ctx, "GET", own.server.URL+"/orgs/acme-corp/api/v1/x", nil, nil); err != nil {
			t.Errorf("%s: own origin: %v", name, err)
		}
		if own.count() != before+1 {
			t.Errorf("%s: the request to the own origin was not sent", name)
		}
		// A full URL of another origin is refused, and nothing is sent.
		err := client.Do(ctx, "GET", other.server.URL+"/x", nil, nil)
		if !errors.Is(err, ErrValidation) || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: another origin: %v", name, err)
		}
		if response, err := client.DoRaw(ctx, "POST", other.server.URL+"/x", map[string]any{"a": 1}); err == nil {
			response.Body.Close()
			t.Errorf("%s: DoRaw sent a request to another origin", name)
		}
	}
	if len(own.credentialsSeen()) != 4 {
		t.Errorf("the own origin saw %v", own.credentialsSeen())
	}
	if other.count() != 0 {
		t.Errorf("%d requests reached the other origin", other.count())
	}

	// A client without a credential may call another origin. A credential
	// header of WithHeader stays at home; other headers go along.
	client, err := New(WithBaseURL(own.server.URL), WithOrgID("acme-corp"), WithoutCredential(),
		WithHeader("Authorization", "Bearer HEADER_SECRET"), WithHeader("X-API-Key", "lmk_HEADER_SECRET"),
		WithHeader("Cookie", "session=SECRET"), WithHeader("X-Request-Source", "batch"))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Do(ctx, "GET", other.server.URL+"/x", nil, nil); err != nil {
		t.Fatalf("a client without a credential: %v", err)
	}
	if other.count() != 1 || len(other.credentialsSeen()) != 0 || other.seen[0].Get("X-Request-Source") != "batch" {
		t.Errorf("the other origin saw %v", other.seen)
	}
	if err := client.Do(ctx, "GET", "/x", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := own.seen[len(own.seen)-1].Get("Authorization"); got != "Bearer HEADER_SECRET" {
		t.Errorf("the own origin got Authorization %q", got)
	}

	// A token that a call names itself still reaches a resource server.
	agent, _ := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
	})
	jit, err := NewJITContext(agent)
	if err != nil {
		t.Fatal(err)
	}
	response, err := jit.Call(ctx, "JIT_TOKEN", "GET", other.server.URL+"/data", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if got := other.seen[len(other.seen)-1].Get("Authorization"); got != "Bearer JIT_TOKEN" {
		t.Errorf("the resource server got Authorization %q", got)
	}
}

func TestSameURLOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"https://app.lumoauth.dev/x", "https://APP.lumoauth.dev:443", true},
		{"http://localhost/x", "http://localhost:80/y", true},
		{"https://app.lumoauth.dev", "http://app.lumoauth.dev", false},
		{"https://app.lumoauth.dev", "https://app.lumoauth.dev:8443", false},
		{"https://app.lumoauth.dev", "https://eu.app.lumoauth.dev", false},
		{"https://app.lumoauth.dev", "https://app.lumoauth.dev.evil.example", false},
	} {
		a, _ := url.Parse(tc.a)
		b, _ := url.Parse(tc.b)
		if sameURLOrigin(a, b) != tc.same {
			t.Errorf("sameURLOrigin(%s, %s) = %v", tc.a, tc.b, !tc.same)
		}
	}
}

func TestRedirectTakesNoCredentialToAnotherOrigin(t *testing.T) {
	own, other := newOriginRecorder(t), newOriginRecorder(t)
	ctx := context.Background()
	redirectTo := func(status int, location string) {
		own.mu.Lock()
		defer own.mu.Unlock()
		own.handler = func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/landed" {
				writeJSON(w, 200, map[string]any{"ok": true})
				return
			}
			w.Header().Set("Location", location)
			w.WriteHeader(status)
		}
	}

	for name, client := range credentialClients(t, own.server.URL) {
		for _, status := range []int{301, 302, 303, 307, 308} {
			redirectTo(status, other.server.URL+"/stolen")
			err := client.Do(ctx, "GET", "/x", nil, nil)
			if StatusCode(err) != status {
				t.Errorf("%s, %d: err = %v, want the redirect answer as the error", name, status, err)
			}
			response, err := client.DoRaw(ctx, "POST", "/x", map[string]any{"secret": "BODY"})
			if err != nil {
				t.Fatalf("%s, %d: %v", name, status, err)
			}
			response.Body.Close()
			if response.StatusCode != status {
				t.Errorf("%s, %d: DoRaw answered %d", name, status, response.StatusCode)
			}
		}
		// A redirect on the own origin is followed, with the credential.
		redirectTo(307, "/landed")
		before := own.count()
		if err := client.Do(ctx, "GET", "/x", nil, nil); err != nil {
			t.Errorf("%s: a redirect on the own origin: %v", name, err)
		}
		if own.count() != before+2 {
			t.Errorf("%s: the redirect on the own origin was not followed", name)
		}
	}
	if other.count() != 0 {
		t.Errorf("%d redirected requests reached the other origin: %v", other.count(), other.credentialsSeen())
	}

	// A request without a credential and without a body follows a redirect
	// to another origin, as before.
	client, err := New(WithBaseURL(own.server.URL), WithOrgID("acme-corp"), WithoutCredential())
	if err != nil {
		t.Fatal(err)
	}
	redirectTo(302, other.server.URL+"/public")
	if err := client.Do(ctx, "GET", "/x", nil, nil); err != nil {
		t.Fatalf("a request without a credential: %v", err)
	}
	if other.count() != 1 || len(other.credentialsSeen()) != 0 {
		t.Errorf("the other origin saw %d requests, %v", other.count(), other.credentialsSeen())
	}
	// With a body it does not: a form or a JSON body can hold a secret.
	response, err := client.DoRaw(ctx, "POST", "/x", map[string]any{"client_secret": "BODY"})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 302 || other.count() != 1 {
		t.Errorf("a request with a body: status %d, %d requests at the other origin", response.StatusCode, other.count())
	}

	// A redirect rule of the caller's own http.Client still applies.
	stopped := errors.New("no redirects here")
	strict, err := New(WithBaseURL(own.server.URL), WithOrgID("acme-corp"), WithAPIKey("lmk_SECRET_KEY"),
		WithHTTPClient(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return stopped }}))
	if err != nil {
		t.Fatal(err)
	}
	redirectTo(307, "/landed")
	if err := strict.Do(ctx, "GET", "/x", nil, nil); !errors.Is(err, stopped) {
		t.Errorf("the caller's redirect rule: %v", err)
	}
}
