package lumoauth

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock records every wait and moves its time forward by it.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return newNetworkError("polling cancelled: "+err.Error(), err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

// oauthCall is one request that the OAuth stub received.
type oauthCall struct {
	Path    string
	Form    url.Values
	Headers http.Header
}

// stubAnswer is one queued answer of the OAuth stub.
type stubAnswer struct {
	status int
	body   any
}

// oauthStub records each request and answers from the queue (the last
// answer repeats).
type oauthStub struct {
	mu      sync.Mutex
	calls   []oauthCall
	answers []stubAnswer
}

func (s *oauthStub) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(raw))
	s.mu.Lock()
	s.calls = append(s.calls, oauthCall{Path: r.URL.Path, Form: form, Headers: r.Header.Clone()})
	index := len(s.calls) - 1
	if index >= len(s.answers) {
		index = len(s.answers) - 1
	}
	answer := s.answers[index]
	s.mu.Unlock()
	writeJSON(w, answer.status, answer.body)
}

func (s *oauthStub) recorded() []oauthCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]oauthCall(nil), s.calls...)
}

func newOAuthStub(t *testing.T, answers ...stubAnswer) (*Client, *oauthStub, *fakeClock) {
	t.Helper()
	stub := &oauthStub{answers: answers}
	client, _ := newTestClient(t, stub.handler)
	clock := newFakeClock()
	client.Auth.clock = clock
	return client, stub, clock
}

func tokenAnswer() stubAnswer {
	return stubAnswer{200, map[string]any{"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "rt-1"}}
}

func oauthError(status int, code string) stubAnswer {
	return stubAnswer{status, map[string]any{"error": code, "error_description": "server says " + code}}
}

func TestDeviceAuthorization(t *testing.T) {
	ctx := context.Background()

	t.Run("a public client sends client_id, scope and resource, and no API key", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{
			"device_code": "dc-1", "user_code": "WDJB-MJHT",
			"verification_uri":          "https://lumo.example/orgs/acme-corp/api/v1/oauth/device",
			"verification_uri_complete": "https://lumo.example/orgs/acme-corp/api/v1/oauth/device?user_code=WDJB-MJHT",
			"expires_in":                600, "interval": 5,
		}})
		start, err := client.Auth.DeviceAuthorization(ctx, DeviceAuthorizationParams{
			ClientAuth: ClientAuth{ClientID: "cli-app"},
			Scopes:     []string{"openid", "offline_access"},
			Resource:   "https://api.example.com/",
		})
		if err != nil {
			t.Fatalf("DeviceAuthorization: %v", err)
		}
		call := stub.recorded()[0]
		if call.Path != "/orgs/acme-corp/api/v1/oauth/device_authorization" {
			t.Errorf("path = %q", call.Path)
		}
		if call.Form.Get("client_id") != "cli-app" || call.Form.Get("scope") != "openid offline_access" ||
			call.Form.Get("resource") != "https://api.example.com/" {
			t.Errorf("form = %v", call.Form)
		}
		if call.Headers.Get("X-API-Key") != "" || call.Headers.Get("Authorization") != "" {
			t.Errorf("no credential of the client may be sent: %v", call.Headers)
		}
		if start.DeviceCode != "dc-1" || start.UserCode != "WDJB-MJHT" || start.ExpiresIn != 600 || start.Interval != 5 ||
			!strings.HasSuffix(start.VerificationURIComplete, "user_code=WDJB-MJHT") {
			t.Errorf("answer = %+v", start)
		}
		opts := start.PollOptions(ClientAuth{ClientID: "cli-app"})
		if opts.Interval != 5*time.Second || opts.ExpiresIn != 600*time.Second || opts.ClientAuth.ClientID != "cli-app" {
			t.Errorf("PollOptions = %+v", opts)
		}
	})

	t.Run("a confidential client authenticates with HTTP Basic", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{
			"device_code": "dc", "user_code": "U", "verification_uri": "https://x/device", "expires_in": 600, "interval": 5,
		}})
		_, err := client.Auth.DeviceAuthorization(ctx, DeviceAuthorizationParams{
			ClientAuth: ClientAuth{ClientID: "tv-app", ClientSecret: "s3cret", ClientAuthMethod: ClientSecretBasic},
		})
		if err != nil {
			t.Fatal(err)
		}
		call := stub.recorded()[0]
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("tv-app:s3cret"))
		if call.Headers.Get("Authorization") != want || call.Form.Get("client_secret") != "" || call.Form.Has("scope") {
			t.Errorf("headers %v form %v", call.Headers, call.Form)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, oauthError(400, "unauthorized_client"))
		for name, params := range map[string]DeviceAuthorizationParams{
			"no client ID":      {},
			"two credentials":   {ClientAuth: ClientAuth{ClientID: "a", ClientSecret: "s", ClientAssertion: "x.y.z"}},
			"scope with space":  {ClientAuth: ClientAuth{ClientID: "a"}, Scopes: []string{"openid profile"}},
			"relative resource": {ClientAuth: ClientAuth{ClientID: "a"}, Resource: "/api"},
		} {
			if _, err := client.Auth.DeviceAuthorization(ctx, params); !errors.Is(err, ErrValidation) {
				t.Errorf("%s: err = %v, want a validation error", name, err)
			}
		}
		if len(stub.recorded()) != 0 {
			t.Fatal("nothing may be sent for refused arguments")
		}
		_, err := client.Auth.DeviceAuthorization(ctx, DeviceAuthorizationParams{ClientAuth: ClientAuth{ClientID: "a"}})
		if apiErr, ok := AsAPIError(err); !ok || apiErr.Code != "unauthorized_client" {
			t.Errorf("err = %v, want the server's unauthorized_client", err)
		}
	})

	t.Run("an answer without a device code is refused", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"user_code": "U"}})
		if _, err := client.Auth.DeviceAuthorization(ctx, DeviceAuthorizationParams{ClientAuth: ClientAuth{ClientID: "a"}}); !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestPollDeviceToken(t *testing.T) {
	ctx := context.Background()

	t.Run("waits the interval, adds 5 seconds on slow_down and returns the tokens", func(t *testing.T) {
		client, stub, clock := newOAuthStub(t,
			oauthError(400, "authorization_pending"),
			oauthError(400, "slow_down"),
			oauthError(400, "authorization_pending"),
			tokenAnswer())
		tokens, err := client.Auth.PollDeviceToken(ctx, "dc-1", PollOptions{
			ClientAuth: ClientAuth{ClientID: "cli-app"}, Interval: 5 * time.Second, ExpiresIn: 10 * time.Minute,
		})
		if err != nil {
			t.Fatalf("PollDeviceToken: %v", err)
		}
		if tokens.AccessToken != "at-1" || tokens.RefreshToken != "rt-1" {
			t.Errorf("tokens = %+v", tokens)
		}
		want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}
		if !durationsEqual(clock.sleeps, want) {
			t.Errorf("waits = %v, want %v", clock.sleeps, want)
		}
		calls := stub.recorded()
		if len(calls) != 4 {
			t.Fatalf("%d polls, want 4", len(calls))
		}
		for _, call := range calls {
			if call.Path != "/orgs/acme-corp/api/v1/oauth/token" || call.Form.Get("grant_type") != GrantTypeDeviceCode ||
				call.Form.Get("device_code") != "dc-1" || call.Form.Get("client_id") != "cli-app" {
				t.Errorf("poll = %s %v", call.Path, call.Form)
			}
			if call.Headers.Get("X-API-Key") != "" {
				t.Error("the token endpoint must not get the client's API key")
			}
		}
	})

	t.Run("the default interval is 5 seconds", func(t *testing.T) {
		client, _, clock := newOAuthStub(t, tokenAnswer())
		if _, err := client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}}); err != nil {
			t.Fatal(err)
		}
		if !durationsEqual(clock.sleeps, []time.Duration{5 * time.Second}) {
			t.Errorf("waits = %v", clock.sleeps)
		}
	})

	t.Run("access_denied is an approval denial", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, oauthError(400, "authorization_pending"), oauthError(400, "access_denied"))
		_, err := client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
		var approvalErr *ApprovalError
		if !errors.Is(err, ErrApprovalDenied) || !errors.As(err, &approvalErr) || approvalErr.Code != CodeApprovalDenied {
			t.Fatalf("err = %v, want ErrApprovalDenied", err)
		}
		if errors.Is(err, ErrApprovalTimeout) || errors.Is(err, ErrPermissionDenied) {
			t.Error("in the polling loop, access_denied is an approval denial only")
		}
	})

	t.Run("expired_token is an approval timeout", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, oauthError(400, "expired_token"))
		_, err := client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
		if !errors.Is(err, ErrApprovalTimeout) || ErrorCode(err) != CodeApprovalTimeout {
			t.Fatalf("err = %v, want ErrApprovalTimeout", err)
		}
	})

	t.Run("the deadline ends the polling without another request", func(t *testing.T) {
		client, stub, clock := newOAuthStub(t, oauthError(400, "authorization_pending"))
		_, err := client.Auth.PollDeviceToken(ctx, "dc", PollOptions{
			ClientAuth: ClientAuth{ClientID: "c"}, Interval: 5 * time.Second, ExpiresIn: 12 * time.Second,
		})
		if !errors.Is(err, ErrApprovalTimeout) {
			t.Fatalf("err = %v, want ErrApprovalTimeout", err)
		}
		if !durationsEqual(clock.sleeps, []time.Duration{5 * time.Second, 5 * time.Second, 2 * time.Second}) {
			t.Errorf("waits = %v", clock.sleeps)
		}
		if n := len(stub.recorded()); n != 2 {
			t.Errorf("%d polls, want 2", n)
		}
	})

	t.Run("other answers keep the usual error mapping", func(t *testing.T) {
		client, _, _ := newOAuthStub(t, oauthError(400, "invalid_grant"))
		_, err := client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
		if apiErr, ok := AsAPIError(err); !ok || apiErr.Code != "invalid_grant" || errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("err = %v", err)
		}

		// A failed client authentication is 401 invalid_client (with
		// WWW-Authenticate); earlier servers answered 400. Both match
		// ErrAuthentication.
		for _, status := range []int{400, 401} {
			client, _, _ = newOAuthStub(t, oauthError(status, "invalid_client"))
			_, err = client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
			if !errors.Is(err, ErrAuthentication) || ErrorCode(err) != "invalid_client" {
				t.Fatalf("%d invalid_client: err = %v, want ErrAuthentication", status, err)
			}
		}
		// unauthorized_client comes as 400 (RFC 6749 §5.2) or 403; the code
		// is the same either way.
		for _, status := range []int{400, 403} {
			client, _, _ = newOAuthStub(t, oauthError(status, "unauthorized_client"))
			_, err = client.Auth.PollDeviceToken(ctx, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
			if ErrorCode(err) != "unauthorized_client" || errors.Is(err, ErrApprovalDenied) {
				t.Fatalf("%d unauthorized_client: err = %v", status, err)
			}
		}
	})

	t.Run("a cancelled context stops the polling", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, oauthError(400, "authorization_pending"))
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := client.Auth.PollDeviceToken(cancelled, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}})
		if !errors.Is(err, ErrNetwork) || len(stub.recorded()) != 0 {
			t.Fatalf("err = %v, %d polls", err, len(stub.recorded()))
		}
	})

	t.Run("a real wait honours the context", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 400, map[string]any{"error": "authorization_pending"})
		})
		timeout, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		started := time.Now()
		_, err := client.Auth.PollDeviceToken(timeout, "dc", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}, Interval: time.Hour})
		if !errors.Is(err, ErrNetwork) || time.Since(started) > 5*time.Second {
			t.Fatalf("err = %v after %v", err, time.Since(started))
		}
	})

	t.Run("argument checks", func(t *testing.T) {
		client, stub, clock := newOAuthStub(t, tokenAnswer())
		for name, opts := range map[string]PollOptions{
			"no client ID":       {},
			"a single assertion": {ClientAuth: ClientAuth{ClientID: "c", ClientAssertion: "x.y.z"}},
			"negative interval":  {ClientAuth: ClientAuth{ClientID: "c"}, Interval: -time.Second},
		} {
			if _, err := client.Auth.PollDeviceToken(ctx, "dc", opts); !errors.Is(err, ErrValidation) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		if _, err := client.Auth.PollDeviceToken(ctx, "", PollOptions{ClientAuth: ClientAuth{ClientID: "c"}}); !errors.Is(err, ErrValidation) {
			t.Errorf("no device code: err = %v", err)
		}
		if len(stub.recorded()) != 0 || len(clock.sleeps) != 0 {
			t.Error("a refused call must neither wait nor send")
		}
	})
}

func TestBackchannelAuthorize(t *testing.T) {
	ctx := context.Background()
	auth := ClientAuth{ClientID: "desk-app", ClientSecret: "s3cret"}

	t.Run("sends the hint, scope, binding message and the client's credentials", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"auth_req_id": "ciba-1", "expires_in": 300, "interval": 5}})
		start, err := client.Auth.BackchannelAuthorize(ctx, BackchannelAuthorizeParams{
			ClientAuth:      auth,
			LoginHint:       "ada@acme.com",
			Scopes:          []string{"openid", "profile"},
			BindingMessage:  "Order 4412",
			RequestedExpiry: 120 * time.Second,
			ACRValues:       []string{"mfa"},
		})
		if err != nil {
			t.Fatalf("BackchannelAuthorize: %v", err)
		}
		call := stub.recorded()[0]
		if call.Path != "/orgs/acme-corp/api/v1/oauth/bc-authorize" {
			t.Errorf("path = %q", call.Path)
		}
		want := url.Values{
			"client_id": {"desk-app"}, "client_secret": {"s3cret"}, "login_hint": {"ada@acme.com"},
			"scope": {"openid profile"}, "binding_message": {"Order 4412"}, "requested_expiry": {"120"}, "acr_values": {"mfa"},
		}
		if call.Form.Encode() != want.Encode() {
			t.Errorf("form = %v, want %v", call.Form, want)
		}
		if call.Headers.Get("X-API-Key") != "" {
			t.Error("the client's API key must not be sent")
		}
		if start.AuthReqID != "ciba-1" || start.PollOptions(auth).ExpiresIn != 300*time.Second {
			t.Errorf("answer = %+v", start)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"auth_req_id": "x"}})
		for name, params := range map[string]BackchannelAuthorizeParams{
			"no hint":         {ClientAuth: auth, Scopes: []string{"openid"}},
			"two hints":       {ClientAuth: auth, Scopes: []string{"openid"}, LoginHint: "a", IDTokenHint: "b"},
			"no scope":        {ClientAuth: auth, LoginHint: "a"},
			"a public client": {ClientAuth: ClientAuth{ClientID: "desk-app"}, LoginHint: "a", Scopes: []string{"openid"}},
			"short expiry":    {ClientAuth: auth, LoginHint: "a", Scopes: []string{"openid"}, RequestedExpiry: time.Millisecond},
		} {
			if _, err := client.Auth.BackchannelAuthorize(ctx, params); !errors.Is(err, ErrValidation) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		if len(stub.recorded()) != 0 {
			t.Error("nothing may be sent for refused arguments")
		}
	})
}

func TestPollBackchannelToken(t *testing.T) {
	ctx := context.Background()

	t.Run("a DPoP signer on the client binds the tokens", func(t *testing.T) {
		signer, _ := NewDPoPSigner()
		stub := &oauthStub{answers: []stubAnswer{oauthError(400, "authorization_pending"), tokenAnswer()}}
		client, _ := newTestClient(t, stub.handler, WithDPoP(signer))
		client.Auth.clock = newFakeClock()
		if _, err := client.Auth.PollBackchannelToken(ctx, "ciba-1", PollOptions{
			ClientAuth: ClientAuth{ClientID: "desk-app", ClientSecret: "s3cret"},
		}); err != nil {
			t.Fatalf("PollBackchannelToken: %v", err)
		}
		proofs := map[string]bool{}
		for _, call := range stub.recorded() {
			proofs[call.Headers.Get(DPoPHeader)] = true
		}
		if len(proofs) != 2 || proofs[""] {
			t.Errorf("want a new proof with each of the 2 polls, got %d", len(proofs))
		}
	})

	t.Run("polls with the CIBA grant and a new assertion each time", func(t *testing.T) {
		signer, err := GenerateClientAssertionSigner("ES256", "desk-key")
		if err != nil {
			t.Fatal(err)
		}
		client, stub, clock := newOAuthStub(t, oauthError(400, "authorization_pending"), oauthError(400, "slow_down"), tokenAnswer())
		tokens, err := client.Auth.PollBackchannelToken(ctx, "ciba-1", PollOptions{
			ClientAuth: ClientAuth{ClientID: "desk-app", AssertionSigner: signer}, Interval: 2 * time.Second,
		})
		if err != nil || tokens.AccessToken != "at-1" {
			t.Fatalf("PollBackchannelToken: %v %+v", err, tokens)
		}
		if !durationsEqual(clock.sleeps, []time.Duration{2 * time.Second, 2 * time.Second, 7 * time.Second}) {
			t.Errorf("waits = %v", clock.sleeps)
		}
		seen := map[string]bool{}
		for _, call := range stub.recorded() {
			if call.Form.Get("grant_type") != GrantTypeCIBA || call.Form.Get("auth_req_id") != "ciba-1" ||
				call.Form.Get("client_assertion_type") != ClientAssertionType {
				t.Errorf("poll form = %v", call.Form)
			}
			claims, err := decodeJWTPayload(call.Form.Get("client_assertion"))
			if err != nil {
				t.Fatal(err)
			}
			if claims["aud"] != "http://"+mustHost(t, client.BaseURL())+"/orgs/acme-corp/api/v1" || claims["iss"] != "desk-app" {
				t.Errorf("assertion claims = %v", claims)
			}
			jti, _ := claims["jti"].(string)
			if seen[jti] {
				t.Error("each poll needs a new assertion")
			}
			seen[jti] = true
		}
	})

	t.Run("denial and expiry", func(t *testing.T) {
		auth := ClientAuth{ClientID: "desk-app", ClientSecret: "s"}
		client, _, _ := newOAuthStub(t, oauthError(400, "access_denied"))
		if _, err := client.Auth.PollBackchannelToken(ctx, "r", PollOptions{ClientAuth: auth}); !errors.Is(err, ErrApprovalDenied) {
			t.Errorf("access_denied: %v", err)
		}
		client, _, _ = newOAuthStub(t, oauthError(400, "expired_token"))
		if _, err := client.Auth.PollBackchannelToken(ctx, "r", PollOptions{ClientAuth: auth}); !errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("expired_token: %v", err)
		}
	})

	t.Run("a public client cannot poll", func(t *testing.T) {
		client, stub, _ := newOAuthStub(t, tokenAnswer())
		if _, err := client.Auth.PollBackchannelToken(ctx, "r", PollOptions{ClientAuth: ClientAuth{ClientID: "desk-app"}}); !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
		if len(stub.recorded()) != 0 {
			t.Error("nothing may be sent")
		}
	})
}

func durationsEqual(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustHost(t *testing.T, rawURL string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}
