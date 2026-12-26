package lumoauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustEd25519(t *testing.T, keypair *Keypair) ed25519.PrivateKey {
	t.Helper()
	key, err := LoadPrivateKey(keypair.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return key.(ed25519.PrivateKey)
}

func ed25519Sign(key ed25519.PrivateKey, text string) []byte { return ed25519.Sign(key, []byte(text)) }

func TestCallWithEscalationAsksOnlyForWhatIsAllowed(t *testing.T) {
	var asked, apiCalls atomic.Int32
	var justification atomic.Value
	jit := newTestJIT(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/jit/request"):
			asked.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			justification.Store(body["justification"])
			writeJSON(w, 200, map[string]any{"request_id": "r1", "status": "approved"})
		case strings.HasSuffix(r.URL.Path, "/token"):
			writeJSON(w, 200, map[string]any{"access_token": "jit-token"})
		default:
			writeJSON(w, 200, map[string]any{"task_id": "t1"})
		}
	})
	ctx := context.Background()
	if _, err := jit.CreateTask(ctx, CreateTaskParams{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		switch {
		case r.URL.Path == "/redirect":
			http.Redirect(w, r, "/data", http.StatusFound)
		case r.URL.Path == "/open", r.Header.Get("Authorization") == "Bearer jit-token":
			w.WriteHeader(200)
		default:
			w.Header().Set("Insufficient-Authorization-Details",
				base64.StdEncoding.EncodeToString([]byte(`{"type":"payment","actions":["send"]}`)))
			w.WriteHeader(403)
		}
	}))
	t.Cleanup(api.Close)

	payment := []map[string]any{{"type": "payment", "actions": []string{"send"}}}
	callback := func(answer bool) func(map[string]any, string) bool {
		return func(details map[string]any, origin string) bool {
			if details["type"] != "payment" || origin != api.URL {
				t.Errorf("the callback got %v, %q", details, origin)
			}
			return answer
		}
	}
	for _, c := range []struct {
		name string
		path string
		opts *RequestPermissionOptions
		want error
		asks int32
	}{
		{"no options", "/data", nil, ErrConfig, 0},
		{"other options only", "/data", &RequestPermissionOptions{TTL: 60}, ErrConfig, 0},
		{"another type", "/data", &RequestPermissionOptions{AllowedDetails: []map[string]any{{"type": "report", "actions": []string{"*"}}}}, ErrPermissionDenied, 0},
		{"empty list", "/data", &RequestPermissionOptions{AllowedDetails: []map[string]any{}}, ErrPermissionDenied, 0},
		{"callback says no", "/data", &RequestPermissionOptions{AllowDetails: callback(false)}, ErrPermissionDenied, 0},
		{"both", "/data", &RequestPermissionOptions{AllowedDetails: payment, AllowDetails: callback(true)}, ErrValidation, 0},
		{"allowed by the list", "/data", &RequestPermissionOptions{AllowedDetails: payment}, nil, 1},
		{"allowed by the callback", "/data", &RequestPermissionOptions{AllowDetails: callback(true)}, nil, 1},
		{"no escalation needed", "/open", nil, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := asked.Load()
			opts := RequestPermissionOptions{}
			if c.opts != nil {
				opts = *c.opts
			}
			opts.AllowedOrigins = []string{api.URL}
			response, err := jit.CallWithEscalation(ctx, http.MethodGet, api.URL+c.path, nil, &opts)
			if c.want != nil {
				if !errors.Is(err, c.want) || response != nil {
					t.Errorf("response %v, err %v, want only %v", response, err, c.want)
				}
			} else if err != nil {
				t.Errorf("err = %v", err)
			} else {
				_ = response.Body.Close()
				if response.StatusCode != 200 {
					t.Errorf("status = %d", response.StatusCode)
				}
			}
			if got := asked.Load() - before; got != c.asks {
				t.Errorf("%d permission requests, want %d", got, c.asks)
			}
		})
	}
	if text, _ := justification.Load().(string); !strings.Contains(text, api.URL) {
		t.Errorf("justification = %q, want the origin of the API", text)
	}

	calls := apiCalls.Load()
	response, err := jit.CallWithEscalation(ctx, http.MethodGet, api.URL+"/redirect", nil, &RequestPermissionOptions{AllowedOrigins: []string{api.URL}})
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusFound || apiCalls.Load() != calls+1 {
		t.Errorf("status = %d after %d calls, want the redirect itself", response.StatusCode, apiCalls.Load()-calls)
	}
	if _, err := jit.CallWithEscalation(ctx, http.MethodGet, "http://api.example.com/x", nil, nil); !errors.Is(err, ErrValidation) {
		t.Errorf("http address: %v, want a ValidationError", err)
	}
}

func TestCallWithEscalationAllowedDetails(t *testing.T) {
	var asked atomic.Int32
	jit := newTestJIT(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/jit/request") {
			asked.Add(1)
			writeJSON(w, 200, map[string]any{"request_id": "r1", "status": "denied"})
			return
		}
		writeJSON(w, 200, map[string]any{"task_id": "t1"})
	})
	ctx := context.Background()
	if _, err := jit.CreateTask(ctx, CreateTaskParams{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	var details string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Insufficient-Authorization-Details", base64.StdEncoding.EncodeToString([]byte(details)))
		w.WriteHeader(403)
	}))
	t.Cleanup(api.Close)

	entry := map[string]any{"type": "payment", "actions": []string{"read", "send"}, "locations": []string{"https://bank.example"},
		"identifier": "acct-1", "amount": map[string]any{"value": 50, "currency": "EUR"}}
	const rest = `"locations":["https://bank.example"],"identifier":"acct-1","amount":{"currency":"EUR","value":50}`
	wildcard := map[string]any{"type": "payment", "actions": []string{"*"}, "identifier": "*"}
	anything := func(map[string]any, string) bool { return true }
	for _, c := range []struct {
		name      string
		requested string
		opts      *RequestPermissionOptions
		allowed   bool
	}{
		{"equal", `{"type":"payment","actions":["read","send"],` + rest + `}`, nil, true},
		{"fewer actions", `{"type":"payment","actions":["send"],` + rest + `}`, nil, true},
		{"another type", `{"type":"transfer","actions":["send"],` + rest + `}`, nil, false},
		{"one more action", `{"type":"payment","actions":["send","delete"],` + rest + `}`, nil, false},
		{"another location", `{"type":"payment","actions":["send"],"locations":["https://other.example"],"identifier":"acct-1","amount":{"value":50,"currency":"EUR"}}`, nil, false},
		{"no actions", `{"type":"payment",` + rest + `}`, nil, false},
		{"empty actions", `{"type":"payment","actions":[],` + rest + `}`, nil, false},
		{"no locations", `{"type":"payment","actions":["send"],"identifier":"acct-1","amount":{"value":50,"currency":"EUR"}}`, nil, false},
		{"no identifier", `{"type":"payment","actions":["send"],"locations":["https://bank.example"],"amount":{"value":50,"currency":"EUR"}}`, nil, false},
		{"identifier null", `{"type":"payment","actions":["send"],"locations":["https://bank.example"],"identifier":null,"amount":{"value":50,"currency":"EUR"}}`, nil, false},
		{"another amount", `{"type":"payment","actions":["send"],"locations":["https://bank.example"],"identifier":"acct-1","amount":{"value":51,"currency":"EUR"}}`, nil, false},
		{"no amount", `{"type":"payment","actions":["send"],"locations":["https://bank.example"],"identifier":"acct-1"}`, nil, false},
		{"unnamed member", `{"type":"payment","actions":["send"],"creditor":"x",` + rest + `}`, nil, false},
		{"unnamed member in place of a named one", `{"type":"payment","action":["send"],` + rest + `}`, nil, false},
		{"actions as text", `{"type":"payment","actions":"send",` + rest + `}`, nil, false},
		{"actions of another type", `{"type":"payment","actions":[1],` + rest + `}`, nil, false},
		{"duplicate member", `{"type":"payment","actions":["delete"],"actions":["send"],` + rest + `}`, nil, false},
		{"case variant", `{"type":"payment","actions":["send"],"Actions":["delete"],` + rest + `}`, nil, false},
		{"duplicate member in an object", `{"type":"payment","actions":["send"],"locations":["https://bank.example"],"identifier":"acct-1","amount":{"value":9,"value":50,"currency":"EUR"}}`, nil, false},
		{"empty", `{}`, nil, false},
		{"null", `null`, nil, false},
		{"no wildcard", `{"type":"payment","actions":["send"],"identifier":"acct-1"}`, &RequestPermissionOptions{AllowedDetails: []map[string]any{wildcard}}, false},
		{"members split over two entries", `{"type":"payment","actions":["read","send"]}`, &RequestPermissionOptions{AllowedDetails: []map[string]any{
			{"type": "payment", "actions": []string{"read"}}, {"type": "payment", "actions": []string{"send"}}}}, false},
		{"callback, any member", `{"type":"payment","creditor":"x"}`, &RequestPermissionOptions{AllowDetails: anything}, true},
		{"callback, duplicate member", `{"type":"payment","type":"transfer"}`, &RequestPermissionOptions{AllowDetails: anything}, false},
		{"callback, empty", `{}`, &RequestPermissionOptions{AllowDetails: anything}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			details = c.requested
			opts := c.opts
			if opts == nil {
				opts = &RequestPermissionOptions{AllowedDetails: []map[string]any{entry}}
			}
			opts.AllowedOrigins = []string{api.URL}
			before := asked.Load()
			response, err := jit.CallWithEscalation(ctx, http.MethodGet, api.URL, nil, opts)
			if err == nil {
				_ = response.Body.Close()
			} else if !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("err = %v", err)
			}
			if got := asked.Load() > before; got != c.allowed {
				t.Errorf("requested = %t, want %t", got, c.allowed)
			}
		})
	}
}

func TestProofOfPossessionOptions(t *testing.T) {
	keypair, _ := GenerateKeypair("agent-key")
	claims := &AAuthClaims{}
	claims.Confirmation.JWK = keypair.JWK
	const target = "https://api.example.com/v1/data"
	created := time.Now().Unix()
	at := func(offset time.Duration) func() time.Time {
		return func() time.Time { return time.Unix(created, 0).Add(offset) }
	}
	verify := func(opts ProofOfPossessionOptions) error {
		return claims.VerifyProofOfPossessionWithOptions(signedAAuthRequest(t, keypair, target, created), nil, opts)
	}
	if err := verify(ProofOfPossessionOptions{MaxAge: time.Minute, now: at(61 * time.Second)}); !errors.Is(err, ErrValidation) {
		t.Errorf("61 seconds with MaxAge of one minute: %v", err)
	}
	if err := verify(ProofOfPossessionOptions{MaxAge: time.Minute, now: at(59 * time.Second)}); err != nil {
		t.Errorf("59 seconds with MaxAge of one minute: %v", err)
	}
	for _, maxAge := range []time.Duration{-time.Second, 301 * time.Second} {
		if err := verify(ProofOfPossessionOptions{MaxAge: maxAge}); !errors.Is(err, ErrConfig) {
			t.Errorf("MaxAge %s: %v, want a ConfigError", maxAge, err)
		}
	}
	full := &MemoryReplayCache{maxSize: 1}
	full.Seen("x", time.Minute)
	if err := verify(ProofOfPossessionOptions{ReplayCache: full}); !errors.Is(err, ErrValidation) {
		t.Errorf("a full cache must refuse: %v", err)
	}
	// A request that is not signed by the agent uses up nothing.
	empty := &MemoryReplayCache{maxSize: 1}
	forged := signedAAuthRequest(t, keypair, target, created)
	forged.Header.Set("Signature", "sig1=:"+b64url(make([]byte, 64))+":")
	if err := claims.VerifyProofOfPossessionWithOptions(forged, nil, ProofOfPossessionOptions{ReplayCache: empty}); err == nil {
		t.Error("a forged signature was accepted")
	}
	if err := verify(ProofOfPossessionOptions{ReplayCache: empty}); err != nil {
		t.Errorf("after a forged request: %v", err)
	}
}

func TestCheckOptionsForASubject(t *testing.T) {
	for _, id := range []string{"", "  "} {
		if _, err := CheckOptionsForUser(id); !errors.Is(err, ErrValidation) {
			t.Errorf("user %q: %v", id, err)
		}
		if _, err := CheckOptionsForAgent(id); !errors.Is(err, ErrValidation) {
			t.Errorf("agent %q: %v", id, err)
		}
	}
	if opts, err := CheckOptionsForUser("usr_1"); err != nil || opts.UserID != "usr_1" {
		t.Errorf("%+v, %v", opts, err)
	}
	if opts, err := CheckOptionsForAgent("agt_1"); err != nil || opts.AgentID != "agt_1" {
		t.Errorf("%+v, %v", opts, err)
	}
}

func TestUserInfoForTokenNeedsAToken(t *testing.T) {
	var credential string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential = r.Header.Get("X-API-Key") + r.Header.Get("Authorization")
		writeJSON(w, 200, map[string]any{"sub": "usr_1"})
	}))
	t.Cleanup(server.Close)
	client, err := New(WithBaseURL(server.URL), WithOrgID("acme"), WithAPIKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "  "} {
		if _, err := client.Auth.UserInfoForToken(context.Background(), token); !errors.Is(err, ErrValidation) {
			t.Errorf("token %q: %v, want a ValidationError", token, err)
		}
	}
	if credential != "" {
		t.Errorf("a request was sent with %q", credential)
	}
	if info, err := client.Auth.UserInfoForToken(context.Background(), "user-token"); err != nil || info.Sub != "usr_1" || credential != "Bearer user-token" {
		t.Errorf("%+v, %v, sent %q", info, err, credential)
	}
}

func TestKeyCacheAgesOut(t *testing.T) {
	keypair, _ := GenerateKeypair("issuer-key")
	server := newIssuerServer(t, &keypair.JWKS)
	cache := NewJWKSCache(server.URL, 24*time.Hour, nil)
	ctx := context.Background()
	get := func(age time.Duration) error {
		cache.mu.Lock()
		cache.fetchedAt, cache.failure = time.Now().Add(-age), nil
		cache.mu.Unlock()
		_, err := cache.Get(ctx)
		return err
	}
	if _, err := cache.Get(ctx); err != nil {
		t.Fatal(err)
	}
	if err := get(9 * time.Minute); err != nil || server.hits.Load() != 1 {
		t.Errorf("9 minutes: %v, %d fetches, want the kept keys", err, server.hits.Load())
	}
	if err := get(11 * time.Minute); err != nil || server.hits.Load() != 2 {
		t.Errorf("11 minutes: %v, %d fetches, want a new fetch although the ttl is a day", err, server.hits.Load())
	}
	server.status.Store(400)
	if err := get(59 * time.Minute); err != nil {
		t.Errorf("59 minutes while the fetch fails: %v, want the old keys", err)
	}
	if err := get(61 * time.Minute); err == nil {
		t.Error("61 minutes while the fetch fails: the old keys were used")
	}
	// The end of one request does not end the fetch of the others.
	server.status.Store(0)
	cache.Invalidate()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, _ = cache.Get(ended)
	if _, err := cache.Get(ctx); err != nil {
		t.Errorf("after a request that ended: %v", err)
	}
}
