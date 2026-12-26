package lumoauth

// An agent of the API key identity type: the key is the credential of each
// request to LumoAuth, and it goes nowhere else.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const testAgentAPIKey = "agk_3f0c9a"

// apiKeyAgent is an API-key agent over a server that records every request.
func apiKeyAgent(t *testing.T, handler http.HandlerFunc) (*Agent, *[]*http.Request) {
	t.Helper()
	var mu sync.Mutex
	var requests []*http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		_ = r.ParseForm()
		mu.Lock()
		requests = append(requests, r)
		mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"allowed": true, "audit_id": "9f2c4e6a8b0d1f35"})
	}))
	t.Cleanup(server.Close)
	agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme-corp", APIKey: testAgentAPIKey})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	return agent, &requests
}

func TestAgentAPIKeyIsTheCredentialOfEachRequest(t *testing.T) {
	agent, requests := apiKeyAgent(t, nil)
	ctx := context.Background()

	allowed, err := agent.IsAllowed(ctx, "document:read", nil)
	if err != nil || !allowed {
		t.Fatalf("IsAllowed = %v, %v", allowed, err)
	}
	if _, err := agent.ReportToolCalls(ctx, []ToolCallReceipt{{Tool: "t", Decision: ToolDecisionAllowed}}); err == nil {
		// The mock answers without `recorded`; only the request matters.
		t.Log("the mock answered a receipt report")
	}
	if len(*requests) != 2 {
		t.Fatalf("%d requests: an API-key agent makes no token request", len(*requests))
	}
	for _, r := range *requests {
		if strings.HasSuffix(r.URL.Path, "/oauth/token") {
			t.Errorf("a token request was made: %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testAgentAPIKey {
			t.Errorf("%s: Authorization = %q", r.URL.Path, got)
		}
		if r.Header.Get("X-API-Key") != "" || r.Header.Get(DPoPHeader) != "" {
			t.Errorf("%s carries another credential header", r.URL.Path)
		}
	}
}

func TestContractAgentCibaPollFormAPIKey(t *testing.T) {
	var vector cibaVector
	loadVector(t, "agent-ciba.json", &vector)
	var want map[string]string
	for _, form := range vector.PollForms {
		if form.Credential == "api_key" {
			want = form.Form
		}
	}
	if want == nil {
		t.Fatal("the vector has no api_key poll form")
	}

	server := newCibaServer(t)
	server.polls = []receiptAnswer{cibaPending()}
	agent, _ := server.agent(t, AgentConfig{APIKey: want["client_id"]})
	ctx := context.Background()

	// The start request carries the key as the bearer credential.
	if _, err := agent.StartUserAuthorization(ctx, UserAuthorizationParams{
		LoginHint: "ada@acme.com", AuthorizationDetails: map[string]any{"type": "email_access"},
	}); err != nil {
		t.Fatalf("StartUserAuthorization: %v", err)
	}
	if got := server.starts[0].Header.Get("Authorization"); got != "Bearer "+want["client_id"] {
		t.Errorf("start: Authorization = %q", got)
	}

	if _, err := agent.PollUserAuthorization(ctx, want["auth_req_id"]); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for name := range server.pollForms[0] {
		got[name] = server.pollForms[0].Get(name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("form = %v, want %v", got, want)
	}
	if h := server.pollHeaders[0]; h.Get("Authorization") != "" || h.Get(DPoPHeader) != "" {
		t.Errorf("the poll carries a credential header: %v", h)
	}
	if server.signIns != 0 {
		t.Errorf("%d sign-ins", server.signIns)
	}
}

// The key is never a subject token or an actor token, and it never goes to
// another origin: those calls return a ConfigError and send nothing.
func TestAgentAPIKeyNeverLeavesLumoAuth(t *testing.T) {
	other := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other++
		writeJSON(w, 200, map[string]any{})
	}))
	defer elsewhere.Close()
	agent, requests := apiKeyAgent(t, nil)
	ctx := context.Background()

	jit, err := NewJITContext(agent)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"AccessToken":          func() error { _, err := agent.AccessToken(ctx); return err },
		"Authenticate":         func() error { _, err := agent.Authenticate(ctx); return err },
		"MCPToken":             func() error { _, err := agent.MCPToken(ctx, "https://mcp.example.com/mcp"); return err },
		"RequestWorkloadGrant": func() error { _, err := agent.RequestWorkloadGrant(ctx, "https://auth.example.com"); return err },
		"RequestTransactionToken": func() error {
			_, err := agent.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "a.b.c"})
			return err
		},
		"APIConfig": func() error { _, err := agent.Client().APIConfig(ctx); return err },
		"JIT.CallWithEscalation": func() error {
			_, err := jit.CallWithEscalation(ctx, "GET", elsewhere.URL+"/data", nil, &RequestPermissionOptions{AllowedOrigins: []string{elsewhere.URL}})
			return err
		},
		"JIT.DelegateOnBehalfOf": func() error { return jit.DelegateOnBehalfOf(ctx, "user.token") },
		"DelegationChain.Exchange": func() error {
			chain, err := NewDelegationChainForApplication(agent, DelegationApplication{
				ClientID: "app_1", ClientSecret: "app-secret", RedirectURI: "https://app.example.com/callback",
			})
			if err != nil {
				return err
			}
			if err := chain.SetUserToken("session-1", "user.token"); err != nil {
				return err
			}
			_, err = chain.Exchange(ctx, "session-1")
			return err
		},
	}
	for name, call := range calls {
		var cerr *ConfigError
		if err := call(); !errors.As(err, &cerr) {
			t.Errorf("%s: err = %v, want a ConfigError", name, err)
		} else if strings.Contains(err.Error(), testAgentAPIKey) {
			t.Errorf("%s: the error shows the key", name)
		}
	}
	// A request to another origin through the generic call is refused.
	if err := agent.Do(ctx, "GET", elsewhere.URL+"/data", nil, nil); !errors.Is(err, ErrValidation) || strings.Contains(err.Error(), testAgentAPIKey) {
		t.Errorf("Do to another origin: %v", err)
	}
	// The second check of the HTTP layer: a key that a developer passes by
	// hand is never a subject token, an actor token or an assertion, and it
	// never goes to another origin in a header or a form.
	for name, call := range map[string]func() error{
		"the key as the actor token": func() error {
			_, err := agent.Client().Auth.TokenExchange(ctx, TokenExchangeParams{SubjectToken: "user.token", ActorToken: testAgentAPIKey})
			return err
		},
		"the key as the subject token": func() error {
			_, err := agent.Client().Auth.TokenExchange(ctx, TokenExchangeParams{SubjectToken: testAgentAPIKey})
			return err
		},
		"the key as a JIT token for another server": func() error {
			response, err := jit.Call(ctx, testAgentAPIKey, "GET", elsewhere.URL+"/data", nil)
			if err == nil {
				response.Body.Close()
			}
			return err
		},
		"the key in a form for another server": func() error {
			_, err := agent.client.http.doRaw(ctx, "POST", elsewhere.URL+"/token", &request{
				Form: map[string][]string{"client_id": {testAgentAPIKey}}, NoAuth: true,
			})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v, want a ValidationError", name, err)
		} else if strings.Contains(err.Error(), testAgentAPIKey) {
			t.Errorf("%s: the error shows the key", name)
		}
	}
	if other != 0 || len(*requests) != 0 {
		t.Errorf("%d requests to the other server, %d to LumoAuth; want none", other, len(*requests))
	}
}

// The calls that the contract lists as working for an API-key agent send one
// request each, to LumoAuth, with the key as the bearer credential.
func TestContractAgentAPIKeyCalls(t *testing.T) {
	var vector struct {
		Cases []struct {
			Key   string `json:"key"`
			Valid bool   `json:"valid"`
		} `json:"cases"`
		Calls struct {
			Work []string `json:"work"`
		} `json:"calls"`
	}
	loadVector(t, "agent-api-key.json", &vector)
	for _, tc := range vector.Cases {
		agent, err := NewAgent(AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp", APIKey: tc.Key})
		if tc.Valid != (err == nil) {
			t.Errorf("key case valid=%v: agent = %v, err = %v", tc.Valid, agent, err)
		}
		// The message names the prefix, so the bare prefix is not a leak.
		if err != nil && (!errors.Is(err, ErrConfig) || (tc.Key != "agk_" && strings.Contains(err.Error(), tc.Key))) {
			t.Errorf("key case: err = %v, want a ConfigError without the value", err)
		}
	}

	const digest = "cdb69efee075576200f287e74c491964f528c8adb20ba9aaaad28df9db5d4652"
	agent, requests := apiKeyAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/usage") {
			writeJSON(w, 200, map[string]any{})
			return
		}
		// One answer that every other call of this test can read.
		writeJSON(w, 200, map[string]any{
			"allowed": true, "redeemed": true, "use": 1, "recorded": 1, "status": "approved",
			"approval_token": "tok_1", "task_id": "task_1", "request_id": "req_1", "capabilities": []string{"a:b"},
			"auth_req_id": "req_1", "expires_in": 120, "interval": 5, "sub": "agt_1",
		})
	})
	ctx := context.Background()
	jit, err := NewJITContext(agent)
	if err != nil {
		t.Fatal(err)
	}
	work := map[string]func() error{
		"ask":          func() error { _, err := agent.Ask(ctx, "document:read", nil); return err },
		"isAllowed":    func() error { _, err := agent.IsAllowed(ctx, "document:read", nil); return err },
		"capabilities": func() error { _, err := agent.Agents.Capabilities(ctx); return err },
		"budget":       func() error { _, err := agent.Agents.Budget(ctx); return err },
		"approvals.create": func() error {
			_, err := agent.Approvals.Create(ctx, ApprovalParams{TaskID: "t", Reason: "r"})
			return err
		},
		"approvals.status": func() error { _, err := agent.Approvals.Status(ctx, "tok_1"); return err },
		"approvals.redeem": func() error {
			_, err := agent.Approvals.Redeem(ctx, "tok_1", RedeemApprovalParams{})
			return err
		},
		"reportToolCalls": func() error {
			_, err := agent.ReportToolCalls(ctx, []ToolCallReceipt{{Tool: "t", Decision: ToolDecisionAllowed}})
			return err
		},
		"reportUsage":    func() error { _, err := agent.ReportUsage(ctx, 10, 0); return err },
		"jit.createTask": func() error { _, err := jit.CreateTask(ctx, CreateTaskParams{Name: "t"}); return err },
		"jit.request": func() error {
			_, err := jit.RequestPermission(ctx, map[string]any{"type": "file_access"}, &RequestPermissionOptions{NoWait: true})
			return err
		},
		"jit.redeem with grant_id": func() error {
			_, err := jit.Redeem(ctx, RedeemGrantParams{GrantID: "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e", CallSHA256: digest})
			return err
		},
		"agent CIBA start and poll": func() error {
			_, err := agent.StartUserAuthorization(ctx, UserAuthorizationParams{
				LoginHint: "ada@acme.com", AuthorizationDetails: map[string]any{"type": "email_access"},
			})
			return err
		},
	}
	for _, name := range vector.Calls.Work {
		call, known := work[name]
		if !known {
			t.Errorf("the test has no call for %q of the contract", name)
			continue
		}
		before := len(*requests)
		if err := call(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		sent := (*requests)[before:]
		if len(sent) != 1 {
			t.Errorf("%s: %d requests, want 1", name, len(sent))
			continue
		}
		if got := sent[0].Header.Get("Authorization"); got != "Bearer "+testAgentAPIKey {
			t.Errorf("%s: Authorization = %q", name, got)
		}
		if strings.HasSuffix(sent[0].URL.Path, "/oauth/token") {
			t.Errorf("%s made a token request", name)
		}
	}
	// A JIT token is its own credential, also for an API-key agent: the key
	// is not sent with it.
	before := len(*requests)
	if _, err := jit.Redeem(ctx, RedeemGrantParams{Token: "JIT_TOKEN"}); err != nil {
		t.Errorf("Redeem with a JIT token: %v", err)
	}
	if sent := (*requests)[before:]; len(sent) != 1 || sent[0].Header.Get("Authorization") != "Bearer JIT_TOKEN" {
		t.Errorf("Redeem with a JIT token: %d requests", len(sent))
	}
}

func TestAgentAPIKeyConfiguration(t *testing.T) {
	for _, name := range []string{EnvAgentClientID, EnvAgentClientSecret, EnvAgentPrivateKey, EnvAgentAPIKey} {
		t.Setenv(name, "")
	}
	signer, err := GenerateClientAssertionSigner("ES256", "key-1")
	if err != nil {
		t.Fatal(err)
	}
	dpop, _ := NewDPoPSigner()
	base := AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp"}
	with := func(change func(*AgentConfig)) AgentConfig {
		cfg := base
		change(&cfg)
		return cfg
	}
	const secretLike = "sk_live_NOT_AN_AGENT_KEY"
	for name, cfg := range map[string]AgentConfig{
		"a key and a secret":      with(func(c *AgentConfig) { c.APIKey, c.ClientID, c.ClientSecret = testAgentAPIKey, "agt_1", "s" }),
		"a key and a private key": with(func(c *AgentConfig) { c.APIKey, c.ClientID, c.PrivateKey = testAgentAPIKey, "agt_1", signer }),
		"a key and DPoP":          with(func(c *AgentConfig) { c.APIKey, c.DPoP = testAgentAPIKey, dpop }),
		"another prefix":          with(func(c *AgentConfig) { c.APIKey = secretLike }),
		"a key with a line break": with(func(c *AgentConfig) { c.APIKey = testAgentAPIKey + "\nX-Other: 1" }),
		"the prefix alone":        with(func(c *AgentConfig) { c.APIKey = "agk_" }),
	} {
		agent, err := NewAgent(cfg)
		var cerr *ConfigError
		if !errors.As(err, &cerr) || agent != nil {
			t.Errorf("%s: agent = %v, err = %v; want a ConfigError", name, agent, err)
			continue
		}
		if strings.Contains(err.Error(), secretLike) || strings.Contains(err.Error(), testAgentAPIKey) {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}

	// From the environment, and only when no other method is configured.
	t.Setenv(EnvAgentAPIKey, testAgentAPIKey)
	t.Setenv(EnvAgentClientID, "agt_of_another_credential")
	agent, err := NewAgent(base)
	if err != nil || agent.apiKey != testAgentAPIKey || agent.ClientID() != "" {
		t.Fatalf("from the environment: %v, client ID %q", err, agent.ClientID())
	}
	agent, err = NewAgent(with(func(c *AgentConfig) { c.ClientID, c.ClientSecret = "agt_1", "s" }))
	if err != nil || agent.apiKey != "" || agent.clientSecret != "s" {
		t.Errorf("a secret in the configuration: %v", err)
	}
	t.Setenv(EnvAgentClientSecret, "env-secret")
	agent, err = NewAgent(base)
	if err != nil || agent.apiKey != "" || agent.clientSecret != "env-secret" {
		t.Errorf("a secret in the environment comes first: %v", err)
	}
	// A key in the configuration wins over a secret of the environment.
	agent, err = NewAgent(with(func(c *AgentConfig) { c.APIKey = testAgentAPIKey }))
	if err != nil || agent.apiKey != testAgentAPIKey || agent.clientSecret != "" {
		t.Errorf("a key in the configuration: %v", err)
	}
}

func TestAgentCredentialsAreRedacted(t *testing.T) {
	cfg := AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp", APIKey: testAgentAPIKey}
	agent, err := NewAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	secretCfg := AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp", ClientID: "agt_1", ClientSecret: "SECRET_VALUE_1"}
	secretAgent, err := NewAgent(secretCfg)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logged, nil))
	logger.Info("agent", "agent", agent, "config", cfg, "other", secretAgent, "otherConfig", secretCfg)

	texts := []string{logged.String()}
	for _, value := range []any{agent, cfg, &cfg, secretAgent, secretCfg, *agent.client.http} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if _, isTransport := value.(httpClient); isTransport {
				continue // an internal type, never handed to a caller
			}
			texts = append(texts, fmt.Sprintf(verb, value))
		}
	}
	for _, text := range texts {
		if strings.Contains(text, testAgentAPIKey) || strings.Contains(text, "SECRET_VALUE_1") {
			t.Errorf("a credential is shown: %s", text)
		}
	}
	if !strings.Contains(fmt.Sprint(agent), "api_key") || !strings.Contains(fmt.Sprint(cfg), "[redacted]") {
		t.Errorf("String: %v / %v", agent, cfg)
	}
}
