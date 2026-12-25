package lumoauth

// Conformance with sdk-contract/vectors/agent-ciba.json.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type cibaVector struct {
	GrantType string `json:"grant_type"`
	StartCase struct {
		Input               cibaInput         `json:"input"`
		AuthorizationHeader string            `json:"authorization_header"`
		Form                map[string]string `json:"form"`
		Answer              map[string]any    `json:"answer"`
		Result              struct {
			AuthReqID string `json:"auth_req_id"`
			ExpiresIn int    `json:"expires_in"`
			Interval  int    `json:"interval"`
		} `json:"result"`
	} `json:"start_case"`
	PollForms []struct {
		Credential string            `json:"credential"`
		Form       map[string]string `json:"form"`
	} `json:"poll_forms"`
	PollCases []struct {
		Status  int            `json:"status"`
		Body    map[string]any `json:"body"`
		Poll    string         `json:"poll"`
		Require string         `json:"require"`
	} `json:"poll_cases"`
	InvalidStartInputs []cibaInput `json:"invalid_start_inputs"`
}

type cibaInput struct {
	LoginHint            string          `json:"login_hint"`
	IDTokenHint          string          `json:"id_token_hint"`
	AuthorizationDetails json.RawMessage `json:"authorization_details"`
	BindingMessage       string          `json:"binding_message"`
	RequestedExpiry      int             `json:"requested_expiry"`
	RequestedTTL         int             `json:"requested_ttl"`
	Why                  string          `json:"why"`
}

// params builds the SDK's parameters. The details are passed as the decoded
// JSON value: a map, a list, or nil when the vector has none.
func (in cibaInput) params(t *testing.T) UserAuthorizationParams {
	t.Helper()
	params := UserAuthorizationParams{
		LoginHint: in.LoginHint, IDTokenHint: in.IDTokenHint, BindingMessage: in.BindingMessage,
		RequestedExpiry: in.RequestedExpiry, RequestedTTL: in.RequestedTTL,
	}
	if len(in.AuthorizationDetails) > 0 && string(in.AuthorizationDetails) != "null" {
		var details any
		if err := json.Unmarshal(in.AuthorizationDetails, &details); err != nil {
			t.Fatal(err)
		}
		params.AuthorizationDetails = details
	}
	return params
}

// cibaServer is a mock of the backchannel endpoint and the token endpoint.
type cibaServer struct {
	mu          sync.Mutex
	server      *httptest.Server
	startAnswer map[string]any
	polls       []receiptAnswer
	starts      []*http.Request
	startForms  []url.Values
	pollForms   []url.Values
	pollHeaders []http.Header
	traces      []string
	signIns     int
}

func newCibaServer(t *testing.T) *cibaServer {
	t.Helper()
	s := &cibaServer{startAnswer: map[string]any{"auth_req_id": "9d1c5f2e6b", "expires_in": 300, "interval": 5}}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = r.ParseForm()
		s.traces = append(s.traces, r.Header.Get("traceparent"))
		switch {
		case r.URL.Path == "/orgs/acme-corp/api/v1/oauth/bc-authorize" && r.Method == http.MethodPost:
			s.starts = append(s.starts, r)
			s.startForms = append(s.startForms, r.PostForm)
			writeJSON(w, 200, s.startAnswer)
		case r.URL.Path == "/orgs/acme-corp/api/v1/oauth/token" && r.PostForm.Get("grant_type") == "client_credentials":
			s.signIns++
			writeJSON(w, 200, map[string]any{"access_token": "AGENT_ACCESS_TOKEN", "token_type": "Bearer", "expires_in": 3600})
		case r.URL.Path == "/orgs/acme-corp/api/v1/oauth/token":
			index := len(s.pollForms)
			s.pollForms = append(s.pollForms, r.PostForm)
			s.pollHeaders = append(s.pollHeaders, r.Header.Clone())
			if index >= len(s.polls) {
				index = len(s.polls) - 1
			}
			writeJSON(w, s.polls[index].Status, s.polls[index].Body)
		default:
			writeJSON(w, 404, map[string]any{"error": "not_found"})
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *cibaServer) agent(t *testing.T, cfg AgentConfig) (*Agent, *fakeClock) {
	t.Helper()
	cfg.BaseURL, cfg.OrgID, cfg.ClientID = s.server.URL, "acme-corp", "agt_report_bot"
	if cfg.PrivateKey == nil && cfg.APIKey == "" {
		cfg.ClientSecret = "AGENT_SECRET"
	}
	agent, err := NewAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock()
	agent.client.Auth.clock = clock
	return agent, clock
}

func cibaPending() receiptAnswer {
	return receiptAnswer{Status: 400, Body: map[string]any{"error": "authorization_pending", "error_description": "Waiting for the user."}}
}

func cibaToken() receiptAnswer {
	return receiptAnswer{Status: 200, Body: map[string]any{
		"access_token": "JIT.TOKEN.VALUE", "token_type": "Bearer", "expires_in": 300,
		"authorization_details": []any{map[string]any{"type": "email_access"}}, "jit_request_id": "jit_5f2e", "task_id": "task_ab12",
	}}
}

func TestContractAgentCibaStart(t *testing.T) {
	var vector cibaVector
	loadVector(t, "agent-ciba.json", &vector)
	if vector.GrantType != GrantTypeCIBA {
		t.Fatalf("grant type %q", vector.GrantType)
	}
	server := newCibaServer(t)
	server.startAnswer = vector.StartCase.Answer
	agent, _ := server.agent(t, AgentConfig{})

	// The agent signs in first when it holds no token.
	start, err := agent.StartUserAuthorization(context.Background(), vector.StartCase.Input.params(t))
	if err != nil {
		t.Fatalf("StartUserAuthorization: %v", err)
	}
	want := vector.StartCase.Result
	if start.AuthReqID != want.AuthReqID || start.ExpiresIn != want.ExpiresIn || start.Interval != want.Interval {
		t.Errorf("start = %+v, want %+v", start, want)
	}
	if server.signIns != 1 || len(server.starts) != 1 {
		t.Fatalf("%d sign-ins, %d start requests", server.signIns, len(server.starts))
	}
	if got := server.starts[0].Header.Get("Authorization"); got != vector.StartCase.AuthorizationHeader {
		t.Errorf("Authorization = %q, want %q", got, vector.StartCase.AuthorizationHeader)
	}
	form := server.startForms[0]
	if len(form) != len(vector.StartCase.Form) {
		t.Errorf("form members = %v, want those of %v", form, vector.StartCase.Form)
	}
	for name, wantValue := range vector.StartCase.Form {
		got := form.Get(name)
		if name == "authorization_details" {
			// JSON text of the same object; member order is free.
			var gotObject, wantObject any
			if err := json.Unmarshal([]byte(got), &gotObject); err != nil {
				t.Fatalf("authorization_details is not JSON text: %q", got)
			}
			_ = json.Unmarshal([]byte(wantValue), &wantObject)
			if !reflect.DeepEqual(gotObject, wantObject) {
				t.Errorf("authorization_details = %s, want %s", got, wantValue)
			}
			continue
		}
		if got != wantValue {
			t.Errorf("form %s = %q, want %q", name, got, wantValue)
		}
	}
	// The agent is the initiator: no client or scope member.
	for _, name := range []string{"client_id", "client_secret", "agent_id", "scope", "client_assertion"} {
		if form.Has(name) {
			t.Errorf("the start form holds %s", name)
		}
	}

	// Optional members are sent only when the caller gives them. A list
	// with one object and a struct are accepted like the object.
	type detail struct {
		Type    string   `json:"type"`
		Actions []string `json:"actions"`
	}
	for name, details := range map[string]any{
		"a list of one": []map[string]any{{"type": "email_access"}},
		"a struct":      detail{Type: "email_access", Actions: []string{"send"}},
		"an any list":   []any{map[string]any{"type": "email_access"}},
	} {
		before := len(server.startForms)
		if _, err := agent.StartUserAuthorization(context.Background(), UserAuthorizationParams{IDTokenHint: "ID.TOKEN", AuthorizationDetails: details}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		form := server.startForms[before]
		var sent map[string]any
		if err := json.Unmarshal([]byte(form.Get("authorization_details")), &sent); err != nil || sent["type"] != "email_access" {
			t.Errorf("%s: authorization_details = %q", name, form.Get("authorization_details"))
		}
		if len(form) != 2 || form.Get("id_token_hint") != "ID.TOKEN" {
			t.Errorf("%s: form = %v", name, form)
		}
	}

	// Defaults of the answer, and an answer without auth_req_id.
	server.startAnswer = map[string]any{"auth_req_id": "abc"}
	start, err = agent.StartUserAuthorization(context.Background(), vector.StartCase.Input.params(t))
	if err != nil || start.Interval != 5 || start.ExpiresIn != 300 {
		t.Errorf("defaults: %+v, %v", start, err)
	}
	for name, answer := range map[string]map[string]any{
		"none":     {"expires_in": 300},
		"empty":    {"auth_req_id": ""},
		"a number": {"auth_req_id": 7},
	} {
		server.startAnswer = answer
		var verr *ValidationError
		if start, err := agent.StartUserAuthorization(context.Background(), vector.StartCase.Input.params(t)); !errors.As(err, &verr) || start != nil {
			t.Errorf("auth_req_id %s: %+v, %v", name, start, err)
		}
	}
}

func TestContractAgentCibaInvalidStartInputs(t *testing.T) {
	var vector cibaVector
	loadVector(t, "agent-ciba.json", &vector)
	server := newCibaServer(t)
	agent, _ := server.agent(t, AgentConfig{})
	valid := map[string]any{"type": "email_access"}

	cases := map[string]UserAuthorizationParams{}
	for _, input := range vector.InvalidStartInputs {
		params := input.params(t)
		// The cases about the hints are valid in everything else.
		if strings.Contains(input.Why, "hint") {
			params.AuthorizationDetails = valid
		}
		cases[input.Why] = params
	}
	if len(cases) < 6 {
		t.Fatalf("%d invalid inputs", len(cases))
	}
	cases["a binding message of 256 characters"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: valid, BindingMessage: strings.Repeat("é", 256)}
	cases["an empty type"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: map[string]any{"type": ""}}
	cases["a type that is no text"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: map[string]any{"type": 5}}
	cases["details that are a text"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: "email_access"}
	cases["details without a JSON form"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: make(chan int)}
	cases["a negative expiry"] = UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: valid, RequestedExpiry: -1}

	for why, params := range cases {
		for name, call := range map[string]func() error{
			"start":   func() error { _, err := agent.StartUserAuthorization(context.Background(), params); return err },
			"require": func() error { _, err := agent.RequireUserAuthorization(context.Background(), params, nil); return err },
		} {
			var verr *ValidationError
			if err := call(); !errors.As(err, &verr) {
				t.Errorf("%s (%s): %v, want a ValidationError", why, name, err)
			}
		}
	}
	if len(server.starts) != 0 || server.signIns != 0 {
		t.Errorf("requests were made for inputs that are not valid: %d starts, %d sign-ins", len(server.starts), server.signIns)
	}

	// 255 characters are accepted.
	if _, err := agent.StartUserAuthorization(context.Background(), UserAuthorizationParams{LoginHint: "a", AuthorizationDetails: valid, BindingMessage: strings.Repeat("é", 255)}); err != nil {
		t.Errorf("255 characters: %v", err)
	}
}

func TestContractAgentCibaPollForms(t *testing.T) {
	var vector cibaVector
	loadVector(t, "agent-ciba.json", &vector)
	forms := map[string]map[string]string{}
	for _, form := range vector.PollForms {
		forms[form.Credential] = form.Form
	}

	t.Run("client_secret", func(t *testing.T) {
		server := newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending()}
		agent, _ := server.agent(t, AgentConfig{})
		if _, err := agent.PollUserAuthorization(context.Background(), "9d1c5f2e6b"); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for name := range server.pollForms[0] {
			got[name] = server.pollForms[0].Get(name)
		}
		if !reflect.DeepEqual(got, forms["client_secret"]) {
			t.Errorf("form = %v, want %v", got, forms["client_secret"])
		}
		if header := server.pollHeaders[0].Get("Authorization"); header != "" {
			t.Errorf("Authorization = %q, want none", header)
		}
		// A poll alone needs no access token of the agent.
		if server.signIns != 0 {
			t.Errorf("%d sign-ins for a poll", server.signIns)
		}
	})

	t.Run("private_key_jwt", func(t *testing.T) {
		signer, err := GenerateClientAssertionSigner("ES256", "key-1")
		if err != nil {
			t.Fatal(err)
		}
		dpop, _ := NewDPoPSigner()
		server := newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending(), cibaPending()}
		agent, _ := server.agent(t, AgentConfig{PrivateKey: signer, DPoP: dpop})
		for i := 0; i < 2; i++ {
			if _, err := agent.PollUserAuthorization(context.Background(), "9d1c5f2e6b"); err != nil {
				t.Fatal(err)
			}
		}
		want := forms["private_key_jwt"]
		for index, form := range server.pollForms {
			if len(form) != len(want) {
				t.Errorf("poll %d: form members = %v", index, form)
			}
			for name, value := range want {
				if name == "client_assertion" {
					if strings.Count(form.Get(name), ".") != 2 {
						t.Errorf("poll %d: client_assertion = %q", index, form.Get(name))
					}
					continue
				}
				if form.Get(name) != value {
					t.Errorf("poll %d: %s = %q, want %q", index, name, form.Get(name), value)
				}
			}
			if server.pollHeaders[index].Get("Authorization") != "" {
				t.Errorf("poll %d carries an Authorization header", index)
			}
			// A proof for the token endpoint, since the client has a signer.
			if server.pollHeaders[index].Get(DPoPHeader) == "" {
				t.Errorf("poll %d carries no DPoP proof", index)
			}
		}
		// A new assertion for each request.
		if server.pollForms[0].Get("client_assertion") == server.pollForms[1].Get("client_assertion") {
			t.Error("two polls sent the same client assertion")
		}
	})
}

func TestContractAgentCibaPollCases(t *testing.T) {
	var vector cibaVector
	loadVector(t, "agent-ciba.json", &vector)
	if len(vector.PollCases) < 7 {
		t.Fatalf("%d poll cases", len(vector.PollCases))
	}
	params := vector.StartCase.Input.params(t)

	for index, tc := range vector.PollCases {
		name := fmt.Sprintf("%d %s", index, tc.Poll)

		// One poll.
		server := newCibaServer(t)
		server.polls = []receiptAnswer{{Status: tc.Status, Body: tc.Body}}
		agent, _ := server.agent(t, AgentConfig{})
		poll, err := agent.PollUserAuthorization(context.Background(), "9d1c5f2e6b")
		switch {
		case strings.HasPrefix(tc.Poll, "pending"):
			wantStatus := UserAuthorizationPending
			if strings.Contains(tc.Poll, "slow_down") {
				wantStatus = UserAuthorizationSlowDown
			}
			description, _ := tc.Body["error_description"].(string)
			if err != nil || poll.Status != wantStatus || poll.Complete() || poll.Token != nil || poll.Description != description {
				t.Errorf("%s: poll = %+v, %v", name, poll, err)
			}
		case tc.Poll == "the token answer":
			if err != nil || !poll.Complete() {
				t.Fatalf("%s: poll = %+v, %v", name, poll, err)
			}
			token := poll.Token
			details, _ := json.Marshal(token.AuthorizationDetails)
			wantDetails, _ := json.Marshal(tc.Body["authorization_details"])
			if token.AccessToken != tc.Body["access_token"] || token.TokenType != tc.Body["token_type"] ||
				float64(token.ExpiresIn) != tc.Body["expires_in"] || token.JitRequestID != tc.Body["jit_request_id"] ||
				token.TaskID != tc.Body["task_id"] || string(details) != string(wantDetails) {
				t.Errorf("%s: token = %#v", name, *token)
			}
		default:
			cibaExpectError(t, name, tc.Poll, err)
			if poll != nil {
				t.Errorf("%s: a result came with the error: %+v", name, poll)
			}
		}

		// Require: the case after one pending answer.
		server = newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending(), {Status: tc.Status, Body: tc.Body}, cibaToken()}
		agent, clock := server.agent(t, AgentConfig{})
		var pending []string
		token, err := agent.RequireUserAuthorization(context.Background(), params, &UserAuthorizationOptions{
			OnPending: func(description string) { pending = append(pending, description) },
		})
		switch {
		case strings.HasPrefix(tc.Require, "raise"):
			cibaExpectError(t, name+" (require)", tc.Require, err)
			if token != nil {
				t.Errorf("%s: require returned a token with an error", name)
			}
			if len(server.pollForms) != 2 {
				t.Errorf("%s: %d polls, want 2", name, len(server.pollForms))
			}
		default:
			if err != nil || token == nil || token.AccessToken != "JIT.TOKEN.VALUE" {
				t.Fatalf("%s: require = %+v, %v", name, token, err)
			}
			// The first pending answer is always reported.
			if len(pending) == 0 || pending[0] != "Waiting for the user." {
				t.Errorf("%s: OnPending got %v", name, pending)
			}
			wantSleeps := []time.Duration{5 * time.Second, 5 * time.Second}
			if strings.Contains(tc.Require, "interval += 5") {
				wantSleeps = append(wantSleeps, 10*time.Second)
			} else if strings.HasPrefix(tc.Require, "wait") {
				wantSleeps = append(wantSleeps, 5*time.Second)
			}
			if !reflect.DeepEqual(clock.sleeps, wantSleeps) {
				t.Errorf("%s: waits = %v, want %v", name, clock.sleeps, wantSleeps)
			}
			// auth_req_id is single-use: no poll after the token answer.
			if len(server.pollForms) != len(wantSleeps) {
				t.Errorf("%s: %d polls, want %d", name, len(server.pollForms), len(wantSleeps))
			}
		}
	}
}

func cibaExpectError(t *testing.T, name, want string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error, want %s", name, want)
		return
	}
	var apiErr *APIError
	var verr *ValidationError
	switch {
	case strings.Contains(want, "LumoAuthApprovalDeniedError"):
		if !errors.Is(err, ErrApprovalDenied) {
			t.Errorf("%s: %v, want a denial", name, err)
		}
	case strings.Contains(want, "LumoAuthApprovalTimeoutError"):
		if !errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("%s: %v, want a timeout", name, err)
		}
	case strings.Contains(want, "LumoAuthApiError"):
		if !errors.As(err, &apiErr) || errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("%s: %v, want an APIError", name, err)
		}
	case strings.Contains(want, "LumoAuthValidationError"):
		if !errors.As(err, &verr) {
			t.Errorf("%s: %v, want a ValidationError", name, err)
		}
	default:
		t.Errorf("%s: the vector expects %q", name, want)
	}
}

func TestAgentCibaRequire(t *testing.T) {
	params := UserAuthorizationParams{LoginHint: "ada@acme.com", AuthorizationDetails: map[string]any{"type": "email_access"}}

	t.Run("expires by the start answer", func(t *testing.T) {
		server := newCibaServer(t)
		server.startAnswer = map[string]any{"auth_req_id": "abc", "expires_in": 12, "interval": 5}
		server.polls = []receiptAnswer{cibaPending()}
		agent, clock := server.agent(t, AgentConfig{})
		token, err := agent.RequireUserAuthorization(context.Background(), params, nil)
		if !errors.Is(err, ErrApprovalTimeout) || token != nil {
			t.Fatalf("require = %v, %v", token, err)
		}
		// Polls at 5 and 10 seconds; at 12 seconds the request is over.
		if len(server.pollForms) != 2 || !reflect.DeepEqual(clock.sleeps, []time.Duration{5 * time.Second, 5 * time.Second, 2 * time.Second}) {
			t.Errorf("%d polls, waits %v", len(server.pollForms), clock.sleeps)
		}
	})

	t.Run("a transport error ends the wait", func(t *testing.T) {
		server := newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending()}
		agent, _ := server.agent(t, AgentConfig{})
		if _, err := agent.Authenticate(context.Background()); err != nil {
			t.Fatal(err)
		}
		server.server.Close()
		token, err := agent.RequireUserAuthorization(context.Background(), params, nil)
		var netErr *NetworkError
		if !errors.As(err, &netErr) || token != nil {
			t.Errorf("require = %v, %v", token, err)
		}
	})

	t.Run("a cancelled context ends the wait", func(t *testing.T) {
		server := newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending()}
		agent, _ := server.agent(t, AgentConfig{})
		ctx, cancel := context.WithCancel(context.Background())
		token, err := agent.RequireUserAuthorization(ctx, params, &UserAuthorizationOptions{OnPending: func(string) { cancel() }})
		if err == nil || token != nil || len(server.pollForms) != 1 {
			t.Errorf("require = %v, %v after %d polls", token, err, len(server.pollForms))
		}
	})

	t.Run("one trace, and no token kept", func(t *testing.T) {
		server := newCibaServer(t)
		server.polls = []receiptAnswer{cibaPending(), cibaToken()}
		agent, _ := server.agent(t, AgentConfig{})
		token, err := agent.RequireUserAuthorization(context.Background(), params, nil)
		if err != nil {
			t.Fatal(err)
		}
		first, ok := TraceIDOf(server.traces[0])
		for _, header := range server.traces {
			if id, _ := TraceIDOf(header); !ok || id != first {
				t.Errorf("traces = %v", server.traces)
			}
		}
		if len(server.traces) != 4 { // sign-in, start, two polls
			t.Errorf("%d requests", len(server.traces))
		}
		// The agent's own token is not replaced by the JIT token.
		own, err := agent.AccessToken(context.Background())
		if err != nil || own != "AGENT_ACCESS_TOKEN" || own == token.AccessToken {
			t.Errorf("the agent's token = %q, %v", own, err)
		}

		// The token is in no debug representation.
		var logged strings.Builder
		logger := slog.New(slog.NewTextHandler(&logged, nil))
		logger.Info("token", "token", *token, "pointer", token)
		for _, text := range []string{fmt.Sprint(*token), fmt.Sprintf("%v %+v %#v %s", token, *token, *token, token), logged.String()} {
			if strings.Contains(text, "JIT.TOKEN.VALUE") {
				t.Errorf("the access token is printed: %s", text)
			}
		}
	})

	t.Run("an empty auth_req_id", func(t *testing.T) {
		server := newCibaServer(t)
		agent, _ := server.agent(t, AgentConfig{})
		var verr *ValidationError
		if _, err := agent.PollUserAuthorization(context.Background(), " "); !errors.As(err, &verr) || len(server.pollForms) != 0 {
			t.Errorf("poll: %v", err)
		}
	})
}
