package lumoauth

// Conformance with sdk-contract/vectors/trace-context.json: the traceparent
// header on every request, its sources and their order.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"
)

type traceVector struct {
	Valid []struct {
		Value   string `json:"value"`
		TraceID string `json:"trace_id"`
		SentAs  string `json:"sent_as"`
	} `json:"valid"`
	Invalid  []string `json:"invalid"`
	FromSpan []struct {
		TraceID string  `json:"trace_id"`
		SpanID  string  `json:"span_id"`
		Sampled bool    `json:"sampled"`
		Header  *string `json:"header"`
	} `json:"from_span"`
	Started struct {
		Pattern string `json:"pattern"`
	} `json:"started"`
	PrecedenceCases []struct {
		CallArgument *string `json:"call_argument"`
		Provider     *string `json:"provider"`
		Span         *struct {
			TraceID string `json:"trace_id"`
			SpanID  string `json:"span_id"`
			Sampled bool   `json:"sampled"`
		} `json:"span"`
		SentTraceID string `json:"sent_trace_id"`
	} `json:"precedence_cases"`
}

// spanContext puts an OpenTelemetry span context into ctx, as an
// instrumented application has it there.
func spanContext(t *testing.T, ctx context.Context, traceID, spanID string, sampled bool) context.Context {
	t.Helper()
	tid, err := trace.TraceIDFromHex(traceID)
	if err != nil && traceID != zeroTraceID {
		t.Fatalf("trace id: %v", err)
	}
	sid, err := trace.SpanIDFromHex(spanID)
	if err != nil && spanID != zeroParentID {
		t.Fatalf("span id: %v", err)
	}
	flags := trace.TraceFlags(0)
	if sampled {
		flags = trace.FlagsSampled
	}
	return trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: flags}))
}

// traceRecorder is a test server that keeps the traceparent of each request.
type traceRecorder struct {
	mu      sync.Mutex
	headers []string
	paths   []string
}

func (r *traceRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.headers = append(r.headers, req.Header.Get("traceparent"))
	r.paths = append(r.paths, req.URL.Path)
}

func (r *traceRecorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headers...)
}

func (r *traceRecorder) reset() {
	r.mu.Lock()
	r.headers, r.paths = nil, nil
	r.mu.Unlock()
}

// oneTrace fails the test unless every recorded header is valid and all
// carry one trace ID. It returns that ID.
func (r *traceRecorder) oneTrace(t *testing.T, what string, atLeast int) string {
	t.Helper()
	headers := r.all()
	if len(headers) < atLeast {
		t.Fatalf("%s: %d requests, want at least %d", what, len(headers), atLeast)
	}
	first := ""
	for index, header := range headers {
		id, ok := TraceIDOf(header)
		if !ok {
			t.Fatalf("%s: request %d (%s) carries %q", what, index, r.paths[index], header)
		}
		if first == "" {
			first = id
		} else if id != first {
			t.Fatalf("%s: request %d (%s) has the trace %s, and the first has %s", what, index, r.paths[index], id, first)
		}
	}
	return first
}

func TestContractTraceparentValidity(t *testing.T) {
	var vector traceVector
	loadVector(t, "trace-context.json", &vector)
	if len(vector.Valid) == 0 || len(vector.Invalid) == 0 {
		t.Fatal("no cases")
	}
	recorder := &traceRecorder{}
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, 200, map[string]any{"allowed": true})
	}, WithAccessToken("agent-token"))
	send := func(ctx context.Context, opts AskOptions) string {
		recorder.reset()
		if _, err := client.Agents.AskWithOptions(ctx, "invoices:read", nil, opts); err != nil {
			t.Fatalf("Ask: %v", err)
		}
		return recorder.all()[0]
	}

	for _, tc := range vector.Valid {
		id, ok := TraceIDOf(tc.Value)
		if !ok || id != tc.TraceID {
			t.Errorf("TraceIDOf(%q) = %q, %v; want %q", tc.Value, id, ok, tc.TraceID)
		}
		want := tc.SentAs
		if want == "" {
			want = tc.Value
		}
		// As the argument of the call, by both ways of passing it.
		if got := send(context.Background(), AskOptions{Traceparent: tc.Value}); got != want {
			t.Errorf("AskOptions.Traceparent %q: sent %q, want %q", tc.Value, got, want)
		}
		if got := send(ContextWithTraceparent(context.Background(), tc.Value), AskOptions{}); got != want {
			t.Errorf("ContextWithTraceparent %q: sent %q, want %q", tc.Value, got, want)
		}
	}

	for _, value := range vector.Invalid {
		if id, ok := TraceIDOf(value); ok || id != "" {
			t.Errorf("TraceIDOf(%q) = %q, %v; want not valid", value, id, ok)
		}
		// Never sent, and never an error: the SDK starts a trace instead.
		for name, got := range map[string]string{
			"AskOptions.Traceparent": send(context.Background(), AskOptions{Traceparent: value}),
			"ContextWithTraceparent": send(ContextWithTraceparent(context.Background(), value), AskOptions{}),
		} {
			id, ok := TraceIDOf(got)
			if !ok || (value != "" && strings.Contains(value, id)) || strings.Contains(got, "X-Injected") {
				t.Errorf("%s %q: sent %q", name, value, got)
			}
		}
	}
}

func TestContractTraceparentFromSpanAndStarted(t *testing.T) {
	var vector traceVector
	loadVector(t, "trace-context.json", &vector)
	recorder := &traceRecorder{}
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, 200, map[string]any{"allowed": true})
	}, WithAccessToken("agent-token"))
	started := regexp.MustCompile(vector.Started.Pattern)

	for _, tc := range vector.FromSpan {
		ctx := spanContext(t, context.Background(), tc.TraceID, tc.SpanID, tc.Sampled)
		recorder.reset()
		if _, err := client.Agents.Ask(ctx, "invoices:read", nil); err != nil {
			t.Fatal(err)
		}
		got := recorder.all()[0]
		if tc.Header != nil {
			if got != *tc.Header {
				t.Errorf("span %s: sent %q, want %q", tc.TraceID, got, *tc.Header)
			}
			continue
		}
		// No valid span: a new trace.
		if !started.MatchString(got) {
			t.Errorf("no span: sent %q, want a new trace", got)
		}
	}

	// A trace that the SDK starts: flags 00, and a new one for each call.
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		value := NewTraceparent()
		id, ok := TraceIDOf(value)
		if !started.MatchString(value) || !ok || seen[id] {
			t.Errorf("NewTraceparent() = %q", value)
		}
		seen[id] = true

		recorder.reset()
		if _, err := client.Agents.Ask(context.Background(), "invoices:read", nil); err != nil {
			t.Fatal(err)
		}
		got := recorder.all()[0]
		id, _ = TraceIDOf(got)
		if !started.MatchString(got) || seen[id] {
			t.Errorf("a call without a trace sent %q", got)
		}
		seen[id] = true
	}
}

func TestContractTraceparentPrecedence(t *testing.T) {
	var vector traceVector
	loadVector(t, "trace-context.json", &vector)
	if len(vector.PrecedenceCases) == 0 {
		t.Fatal("no precedence cases")
	}
	for index, tc := range vector.PrecedenceCases {
		for _, way := range []string{"AskOptions.Traceparent", "ContextWithTraceparent"} {
			recorder := &traceRecorder{}
			var options []Option
			providerCalls := 0
			if tc.Provider != nil {
				value := *tc.Provider
				options = append(options, WithTraceparentFunc(func(context.Context) string { providerCalls++; return value }))
			}
			options = append(options, WithAccessToken("agent-token"))
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				recorder.record(r)
				writeJSON(w, 200, map[string]any{"allowed": true})
			}, options...)

			ctx := context.Background()
			if tc.Span != nil {
				ctx = spanContext(t, ctx, tc.Span.TraceID, tc.Span.SpanID, tc.Span.Sampled)
			}
			opts := AskOptions{}
			if tc.CallArgument != nil {
				if way == "AskOptions.Traceparent" {
					opts.Traceparent = *tc.CallArgument
				} else {
					ctx = ContextWithTraceparent(ctx, *tc.CallArgument)
				}
			}
			if _, err := client.Agents.AskWithOptions(ctx, "invoices:read", nil, opts); err != nil {
				t.Fatalf("case %d: %v", index, err)
			}
			got, ok := TraceIDOf(recorder.all()[0])
			if !ok {
				t.Fatalf("case %d (%s): sent %q", index, way, recorder.all()[0])
			}
			if tc.SentTraceID == "new" {
				if !strings.HasSuffix(recorder.all()[0], "-00") {
					t.Errorf("case %d (%s): a new trace has the flags of %q", index, way, recorder.all()[0])
				}
				continue
			}
			if got != tc.SentTraceID {
				t.Errorf("case %d (%s): trace = %s, want %s", index, way, got, tc.SentTraceID)
			}
		}
	}

	// The function of the client is called for each request, and a value
	// from it that is not valid gives way to the span.
	recorder := &traceRecorder{}
	calls := 0
	answers := []string{"00-33333333333333333333333333333333-4444444444444444-01", "garbage", ""}
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, 200, map[string]any{"allowed": true})
	}, WithAccessToken("agent-token"), WithTraceparentFunc(func(context.Context) string {
		calls++
		return answers[(calls-1)%len(answers)]
	}))
	ctx := spanContext(t, context.Background(), "55555555555555555555555555555555", "6666666666666666", true)
	for i := 0; i < 3; i++ {
		if _, err := client.Agents.Ask(ctx, "invoices:read", nil); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"33333333333333333333333333333333", "55555555555555555555555555555555", "55555555555555555555555555555555"}
	for i, header := range recorder.all() {
		if id, _ := TraceIDOf(header); id != want[i] {
			t.Errorf("request %d: trace = %s, want %s", i, id, want[i])
		}
	}
	if calls != 3 {
		t.Errorf("the function was called %d times for 3 requests", calls)
	}
}

// A header that the caller set is kept as it is.
func TestTraceparentHeaderOfTheCallerIsKept(t *testing.T) {
	recorder := &traceRecorder{}
	const own = "00-abababababababababababababababab-cdcdcdcdcdcdcdcd-01"
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, 200, map[string]any{"allowed": true})
	}, WithAccessToken("agent-token"), WithHeader("traceparent", own),
		WithTraceparentFunc(func(context.Context) string { return NewTraceparent() }))
	ctx := spanContext(t, context.Background(), "55555555555555555555555555555555", "6666666666666666", true)
	if _, err := client.Agents.Ask(ctx, "invoices:read", nil); err != nil {
		t.Fatal(err)
	}
	if got := recorder.all()[0]; got != own {
		t.Errorf("sent %q, want the caller's %q", got, own)
	}
}

// One public call uses one trace ID for every request that it makes.
func TestOneTracePerPublicCall(t *testing.T) {
	recorder := &traceRecorder{}
	var mu sync.Mutex
	statusPolls, tokenCalls := 0, 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth/token"):
			tokenCalls++
			_ = r.ParseForm()
			if r.Header.Get(DPoPHeader) != "" && tokenCalls == 1 {
				w.Header().Set(DPoPNonceHeader, "nonce-1")
				writeJSON(w, 400, map[string]any{"error": "use_dpop_nonce"})
				return
			}
			if r.Form.Get("grant_type") == GrantTypeDeviceCode && statusPolls < 2 {
				statusPolls++
				writeJSON(w, 400, map[string]any{"error": "authorization_pending"})
				return
			}
			writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, "/approvals") && r.Method == http.MethodPost:
			writeJSON(w, 201, map[string]any{"approval_token": "apt_1", "status": "pending"})
		case strings.HasSuffix(r.URL.Path, "/redeem") && r.Method == http.MethodPost:
			writeJSON(w, 200, map[string]any{"redeemed": true, "use": 1, "max_uses": 1, "uses_remaining": 0})
		case strings.Contains(r.URL.Path, "/approvals/"):
			statusPolls++
			status := "pending"
			if statusPolls >= 3 {
				status = "approved"
			}
			writeJSON(w, 200, map[string]any{"status": status, "approval_token": "apt_1"})
		case strings.HasSuffix(r.URL.Path, "/jit/request") && r.Method == http.MethodPost:
			writeJSON(w, 200, map[string]any{"request_id": "req_1", "status": "pending"})
		case strings.Contains(r.URL.Path, "/jit/request/"):
			statusPolls++
			status := "pending"
			if statusPolls >= 2 {
				status = "approved"
			}
			writeJSON(w, 200, map[string]any{"request_id": "req_1", "status": status})
		default:
			writeJSON(w, 200, map[string]any{"allowed": true, "task_id": "task_1"})
		}
	}
	reset := func() {
		recorder.reset()
		mu.Lock()
		statusPolls = 0
		mu.Unlock()
	}
	params := ApprovalParams{TaskID: "wire-1", Reason: "Wire funds", OnBehalfOf: "ada@acme.com"}
	wait := &WaitOptions{PollInterval: time.Millisecond, Timeout: 5 * time.Second}

	t.Run("the agent's token request and the call that caused it", func(t *testing.T) {
		agent, _ := newTestAgent(t, handler)
		reset()
		if _, err := agent.IsAllowed(context.Background(), "invoices:read", nil); err != nil {
			t.Fatal(err)
		}
		first := recorder.oneTrace(t, "IsAllowed", 2)
		// The next public call has its own trace.
		reset()
		if _, err := agent.IsAllowed(context.Background(), "invoices:read", nil); err != nil {
			t.Fatal(err)
		}
		if second := recorder.oneTrace(t, "the second IsAllowed", 1); second == first {
			t.Error("two public calls share one started trace")
		}
	})

	t.Run("Require: token request, create, polls and the redemption", func(t *testing.T) {
		agent, _ := newTestAgent(t, handler)
		reset()
		if _, err := agent.Approvals.Require(context.Background(), params, wait); err != nil {
			t.Fatal(err)
		}
		recorder.oneTrace(t, "Require", 6)
	})

	t.Run("RequestAndWait continues the caller's trace", func(t *testing.T) {
		agent, _ := newTestAgent(t, handler)
		reset()
		ctx := spanContext(t, context.Background(), "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", true)
		if _, err := agent.Approvals.RequestAndWait(ctx, params, wait); err != nil {
			t.Fatal(err)
		}
		if id := recorder.oneTrace(t, "RequestAndWait", 5); id != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Errorf("trace = %s", id)
		}
	})

	t.Run("Require with the function of the client", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(handler))
		defer server.Close()
		// The function gives a new trace each time: the call still uses one.
		agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme-corp", ClientID: "c", ClientSecret: "s",
			TraceparentFunc: func(context.Context) string { return NewTraceparent() }})
		if err != nil {
			t.Fatal(err)
		}
		reset()
		if _, err := agent.Approvals.Require(context.Background(), params, wait); err != nil {
			t.Fatal(err)
		}
		recorder.oneTrace(t, "Require", 6)
	})

	t.Run("the retry after a DPoP nonce answer", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(handler))
		defer server.Close()
		signer, _ := NewDPoPSigner()
		agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme-corp", ClientID: "c", ClientSecret: "s", DPoP: signer})
		if err != nil {
			t.Fatal(err)
		}
		reset()
		mu.Lock()
		tokenCalls = 0
		mu.Unlock()
		if _, err := agent.Authenticate(context.Background()); err != nil {
			t.Fatal(err)
		}
		recorder.oneTrace(t, "Authenticate", 2)
	})

	t.Run("the JIT permission request and its polls", func(t *testing.T) {
		agent, _ := newTestAgent(t, handler)
		jit, err := NewJITContext(agent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jit.CreateTask(context.Background(), CreateTaskParams{Name: "t"}); err != nil {
			t.Fatal(err)
		}
		reset()
		result, err := jit.RequestPermission(context.Background(), map[string]any{"type": "file_access"},
			&RequestPermissionOptions{PollInterval: time.Millisecond, PollTimeout: 5 * time.Second})
		if err != nil || !result.Approved() {
			t.Fatalf("RequestPermission: %+v %v", result, err)
		}
		recorder.oneTrace(t, "RequestPermission", 3)
	})

	t.Run("polling the token endpoint", func(t *testing.T) {
		client, _ := newTestClient(t, handler)
		client.Auth.clock = newFakeClock()
		reset()
		if _, err := client.Auth.PollDeviceToken(context.Background(), "device-code", PollOptions{
			ClientAuth: ClientAuth{ClientID: "app"}, Interval: time.Second,
		}); err != nil {
			t.Fatal(err)
		}
		recorder.oneTrace(t, "PollDeviceToken", 3)
	})

	t.Run("EnrollAgent: start and polls", func(t *testing.T) {
		server := newEnrollmentServer(t, "acme")
		server.approved()
		server.polls = []vectorAnswer{pending(), pending(), {Status: 200}}
		ctx := ContextWithTraceparent(context.Background(), "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
		if _, err := EnrollAgent(ctx, EnrollOptions{
			BaseURL: server.server.URL, OrgID: "acme", Home: t.TempDir(), Capabilities: EnrollScopes("invoices:read"),
			OnCode: func(EnrollmentCode) {}, clock: newFakeClock(),
		}); err != nil {
			t.Fatal(err)
		}
		if len(server.traceparents) != 4 {
			t.Fatalf("%d enrollment requests", len(server.traceparents))
		}
		for _, header := range server.traceparents {
			if id, _ := TraceIDOf(header); id != "0af7651916cd43dd8448eb211c80319c" {
				t.Errorf("an enrollment request carries %q", header)
			}
		}
		// Without a trace of the caller, EnrollAgent starts one for all.
		server2 := newEnrollmentServer(t, "acme")
		server2.approved()
		server2.polls = []vectorAnswer{pending(), {Status: 200}}
		if _, err := EnrollAgent(context.Background(), EnrollOptions{
			BaseURL: server2.server.URL, OrgID: "acme", Home: t.TempDir(), Capabilities: EnrollScopes("invoices:read"),
			OnCode: func(EnrollmentCode) {}, clock: newFakeClock(),
		}); err != nil {
			t.Fatal(err)
		}
		first, ok := TraceIDOf(server2.traceparents[0])
		for _, header := range server2.traceparents {
			if id, _ := TraceIDOf(header); !ok || id != first {
				t.Errorf("enrollment requests carry %v", server2.traceparents)
			}
		}
	})
}

// Every kind of request to LumoAuth carries the header.
func TestEveryRequestCarriesATraceparent(t *testing.T) {
	recorder := &traceRecorder{}
	agent, _ := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		if strings.HasSuffix(r.URL.Path, "/oauth/token") {
			writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
			return
		}
		writeJSON(w, 200, map[string]any{"allowed": true, "task_id": "t", "approval_token": "apt", "status": "pending",
			"access_token": "x", "recorded": map[string]any{}, "connections": []any{}, "accepted": 1})
	})
	ctx := context.Background()
	calls := map[string]func() error{
		"Ask":         func() error { _, err := agent.Ask(ctx, "a:b", nil); return err },
		"Me":          func() error { _, err := agent.Agents.Me(ctx); return err },
		"ReportUsage": func() error { _, err := agent.ReportUsage(ctx, 10, 0); return err },
		"approval create": func() error {
			_, err := agent.Approvals.Create(ctx, ApprovalParams{TaskID: "t", Reason: "r", OnBehalfOf: "u"})
			return err
		},
		"approval status": func() error { _, err := agent.Approvals.Status(ctx, "apt"); return err },
		"JIT task":        func() error { _, err := agent.Jit.CreateTask(ctx, CreateTaskParams{Name: "n"}); return err },
		"MCP tool check": func() error {
			_, err := agent.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "tool")
			return err
		},
		"permission": func() error { _, err := agent.Permissions.Check(ctx, "document.edit", nil); return err },
		"vault":      func() error { _, err := agent.Agents.ListConnections(ctx); return err },
		"Do":         func() error { return agent.Client().Do(ctx, "GET", "/orgs/acme-corp/api/v1/anything", nil, nil) },
		"start enrollment": func() error {
			signer, _ := GenerateClientAssertionSigner("ES256", "")
			key, _ := signer.PublicJWK()
			_, err := agent.Agents.StartEnrollment(ctx, EnrollmentStartParams{Name: "n", PublicKey: key, Capabilities: EnrollScopes("a:b")})
			var verr *ValidationError
			if errors.As(err, &verr) {
				return nil // the mock's answer is not an enrollment; the request was sent
			}
			return err
		},
	}
	for name, call := range calls {
		recorder.reset()
		if err := call(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		recorder.oneTrace(t, name, 1)
	}
}

// The JSON of the vector's `names` matches the names of this SDK.
func TestContractTraceNames(t *testing.T) {
	var vector struct {
		Names map[string]map[string]string `json:"names"`
	}
	loadVector(t, "trace-context.json", &vector)
	raw, _ := json.Marshal(vector.Names)
	for _, name := range []string{"TraceparentFunc", "NewTraceparent", "TraceIDOf"} {
		if !strings.Contains(string(raw), `"go":"`+name+`"`) {
			t.Errorf("the vector does not name %s for Go: %s", name, raw)
		}
	}
	var _ TraceparentFunc = func(context.Context) string { return NewTraceparent() }
}
