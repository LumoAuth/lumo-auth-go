package lumoauth

// Conformance with sdk-contract/vectors/tool-call-receipts.json.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type vectorReceipt struct {
	Tool            string          `json:"tool"`
	ServerID        string          `json:"server_id"`
	Decision        string          `json:"decision"`
	Outcome         string          `json:"outcome"`
	DurationMS      *int            `json:"duration_ms"`
	Arguments       json.RawMessage `json:"arguments"`
	ArgumentsSHA256 string          `json:"arguments_sha256"`
	AuditID         string          `json:"audit_id"`
	OccurredAt      string          `json:"occurred_at"`
	ErrorCode       string          `json:"error_code"`
	ActionID        string          `json:"action_id"`
	TaskID          string          `json:"task_id"`
	Traceparent     string          `json:"traceparent"`
}

// receipt builds the SDK's receipt from the vector's input. The arguments
// become their digest: the receipt type has no member for them.
func (v vectorReceipt) receipt(t *testing.T) ToolCallReceipt {
	t.Helper()
	receipt := ToolCallReceipt{
		Tool: v.Tool, ServerID: v.ServerID, Decision: v.Decision, Outcome: v.Outcome,
		ArgumentsSHA256: v.ArgumentsSHA256, AuditID: v.AuditID, ErrorCode: v.ErrorCode,
		ActionID: v.ActionID, TaskID: v.TaskID, Traceparent: v.Traceparent,
	}
	if v.DurationMS != nil {
		receipt.Duration = time.Duration(*v.DurationMS) * time.Millisecond
	}
	if len(v.Arguments) > 0 {
		receipt.ArgumentsSHA256 = ArgumentsSHA256(v.Arguments)
	}
	if v.OccurredAt != "" {
		at, err := time.Parse(time.RFC3339, v.OccurredAt)
		if err != nil {
			t.Fatalf("occurred_at: %v", err)
		}
		receipt.OccurredAt = at
	}
	return receipt
}

type receiptsVector struct {
	DigestCases []struct {
		Arguments     json.RawMessage `json:"arguments"`
		ArgumentsJSON string          `json:"arguments_json"`
		Canonical     string          `json:"canonical"`
		SHA256        string          `json:"sha256"`
	} `json:"digest_cases"`
	Unserializable struct {
		Canonical string `json:"canonical"`
		SHA256    string `json:"sha256"`
	} `json:"unserializable"`
	BodyCase struct {
		Input  []vectorReceipt `json:"input"`
		Body   map[string]any  `json:"body"`
		Answer map[string]any  `json:"answer"`
		Result int             `json:"result"`
	} `json:"body_case"`
	InvalidReceipts []struct {
		Receipt vectorReceipt `json:"receipt"`
		Why     string        `json:"why"`
	} `json:"invalid_receipts"`
	LinkedCase struct {
		Input []vectorReceipt `json:"input"`
		Body  map[string]any  `json:"body"`
	} `json:"linked_case"`
	Chunking struct {
		Receipts int              `json:"receipts"`
		Requests []int            `json:"requests"`
		Answers  []map[string]any `json:"answers"`
		Result   int              `json:"result"`
	} `json:"chunking"`
}

type receiptAnswer struct {
	Status int
	Body   any
}

// receiptServer records the bodies of the receipt requests and answers each
// from a list.
type receiptServer struct {
	mu           sync.Mutex
	bodies       []map[string]any
	traceparents []string
	answers      []receiptAnswer
}

func (s *receiptServer) handler(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/oauth/token") {
		writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/orgs/acme-corp/api/v1/agents/me/tool-calls" {
		writeJSON(w, 404, map[string]any{"error": "not_found"})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	index := len(s.bodies)
	s.bodies = append(s.bodies, body)
	s.traceparents = append(s.traceparents, r.Header.Get("traceparent"))
	if index >= len(s.answers) {
		index = len(s.answers) - 1
	}
	writeJSON(w, s.answers[index].Status, s.answers[index].Body)
}

func TestContractArgumentsDigest(t *testing.T) {
	var vector receiptsVector
	loadVector(t, "tool-call-receipts.json", &vector)
	if len(vector.DigestCases) < 8 {
		t.Fatalf("%d digest cases", len(vector.DigestCases))
	}
	for index, tc := range vector.DigestCases {
		var forms []any
		switch {
		case tc.ArgumentsJSON != "":
			forms = append(forms, json.RawMessage(tc.ArgumentsJSON))
		case len(tc.Arguments) == 0:
			forms = append(forms, nil, map[string]any(nil), (*struct{})(nil))
		default:
			// As JSON text, and as the Go value that a tool receives.
			var decoded any
			if err := json.Unmarshal(tc.Arguments, &decoded); err != nil {
				t.Fatal(err)
			}
			forms = append(forms, tc.Arguments, decoded)
		}
		for _, arguments := range forms {
			if got := canonicalArguments(arguments); got != tc.Canonical {
				t.Errorf("case %d (%T): canonical = %s, want %s", index, arguments, got, tc.Canonical)
			}
			if got := ArgumentsSHA256(arguments); got != tc.SHA256 {
				t.Errorf("case %d (%T): digest = %s, want %s", index, arguments, got, tc.SHA256)
			}
		}
	}

	// A struct is read through its JSON form.
	type issue struct {
		Title string `json:"title"`
		Repo  string `json:"repo"`
	}
	if got, want := canonicalArguments(issue{Title: "Bug", Repo: "acme/api"}), `{"repo":"acme/api","title":"Bug"}`; got != want {
		t.Errorf("struct: %s, want %s", got, want)
	}

	// Values without a JSON form.
	type node struct{ Next *node }
	cycle := &node{}
	cycle.Next = cycle
	for name, value := range map[string]any{
		"channel":      make(chan int),
		"function":     func() {},
		"NaN":          map[string]any{"n": math.NaN()},
		"infinity":     []any{math.Inf(1)},
		"cycle":        cycle,
		"bad raw JSON": json.RawMessage(`{"a":`),
		"huge number":  json.RawMessage(`{"n":1e999}`),
		"panic":        panickingArguments{},
	} {
		if got := canonicalArguments(value); got != vector.Unserializable.Canonical {
			t.Errorf("%s: canonical = %s", name, got)
		}
		if got := ArgumentsSHA256(value); got != vector.Unserializable.SHA256 {
			t.Errorf("%s: digest = %s, want %s", name, got, vector.Unserializable.SHA256)
		}
	}
}

type panickingArguments struct{}

func (panickingArguments) MarshalJSON() ([]byte, error) { panic("no JSON form") }

func TestCanonicalArgumentsFollowECMAScript(t *testing.T) {
	// Keys are sorted by UTF-16 code unit: U+1F600 is D83D DE00, which
	// comes before U+FFFF. The order of the UTF-8 bytes is the reverse.
	got := canonicalArguments(map[string]any{"\uffff": 1, "\U0001F600": 2, "a": 3})
	if want := "{\"a\":3,\"\U0001F600\":2,\"\uffff\":1}"; got != want {
		t.Errorf("key order: %s, want %s", got, want)
	}
	for text, want := range map[string]string{
		`1e21`:                   `1e+21`,
		`123456789012345680000`:  `123456789012345680000`,
		`1e-7`:                   `1e-7`,
		`0.000001`:               `0.000001`,
		`-0`:                     `0`,
		`-0.0`:                   `0`,
		`1.50`:                   `1.5`,
		`9007199254740992`:       `9007199254740992`,
		`-12`:                    `-12`,
		`1E3`:                    `1000`,
		`2.5e-10`:                `2.5e-10`,
		`1.7976931348623157e308`: `1.7976931348623157e+308`,
	} {
		if got := canonicalArguments(json.RawMessage(`[` + text + `]`)); got != `[`+want+`]` {
			t.Errorf("number %s: %s, want [%s]", text, got, want)
		}
	}
	// "<", ">", "&" and U+2028 are written as themselves, DEL too.
	if got, want := canonicalArguments(map[string]any{"k": "<a&b>\u2028\x7f\x1f"}), "{\"k\":\"<a&b>\u2028\x7f\\u001f\"}"; got != want {
		t.Errorf("string: %q, want %q", got, want)
	}
}

func TestContractToolCallReceiptBody(t *testing.T) {
	var vector receiptsVector
	loadVector(t, "tool-call-receipts.json", &vector)
	server := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: vector.BodyCase.Answer}}}
	agent, _ := newTestAgent(t, server.handler)

	var receipts []ToolCallReceipt
	for _, input := range vector.BodyCase.Input {
		receipts = append(receipts, input.receipt(t))
	}
	recorded, err := agent.ReportToolCalls(context.Background(), receipts)
	if err != nil {
		t.Fatalf("ReportToolCalls: %v", err)
	}
	if recorded != vector.BodyCase.Result {
		t.Errorf("recorded = %d, want %d", recorded, vector.BodyCase.Result)
	}
	if len(server.bodies) != 1 || !reflect.DeepEqual(server.bodies[0], vector.BodyCase.Body) {
		got, _ := json.Marshal(server.bodies)
		want, _ := json.Marshal(vector.BodyCase.Body)
		t.Errorf("body:\n got %s\nwant [%s]", got, want)
	}

	// The same call on a plain client with the agent's token.
	server2 := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: vector.BodyCase.Answer}}}
	client, _ := newTestClient(t, server2.handler, WithAccessToken("agent-token"))
	if recorded, err := client.Agents.ReportToolCalls(context.Background(), receipts); err != nil || recorded != vector.BodyCase.Result {
		t.Errorf("Agents.ReportToolCalls = %d, %v", recorded, err)
	}
	if !reflect.DeepEqual(server2.bodies[0], vector.BodyCase.Body) {
		t.Errorf("body = %v", server2.bodies[0])
	}

	// The receipt type has no member for arguments or results.
	receiptType := reflect.TypeOf(ToolCallReceipt{})
	var members []string
	for i := 0; i < receiptType.NumField(); i++ {
		members = append(members, receiptType.Field(i).Name)
	}
	// The twelve fields of the vector, and the switch for a duration of zero.
	want := []string{"Tool", "ServerID", "Decision", "Outcome", "Duration", "DurationMeasured", "ArgumentsSHA256",
		"AuditID", "ActionID", "TaskID", "Traceparent", "OccurredAt", "ErrorCode"}
	if !reflect.DeepEqual(members, want) {
		t.Errorf("members of ToolCallReceipt = %v, want %v", members, want)
	}
	if len(vector.fieldNames(t)) != 12 {
		t.Errorf("the vector lists %d fields", len(vector.fieldNames(t)))
	}
}

// fieldNames are the names of the vector's `fields`.
func (receiptsVector) fieldNames(t *testing.T) []string {
	t.Helper()
	var raw struct {
		Fields map[string]string `json:"fields"`
	}
	loadVector(t, "tool-call-receipts.json", &raw)
	var names []string
	for name := range raw.Fields {
		names = append(names, name)
	}
	return names
}

func TestContractLinkedToolCallReceipt(t *testing.T) {
	var vector receiptsVector
	loadVector(t, "tool-call-receipts.json", &vector)
	if len(vector.LinkedCase.Input) == 0 {
		t.Fatal("the vector has no linked_case")
	}
	server := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: map[string]any{"recorded": 1}}}}
	agent, _ := newTestAgent(t, server.handler)
	var receipts []ToolCallReceipt
	for _, input := range vector.LinkedCase.Input {
		receipts = append(receipts, input.receipt(t))
	}
	if recorded, err := agent.ReportToolCalls(context.Background(), receipts); err != nil || recorded != 1 {
		t.Fatalf("ReportToolCalls = %d, %v", recorded, err)
	}
	if len(server.bodies) != 1 || !reflect.DeepEqual(server.bodies[0], vector.LinkedCase.Body) {
		got, _ := json.Marshal(server.bodies)
		want, _ := json.Marshal(vector.LinkedCase.Body)
		t.Errorf("body:\n got %s\nwant [%s]", got, want)
	}

	// An upper-case traceparent is sent in lower case, and a duration of
	// zero is sent only when the receipt says that it was measured.
	server.bodies = nil
	_, err := agent.ReportToolCalls(context.Background(), []ToolCallReceipt{
		{Tool: "t", Decision: ToolDecisionAllowed, Traceparent: "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01", DurationMeasured: true},
		{Tool: "t", Decision: ToolDecisionAllowed},
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := server.bodies[0]["calls"].([]any)
	first, second := calls[0].(map[string]any), calls[1].(map[string]any)
	if first["traceparent"] != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" || first["duration_ms"] != float64(0) {
		t.Errorf("first = %v", first)
	}
	if _, has := second["duration_ms"]; has {
		t.Errorf("second = %v", second)
	}
}

func TestToolCallReceiptDefaults(t *testing.T) {
	server := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: map[string]any{"recorded": 3}}}}
	agent, _ := newTestAgent(t, server.handler)
	before := time.Now().UTC().Add(-time.Second)
	made := NewToolCallReceipt("search", ToolDecisionAllowed)
	if made.OccurredAt.IsZero() || made.OccurredAt.Before(before) {
		t.Errorf("NewToolCallReceipt: OccurredAt = %v", made.OccurredAt)
	}
	made.OccurredAt = time.Date(2026, 12, 24, 11, 0, 0, 250_000_000, time.FixedZone("CET", 3600))
	made.ErrorCode = "tool.timeout"
	made.Outcome = ToolOutcomeFailed
	made.Duration = 1500 * time.Microsecond

	recorded, err := agent.ReportToolCalls(context.Background(), []ToolCallReceipt{
		made,
		{Tool: "shell", Decision: ToolDecisionAllowed},
		{Tool: "wire", Decision: ToolDecisionExpired, Outcome: ToolOutcomeNotRun},
	})
	if err != nil || recorded != 3 {
		t.Fatalf("ReportToolCalls = %d, %v", recorded, err)
	}
	calls := server.bodies[0]["calls"].([]any)
	first := calls[0].(map[string]any)
	// UTC with a Z, and whole milliseconds.
	if first["occurred_at"] != "2026-12-24T10:00:00.25Z" || first["duration_ms"] != float64(1) || first["error_code"] != "tool.timeout" {
		t.Errorf("first = %v", first)
	}
	second := calls[1].(map[string]any)
	// Only the members that have a value, and no null.
	if len(second) != 3 || second["tool"] != "shell" || second["decision"] != "allowed" {
		t.Errorf("second = %v", second)
	}
	at, err := time.Parse(time.RFC3339, second["occurred_at"].(string))
	if err != nil || !strings.HasSuffix(second["occurred_at"].(string), "Z") || at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Errorf("occurred_at = %v", second["occurred_at"])
	}
	if third := calls[2].(map[string]any); third["outcome"] != "not_run" {
		t.Errorf("third = %v", third)
	}
}

func TestContractInvalidToolCallReceipts(t *testing.T) {
	var vector receiptsVector
	loadVector(t, "tool-call-receipts.json", &vector)
	server := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: map[string]any{"recorded": 1}}}}
	agent, _ := newTestAgent(t, server.handler)
	valid := ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed}

	cases := map[string]ToolCallReceipt{}
	for _, tc := range vector.InvalidReceipts {
		cases[tc.Why] = tc.Receipt.receipt(t)
	}
	if len(cases) < 6 {
		t.Fatalf("%d invalid receipts in the vector", len(cases))
	}
	cases["a tool of white space"] = ToolCallReceipt{Tool: "  ", Decision: ToolDecisionAllowed}
	cases["a tool of 201 characters"] = ToolCallReceipt{Tool: strings.Repeat("é", 201), Decision: ToolDecisionAllowed}
	cases["no decision"] = ToolCallReceipt{Tool: "t"}
	cases["a blocked call that failed"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionBlocked, Outcome: ToolOutcomeFailed}
	cases["a duration over 24 hours"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, Duration: 25 * time.Hour}
	cases["an upper-case digest"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, ArgumentsSHA256: strings.Repeat("AB", 32)}
	cases["an error message as the code"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, ErrorCode: "could not open /home/ada/.ssh/id_rsa"}
	cases["an upper-case audit ID"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, AuditID: "9F2C4E6A8B0D1F35"}
	cases["an action ID of 23 characters"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, ActionID: "act_0123456789abcdef0123456"}
	cases["a task ID of 101 characters"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, TaskID: strings.Repeat("a", 101)}
	cases["a traceparent of version ff"] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed, Traceparent: "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}

	for why, receipt := range cases {
		// Also when it is not the first receipt: nothing is sent.
		for _, list := range [][]ToolCallReceipt{{receipt}, {valid, valid, receipt}} {
			recorded, err := agent.ReportToolCalls(context.Background(), list)
			var verr *ValidationError
			if !errors.As(err, &verr) || !errors.Is(err, ErrValidation) || recorded != 0 {
				t.Errorf("%s: got %d, %v; want a ValidationError", why, recorded, err)
			}
		}
	}
	if len(server.bodies) != 0 {
		t.Errorf("%d requests were made for receipts that are not valid", len(server.bodies))
	}

	// A tool of 200 characters is accepted.
	if _, err := agent.ReportToolCalls(context.Background(), []ToolCallReceipt{{Tool: strings.Repeat("é", 200), Decision: ToolDecisionAllowed}}); err != nil {
		t.Errorf("200 characters: %v", err)
	}
}

func TestContractToolCallReceiptChunking(t *testing.T) {
	var vector receiptsVector
	loadVector(t, "tool-call-receipts.json", &vector)
	chunking := vector.Chunking
	server := &receiptServer{}
	for _, answer := range chunking.Answers {
		server.answers = append(server.answers, receiptAnswer{Status: 200, Body: answer})
	}
	agent, _ := newTestAgent(t, server.handler)
	if _, err := agent.Authenticate(context.Background()); err != nil {
		t.Fatal(err)
	}

	receipts := make([]ToolCallReceipt, chunking.Receipts)
	for index := range receipts {
		receipts[index] = ToolCallReceipt{Tool: "tool_" + strings.Repeat("x", index%3) + "_" + string(rune('a'+index%26)), Decision: ToolDecisionAllowed, TaskID: "n" + jsonNumber(index)}
	}
	recorded, err := agent.ReportToolCalls(context.Background(), receipts)
	if err != nil {
		t.Fatalf("ReportToolCalls: %v", err)
	}
	if recorded != chunking.Result {
		t.Errorf("recorded = %d, want %d", recorded, chunking.Result)
	}
	if len(server.bodies) != len(chunking.Requests) {
		t.Fatalf("%d requests, want %d", len(server.bodies), len(chunking.Requests))
	}
	position := 0
	for index, body := range server.bodies {
		calls := body["calls"].([]any)
		if len(calls) != chunking.Requests[index] {
			t.Errorf("request %d holds %d receipts, want %d", index, len(calls), chunking.Requests[index])
		}
		for _, call := range calls {
			if got := call.(map[string]any)["task_id"]; got != "n"+jsonNumber(position) {
				t.Fatalf("receipt %d is out of order: %v", position, got)
			}
			position++
		}
	}
	// One trace for all requests of the report.
	first, ok := TraceIDOf(server.traceparents[0])
	for _, header := range server.traceparents {
		if id, _ := TraceIDOf(header); !ok || id != first {
			t.Errorf("traceparents = %v", server.traceparents)
		}
	}

	// An empty list makes no request.
	server.bodies = nil
	if recorded, err := agent.ReportToolCalls(context.Background(), nil); err != nil || recorded != 0 || len(server.bodies) != 0 {
		t.Errorf("empty list: %d, %v, %d requests", recorded, err, len(server.bodies))
	}
}

func jsonNumber(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// A request that fails is not retried, and the count so far is returned
// with the error.
func TestToolCallReportFailures(t *testing.T) {
	receipts := make([]ToolCallReceipt, 120)
	for index := range receipts {
		receipts[index] = ToolCallReceipt{Tool: "t", Decision: ToolDecisionAllowed}
	}

	server := &receiptServer{answers: []receiptAnswer{
		{Status: 200, Body: map[string]any{"recorded": 50}},
		{Status: 503, Body: map[string]any{"error": "temporarily_unavailable"}},
	}}
	agent, _ := newTestAgent(t, server.handler)
	recorded, err := agent.ReportToolCalls(context.Background(), receipts)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 || recorded != 50 {
		t.Errorf("got %d, %v", recorded, err)
	}
	if len(server.bodies) != 2 {
		t.Errorf("%d requests: a failed request must not be retried, and the rest is not sent", len(server.bodies))
	}

	for name, body := range map[string]any{
		"no recorded":      map[string]any{},
		"a text":           map[string]any{"recorded": "2"},
		"a fraction":       map[string]any{"recorded": 1.5},
		"a negative count": map[string]any{"recorded": -1},
	} {
		server := &receiptServer{answers: []receiptAnswer{{Status: 200, Body: body}}}
		agent, _ := newTestAgent(t, server.handler)
		recorded, err := agent.ReportToolCalls(context.Background(), receipts[:1])
		if err == nil || recorded != 0 {
			t.Errorf("%s: got %d, %v; want an error", name, recorded, err)
		}
	}
}
