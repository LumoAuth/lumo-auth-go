package lumoauth

// Conformance with sdk-contract/vectors/usage-tracking.json.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type usageVector struct {
	Switch struct {
		Env          string   `json:"env"`
		Default      bool     `json:"default"`
		EnvValuesOn  []string `json:"env_values_on"`
		EnvValuesOff []string `json:"env_values_off"`
	} `json:"switch"`
	TokensFromCases []struct {
		Answer json.RawMessage `json:"answer"`
		Tokens int             `json:"tokens"`
	} `json:"tokens_from_cases"`
	Sequence struct {
		Steps []struct {
			T             int             `json:"t"`
			Call          string          `json:"call"`
			Request       *map[string]any `json:"request"`
			AnswerStatus  int             `json:"answer_status"`
			PendingTokens int             `json:"pending_tokens"`
		} `json:"steps"`
	} `json:"sequence"`
}

// usageServer records the usage reports and answers each with the next
// status of a list (200 when the list is used up).
type usageServer struct {
	mu       sync.Mutex
	reports  []map[string]any
	statuses []int
	budget   map[string]any
	other    int
}

func (s *usageServer) handler(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/oauth/token") {
		writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/orgs/acme-corp/api/v1/agents/me/usage" {
		s.other++
		writeJSON(w, 200, map[string]any{"allowed": true})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	s.reports = append(s.reports, body)
	status := 200
	if len(s.statuses) > 0 {
		status, s.statuses = s.statuses[0], s.statuses[1:]
	}
	if status != 200 {
		writeJSON(w, status, map[string]any{"error": "invalid_request", "error_description": "refused"})
		return
	}
	answer := map[string]any{"recorded": map[string]any{"tokens": body["tokens"], "cost_usd": body["cost_usd"]}}
	if s.budget != nil {
		answer["budget"] = s.budget
	}
	writeJSON(w, 200, answer)
}

func (s *usageServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reports)
}

// usageClock is the clock of a tracker under test.
type usageClock struct{ at time.Time }

func (c *usageClock) set(seconds int) { c.at = time.Unix(1_800_000_000+int64(seconds), 0) }

// trackingAgent returns an agent with the switch as given and a clock that
// the test moves.
func trackingAgent(t *testing.T, server *usageServer, on bool) (*Agent, *usageClock) {
	t.Helper()
	httpServer := httptest.NewServer(http.HandlerFunc(server.handler))
	t.Cleanup(httpServer.Close)
	agent, err := NewAgent(AgentConfig{BaseURL: httpServer.URL, OrgID: "acme-corp", ClientID: "c", ClientSecret: "s", ReportUsage: on})
	if err != nil {
		t.Fatal(err)
	}
	clock := &usageClock{}
	clock.set(0)
	agent.usage.now = func() time.Time { return clock.at }
	return agent, clock
}

func TestContractTokensFromUsage(t *testing.T) {
	var vector usageVector
	loadVector(t, "usage-tracking.json", &vector)
	if len(vector.TokensFromCases) < 10 {
		t.Fatalf("%d cases", len(vector.TokensFromCases))
	}
	for index, tc := range vector.TokensFromCases {
		// A decoded map, with float64 numbers and with json.Number.
		var plain any
		if err := json.Unmarshal(tc.Answer, &plain); err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(strings.NewReader(string(tc.Answer)))
		decoder.UseNumber()
		var numbered any
		if err := decoder.Decode(&numbered); err != nil {
			t.Fatal(err)
		}
		for _, answer := range []any{plain, numbered, &plain} {
			if got := TokensFromUsage(answer); got != tc.Tokens {
				t.Errorf("case %d (%s): tokens = %d, want %d", index, tc.Answer, got, tc.Tokens)
			}
		}
	}

	// Structs of model SDKs, read by field name or by json tag.
	type openAIUsage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	}
	type openAIAnswer struct {
		ID    string
		Usage openAIUsage `json:"usage"`
	}
	type anthropicAnswer struct {
		Usage struct {
			InputTokens  int64
			OutputTokens int64
		}
	}
	type geminiAnswer struct {
		UsageMetadata *struct {
			PromptTokenCount int32
			TotalTokenCount  int32
		}
	}
	type taggedAnswer struct {
		U map[string]any `json:"usage"`
	}
	anthropic := anthropicAnswer{}
	anthropic.Usage.InputTokens, anthropic.Usage.OutputTokens = 900, 120
	gemini := geminiAnswer{UsageMetadata: &struct {
		PromptTokenCount int32
		TotalTokenCount  int32
	}{70, 77}}
	negative := anthropicAnswer{}
	negative.Usage.InputTokens, negative.Usage.OutputTokens = -1, 5
	for name, tc := range map[string]struct {
		answer any
		want   int
	}{
		"struct with a total":        {openAIAnswer{Usage: openAIUsage{1000, 234, 1234}}, 1234},
		"pointer to a struct":        {&openAIAnswer{Usage: openAIUsage{50, 7, 57}}, 57},
		"input and output":           {anthropic, 1020},
		"usageMetadata":              {gemini, 77},
		"a nil usage pointer":        {geminiAnswer{}, 0},
		"a json tag":                 {taggedAnswer{U: map[string]any{"total_tokens": 9}}, 9},
		"a negative member":          {negative, 0},
		"a fraction":                 {map[string]any{"usage": map[string]any{"total_tokens": 1.5}}, 0},
		"a typed map":                {map[string]map[string]int{"usage": {"prompt_tokens": 3, "completion_tokens": 4}}, 7},
		"a text":                     {"usage", 0},
		"a number":                   {42, 0},
		"total wins over the parts":  {map[string]any{"usage": map[string]any{"total_tokens": 5, "input_tokens": 100, "output_tokens": 100}}, 5},
		"a bad total, then the sum":  {map[string]any{"usage": map[string]any{"total_tokens": "many", "input_tokens": 2, "output_tokens": 3}}, 5},
		"one of two members missing": {map[string]any{"usage": map[string]any{"input_tokens": 2}}, 0},
	} {
		if got := TokensFromUsage(tc.answer); got != tc.want {
			t.Errorf("%s: tokens = %d, want %d", name, got, tc.want)
		}
	}
}

var usageCall = regexp.MustCompile(`^(track|flush)\((\d*)\)$`)

func TestContractUsageTrackingSequence(t *testing.T) {
	var vector usageVector
	loadVector(t, "usage-tracking.json", &vector)
	if len(vector.Sequence.Steps) < 7 {
		t.Fatalf("%d steps", len(vector.Sequence.Steps))
	}
	server := &usageServer{}
	agent, clock := trackingAgent(t, server, true)
	ctx := context.Background()

	for index, step := range vector.Sequence.Steps {
		clock.set(step.T)
		before := server.count()
		if step.Request != nil {
			server.mu.Lock()
			server.statuses = []int{step.AnswerStatus}
			server.mu.Unlock()
		}
		call := usageCall.FindStringSubmatch(step.Call)
		if call == nil {
			t.Fatalf("step %d: call %q", index, step.Call)
		}
		if call[1] == "track" {
			tokens, _ := strconv.Atoi(call[2])
			// A failed report is never an error of TrackUsage.
			if err := agent.TrackUsage(ctx, tokens, 0); err != nil {
				t.Errorf("step %d: TrackUsage: %v", index, err)
			}
		} else {
			result, err := agent.FlushUsage(ctx)
			switch {
			case step.Request == nil && (result != nil || err != nil):
				t.Errorf("step %d: FlushUsage with nothing pending = %v, %v", index, result, err)
			case step.Request != nil && step.AnswerStatus == 200 && (err != nil || result == nil):
				t.Errorf("step %d: FlushUsage = %v, %v", index, result, err)
			}
		}

		sent := server.count() - before
		if step.Request == nil {
			if sent != 0 {
				t.Errorf("step %d (%s at t=%d): %d requests, want none", index, step.Call, step.T, sent)
			}
		} else {
			if sent != 1 {
				t.Fatalf("step %d (%s at t=%d): %d requests, want 1", index, step.Call, step.T, sent)
			}
			if got := server.reports[len(server.reports)-1]; !reflect.DeepEqual(got, *step.Request) {
				t.Errorf("step %d: body = %v, want %v", index, got, *step.Request)
			}
		}
		if tokens, _ := agent.PendingUsage(); tokens != step.PendingTokens {
			t.Errorf("step %d (%s at t=%d): pending tokens = %d, want %d", index, step.Call, step.T, tokens, step.PendingTokens)
		}
	}
}

func TestContractUsageSwitch(t *testing.T) {
	var vector usageVector
	loadVector(t, "usage-tracking.json", &vector)
	if vector.Switch.Env != EnvReportUsage || vector.Switch.Default {
		t.Fatalf("switch = %+v", vector.Switch)
	}
	newAgent := func(t *testing.T, option bool) *Agent {
		agent, err := NewAgent(AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp", ClientID: "c", ClientSecret: "s", ReportUsage: option})
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	// Off unless the developer switches it on.
	if newAgent(t, false).usage.on {
		t.Error("tracking is on by default")
	}
	if !newAgent(t, true).usage.on {
		t.Error("AgentConfig.ReportUsage does not switch tracking on")
	}
	for _, value := range vector.Switch.EnvValuesOn {
		t.Setenv(EnvReportUsage, value)
		if !newAgent(t, false).usage.on {
			t.Errorf("%s=%q does not switch tracking on", EnvReportUsage, value)
		}
	}
	for _, value := range append(vector.Switch.EnvValuesOff, " true", "enabled", "2") {
		t.Setenv(EnvReportUsage, value)
		if newAgent(t, false).usage.on {
			t.Errorf("%s=%q switches tracking on", EnvReportUsage, value)
		}
	}
}

func TestUsageTrackingSwitchedOff(t *testing.T) {
	server := &usageServer{}
	agent, clock := trackingAgent(t, server, false)
	ctx := context.Background()

	for _, seconds := range []int{0, 61, 500} {
		clock.set(seconds)
		if err := agent.TrackUsage(ctx, 200_000, 1.5); err != nil {
			t.Fatalf("TrackUsage: %v", err)
		}
	}
	if tokens, cost := agent.PendingUsage(); tokens != 0 || cost != 0 {
		t.Errorf("a total is kept with tracking off: %d, %v", tokens, cost)
	}
	if result, err := agent.FlushUsage(ctx); result != nil || err != nil {
		t.Errorf("FlushUsage = %v, %v", result, err)
	}
	if server.count() != 0 || server.other != 0 {
		t.Errorf("requests with tracking off: %d reports, %d others", server.count(), server.other)
	}

	// A mistake shows in development, also with the switch off.
	for _, on := range []bool{false, true} {
		agent, _ := trackingAgent(t, server, on)
		for name, call := range map[string]func() error{
			"negative tokens": func() error { return agent.TrackUsage(ctx, -1, 0) },
			"negative cost":   func() error { return agent.TrackUsage(ctx, 10, -0.01) },
		} {
			var verr *ValidationError
			if err := call(); !errors.As(err, &verr) || !errors.Is(err, ErrValidation) {
				t.Errorf("%s (on=%v): %v, want a ValidationError", name, on, err)
			}
		}
		if tokens, _ := agent.PendingUsage(); tokens != 0 {
			t.Errorf("a refused count was added: %d", tokens)
		}
	}

	// The explicit report does not depend on the switch.
	if _, err := agent.ReportUsage(ctx, 10, 0); err != nil || server.count() != 1 {
		t.Errorf("ReportUsage with tracking off: %v, %d reports", err, server.count())
	}
}

func TestUsageTrackingReportRules(t *testing.T) {
	ctx := context.Background()

	t.Run("100000 pending tokens are reported at once, with the cost", func(t *testing.T) {
		server := &usageServer{}
		agent, _ := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 60_000, 0.25)
		if server.count() != 0 {
			t.Fatal("reported before the limit")
		}
		_ = agent.TrackUsage(ctx, 40_000, 0.5)
		if server.count() != 1 || !reflect.DeepEqual(server.reports[0], map[string]any{"tokens": float64(100_000), "cost_usd": 0.75}) {
			t.Errorf("reports = %v", server.reports)
		}
		if tokens, cost := agent.PendingUsage(); tokens != 0 || cost != 0 {
			t.Errorf("pending after a report: %d, %v", tokens, cost)
		}
	})

	t.Run("a report is never sent with tokens 0 and cost 0", func(t *testing.T) {
		server := &usageServer{}
		agent, clock := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 0, 0)
		clock.set(120)
		_ = agent.TrackUsage(ctx, 0, 0)
		if result, err := agent.FlushUsage(ctx); result != nil || err != nil {
			t.Errorf("FlushUsage = %v, %v", result, err)
		}
		if server.count() != 0 {
			t.Errorf("%d reports", server.count())
		}
	})

	t.Run("a cost alone is reported", func(t *testing.T) {
		server := &usageServer{}
		agent, _ := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 0, 0.04)
		result, err := agent.FlushUsage(ctx)
		if err != nil || result == nil || !reflect.DeepEqual(server.reports[0], map[string]any{"tokens": float64(0), "cost_usd": 0.04}) {
			t.Errorf("FlushUsage = %v, %v; reports = %v", result, err, server.reports)
		}
	})

	t.Run("after a failed report the agent waits 60 seconds", func(t *testing.T) {
		server := &usageServer{statuses: []int{503}}
		agent, clock := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 100, 0)
		clock.set(60)
		if err := agent.TrackUsage(ctx, 1, 0); err != nil { // due: fails with 503
			t.Errorf("TrackUsage after a failed report: %v", err)
		}
		clock.set(119)
		_ = agent.TrackUsage(ctx, 1, 0) // 59 seconds after the failure: no try
		if server.count() != 1 {
			t.Fatalf("%d reports, want 1", server.count())
		}
		if tokens, _ := agent.PendingUsage(); tokens != 102 {
			t.Errorf("pending = %d, want 102", tokens)
		}
		clock.set(120)
		_ = agent.TrackUsage(ctx, 1, 0)
		if server.count() != 2 || server.reports[1]["tokens"] != float64(103) {
			t.Errorf("reports = %v", server.reports)
		}
		if tokens, _ := agent.PendingUsage(); tokens != 0 {
			t.Errorf("pending = %d", tokens)
		}
	})

	t.Run("FlushUsage returns the error and keeps the total", func(t *testing.T) {
		server := &usageServer{statuses: []int{500, 429}}
		agent, _ := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 100, 0.5)
		for i := 0; i < 2; i++ {
			// It always tries, also directly after a failure.
			if result, err := agent.FlushUsage(ctx); err == nil || result != nil {
				t.Errorf("FlushUsage %d = %v, %v", i, result, err)
			}
		}
		if tokens, cost := agent.PendingUsage(); tokens != 100 || cost != 0.5 || server.count() != 2 {
			t.Errorf("pending = %d, %v after %d reports", tokens, cost, server.count())
		}
	})

	t.Run("a 400 answer drops the total", func(t *testing.T) {
		server := &usageServer{statuses: []int{400}}
		agent, _ := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 100, 0)
		_, err := agent.FlushUsage(ctx)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 {
			t.Errorf("FlushUsage: %v", err)
		}
		if tokens, _ := agent.PendingUsage(); tokens != 0 {
			t.Errorf("pending = %d after a 400 answer", tokens)
		}
		if result, err := agent.FlushUsage(ctx); result != nil || err != nil || server.count() != 1 {
			t.Errorf("the dropped total was sent again: %v, %v, %d reports", result, err, server.count())
		}
	})

	t.Run("a network failure keeps the total", func(t *testing.T) {
		server := &usageServer{}
		agent, _ := trackingAgent(t, server, true)
		if _, err := agent.Authenticate(ctx); err != nil {
			t.Fatal(err)
		}
		_ = agent.TrackUsage(ctx, 100, 0)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := agent.FlushUsage(cancelled); err == nil {
			t.Error("FlushUsage with a cancelled context returned no error")
		}
		if tokens, _ := agent.PendingUsage(); tokens != 100 {
			t.Errorf("pending = %d", tokens)
		}
	})

	t.Run("the budget of the answer is the agent's budget", func(t *testing.T) {
		server := &usageServer{budget: map[string]any{"exhausted": true, "max_tokens_per_day": 1000, "tokens_used_today": 1000}}
		agent, _ := trackingAgent(t, server, true)
		_ = agent.TrackUsage(ctx, 1000, 0)
		result, err := agent.FlushUsage(ctx)
		if err != nil || result == nil || result.Budget == nil || !result.Budget.Exhausted() {
			t.Fatalf("FlushUsage = %+v, %v", result, err)
		}
	})

	t.Run("calls at the same time lose no usage", func(t *testing.T) {
		server := &usageServer{}
		agent, _ := trackingAgent(t, server, true)
		var wait sync.WaitGroup
		for i := 0; i < 40; i++ {
			wait.Add(1)
			go func() {
				defer wait.Done()
				_ = agent.TrackUsage(ctx, 30_000, 0)
			}()
		}
		wait.Wait()
		if _, err := agent.FlushUsage(ctx); err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, report := range server.reports {
			total += int(report["tokens"].(float64))
		}
		if total != 40*30_000 {
			t.Errorf("reported %d tokens, want %d", total, 40*30_000)
		}
	})
}
