package lumoauth

// Conformance with the call_cases of sdk-contract/vectors/approval-require.json:
// an approval that is bound to one exact call, the redemption inside
// Require, and the two typed 429 errors.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type approvalCallAnswer struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body"`
}

func (a *approvalCallAnswer) write(w http.ResponseWriter) {
	for name, value := range a.Headers {
		w.Header().Set(name, value)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body)
}

type approvalCallCase struct {
	Name  string `json:"name"`
	Input struct {
		TaskID               string         `json:"task_id"`
		Reason               string         `json:"reason"`
		AuthorizationDetails map[string]any `json:"authorization_details"`
		Redeem               *bool          `json:"redeem"`
		Call                 *struct {
			Name       string         `json:"name"`
			NameLength int            `json:"name_length"`
			Arguments  map[string]any `json:"arguments"`
		} `json:"call"`
	} `json:"input"`
	Digest         string              `json:"digest"`
	CreateDetails  json.RawMessage     `json:"create_body_authorization_details"`
	RedeemBody     json.RawMessage     `json:"redeem_body"`
	CreateAnswer   *approvalCallAnswer `json:"create_answer"`
	RedeemAnswer   *approvalCallAnswer `json:"redeem_answer"`
	Raises         string              `json:"raises"`
	Code           string              `json:"code"`
	RetryAfter     int                 `json:"retry_after"`
	LimitID        string              `json:"limit_id"`
	Requests       *int                `json:"requests"`
	RedeemRequests *int                `json:"redeem_requests"`
}

// approvalCallServer answers create, status and redeem, and keeps the bodies.
type approvalCallServer struct {
	mu            sync.Mutex
	requests      int
	createBodies  []map[string]json.RawMessage
	redeemBodies  []json.RawMessage
	createAnswer  *approvalCallAnswer
	redeemAnswer  *approvalCallAnswer
	redeemedCalls int
}

func (s *approvalCallServer) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/redeem"):
		s.redeemBodies = append(s.redeemBodies, raw)
		s.redeemedCalls++
		if s.redeemAnswer != nil {
			s.redeemAnswer.write(w)
			return
		}
		writeJSON(w, 200, map[string]any{
			"redeemed": true, "use": 1, "max_uses": 1, "uses_remaining": 0, "expires_at": "2026-12-24T15:25:00+00:00",
		})
	case r.Method == http.MethodPost:
		var body map[string]json.RawMessage
		_ = json.Unmarshal(raw, &body)
		s.createBodies = append(s.createBodies, body)
		if s.createAnswer != nil {
			s.createAnswer.write(w)
			return
		}
		writeJSON(w, 201, map[string]any{"approval_token": "tok_1", "status": "pending", "max_uses": 1})
	default:
		writeJSON(w, 200, map[string]any{"status": "approved", "approval_token": "tok_1"})
	}
}

// jsonEqual compares two JSON texts as values.
func jsonEqual(t *testing.T, got, want []byte) bool {
	t.Helper()
	var left, right any
	if err := json.Unmarshal(got, &left); err != nil {
		return false
	}
	if err := json.Unmarshal(want, &right); err != nil {
		t.Fatalf("the expected JSON does not parse: %v", err)
	}
	return reflect.DeepEqual(left, right)
}

func TestContractApprovalCallCases(t *testing.T) {
	var vector struct {
		CallCases []approvalCallCase `json:"call_cases"`
	}
	loadVector(t, "approval-require.json", &vector)
	if len(vector.CallCases) < 10 {
		t.Fatalf("approval-require.json has %d call_cases, want at least 10", len(vector.CallCases))
	}

	for _, tc := range vector.CallCases {
		t.Run(tc.Name, func(t *testing.T) {
			params := ApprovalParams{TaskID: tc.Input.TaskID, Reason: tc.Input.Reason}
			if params.TaskID == "" {
				// The cases of a create answer name no input.
				params.TaskID, params.Reason = "task-1", "A reason"
			}
			var detailsBefore []byte
			if tc.Input.AuthorizationDetails != nil {
				params.AuthorizationDetails = tc.Input.AuthorizationDetails
				detailsBefore, _ = json.Marshal(tc.Input.AuthorizationDetails)
			}
			if call := tc.Input.Call; call != nil {
				name := call.Name
				if call.NameLength > 0 {
					name = strings.Repeat("n", call.NameLength)
				}
				var arguments any
				if call.Arguments != nil {
					arguments = call.Arguments
				}
				params.Call = &ActionCall{Name: name, Arguments: arguments}
				if tc.Digest != "" {
					if digest, err := CallDigest(name, arguments); err != nil || digest != tc.Digest {
						t.Errorf("CallDigest = %s (%v), want %s", digest, err, tc.Digest)
					}
				}
			}
			opts := &WaitOptions{PollInterval: time.Millisecond, Timeout: 2 * time.Second}
			if tc.Input.Redeem != nil && !*tc.Input.Redeem {
				opts.NoRedeem = true
			}

			server := &approvalCallServer{createAnswer: tc.CreateAnswer, redeemAnswer: tc.RedeemAnswer}
			client, _ := newTestClient(t, server.handle, WithAccessToken("agent-token"))
			result, err := client.Approvals.Require(context.Background(), params, opts)

			// The caller's object is never changed.
			if detailsBefore != nil {
				if after, _ := json.Marshal(tc.Input.AuthorizationDetails); string(after) != string(detailsBefore) {
					t.Errorf("the caller's authorization details changed: %s", after)
				}
			}
			if tc.Requests != nil && server.requests != *tc.Requests {
				t.Errorf("%d requests, want %d", server.requests, *tc.Requests)
			}

			if tc.Raises != "" {
				sentinels := map[string]error{
					"LumoAuthValidationError":              ErrValidation,
					"LumoAuthApiError":                     ErrAPI,
					"LumoAuthLimitExceededError":           ErrLimitExceeded,
					"LumoAuthTooManyPendingApprovalsError": ErrTooManyPendingApprovals,
				}
				sentinel, known := sentinels[tc.Raises]
				if !known {
					t.Fatalf("the test has no sentinel for %s", tc.Raises)
				}
				if !errors.Is(err, sentinel) || result != nil {
					t.Fatalf("result = %+v, err = %v (%T); want an error that matches %s", result, err, err, tc.Raises)
				}
				if tc.Code != "" && ErrorCode(err) != tc.Code {
					t.Errorf("code = %q, want %q", ErrorCode(err), tc.Code)
				}
				var answerBody struct {
					Description string `json:"error_description"`
					Scope       string `json:"scope"`
					MaxPending  int    `json:"max_pending"`
					Pending     int    `json:"pending"`
				}
				for _, answer := range []*approvalCallAnswer{tc.CreateAnswer, tc.RedeemAnswer} {
					if answer != nil {
						_ = json.Unmarshal(answer.Body, &answerBody)
					}
				}
				if answerBody.Description != "" && err.Error() != answerBody.Description {
					t.Errorf("message = %q, want the server's %q", err, answerBody.Description)
				}
				switch tc.Raises {
				case "LumoAuthLimitExceededError":
					var limit *LimitError
					if !errors.As(err, &limit) || !errors.Is(err, ErrRateLimited) || StatusCode(err) != 429 {
						t.Fatalf("err = %v: no *LimitError, or not a rate limit", err)
					}
					if limit.RetryAfter != time.Duration(tc.RetryAfter)*time.Second || limit.Limit["limit_id"] != tc.LimitID {
						t.Errorf("limit = %+v, retry after %v", limit.Limit, limit.RetryAfter)
					}
					if limit.Limit["max_amount"] != "500.00" || limit.Message != answerBody.Description {
						t.Errorf("the limit object or the message changed: %+v, %q", limit.Limit, limit.Message)
					}
				case "LumoAuthTooManyPendingApprovalsError":
					var pending *PendingApprovalsError
					if !errors.As(err, &pending) || !errors.Is(err, ErrRateLimited) || StatusCode(err) != 429 {
						t.Fatalf("err = %v: no *PendingApprovalsError, or not a rate limit", err)
					}
					if pending.RetryAfter != time.Duration(tc.RetryAfter)*time.Second || pending.Scope != answerBody.Scope ||
						pending.MaxPending != answerBody.MaxPending || pending.Pending != answerBody.Pending {
						t.Errorf("pending = %+v", pending)
					}
				}
				if tc.RedeemAnswer != nil && server.redeemedCalls != 1 {
					t.Errorf("%d redemption requests, want exactly 1: a refused redemption is not repeated", server.redeemedCalls)
				}
				return
			}

			if err != nil {
				t.Fatalf("Require: %v", err)
			}
			// The create body.
			if len(server.createBodies) != 1 {
				t.Fatalf("%d create requests", len(server.createBodies))
			}
			sent, present := server.createBodies[0]["authorization_details"]
			switch {
			case tc.CreateDetails == nil:
				// The case does not state the member: the caller's object
				// goes out as it is.
				if before := detailsBefore; before != nil && (!present || !jsonEqual(t, sent, before)) {
					t.Errorf("authorization_details = %s, want the caller's %s", sent, before)
				}
			case string(tc.CreateDetails) == "null":
				if present {
					t.Errorf("authorization_details was sent: %s", sent)
				}
			case !present || !jsonEqual(t, sent, tc.CreateDetails):
				t.Errorf("authorization_details = %s, want %s", sent, tc.CreateDetails)
			}

			// The redemption.
			wantRedeems := 1
			if tc.RedeemRequests != nil {
				wantRedeems = *tc.RedeemRequests
			}
			if server.redeemedCalls != wantRedeems {
				t.Fatalf("%d redemption requests, want %d", server.redeemedCalls, wantRedeems)
			}
			if wantRedeems == 0 {
				if result.Redemption != nil {
					t.Errorf("a redemption without a request: %+v", result.Redemption)
				}
			} else {
				if !jsonEqual(t, server.redeemBodies[0], tc.RedeemBody) {
					t.Errorf("redeem body = %s, want %s", server.redeemBodies[0], tc.RedeemBody)
				}
				if r := result.Redemption; r == nil || r.Use != 1 || r.MaxUses != 1 || r.UsesRemaining != 0 || r.ExpiresAt == "" {
					t.Errorf("the result carries no redemption: %+v", result.Redemption)
				}
			}

			// RequestAndWait sends the same create body and never redeems.
			second := &approvalCallServer{}
			client, _ = newTestClient(t, second.handle, WithAccessToken("agent-token"))
			waited, err := client.Approvals.RequestAndWait(context.Background(), params, opts)
			if err != nil || !waited.Approved() || waited.Redemption != nil || second.redeemedCalls != 0 {
				t.Errorf("RequestAndWait = %+v, %v; %d redemption requests", waited, err, second.redeemedCalls)
			}
			if again, present := second.createBodies[0]["authorization_details"]; present && !jsonEqual(t, again, sent) {
				t.Errorf("RequestAndWait sent other authorization details: %s", again)
			}
		})
	}
}

// What the vector leaves to each SDK: the caller's own digest, a name and
// arguments that are not valid, and facts that are a struct.
func TestApprovalCallDetails(t *testing.T) {
	arguments := map[string]any{"to": "cfo@example.com", "subject": "Q4"}
	digest, err := CallDigest("send_email", arguments)
	if err != nil {
		t.Fatal(err)
	}
	wait := &WaitOptions{PollInterval: time.Millisecond, Timeout: 2 * time.Second}
	base := ApprovalParams{TaskID: "t", Reason: "r"}

	// The caller's own digest, without Call, is what the redemption states.
	server := &approvalCallServer{}
	client, _ := newTestClient(t, server.handle, WithAccessToken("agent-token"))
	params := base
	params.AuthorizationDetails = map[string]any{"type": "send_email", "call_sha256": digest}
	if _, err := client.Approvals.Require(context.Background(), params, wait); err != nil {
		t.Fatalf("Require: %v", err)
	}
	if !jsonEqual(t, server.redeemBodies[0], []byte(`{"call_sha256":"`+digest+`"}`)) {
		t.Errorf("redeem body = %s", server.redeemBodies[0])
	}

	// The same digest in the details and in Call is accepted. A struct keeps
	// the spelling of its amount.
	type facts struct {
		Type       string          `json:"type"`
		Amount     json.RawMessage `json:"amount"`
		Currency   string          `json:"currency"`
		CallSHA256 string          `json:"call_sha256,omitempty"`
	}
	server = &approvalCallServer{}
	client, _ = newTestClient(t, server.handle, WithAccessToken("agent-token"))
	params = base
	params.Call = &ActionCall{Name: "send_email", Arguments: arguments}
	params.AuthorizationDetails = facts{Type: "refunds", Amount: json.RawMessage(`"50.00"`), Currency: "USD"}
	if _, err := client.Approvals.Create(context.Background(), params); err != nil {
		t.Fatalf("Create: %v", err)
	}
	sent := string(server.createBodies[0]["authorization_details"])
	if !strings.Contains(sent, `"amount":"50.00"`) || !strings.Contains(sent, `"call_sha256":"`+digest+`"`) {
		t.Errorf("authorization_details = %s", sent)
	}
	params.AuthorizationDetails = facts{Type: "refunds", Amount: json.RawMessage(`"50.00"`), Currency: "USD", CallSHA256: digest}
	if _, err := client.Approvals.Create(context.Background(), params); err != nil {
		t.Errorf("the same digest twice: %v", err)
	}

	// Input that is refused before any request, by all three calls.
	server = &approvalCallServer{}
	client, _ = newTestClient(t, server.handle, WithAccessToken("agent-token"))
	for name, change := range map[string]func(*ApprovalParams){
		"an empty name":          func(p *ApprovalParams) { p.Call = &ActionCall{Arguments: arguments} },
		"arguments as a list":    func(p *ApprovalParams) { p.Call = &ActionCall{Name: "send_email", Arguments: []string{"a"}} },
		"arguments as text":      func(p *ApprovalParams) { p.Call = &ActionCall{Name: "send_email", Arguments: "a"} },
		"arguments without JSON": func(p *ApprovalParams) { p.Call = &ActionCall{Name: "send_email", Arguments: make(chan int)} },
		"a digest that is a number": func(p *ApprovalParams) {
			p.Call = &ActionCall{Name: "send_email", Arguments: arguments}
			p.AuthorizationDetails = map[string]any{"type": "send_email", "call_sha256": 7}
		},
		"details that are a list": func(p *ApprovalParams) { p.AuthorizationDetails = []string{"a"} },
	} {
		params := base
		change(&params)
		for callName, call := range map[string]func() (*ApprovalResult, error){
			"Create":  func() (*ApprovalResult, error) { return client.Approvals.Create(context.Background(), params) },
			"Require": func() (*ApprovalResult, error) { return client.Approvals.Require(context.Background(), params, wait) },
			"RequestAndWait": func() (*ApprovalResult, error) {
				return client.Approvals.RequestAndWait(context.Background(), params, wait)
			},
		} {
			if result, err := call(); !errors.Is(err, ErrValidation) || result != nil {
				t.Errorf("%s/%s: result = %+v, err = %v", name, callName, result, err)
			}
		}
	}
	if server.requests != 0 {
		t.Errorf("%d requests were sent for invalid input", server.requests)
	}
}

// OnCreated gets the answer of the create call once, before the wait, so
// that the caller can show the page where the owner answers.
func TestApprovalOnCreated(t *testing.T) {
	server := &approvalCallServer{createAnswer: &approvalCallAnswer{Status: 201, Body: json.RawMessage(
		`{"approval_token":"tok_1","status":"pending","delivery":["inbox"],"approval_url":"https://lumo.test/account/agent-approvals/tok_1"}`)}}
	client, _ := newTestClient(t, server.handle, WithAccessToken("agent-token"))
	params := ApprovalParams{TaskID: "t", Reason: "r"}
	for name, call := range map[string]func(*WaitOptions) (*ApprovalResult, error){
		"Require": func(o *WaitOptions) (*ApprovalResult, error) {
			return client.Approvals.Require(context.Background(), params, o)
		},
		"RequestAndWait": func(o *WaitOptions) (*ApprovalResult, error) {
			return client.Approvals.RequestAndWait(context.Background(), params, o)
		},
	} {
		var shown []ApprovalResult
		result, err := call(&WaitOptions{PollInterval: time.Millisecond, Timeout: 2 * time.Second, OnCreated: func(created ApprovalResult) {
			shown = append(shown, created)
		}})
		if err != nil || !result.Approved() {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		if len(shown) != 1 || shown[0].Status != ApprovalPending || shown[0].ApprovalURL != "https://lumo.test/account/agent-approvals/tok_1" {
			t.Errorf("%s: OnCreated got %+v", name, shown)
		}
	}

	// A request that was not delivered has nothing to show.
	server = &approvalCallServer{createAnswer: &approvalCallAnswer{Status: 202, Body: json.RawMessage(`{"status":"email_fallback_sent"}`)}}
	client, _ = newTestClient(t, server.handle, WithAccessToken("agent-token"))
	called := false
	_, err := client.Approvals.Require(context.Background(), params, &WaitOptions{OnCreated: func(ApprovalResult) { called = true }})
	if !errors.Is(err, ErrApprovalNotDelivered) || called {
		t.Errorf("not delivered: err = %v, OnCreated called = %v", err, called)
	}

	// The Ask answer carries the id of its action record.
	var answer AgentAskResult
	if err := json.Unmarshal([]byte(`{"allowed":true,"action_id":"act_5f2c0e9a7b3d4c1e8f6a2b1c"}`), &answer); err != nil ||
		answer.ActionID != "act_5f2c0e9a7b3d4c1e8f6a2b1c" {
		t.Errorf("ask answer = %+v, %v", answer, err)
	}
}

// A failed redemption inside Require is never a result, and never a second
// request.
func TestRequireFailsClosedWhenTheRedemptionFails(t *testing.T) {
	wait := &WaitOptions{PollInterval: time.Millisecond, Timeout: 2 * time.Second}
	for name, answer := range map[string]*approvalCallAnswer{
		"200 with redeemed false":   {Status: 200, Body: json.RawMessage(`{"redeemed":false}`)},
		"200 with redeemed as text": {Status: 200, Body: json.RawMessage(`{"redeemed":"true"}`)},
		"201":                       {Status: 201, Body: json.RawMessage(`{"redeemed":true}`)},
		"404 from an older server":  {Status: 404, Body: json.RawMessage(`{"error":"not_found"}`)},
		"429 limit_exceeded": {Status: 429, Headers: map[string]string{"Retry-After": "60"},
			Body: json.RawMessage(`{"redeemed":false,"error":"limit_exceeded","limit":{"limit_id":"lim_1"}}`)},
		"503": {Status: 503, Body: json.RawMessage(`{"redeemed":false,"error":"temporarily_unavailable"}`)},
	} {
		server := &approvalCallServer{redeemAnswer: answer}
		client, _ := newTestClient(t, server.handle, WithAccessToken("agent-token"))
		result, err := client.Approvals.Require(context.Background(), ApprovalParams{TaskID: "t", Reason: "r"}, wait)
		if err == nil || result != nil {
			t.Errorf("%s: result = %+v, err = %v; want an error and no result", name, result, err)
		}
		if server.redeemedCalls != 1 {
			t.Errorf("%s: %d redemption requests, want 1", name, server.redeemedCalls)
		}
		if name == "429 limit_exceeded" {
			var limit *LimitError
			if !errors.As(err, &limit) || limit.RetryAfter != time.Minute || limit.Limit["limit_id"] != "lim_1" {
				t.Errorf("%s: err = %v", name, err)
			}
		}
	}
}
