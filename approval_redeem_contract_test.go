package lumoauth

// Conformance with the create_cases and redeem_cases of
// sdk-contract/vectors/approval-require.json: the owner form, the facts of
// an action, and the redemption of an approval before the action.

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

type approvalCreateCase struct {
	Name         string          `json:"name"`
	Input        map[string]any  `json:"input"`
	Body         map[string]any  `json:"body"`
	AnswerStatus int             `json:"answer_status"`
	Answer       json.RawMessage `json:"answer"`
	Result       json.RawMessage `json:"result"`
}

// approvalParamsOf builds the parameters of a create case.
func approvalParamsOf(t *testing.T, input map[string]any) ApprovalParams {
	t.Helper()
	params := ApprovalParams{}
	for name, value := range input {
		switch name {
		case "task_id":
			params.TaskID = value.(string)
		case "reason":
			params.Reason = value.(string)
		case "impact":
			params.Impact = ApprovalImpact(value.(string))
		case "on_behalf_of":
			params.OnBehalfOf = value.(string)
		case "expires_in":
			params.ExpiresIn = int(value.(float64))
		case "authorization_details":
			params.AuthorizationDetails = value
		default:
			t.Fatalf("the test does not know the input member %q", name)
		}
	}
	return params
}

func TestContractApprovalCreateCases(t *testing.T) {
	var vector struct {
		CreateCases []approvalCreateCase `json:"create_cases"`
	}
	loadVector(t, "approval-require.json", &vector)
	if len(vector.CreateCases) < 4 {
		t.Fatalf("%d create cases", len(vector.CreateCases))
	}
	for _, tc := range vector.CreateCases {
		t.Run(tc.Name, func(t *testing.T) {
			var bodies []map[string]any
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var body map[string]any
				_ = json.Unmarshal(raw, &body)
				bodies = append(bodies, body)
				if len(tc.Answer) > 0 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.AnswerStatus)
					_, _ = w.Write(tc.Answer)
					return
				}
				writeJSON(w, 201, map[string]any{"approval_token": "tok_x", "status": "pending"})
			}, WithAccessToken("agent-token"))

			result, err := client.Approvals.Create(context.Background(), approvalParamsOf(t, tc.Input))

			var outcome string
			// The vector exempts Go here: "" is the zero value and means "not given".
			goSendsNoMember := tc.Name == "empty on_behalf_of"
			if json.Unmarshal(tc.Result, &outcome) == nil && strings.HasPrefix(outcome, "raise") && !goSendsNoMember {
				if !errors.Is(err, ErrValidation) || result != nil || len(bodies) != 0 {
					t.Fatalf("result = %+v, err = %v, %d requests; want a ValidationError before any request", result, err, len(bodies))
				}
				return
			}
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if len(bodies) != 1 {
				t.Fatalf("%d requests", len(bodies))
			}
			if tc.Body != nil {
				if !reflect.DeepEqual(bodies[0], tc.Body) {
					got, _ := json.Marshal(bodies[0])
					want, _ := json.Marshal(tc.Body)
					t.Errorf("body:\n got %s\nwant %s", got, want)
				}
			} else if _, sent := bodies[0]["on_behalf_of"]; sent {
				// The empty value means "not given" in Go.
				t.Errorf("an empty OnBehalfOf was sent: %v", bodies[0])
			}

			var want struct {
				Token       string   `json:"token"`
				Delivery    []string `json:"delivery"`
				ApprovalURL string   `json:"approval_url"`
				MaxUses     int      `json:"max_uses"`
			}
			if json.Unmarshal(tc.Result, &want) == nil && want.Token != "" {
				if result.Token != want.Token || !reflect.DeepEqual(result.Delivery, want.Delivery) ||
					result.ApprovalURL != want.ApprovalURL || result.MaxUses != want.MaxUses {
					t.Errorf("result = %+v, want %+v", result, want)
				}
				if result.ExpiresIn != 120 {
					t.Errorf("ExpiresIn = %d", result.ExpiresIn)
				}
			}
		})
	}
}

// The facts are sent as the caller wrote them, and other values that are
// not one JSON object are refused before any request.
func TestApprovalAuthorizationDetails(t *testing.T) {
	var raw []byte
	requests := 0
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		raw, _ = io.ReadAll(r.Body)
		writeJSON(w, 201, map[string]any{
			"approval_token": "tok_1", "status": "pending", "max_uses": 3,
			"authorization_details": map[string]any{"type": "refunds", "amount": "50.00", "max_uses": 3},
		})
	}, WithAccessToken("agent-token"))

	type refund struct {
		Type    string   `json:"type"`
		Actions []string `json:"actions"`
		Amount  string   `json:"amount"`
	}
	result, err := client.Approvals.Create(context.Background(), ApprovalParams{
		TaskID: "refund-1", Reason: "Refund", AuthorizationDetails: refund{Type: "refunds", Actions: []string{"create"}, Amount: "50.00"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The amount stays the string "50.00".
	if !strings.Contains(string(raw), `"authorization_details":{"type":"refunds","actions":["create"],"amount":"50.00"}`) {
		t.Errorf("body = %s", raw)
	}
	if result.MaxUses != 3 || result.AuthorizationDetails["amount"] != "50.00" {
		t.Errorf("result = %+v", result)
	}

	requests = 0
	for name, details := range map[string]any{
		"a list":   []any{map[string]any{"type": "refunds"}},
		"a number": 5,
		"a func":   func() {},
		"a string": "refunds",
	} {
		_, err := client.Approvals.Create(context.Background(), ApprovalParams{TaskID: "t", Reason: "r", AuthorizationDetails: details})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := client.Approvals.Create(context.Background(), ApprovalParams{TaskID: "t", Reason: "r", ExpiresIn: -1}); !errors.Is(err, ErrValidation) {
		t.Errorf("a negative ExpiresIn: %v", err)
	}
	if requests != 0 {
		t.Errorf("%d requests for input that is not valid", requests)
	}
}

// The status result holds what is left of the approval, and Require waits
// for the life that the caller asked for.
func TestApprovalStatusUsesAndWait(t *testing.T) {
	var mu sync.Mutex
	polls := 0
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if answerRedeem(w, r) {
			return
		}
		if r.Method == http.MethodPost {
			writeJSON(w, 201, map[string]any{"approval_token": "tok_1", "status": "pending", "delivery": []string{"inbox"}})
			return
		}
		mu.Lock()
		polls++
		count := polls
		mu.Unlock()
		if count < 3 {
			writeJSON(w, 200, map[string]any{"status": "pending", "max_uses": 2, "uses_remaining": 2})
			return
		}
		writeJSON(w, 200, map[string]any{
			"status": "approved", "max_uses": 2, "uses_remaining": 0, "redeemable_until": "2026-12-24T15:20:00+00:00",
		})
	}, WithAccessToken("agent-token"))

	status, err := client.Approvals.Status(context.Background(), "tok_1")
	if err != nil || status.MaxUses != 2 || status.UsesRemaining == nil || *status.UsesRemaining != 2 || status.RedeemableUntil != "" {
		t.Fatalf("status = %+v, %v", status, err)
	}

	// The owner form, with a life of two seconds: the wait is that long
	// when WaitOptions names no timeout.
	started := time.Now()
	result, err := client.Approvals.Require(context.Background(),
		ApprovalParams{TaskID: "t", Reason: "r", ExpiresIn: 2}, &WaitOptions{PollInterval: time.Millisecond})
	if err != nil {
		t.Fatalf("Require: %v", err)
	}
	if result.UsesRemaining == nil || *result.UsesRemaining != 0 || result.RedeemableUntil != "2026-12-24T15:20:00+00:00" {
		t.Errorf("result = %+v", result)
	}
	if time.Since(started) > time.Second {
		t.Errorf("the wait took %s", time.Since(started))
	}

	// A create answer without the member leaves UsesRemaining nil.
	created, err := client.Approvals.Create(context.Background(), ApprovalParams{TaskID: "t", Reason: "r"})
	if err != nil || created.UsesRemaining != nil || !reflect.DeepEqual(created.Delivery, []string{"inbox"}) {
		t.Errorf("created = %+v, %v", created, err)
	}
}

// The wait lasts longer than the request stays open, so an answer in the last
// second is read.
func TestTheDefaultApprovalWaitOutlastsTheRequest(t *testing.T) {
	if DefaultApprovalTimeout != 125*time.Second {
		t.Errorf("DefaultApprovalTimeout = %s", DefaultApprovalTimeout)
	}
	// LumoAuth raises a value below 60 to 60.
	for expiresIn, want := range map[int]time.Duration{30: 65 * time.Second, 300: 305 * time.Second} {
		if got := approvalWaitFor(expiresIn); got != want {
			t.Errorf("approvalWaitFor(%d) = %s, want %s", expiresIn, got, want)
		}
	}
}

type approvalRedeemCase struct {
	Name    string         `json:"name"`
	Token   string         `json:"token"`
	Input   map[string]any `json:"input"`
	Request *struct {
		Method     string         `json:"method"`
		PathSuffix string         `json:"path_suffix"`
		Body       map[string]any `json:"body"`
	} `json:"request"`
	AnswerStatus   int             `json:"answer_status"`
	Answer         json.RawMessage `json:"answer"`
	AnswerText     string          `json:"answer_text"`
	TransportError bool            `json:"transport_error"`
	Result         json.RawMessage `json:"result"`
}

func TestContractApprovalRedeemCases(t *testing.T) {
	var vector struct {
		RedeemCases []approvalRedeemCase `json:"redeem_cases"`
	}
	loadVector(t, "approval-require.json", &vector)
	if len(vector.RedeemCases) < 15 {
		t.Fatalf("%d redeem cases", len(vector.RedeemCases))
	}
	for _, tc := range vector.RedeemCases {
		t.Run(tc.Name, func(t *testing.T) {
			var mu sync.Mutex
			type seen struct {
				method, path string
				body         map[string]any
				raw          string
			}
			var requests []seen
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var body map[string]any
				_ = json.Unmarshal(raw, &body)
				mu.Lock()
				requests = append(requests, seen{r.Method, r.URL.Path, body, string(raw)})
				mu.Unlock()
				switch {
				case tc.TransportError:
					vectorAnswer{TransportError: true}.write(t, w)
				case tc.AnswerText != "":
					w.WriteHeader(tc.AnswerStatus)
					_, _ = io.WriteString(w, tc.AnswerText)
				default:
					vectorAnswer{Status: tc.AnswerStatus, Body: tc.Answer}.write(t, w)
				}
			}, WithAccessToken("agent-token"))

			params := RedeemApprovalParams{}
			numberAsAmount := false
			for name, value := range tc.Input {
				text, isText := value.(string)
				switch {
				case name == "amount" && !isText:
					numberAsAmount = true
				case name == "call_sha256":
					params.CallSHA256 = text
				case name == "amount":
					params.Amount = text
				case name == "currency":
					params.Currency = text
				default:
					t.Fatalf("the test does not know the input member %q", name)
				}
			}
			if numberAsAmount {
				// Amount is a string in Go: a number cannot be passed.
				if field, ok := reflect.TypeOf(params).FieldByName("Amount"); !ok || field.Type.Kind() != reflect.String {
					t.Errorf("RedeemApprovalParams.Amount is %v", field.Type)
				}
				return
			}

			result, err := client.Approvals.Redeem(context.Background(), tc.Token, params)
			mu.Lock()
			defer mu.Unlock()

			var outcome string
			raises := json.Unmarshal(tc.Result, &outcome) == nil && strings.HasPrefix(outcome, "raise")
			if !raises {
				if err != nil {
					t.Fatalf("Redeem: %v", err)
				}
				var want map[string]any
				if err := json.Unmarshal(tc.Result, &want); err != nil {
					t.Fatal(err)
				}
				encoded, _ := json.Marshal(result)
				var got map[string]any
				_ = json.Unmarshal(encoded, &got)
				for name, value := range want {
					if !reflect.DeepEqual(got[name], value) {
						t.Errorf("%s = %v, want %v", name, got[name], value)
					}
				}
				if len(requests) != 1 || requests[0].method != tc.Request.Method ||
					!strings.HasSuffix(requests[0].path, tc.Request.PathSuffix) || !reflect.DeepEqual(requests[0].body, tc.Request.Body) {
					t.Errorf("requests = %+v, want %+v", requests, tc.Request)
				}
				if requests[0].path != "/orgs/acme-corp/api/v1"+tc.Request.PathSuffix {
					t.Errorf("path = %s", requests[0].path)
				}
				return
			}

			// Every other answer is an error without a result.
			if err == nil || result != nil {
				t.Fatalf("result = %+v, err = %v; want an error and no result", result, err)
			}
			if !errors.Is(err, ErrLumoAuth) {
				t.Errorf("err = %T, not an error of the SDK", err)
			}
			switch {
			case strings.Contains(outcome, "before any request"):
				if !errors.Is(err, ErrValidation) || len(requests) != 0 {
					t.Errorf("err = %v, %d requests", err, len(requests))
				}
				return
			case tc.TransportError:
				if !errors.Is(err, ErrNetwork) {
					t.Errorf("err = %v, want a network error", err)
				}
			case tc.AnswerStatus == 200 && tc.AnswerText != "":
				if !errors.Is(err, ErrApprovalDenied) && !errors.Is(err, ErrValidation) {
					t.Errorf("err = %v", err)
				}
			case tc.AnswerStatus == 200:
				var approvalErr *ApprovalError
				if !errors.Is(err, ErrApprovalDenied) || !errors.As(err, &approvalErr) {
					t.Errorf("err = %v (%T), want one that matches ErrApprovalDenied", err, err)
				}
			default:
				var answer struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(tc.Answer, &answer)
				if !errors.Is(err, ErrAPI) || StatusCode(err) != tc.AnswerStatus || ErrorCode(err) != answer.Error {
					t.Errorf("err = %v: status %d, code %q; want %d %q", err, StatusCode(err), ErrorCode(err), tc.AnswerStatus, answer.Error)
				}
				if tc.AnswerStatus == 429 && !errors.Is(err, ErrRateLimited) {
					t.Errorf("a 429 answer does not match ErrRateLimited: %v", err)
				}
			}
			// Never a second request: it would spend a second use.
			if len(requests) != 1 {
				t.Errorf("%d requests, want one", len(requests))
			}
		})
	}
}

// Other 2xx statuses and an empty answer are no redemption, the token is
// escaped in the path, and an agent sends the request as itself.
func TestApprovalRedeemFailsClosed(t *testing.T) {
	for name, answer := range map[string]func(w http.ResponseWriter){
		"201 with redeemed true": func(w http.ResponseWriter) { writeJSON(w, 201, map[string]any{"redeemed": true, "use": 1}) },
		"202 with redeemed true": func(w http.ResponseWriter) { writeJSON(w, 202, map[string]any{"redeemed": true}) },
		"204":                    func(w http.ResponseWriter) { w.WriteHeader(204) },
		"200 and no body":        func(w http.ResponseWriter) { w.WriteHeader(200) },
		"200 with redeemed 1":    func(w http.ResponseWriter) { writeJSON(w, 200, map[string]any{"redeemed": 1}) },
		"200 with a list":        func(w http.ResponseWriter) { writeJSON(w, 200, []any{true}) },
		"200 with null":          func(w http.ResponseWriter) { writeJSON(w, 200, nil) },
		"200 with a bad member": func(w http.ResponseWriter) {
			writeJSON(w, 200, map[string]any{"redeemed": true, "use": "one"})
		},
		"a redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
		},
	} {
		requests := 0
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			answer(w)
		}, WithAccessToken("agent-token"))
		result, err := client.Approvals.Redeem(context.Background(), "tok_1", RedeemApprovalParams{})
		if err == nil || result != nil {
			t.Errorf("%s: result = %+v, err = %v", name, result, err)
		}
		if requests != 1 {
			t.Errorf("%s: %d requests", name, requests)
		}
	}

	var path, authorization, body string
	agent, _ := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth/token") {
			writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
			return
		}
		raw, _ := io.ReadAll(r.Body)
		path, authorization, body = r.URL.EscapedPath(), r.Header.Get("Authorization"), string(raw)
		writeJSON(w, 200, map[string]any{"redeemed": true, "use": 2, "max_uses": 3, "uses_remaining": 1})
	})
	redemption, err := agent.Approvals.Redeem(context.Background(), "tok/1?x", RedeemApprovalParams{})
	if err != nil || redemption.Use != 2 || redemption.UsesRemaining != 1 {
		t.Fatalf("redemption = %+v, %v", redemption, err)
	}
	if path != "/orgs/acme-corp/api/v1/agents/me/approvals/tok%2F1%3Fx/redeem" || authorization != "Bearer agent-token" || body != "{}" {
		t.Errorf("path = %s, authorization = %s, body = %s", path, authorization, body)
	}
}
