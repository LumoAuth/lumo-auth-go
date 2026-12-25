package lumoauth

// Conformance with sdk-contract/vectors/approval-require.json: what Require
// and RequestAndWait return and raise, and what the yes/no helpers make of
// each answer.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// loadVector reads one file of sdk-contract/vectors, or skips the test when
// the contract is not checked out.
func loadVector(t *testing.T, name string, into any) {
	t.Helper()
	dir := contractDir(t)
	raw, err := os.ReadFile(filepath.Join(dir, "vectors", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
}

// contractSentinels maps the error names of the contract to the sentinels
// of this SDK.
var contractSentinels = map[string]error{
	"LumoAuthApprovalDeniedError":       ErrApprovalDenied,
	"LumoAuthApprovalTimeoutError":      ErrApprovalTimeout,
	"LumoAuthApprovalNotDeliveredError": ErrApprovalNotDelivered,
	"LumoAuthValidationError":           ErrValidation,
	"LumoAuthConfigError":               ErrConfig,
	"LumoAuthApiError":                  ErrAPI,
	"LumoAuthNetworkError":              ErrNetwork,
	"LumoAuthPermissionDeniedError":     ErrPermissionDenied,
	"LumoAuthRateLimitError":            ErrRateLimited,
}

type vectorAnswer struct {
	Status         int             `json:"status"`
	Body           json.RawMessage `json:"body"`
	TransportError bool            `json:"transport_error"`
}

// write sends the answer, or breaks the connection for a transport error.
func (a vectorAnswer) write(t *testing.T, w http.ResponseWriter) {
	if a.TransportError {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("the test server cannot break the connection")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body)
}

// answerRedeem answers a redemption request (approvals.redeem) with one
// counted use, and reports whether the request was one. Require redeems a
// use after an approval, so a test server of Require needs this answer.
func answerRedeem(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/redeem") {
		return false
	}
	writeJSON(w, 200, map[string]any{"redeemed": true, "use": 1, "max_uses": 1, "uses_remaining": 0})
	return true
}

type approvalOutcome struct {
	Returns map[string]any `json:"returns"`
	Raises  string         `json:"raises"`
	Reason  string         `json:"reason"`
}

type approvalCase struct {
	Name           string          `json:"name"`
	Create         vectorAnswer    `json:"create"`
	Polls          []vectorAnswer  `json:"polls"`
	WaitEnds       bool            `json:"wait_ends"`
	Require        approvalOutcome `json:"require"`
	RequestAndWait approvalOutcome `json:"requestAndWait"`
}

func TestContractApprovalRequire(t *testing.T) {
	var vector struct {
		Cases []approvalCase `json:"cases"`
	}
	loadVector(t, "approval-require.json", &vector)
	if len(vector.Cases) == 0 {
		t.Fatal("approval-require.json has no cases")
	}

	params := ApprovalParams{TaskID: "wire-1", Reason: "Wire funds", Impact: ImpactHigh, OnBehalfOf: "ada@acme.com"}
	calls := map[string]func(*Client, context.Context, *WaitOptions) (*ApprovalResult, error){
		"require": func(c *Client, ctx context.Context, opts *WaitOptions) (*ApprovalResult, error) {
			return c.Approvals.Require(ctx, params, opts)
		},
		"requestAndWait": func(c *Client, ctx context.Context, opts *WaitOptions) (*ApprovalResult, error) {
			return c.Approvals.RequestAndWait(ctx, params, opts)
		},
	}

	for _, tc := range vector.Cases {
		for callName, call := range calls {
			want := tc.Require
			if callName == "requestAndWait" {
				want = tc.RequestAndWait
			}
			t.Run(tc.Name+"/"+callName, func(t *testing.T) {
				var mu sync.Mutex
				polls, redemptions := 0, 0
				client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
					if answerRedeem(w, r) {
						mu.Lock()
						redemptions++
						mu.Unlock()
						return
					}
					if r.Method == http.MethodPost {
						tc.Create.write(t, w)
						return
					}
					mu.Lock()
					index := polls
					polls++
					mu.Unlock()
					if len(tc.Polls) == 0 {
						t.Errorf("the status was polled, and the case has no poll")
						writeJSON(w, 500, map[string]any{"error": "unexpected"})
						return
					}
					if index >= len(tc.Polls) {
						index = len(tc.Polls) - 1 // the last answer repeats
					}
					tc.Polls[index].write(t, w)
				}, WithAccessToken("agent-token"))

				opts := &WaitOptions{PollInterval: time.Millisecond, Timeout: 2 * time.Second}
				if tc.WaitEnds {
					opts.Timeout = 30 * time.Millisecond
				}
				result, err := call(client, context.Background(), opts)

				// Require redeems exactly one use, and only after an approval.
				// RequestAndWait never redeems.
				wantRedemptions := 0
				if callName == "require" && want.Raises == "" {
					wantRedemptions = 1
				}
				mu.Lock()
				gotRedemptions := redemptions
				mu.Unlock()
				if gotRedemptions != wantRedemptions {
					t.Errorf("%d redemption requests, want %d", gotRedemptions, wantRedemptions)
				}
				if callName == "require" && err == nil && (result.Redemption == nil || result.Redemption.Use != 1) {
					t.Errorf("the result of Require carries no redemption: %+v", result)
				}
				if callName == "requestAndWait" && result != nil && result.Redemption != nil {
					t.Errorf("the result of RequestAndWait carries a redemption")
				}

				if want.Raises != "" {
					sentinel, known := contractSentinels[want.Raises]
					if !known {
						t.Fatalf("no sentinel for %s", want.Raises)
					}
					if !errors.Is(err, sentinel) {
						t.Fatalf("error = %v (%T), want one that matches %s", err, err, want.Raises)
					}
					if result != nil {
						t.Errorf("a result came back with the error: %+v", result)
					}
					if want.Reason != "" {
						var approvalErr *ApprovalError
						if !errors.As(err, &approvalErr) || approvalErr.Reason != want.Reason {
							t.Errorf("reason = %v, want %q", err, want.Reason)
						}
					}
					// The error of a denial or a timeout carries the last result.
					var approvalErr *ApprovalError
					if errors.As(err, &approvalErr) && approvalErr.Code != CodeApprovalNotDelivered {
						if approvalErr.Approval == nil {
							t.Errorf("the %s error carries no result", want.Raises)
						} else if approvalErr.Approval.Approved() {
							t.Errorf("the result of the error reads as approved")
						}
					}
					if tc.Name == "unknown_status" && callName == "require" && !strings.Contains(err.Error(), "APPROVED") {
						t.Errorf("the message does not name the status: %q", err)
					}
					return
				}

				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if result == nil {
					t.Fatal("no result")
				}
				if status, _ := want.Returns["status"].(string); result.Status != status {
					t.Errorf("status = %q, want %q", result.Status, status)
				}
				if token, ok := want.Returns["token"].(string); ok && result.Token != token {
					t.Errorf("token = %q, want %q", result.Token, token)
				}
				if taskID, ok := want.Returns["task_id"].(string); ok && result.TaskID != taskID {
					t.Errorf("task id = %q, want %q", result.TaskID, taskID)
				}
				if approved, ok := want.Returns["approved"].(bool); ok && result.Approved() != approved {
					t.Errorf("Approved() = %v, want %v", result.Approved(), approved)
				}
				if callName == "require" && !result.Approved() {
					t.Errorf("Require returned a result that is not approved: %+v", result)
				}
			})
		}
	}
}

// Require carries the fields of the approved answer.
func TestApprovalRequireReturnsTheApprovedResult(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if answerRedeem(w, r) {
			return
		}
		if r.Method == http.MethodPost {
			writeJSON(w, 201, map[string]any{"approval_token": "apt_1", "status": "pending"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"status": "approved", "approval_token": "apt_1", "task_id": "wire-1", "impact": "high",
			"responded_at": "2026-12-24T10:00:00Z", "approved_by": map[string]any{"user_id": 7},
		})
	}, WithAccessToken("agent-token"))

	result, err := client.Approvals.Require(context.Background(), ApprovalParams{
		TaskID: "wire-1", Reason: "Wire funds", Impact: ImpactHigh, OnBehalfOf: "ada@acme.com",
	}, &WaitOptions{PollInterval: time.Millisecond, Timeout: time.Second})
	if err != nil {
		t.Fatalf("Require: %v", err)
	}
	if result.Token != "apt_1" || result.TaskID != "wire-1" || result.Impact != ImpactHigh ||
		result.RespondedAt != "2026-12-24T10:00:00Z" || result.ApprovedBy == nil || result.ApprovedBy.UserID != "7" {
		t.Errorf("result = %+v", result)
	}
}

// A status that is not a JSON string is never an approval.
func TestApprovalStatusOfAnotherType(t *testing.T) {
	for _, status := range []any{true, 1, []string{"approved"}, map[string]any{"approved": true}, nil} {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				writeJSON(w, 201, map[string]any{"approval_token": "apt_1", "status": "pending"})
				return
			}
			writeJSON(w, 200, map[string]any{"status": status, "approval_token": "apt_1"})
		}, WithAccessToken("agent-token"))
		params := ApprovalParams{TaskID: "wire-1", Reason: "Wire funds", OnBehalfOf: "ada@acme.com"}
		opts := &WaitOptions{PollInterval: time.Millisecond, Timeout: time.Second}

		result, err := client.Approvals.Require(context.Background(), params, opts)
		if !errors.Is(err, ErrApprovalDenied) || result != nil {
			t.Errorf("status %v: Require = %+v, %v; want ErrApprovalDenied and no result", status, result, err)
		}
		result, err = client.Approvals.RequestAndWait(context.Background(), params, opts)
		if !errors.Is(err, ErrValidation) || result != nil {
			t.Errorf("status %v: RequestAndWait = %+v, %v; want ErrValidation and no result", status, result, err)
		}
	}
}

// A cancelled context ends both calls with an error and no result.
func TestApprovalRequireCancelledContext(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writeJSON(w, 201, map[string]any{"approval_token": "apt_1", "status": "pending"})
			return
		}
		writeJSON(w, 200, map[string]any{"status": "pending"})
	}, WithAccessToken("agent-token"))
	params := ApprovalParams{TaskID: "wire-1", Reason: "Wire funds", OnBehalfOf: "ada@acme.com"}

	for name, call := range map[string]func(context.Context) (*ApprovalResult, error){
		"Require": func(ctx context.Context) (*ApprovalResult, error) {
			return client.Approvals.Require(ctx, params, &WaitOptions{PollInterval: 5 * time.Millisecond, Timeout: 5 * time.Second})
		},
		"RequestAndWait": func(ctx context.Context) (*ApprovalResult, error) {
			return client.Approvals.RequestAndWait(ctx, params, &WaitOptions{PollInterval: 5 * time.Millisecond, Timeout: 5 * time.Second})
		},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(40*time.Millisecond, cancel)
		result, err := call(ctx)
		cancel()
		if err == nil || result != nil {
			t.Errorf("%s: result = %+v, err = %v; want an error and no result", name, result, err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want one that matches context.Canceled", name, err)
		}
	}
}

// The create step validates before any request.
func TestApprovalCreateValidatesBeforeAnyRequest(t *testing.T) {
	requests := 0
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		writeJSON(w, 500, map[string]any{"error": "unexpected"})
	}, WithAccessToken("agent-token"))

	for name, params := range map[string]ApprovalParams{
		"empty task id": {Reason: "Wire funds", OnBehalfOf: "ada@acme.com"},
		"empty reason":  {TaskID: "wire-1", OnBehalfOf: "ada@acme.com"},
		"bad impact":    {TaskID: "wire-1", Reason: "Wire funds", OnBehalfOf: "ada@acme.com", Impact: "urgent"},
	} {
		for callName, call := range map[string]func() (*ApprovalResult, error){
			"Require": func() (*ApprovalResult, error) { return client.Approvals.Require(context.Background(), params, nil) },
			"RequestAndWait": func() (*ApprovalResult, error) {
				return client.Approvals.RequestAndWait(context.Background(), params, nil)
			},
		} {
			result, err := call()
			if !errors.Is(err, ErrValidation) || result != nil {
				t.Errorf("%s/%s: result = %+v, err = %v", name, callName, result, err)
			}
		}
	}
	if requests != 0 {
		t.Errorf("%d requests were sent for invalid input", requests)
	}
}

// The boolean helpers return true only for a JSON true in `allowed`.
func TestContractAllowedAnswers(t *testing.T) {
	var vector struct {
		AllowedAnswers struct {
			Cases []struct {
				vectorAnswer
				Helper any `json:"helper"`
			} `json:"cases"`
		} `json:"allowed_answers"`
	}
	loadVector(t, "approval-require.json", &vector)
	if len(vector.AllowedAnswers.Cases) == 0 {
		t.Fatal("approval-require.json has no allowed_answers cases")
	}

	helpers := map[string]func(*Client, context.Context) (bool, error){
		"Agents.IsAllowed": func(c *Client, ctx context.Context) (bool, error) {
			return c.Agents.IsAllowed(ctx, "invoices:send", nil)
		},
		"Agents.IsAllowedWithOptions": func(c *Client, ctx context.Context) (bool, error) {
			return c.Agents.IsAllowedWithOptions(ctx, "invoices:send", nil, AskOptions{})
		},
		"Agents.AuthorizeMcpTool": func(c *Client, ctx context.Context) (bool, error) {
			decision, err := c.Agents.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
			if err != nil {
				return false, err
			}
			return decision.Allowed, nil
		},
		"Mcp.AuthorizeTool": func(c *Client, ctx context.Context) (bool, error) {
			decision, err := c.Mcp.AuthorizeTool(ctx, McpToolAuthorizeParams{
				ServerID: "mcp_0123456789abcdef01234567", SubjectType: "user", SubjectID: "u1", Tool: "send_invoice",
			})
			if err != nil {
				return false, err
			}
			return decision.Allowed, nil
		},
		"Permissions.Check": func(c *Client, ctx context.Context) (bool, error) {
			return c.Permissions.Check(ctx, "document.edit", nil)
		},
		"Permissions.CheckAny": func(c *Client, ctx context.Context) (bool, error) {
			return c.Permissions.CheckAny(ctx, []string{"document.edit"}, nil)
		},
		"Permissions.CheckAll": func(c *Client, ctx context.Context) (bool, error) {
			return c.Permissions.CheckAll(ctx, []string{"document.edit"}, nil)
		},
		"Zanzibar.Check": func(c *Client, ctx context.Context) (bool, error) {
			return c.Zanzibar.Check(ctx, "document:readme", "viewer", "user:bob")
		},
		"Abac.IsAllowed": func(c *Client, ctx context.Context) (bool, error) {
			return c.Abac.IsAllowed(ctx, AbacCheckParams{ResourceType: "document", Action: "read"})
		},
	}

	for index, tc := range vector.AllowedAnswers.Cases {
		for name, helper := range helpers {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.vectorAnswer.write(t, w)
			}))
			client, err := New(WithBaseURL(server.URL), WithOrgID("acme-corp"), WithAccessToken("agent-token"))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			allowed, err := helper(client, context.Background())
			server.Close()

			label := name + " case " + string(rune('0'+index)) + " " + string(tc.Body)
			switch want := tc.Helper.(type) {
			case bool:
				if allowed != want {
					t.Errorf("%s: allowed = %v, want %v (err %v)", label, allowed, want, err)
				}
				if want && err != nil {
					t.Errorf("%s: unexpected error %v", label, err)
				}
			case string: // "raise"
				if err == nil {
					t.Errorf("%s: no error, want one", label)
				}
				if allowed {
					t.Errorf("%s: allowed is true with an error", label)
				}
				if tc.TransportError && !errors.Is(err, ErrNetwork) {
					t.Errorf("%s: err = %v, want a network error", label, err)
				}
				if tc.Status >= 400 && !errors.Is(err, ErrAPI) {
					t.Errorf("%s: err = %v, want an API error", label, err)
				}
			default:
				t.Fatalf("%s: unknown helper expectation %v", label, tc.Helper)
			}
		}
	}
}

// A 403 with allowed true in the body is an error, never a decision.
func TestMcpDecisionNeverReadsAnErrorAsAllowed(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 403, map[string]any{"allowed": true})
	}, WithAccessToken("agent-token"))
	decision, err := client.Agents.AuthorizeMcpTool(context.Background(), "mcp_0123456789abcdef01234567", "send_invoice")
	if err == nil || decision != nil {
		t.Errorf("decision = %+v, err = %v; want an error and no decision", decision, err)
	}
}
