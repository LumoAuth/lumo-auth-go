package lumoauth

// Conformance with sdk-contract/vectors/jit-redeem.json: the redemption of a
// just-in-time grant.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type jitRedeemVector struct {
	RequestCases []struct {
		Name          string         `json:"name"`
		Input         map[string]any `json:"input"`
		Authorization string         `json:"authorization"`
		Body          map[string]any `json:"body"`
		Raises        string         `json:"raises"`
		Requests      *int           `json:"requests"`
	} `json:"request_cases"`
	AnswerCases []struct {
		Status         int               `json:"status"`
		Headers        map[string]string `json:"headers"`
		Body           json.RawMessage   `json:"body"`
		TransportError bool              `json:"transport_error"`
		Returns        map[string]int    `json:"returns"`
		Raises         string            `json:"raises"`
		Code           string            `json:"code"`
		RetryAfter     int               `json:"retry_after"`
		Requests       *int              `json:"requests"`
	} `json:"answer_cases"`
}

// jitRedeemParams builds the parameters from the input of a vector case. ok
// is false for an input that Go's types do not allow (an amount as a
// number).
func jitRedeemParams(t *testing.T, input map[string]any) (params RedeemGrantParams, ok bool) {
	t.Helper()
	for name, value := range input {
		text, isText := value.(string)
		switch {
		case name == "amount" && !isText:
			return params, false
		case name == "token":
			params.Token = text
		case name == "grant_id":
			params.GrantID = text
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
	return params, true
}

func TestContractJitRedeemRequestCases(t *testing.T) {
	var vector jitRedeemVector
	loadVector(t, "jit-redeem.json", &vector)
	if len(vector.RequestCases) == 0 {
		t.Fatal("jit-redeem.json has no request_cases")
	}

	for _, tc := range vector.RequestCases {
		t.Run(tc.Name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []*http.Request
			var bodies [][]byte
			handler := func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				mu.Lock()
				seen, bodies = append(seen, r), append(bodies, raw)
				mu.Unlock()
				if strings.HasSuffix(r.URL.Path, "/oauth/token") {
					writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
					return
				}
				writeJSON(w, 200, map[string]any{"redeemed": true, "use": 1})
			}
			params, ok := jitRedeemParams(t, tc.Input)
			if !ok {
				// Amount is a string in Go: a number cannot be passed.
				if field, found := reflect.TypeOf(params).FieldByName("Amount"); !found || field.Type.Kind() != reflect.String {
					t.Errorf("RedeemGrantParams.Amount is %v", field.Type)
				}
				return
			}

			// Every kind of client that can make the call: an agent with a
			// secret, an agent with an API key, and a client with an
			// organization API key.
			secretAgent, _ := newTestAgent(t, handler)
			keyAgent, _ := apiKeyAgent(t, handler)
			orgClient, _ := newTestClient(t, handler)
			redeemers := map[string]struct {
				redeem     func() (*JitRedemption, error)
				credential string
			}{
				"agent with a secret": {func() (*JitRedemption, error) { return secretAgent.Jit.Redeem(context.Background(), params) }, "Bearer agent-token"},
				"agent with an API key": {func() (*JitRedemption, error) {
					jit, err := NewJITContext(keyAgent)
					if err != nil {
						return nil, err
					}
					return jit.Redeem(context.Background(), params)
				}, "Bearer " + testAgentAPIKey},
				"client with an organization key": {func() (*JitRedemption, error) { return orgClient.Jit.Redeem(context.Background(), params) }, ""},
			}
			for name, redeemer := range redeemers {
				mu.Lock()
				seen, bodies = nil, nil
				mu.Unlock()
				result, err := redeemer.redeem()

				var redeems []*http.Request
				var redeemBodies [][]byte
				for index, r := range seen {
					if strings.HasSuffix(r.URL.Path, "/jit/redeem") {
						redeems, redeemBodies = append(redeems, r), append(redeemBodies, bodies[index])
					}
				}
				if tc.Raises != "" {
					if !errors.Is(err, contractSentinels[tc.Raises]) || result != nil {
						t.Errorf("%s: result = %+v, err = %v; want %s", name, result, err, tc.Raises)
					}
					if tc.Requests != nil && len(seen) != *tc.Requests {
						t.Errorf("%s: %d requests, want %d", name, len(seen), *tc.Requests)
					}
					continue
				}
				if err != nil || result == nil || result.Use != 1 {
					t.Errorf("%s: result = %+v, err = %v", name, result, err)
					continue
				}
				if len(redeems) != 1 {
					t.Fatalf("%s: %d redemption requests, want 1", name, len(redeems))
				}
				r := redeems[0]
				if r.Method != "POST" || r.URL.Path != "/orgs/acme-corp/api/v1/jit/redeem" {
					t.Errorf("%s: %s %s", name, r.Method, r.URL.Path)
				}
				var body map[string]any
				if err := json.Unmarshal(redeemBodies[0], &body); err != nil || !reflect.DeepEqual(body, tc.Body) {
					t.Errorf("%s: body = %s, want %v", name, redeemBodies[0], tc.Body)
				}
				authorization := r.Header.Get("Authorization")
				if strings.HasPrefix(tc.Authorization, "Bearer ") {
					// The JIT token is the one credential of the request.
					if authorization != tc.Authorization || r.Header.Get("X-API-Key") != "" || r.Header.Get(DPoPHeader) != "" {
						t.Errorf("%s: Authorization = %q, X-API-Key = %q, DPoP = %q", name, authorization,
							r.Header.Get("X-API-Key"), r.Header.Get(DPoPHeader))
					}
					if len(seen) != 1 {
						t.Errorf("%s: %d requests with a JIT token: no token request is needed", name, len(seen))
					}
				} else if redeemer.credential != "" && authorization != redeemer.credential {
					// The agent client's own credential.
					t.Errorf("%s: Authorization = %q, want the client's own", name, authorization)
				} else if redeemer.credential == "" && r.Header.Get("X-API-Key") != "lmk_test_key" {
					t.Errorf("%s: X-API-Key = %q", name, r.Header.Get("X-API-Key"))
				}
			}
		})
	}
}

func TestContractJitRedeemAnswerCases(t *testing.T) {
	var vector jitRedeemVector
	loadVector(t, "jit-redeem.json", &vector)
	if len(vector.AnswerCases) == 0 {
		t.Fatal("jit-redeem.json has no answer_cases")
	}
	sentinels := map[string]error{
		"LumoAuthApprovalDeniedError": ErrApprovalDenied, "LumoAuthApiError": ErrAPI,
		"LumoAuthAuthenticationError": ErrAuthentication, "LumoAuthLimitExceededError": ErrLimitExceeded,
		"LumoAuthRateLimitError": ErrRateLimited, "LumoAuthNetworkError": ErrNetwork,
	}

	for index, tc := range vector.AnswerCases {
		for _, form := range []RedeemGrantParams{{Token: "JIT_TOKEN"}, {GrantID: "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e"}} {
			var requests atomic.Int32
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				for name, value := range tc.Headers {
					w.Header().Set(name, value)
				}
				vectorAnswer{Status: tc.Status, Body: tc.Body, TransportError: tc.TransportError}.write(t, w)
			}, WithAccessToken("agent-token"))

			result, err := client.Jit.Redeem(context.Background(), form)
			label := "answer case " + string(rune('a'+index)) + " " + string(tc.Body)
			if sent := requests.Load(); sent != 1 {
				t.Errorf("%s: %d requests, want 1: a redemption is never repeated", label, sent)
			}
			if tc.Raises == "" {
				if err != nil || result == nil {
					t.Fatalf("%s: result = %+v, err = %v", label, result, err)
				}
				if result.Use != tc.Returns["use"] || result.MaxUses != tc.Returns["max_uses"] || result.UsesRemaining != tc.Returns["uses_remaining"] {
					t.Errorf("%s: result = %+v, want %v", label, result, tc.Returns)
				}
				if result.GrantID == "" || result.AgentID == "" || result.TaskID == "" || result.ExpiresAt == "" {
					t.Errorf("%s: the result lost a member of the answer: %+v", label, result)
				}
				continue
			}
			sentinel, known := sentinels[tc.Raises]
			if !known {
				t.Fatalf("the test has no sentinel for %s", tc.Raises)
			}
			if !errors.Is(err, sentinel) || result != nil {
				t.Errorf("%s: result = %+v, err = %v (%T); want %s", label, result, err, err, tc.Raises)
				continue
			}
			if tc.Code != "" && ErrorCode(err) != tc.Code {
				t.Errorf("%s: code = %q, want %q", label, ErrorCode(err), tc.Code)
			}
			if tc.Raises == "LumoAuthLimitExceededError" {
				var limit *LimitError
				if !errors.As(err, &limit) || !errors.Is(err, ErrRateLimited) ||
					limit.RetryAfter != time.Duration(tc.RetryAfter)*time.Second || limit.Limit["id"] != "lim_1" {
					t.Errorf("%s: limit error = %+v", label, limit)
				}
				if !strings.HasPrefix(err.Error(), "The limit of 500.00 USD") {
					t.Errorf("%s: the message is not the server's: %q", label, err)
				}
			}
			if tc.Raises == "LumoAuthRateLimitError" && errors.Is(err, ErrLimitExceeded) {
				t.Errorf("%s: an ordinary rate limit reads as a limit rule", label)
			}
		}
	}
}

// What the vector leaves to each SDK.
func TestJitRedeemInput(t *testing.T) {
	requests := 0
	var last *http.Request
	var lastBody map[string]any
	var redirectTo atomic.Value
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if target, _ := redirectTo.Load().(string); target != "" {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}
		requests++
		last, lastBody = r, nil
		_ = json.NewDecoder(r.Body).Decode(&lastBody)
		writeJSON(w, 200, map[string]any{"redeemed": true, "use": 2, "max_uses": 3, "uses_remaining": 1})
	})
	ctx := context.Background()
	arguments := map[string]any{"order_id": "order_8841"}
	digest, _ := CallDigest("create_refund", arguments)

	// The call in place of the digest, and a grant ID together with the
	// token: LumoAuth compares the two.
	result, err := client.Jit.Redeem(ctx, RedeemGrantParams{
		Token: "JIT_TOKEN", GrantID: "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e", Call: &ActionCall{Name: "create_refund", Arguments: arguments},
	})
	if err != nil || result.Use != 2 || result.UsesRemaining != 1 {
		t.Fatalf("Redeem: %+v, %v", result, err)
	}
	if !reflect.DeepEqual(lastBody, map[string]any{"grant_id": "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e", "call_sha256": digest}) {
		t.Errorf("body = %v", lastBody)
	}
	if last.Header.Get("Authorization") != "Bearer JIT_TOKEN" || last.Header.Get("X-API-Key") != "" {
		t.Errorf("the organization key went out with the JIT token: %v", last.Header)
	}

	before := requests
	for name, params := range map[string]RedeemGrantParams{
		"neither a token nor a grant ID": {CallSHA256: digest},
		"a short digest":                 {Token: "JIT_TOKEN", CallSHA256: digest[:63]},
		"a digest that is not the call's": {Token: "JIT_TOKEN", CallSHA256: strings.Repeat("0", 64),
			Call: &ActionCall{Name: "create_refund", Arguments: arguments}},
		"a call without a name":      {Token: "JIT_TOKEN", Call: &ActionCall{Arguments: arguments}},
		"an amount without currency": {Token: "JIT_TOKEN", Amount: "50.00"},
		"a currency without amount":  {Token: "JIT_TOKEN", Currency: "USD"},
		"a token with a line break":  {Token: "JIT_TOKEN\r\nX-Other: 1"},
		"a token with a space":       {Token: "JIT TOKEN"},
		"a token that is not ASCII":  {Token: "JIT_TÖKEN"},
	} {
		result, err := client.Jit.Redeem(ctx, params)
		if !errors.Is(err, ErrValidation) || result != nil {
			t.Errorf("%s: result = %+v, err = %v", name, result, err)
		}
		if err != nil && strings.Contains(err.Error(), "JIT_T") {
			t.Errorf("%s: the error shows the token", name)
		}
	}
	if requests != before {
		t.Errorf("%d requests were sent for invalid input", requests-before)
	}

	// A redirect is not followed: the token and the body go to no second
	// address.
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		writeJSON(w, 200, map[string]any{"redeemed": true, "use": 1})
	}))
	defer other.Close()
	redirectTo.Store(other.URL + "/jit/redeem")
	if result, err := client.Jit.Redeem(ctx, RedeemGrantParams{Token: "JIT_TOKEN"}); err == nil || result != nil || elsewhere != 0 {
		t.Errorf("a redirect: result = %+v, err = %v, %d requests to the other server", result, err, elsewhere)
	}

	// The token answer carries the grant ID that the second form needs.
	var token TokenResponse
	if err := json.Unmarshal([]byte(`{"access_token":"a","grant_id":"9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e","max_uses":null}`), &token); err != nil ||
		token.GrantID != "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e" || token.MaxUses != 0 {
		t.Errorf("token answer = %+v, %v", token, err)
	}
}
