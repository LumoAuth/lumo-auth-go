package lumoauth

import (
	"context"
	"encoding/json"
	"regexp"
)

// JitMaxTTL is the longest lifetime the server will grant a JIT token.
const JitMaxTTL = 900 // seconds (15 min)

// JitDefaultTTL is the requested lifetime when a call does not specify one.
const JitDefaultTTL = 300 // seconds

// JitResource covers the Just-in-Time permission endpoints: ephemeral
// tasks, RFC 9396 permission requests, and short-lived scoped tokens.
//
// For the full lifecycle with automatic cleanup, use JITContext, which
// wraps this resource.
type JitResource struct {
	http *httpClient
}

// CreateTaskParams describes an ephemeral task.
type CreateTaskParams struct {
	// Name is a human-readable label ("Analyse Q4 report").
	Name string
	// Type categorises the task ("research", "analysis").
	Type string
	// OnBehalfOf is the user's email when the agent acts for someone.
	OnBehalfOf string
	// ParentTaskID makes the new task one step of a task that is open: the
	// audit trail then shows the steps below their parent. It must name an
	// open task of the same organization, or LumoAuth refuses the request.
	ParentTaskID string
}

// CreateTask opens an ephemeral task — an isolated sub-identity that JIT
// permissions attach to, and whose tokens are revoked together when the
// task completes.
func (r *JitResource) CreateTask(ctx context.Context, params CreateTaskParams) (*JitTask, error) {
	body := map[string]any{}
	if params.Name != "" {
		body["name"] = params.Name
	}
	if params.Type != "" {
		body["type"] = params.Type
	}
	if params.OnBehalfOf != "" {
		body["on_behalf_of"] = params.OnBehalfOf
	}
	if params.ParentTaskID != "" {
		body["parent_task_id"] = params.ParentTaskID
	}

	var task JitTask
	if err := r.http.call(ctx, RouteJitCreateTask, nil, &request{JSON: body}, &task); err != nil {
		return nil, err
	}
	if task.TaskID == "" {
		return nil, NewValidationError("the server did not return a task_id")
	}
	return &task, nil
}

// CompleteTask closes a task and revokes every JIT token issued under it.
func (r *JitResource) CompleteTask(ctx context.Context, taskID string) error {
	if taskID == "" {
		return NewValidationError("a task ID is required")
	}
	return r.http.call(ctx, RouteJitCompleteTask, map[string]string{"taskId": taskID}, nil, nil)
}

// EvaluateTaskParams holds two members that LumoAuth does not read.
type EvaluateTaskParams struct {
	// Result has no effect: LumoAuth records no outcome.
	Result string
	// Notes have no effect: LumoAuth does not read them.
	Notes string
}

// EvaluateTask runs the risk evaluation of a task now. It is a reviewer
// call: it needs a user access token with the jit:approve scope, never an
// agent credential. LumoAuth suspends the task and revokes its tokens when a
// risk rule applies, and answers the action: "continue", "suspended" or
// "none". The call does not close the task; see CompleteTask.
func (r *JitResource) EvaluateTask(ctx context.Context, taskID string, params EvaluateTaskParams) (map[string]any, error) {
	if taskID == "" {
		return nil, NewValidationError("a task ID is required")
	}
	result := params.Result
	if result == "" {
		result = TaskResultCompleted
	}
	body := map[string]any{"result": result}
	if params.Notes != "" {
		body["notes"] = params.Notes
	}

	var response map[string]any
	if err := r.http.call(ctx, RouteJitEvaluateTask, map[string]string{"taskId": taskID},
		&request{JSON: body}, &response); err != nil {
		return nil, err
	}
	return response, nil
}

// RequestPermissionParams describes an RFC 9396 permission request.
type RequestPermissionParams struct {
	// TaskID is the task the permission attaches to. Required.
	TaskID string
	// AuthorizationDetails is the RFC 9396 structured object, e.g.
	//   {"type": "file_access", "actions": ["read"], "identifier": "report.pdf"}
	// Required.
	AuthorizationDetails map[string]any
	// Justification is the human-readable reason shown to an approver.
	Justification string
	// TTL is the requested token lifetime in seconds; capped at JitMaxTTL.
	// Defaults to JitDefaultTTL.
	TTL int
}

// Request asks for a Just-in-Time permission. Low-risk requests come back
// approved; higher-risk ones enter human-in-the-loop review as pending —
// see JITContext.RequestPermission to wait for the decision.
func (r *JitResource) Request(ctx context.Context, params RequestPermissionParams) (*JitRequest, error) {
	if params.TaskID == "" {
		return nil, NewValidationError("TaskID is required — create a task first")
	}
	if len(params.AuthorizationDetails) == 0 {
		return nil, NewValidationError("AuthorizationDetails is required (RFC 9396)")
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = JitDefaultTTL
	}
	if ttl > JitMaxTTL {
		ttl = JitMaxTTL
	}

	body := map[string]any{
		"task_id":               params.TaskID,
		"authorization_details": params.AuthorizationDetails,
		"requested_ttl":         ttl,
	}
	if params.Justification != "" {
		body["justification"] = params.Justification
	}

	var result JitRequest
	if err := r.http.call(ctx, RouteJitRequest, nil, &request{JSON: body}, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// Status fetches the current state of a permission request.
func (r *JitResource) Status(ctx context.Context, requestID string) (*JitRequest, error) {
	if requestID == "" {
		return nil, NewValidationError("a request ID is required")
	}
	var result JitRequest
	if err := r.http.call(ctx, RouteJitRequestStatus,
		map[string]string{"requestId": requestID}, nil, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// Token exchanges an approved request for a short-lived, narrowly scoped
// JIT access token.
func (r *JitResource) Token(ctx context.Context, requestID string) (*TokenResponse, error) {
	if requestID == "" {
		return nil, NewValidationError("a request ID is required")
	}
	var token TokenResponse
	if err := r.http.call(ctx, RouteJitToken,
		map[string]string{"requestId": requestID}, nil, &token); err != nil {
		return nil, err
	}
	if token.AccessToken == "" {
		return nil, NewValidationError("the JIT token endpoint returned no access_token")
	}
	return &token, nil
}

// RedeemGrantParams describes one redemption of a JIT grant: which grant,
// and what the call that is about to run is.
type RedeemGrantParams struct {
	// Token is the JIT token that arrived with the call. With it the token
	// is the credential of the request: the SDK sends it as the bearer token
	// to LumoAuth and sends no credential of this client with it. An API or
	// MCP server that received the token uses this form.
	Token string
	// GrantID names the grant (TokenResponse.GrantID of Jit.Token). It is
	// required without Token: the request then carries the credential of
	// this client, which must be the agent of the grant. With Token it is
	// optional, and LumoAuth refuses a grant ID that is not the token's.
	GrantID string
	// CallSHA256 is the digest of the call that is about to run
	// (CallDigest): 64 lower-case hexadecimal characters. It is required
	// when the grant is bound to a call.
	CallSHA256 string
	// Call is the call itself, in place of CallSHA256: the SDK computes the
	// digest from the name and the arguments.
	Call *ActionCall
	// Amount is the amount of the call as a decimal string ("50.00"), and
	// Currency is its ISO 4217 code in upper case. Give both, or neither.
	// They are required when the grant carries an amount and is not bound
	// to a call.
	Amount   string
	Currency string
}

// JitRedemption is the answer to Jit.Redeem: LumoAuth counted one use of
// the grant.
type JitRedemption struct {
	GrantID string `json:"grant_id,omitempty"`
	AgentID string `json:"agent_id,omitempty"`
	TaskID  string `json:"task_id,omitempty"`
	// AuthorizationDetails are the facts of the grant, as LumoAuth stored
	// them.
	AuthorizationDetails map[string]any `json:"authorization_details,omitempty"`
	// CallSHA256, Amount and Currency say what this redemption stands for.
	CallSHA256 string `json:"call_sha256,omitempty"`
	Amount     string `json:"amount,omitempty"`
	Currency   string `json:"currency,omitempty"`
	// Use is the number of this use, counted from 1. MaxUses is how often
	// the grant may be redeemed, and UsesRemaining is what is left after
	// this use. MaxUses is 0 for a grant without a use count;
	// UsesRemaining says nothing then.
	Use           int `json:"use"`
	MaxUses       int `json:"max_uses"`
	UsesRemaining int `json:"uses_remaining"`
	// ExpiresAt is the time at which the grant expires.
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Redeem asks LumoAuth to count one use of a JIT grant. Call it right
// before the action, in the code that runs the action. A valid JIT token
// shows that the action was approved; the redemption shows that this use
// was not spent before:
//
//	digest, _ := lumoauth.CallDigest("create_refund", args)
//	if _, err := client.Jit.Redeem(ctx, lumoauth.RedeemGrantParams{
//	    Token: jitToken, CallSHA256: digest,
//	}); err != nil {
//	    return err // not redeemed: the action must not run
//	}
//	createRefund(args)
//
// There are two forms. With Token, the JIT token is the credential, and the
// client needs none of its own (see WithoutCredential). Without Token, the
// request carries the credential of this client and GrantID is required; an
// agent uses this form, also an agent with an API key.
//
// Redeem returns a result only when LumoAuth answered 200 with `redeemed`
// set to true. Every other answer is an error, and the action must not run:
//
//   - an error status is an *APIError whose code is the reason:
//     call_required, amount_required, call_mismatch, amount_mismatch,
//     grant_used, grant_not_active, invalid_token, or limit_exceeded (which
//     matches ErrLimitExceeded and ErrRateLimited, and carries a
//     *LimitError);
//   - another 2xx answer is an *ApprovalError that matches ErrApprovalDenied;
//   - a failed connection matches ErrNetwork.
//
// The SDK sends one request and never repeats it, also not after a 429 or a
// failed connection, because a second request could spend a second use.
func (r *JitResource) Redeem(ctx context.Context, params RedeemGrantParams) (*JitRedemption, error) {
	if params.Token == "" && params.GrantID == "" {
		return nil, NewValidationError("Token or GrantID is required: the JIT token of the call, or the grant ID with the agent's own credential")
	}
	if params.Token != "" && !visibleASCIIPattern.MatchString(params.Token) {
		return nil, NewValidationError("Token is not a bearer token: it holds white space or a character outside visible ASCII")
	}
	members, err := redemptionMembers(params.CallSHA256, params.Call, params.Amount, params.Currency)
	if err != nil {
		return nil, err
	}
	if params.GrantID != "" {
		members["grant_id"] = params.GrantID
	}
	// With a JIT token, the token is the one credential of the request.
	raw, err := r.http.redeem(ctx, RouteJitRedeem, nil, &request{JSON: members, Bearer: params.Token})
	if err != nil {
		return nil, err
	}
	var redemption JitRedemption
	if err := json.Unmarshal(raw, &redemption); err != nil {
		return nil, NewValidationError("could not decode the answer to the redemption: " + err.Error())
	}
	return &redemption, nil
}

// visibleASCIIPattern matches a value of visible ASCII characters only, with
// no white space: the form of a token in an Authorization header and of an
// address in a challenge.
var visibleASCIIPattern = regexp.MustCompile(`^[\x21-\x7e]+$`)

// Pending lists the permission requests awaiting human approval. It is a
// reviewer call: it needs a browser session or a user access token with the
// jit:approve scope.
func (r *JitResource) Pending(ctx context.Context) ([]JitRequest, error) {
	var raw json.RawMessage
	if err := r.http.call(ctx, RouteJitPending, nil, nil, &raw); err != nil {
		return nil, err
	}

	// The server replies {pending_requests, count, data, pagination}; `data`
	// is the standard list key and `pending_requests` the older alias. A
	// bare array is accepted too.
	var requests []JitRequest
	if err := json.Unmarshal(raw, &requests); err == nil {
		return requests, nil
	}
	var envelope struct {
		Data            []JitRequest `json:"data"`
		PendingRequests []JitRequest `json:"pending_requests"`
		Requests        []JitRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, NewValidationError("could not decode the pending requests response: " + err.Error())
	}
	switch {
	case envelope.Data != nil:
		return envelope.Data, nil
	case envelope.PendingRequests != nil:
		return envelope.PendingRequests, nil
	default:
		return envelope.Requests, nil
	}
}
