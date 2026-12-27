package lumoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Defaults for approval polling. A request without ExpiresIn stays open for
// 120 seconds. The default wait is a little longer, so that an answer in the
// last second, or the expiry, is still read.
const (
	DefaultApprovalPollInterval = 1500 * time.Millisecond
	DefaultApprovalTimeout      = 120*time.Second + approvalExpiryMargin

	approvalExpiryMargin = 5 * time.Second
	// minApprovalExpiresIn is the shortest life of a request, in seconds.
	// LumoAuth raises a smaller ExpiresIn to it.
	minApprovalExpiresIn = 60
)

// ApprovalsResource covers push-approval-for-agent-actions.
//
// The headline call is Require: when an agent is about to do something
// irreversible — wire money, delete data, email customers — it asks first,
// a push lands on the user's phone with the context, and the call returns
// once a human decides. Require returns a result only for an approval of
// which it redeemed one use; RequestAndWait returns the outcome as a value.
type ApprovalsResource struct {
	http *httpClient
}

// ApprovalParams describes an approval request.
type ApprovalParams struct {
	// TaskID identifies the task the agent is operating against. Required.
	TaskID string
	// Reason is the description shown on the approver's phone. Required.
	Reason string
	// OnBehalfOf is the user that the agent acts for: an email address or a
	// user ID. Leave it empty to ask the agent's owner. LumoAuth then puts
	// the request in the owner's approvals inbox, and the result holds the
	// page where the owner answers (ApprovalURL).
	OnBehalfOf string
	// Impact is the severity tier. Defaults to ImpactMedium.
	Impact ApprovalImpact
	// Meta carries structured fields (vendor, amount, …) shown to the user.
	Meta map[string]any
	// AuthorizationDetails states the action as facts: one JSON object (a
	// map or a struct) with members such as type, actions, identifier,
	// amount, currency, max_uses and call_sha256. The approval then holds
	// for that action only, and Redeem compares the call with it. The SDK
	// sends the object as it is; write an amount as a string ("50.00").
	AuthorizationDetails any
	// ExpiresIn is how long the request stays open, in whole seconds. Zero
	// leaves LumoAuth's default (120 seconds). Require and RequestAndWait
	// then wait for that long (at least 60 seconds) and 5 seconds more, unless
	// WaitOptions.Timeout says otherwise.
	ExpiresIn int
	// Call is the one call that the approval is for: the name of the tool or
	// action and its arguments. The SDK computes the digest of the call
	// (CallDigest) and sends it as call_sha256 in the authorization details,
	// so that the approval can be redeemed for that call only. Without
	// AuthorizationDetails the SDK sends the name as their type. The name
	// has at most 128 characters.
	Call *ActionCall
}

// WaitOptions tunes Require, RequestAndWait and Wait.
type WaitOptions struct {
	// PollInterval is the delay between status polls.
	// Defaults to DefaultApprovalPollInterval.
	PollInterval time.Duration
	// Timeout bounds the wait. Defaults to DefaultApprovalTimeout, or to
	// ApprovalParams.ExpiresIn and 5 seconds more when that is set.
	Timeout time.Duration
	// NoRedeem stops Require from redeeming a use of the approval before it
	// returns. Set it for an approval with max_uses above 1, and for code
	// that runs the action in another process. You then call Redeem right
	// before each run. RequestAndWait and Wait never redeem.
	NoRedeem bool
	// OnCreated is called once by Require and RequestAndWait with the answer
	// of the create call, before the wait starts. Use it to show
	// ApprovalURL, the page where the agent's owner answers a request that
	// was made without OnBehalfOf. The function gets a copy of the result.
	// It is not called when the request was not delivered.
	OnCreated func(created ApprovalResult)
}

func (o *WaitOptions) pollInterval() time.Duration {
	if o != nil && o.PollInterval > 0 {
		return o.PollInterval
	}
	return DefaultApprovalPollInterval
}

func (o *WaitOptions) timeout() time.Duration {
	if o != nil && o.Timeout > 0 {
		return o.Timeout
	}
	return DefaultApprovalTimeout
}

// Create opens an approval request and returns immediately with the
// pending approval, whose Token identifies it.
//
// When the user has no enrolled push device, the server emails a plain
// notice with no approval link and answers 202. Create then returns a
// result with Status ApprovalEmailFallbackSent and an empty Token. Nothing
// can be polled, and the action is not approved. Tell the user to check
// their email or enrol a device. The server gives the same answer for an
// unknown user, so the endpoint does not reveal who has an account.
//
// When the user has no device and the email could not be sent either, the
// server answers 428. Create returns an *ApprovalError with Code
// CodeApprovalNotDelivered and Reason ApprovalReasonNoEnrolledDevice.
//
// A portal test token is refused with 403 test_token_not_accepted.
func (r *ApprovalsResource) Create(ctx context.Context, params ApprovalParams) (*ApprovalResult, error) {
	if params.TaskID == "" {
		return nil, NewValidationError("TaskID is required")
	}
	if params.Reason == "" {
		return nil, NewValidationError("Reason is required")
	}
	if params.ExpiresIn < 0 {
		return nil, NewValidationError("ExpiresIn must not be negative")
	}
	impact := params.Impact
	if impact == "" {
		impact = ImpactMedium
	}
	if !impact.Valid() {
		return nil, validationErrorf("invalid impact %q: expected low, medium, high, or critical", impact)
	}

	body := map[string]any{
		"task_id": params.TaskID,
		"reason":  params.Reason,
		"impact":  impact,
	}
	if params.OnBehalfOf != "" {
		// Without the member, LumoAuth asks the agent's owner.
		body["on_behalf_of"] = params.OnBehalfOf
	}
	if meta := copyStringMap(params.Meta); meta != nil {
		body["meta"] = meta
	}
	facts, err := params.facts()
	if err != nil {
		return nil, err
	}
	if facts.details != nil {
		body["authorization_details"] = facts.details
	}
	if params.ExpiresIn > 0 {
		body["expires_in"] = params.ExpiresIn
	}

	var result ApprovalResult
	var status int
	if err := r.http.call(ctx, RouteApprovalsCreate, nil, &request{JSON: body, StatusOut: &status}, &result); err != nil {
		return nil, notDeliveredFromAPIError(err, params.TaskID)
	}
	// 202 means that no push device received the request, whatever the body
	// says. Nothing can be polled.
	if status == http.StatusAccepted || result.Status == ApprovalEmailFallbackSent {
		result.Status = ApprovalEmailFallbackSent
		result.Token = ""
		return &result, nil
	}
	if result.Token == "" {
		return nil, NewValidationError("the server did not return an approval_token")
	}
	return &result, nil
}

// Status fetches the current state of an approval request. It only reads
// state, so it is safe to expose to a polling frontend.
func (r *ApprovalsResource) Status(ctx context.Context, approvalToken string) (*ApprovalResult, error) {
	if approvalToken == "" {
		return nil, NewValidationError("an approval token is required")
	}
	var result ApprovalResult
	if err := r.http.call(ctx, RouteApprovalsStatus,
		map[string]string{"token": approvalToken}, nil, &result); err != nil {
		return nil, err
	}
	if result.Token == "" {
		result.Token = approvalToken
	}
	return &result, nil
}

// Wait polls an approval until it leaves pending, the deadline passes, or
// the context is cancelled. It returns the last observed state — a
// still-pending result means the wait timed out, not that the request was
// denied. Check the result with Approved: every other status, also one that
// is not in the list of this SDK version, is not an approval.
func (r *ApprovalsResource) Wait(ctx context.Context, approvalToken string, opts *WaitOptions) (*ApprovalResult, error) {
	if approvalToken == "" {
		return nil, NewValidationError("an approval token is required")
	}
	ctx = r.http.traceContext(ctx)
	interval := opts.pollInterval()
	deadline := time.Now().Add(opts.timeout())

	last := &ApprovalResult{Status: ApprovalPending, Token: approvalToken}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return last, newNetworkError("approval polling cancelled: "+ctx.Err().Error(), ctx.Err())
		case <-ticker.C:
		}

		result, err := r.Status(ctx, approvalToken)
		if err != nil {
			return last, err
		}
		last = result
		if result.Status != ApprovalPending {
			return result, nil
		}
	}
	return last, nil
}

// Require opens an approval request and blocks until a person decides. Put it
// in front of the action:
//
//	approval, err := client.Approvals.Require(ctx, lumoauth.ApprovalParams{
//	    TaskID:     "wire-2026-05-07-001",
//	    Reason:     "Wire $4,500 to vendor INV-7741",
//	    Impact:     lumoauth.ImpactHigh,
//	    OnBehalfOf: "ada@acme.com",
//	}, nil)
//	if err != nil {
//	    return err // not approved, or not redeemed: the action must not run
//	}
//	// approval.Redemption says which use this is.
//
// Require returns a result only when the last status that it read is exactly
// "approved" and LumoAuth then counted one use of the approval. Require
// redeems that use itself, with one request, before it returns: an approval
// with one use therefore runs the action once, also when two processes hold
// the same approval. The result carries the redemption in Redemption.
//
// Set params.Call to bind the approval to one exact call. The SDK then sends
// the digest of the call with the request and with the redemption, and
// LumoAuth refuses a redemption for another call:
//
//	args := map[string]any{"to": "cfo@acme.com", "subject": "Q4"}
//	_, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
//	    TaskID: "email-1",
//	    Reason: "Email the Q4 summary to the CFO",
//	    Call:   &lumoauth.ActionCall{Name: "send_email", Arguments: args},
//	}, nil)
//
// Without Call, the redemption states the amount and the currency of
// params.AuthorizationDetails when they hold both. WaitOptions.NoRedeem
// switches the redemption off; you then call Redeem before each run.
//
// In every other case the result is nil and the error says why:
//
//   - ErrApprovalDenied: the person denied the request, or LumoAuth answered
//     with a status that is not in the list of this SDK version, or with
//     none. An unknown status is never an approval.
//   - ErrApprovalTimeout: the request expired, or the wait ended while the
//     request was still pending.
//   - ErrApprovalNotDelivered: no push device received the request (Reason is
//     ApprovalReasonEmailFallbackSent or ApprovalReasonNoEnrolledDevice).
//     Require does not poll in that case.
//   - the usual errors for a refused call (ErrAPI and its kinds), a failed
//     connection or a cancelled context (ErrNetwork), and an answer that the
//     SDK cannot use (ErrValidation). ErrLimitExceeded and
//     ErrTooManyPendingApprovals are two of them (*LimitError,
//     *PendingApprovalsError); the SDK does not repeat such a request.
//   - the errors of Redeem when the redemption is refused or fails, for
//     example an *APIError with the code grant_used. Require does not ask
//     for a new approval by itself.
//
// The *ApprovalError of a denial or a timeout carries the last result in
// Approval, for an audit entry. To get the outcome as a value instead of an
// error, call RequestAndWait.
func (r *ApprovalsResource) Require(ctx context.Context, params ApprovalParams, opts *WaitOptions) (*ApprovalResult, error) {
	// The facts are validated here as well, so that an error is returned
	// before any request, and they say what the redemption states.
	facts, err := params.facts()
	if err != nil {
		return nil, err
	}
	// One trace for the create call, every poll and the redemption.
	ctx = r.http.traceContext(ctx)
	result, err := r.requestAndWait(ctx, params, opts)
	if err != nil {
		return nil, err
	}
	switch result.Status {
	case ApprovalApproved:
		if opts != nil && opts.NoRedeem {
			return result, nil
		}
		redeem := RedeemApprovalParams{CallSHA256: facts.callSHA256}
		if redeem.CallSHA256 == "" {
			redeem.Amount, redeem.Currency = facts.amount, facts.currency
		}
		redemption, err := r.Redeem(ctx, result.Token, redeem)
		if err != nil {
			// Not counted: the action must not run.
			return nil, err
		}
		result.Redemption = redemption
		return result, nil
	case ApprovalDenied:
		return nil, newApprovalDenied(result)
	case ApprovalExpired, ApprovalPending:
		// Expired on the server, or still pending when the wait ended.
		return nil, newApprovalTimeout(result)
	default:
		return nil, newApprovalNotApproved(result)
	}
}

// RequestAndWait opens an approval request, waits as Require does, and
// returns the outcome as a value. The status of the result is "approved",
// "denied", "expired", or "pending" when the wait ended first:
//
//	result, err := client.Approvals.RequestAndWait(ctx, params, nil)
//	if err != nil {
//	    return err // no outcome: the action must not run
//	}
//	if !result.Approved() {
//	    return fmt.Errorf("not approved: %s", result.Status)
//	}
//
// You must check the result: only Approved() means that a person approved.
// RequestAndWait returns an error where no outcome exists. These are the
// errors of Require for a request that was not delivered, a refused call, a
// failed connection and a cancelled context. A status that this SDK version
// does not know, or a missing one, is an error that matches ErrValidation,
// so that you never have to interpret it.
func (r *ApprovalsResource) RequestAndWait(ctx context.Context, params ApprovalParams, opts *WaitOptions) (*ApprovalResult, error) {
	result, err := r.requestAndWait(ctx, params, opts)
	if err != nil {
		return nil, err
	}
	switch result.Status {
	case ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalPending:
		return result, nil
	case "":
		return nil, NewValidationError("LumoAuth answered without an approval status, so the outcome is not known")
	default:
		return nil, validationErrorf(
			"LumoAuth answered with the approval status %q, which is not approved, denied, expired or pending", result.Status)
	}
}

// requestAndWait creates the request and polls it. It returns the last
// status that was read, and an error when there is none to return.
func (r *ApprovalsResource) requestAndWait(ctx context.Context, params ApprovalParams, opts *WaitOptions) (*ApprovalResult, error) {
	// One trace for the create call and every poll.
	ctx = r.http.traceContext(ctx)
	created, err := r.Create(ctx, params)
	if err != nil {
		return nil, err
	}
	if created.Status == ApprovalEmailFallbackSent {
		taskID := created.TaskID
		if taskID == "" {
			taskID = params.TaskID
		}
		return nil, newApprovalNotDelivered(ApprovalReasonEmailFallbackSent, created.Message, taskID)
	}
	if opts != nil && opts.OnCreated != nil {
		opts.OnCreated(*created)
	}

	if params.ExpiresIn > 0 && (opts == nil || opts.Timeout <= 0) {
		// The caller asked for a longer or shorter life of the request: the
		// wait follows it.
		wait := WaitOptions{Timeout: approvalWaitFor(params.ExpiresIn)}
		if opts != nil {
			wait.PollInterval = opts.PollInterval
		}
		opts = &wait
	}
	result, err := r.Wait(ctx, created.Token, opts)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// approvalWaitFor is the wait for a request that stays open for this many
// seconds, when the caller names no timeout.
func approvalWaitFor(expiresIn int) time.Duration {
	return time.Duration(max(expiresIn, minApprovalExpiresIn))*time.Second + approvalExpiryMargin
}

// approvalFacts is what an approval request states about the action: the
// authorization details as they are sent, and the members that the
// redemption of Require repeats.
type approvalFacts struct {
	// details is the authorization_details member of the create body, or nil.
	details json.RawMessage
	// callSHA256 is the digest that the request is bound to, or "".
	callSHA256 string
	// amount and currency are those of the caller's details, when both are
	// strings.
	amount, currency string
}

// facts builds the authorization details of the request. With Call it adds
// the digest of the call to a copy of the caller's object, which is not
// changed. Every other member keeps the spelling that the caller wrote.
func (p ApprovalParams) facts() (approvalFacts, error) {
	var facts approvalFacts
	var members map[string]json.RawMessage
	if p.AuthorizationDetails != nil {
		encoded, err := jsonObject(p.AuthorizationDetails, "AuthorizationDetails")
		if err != nil {
			return facts, err
		}
		facts.details = encoded
		if err := json.Unmarshal(encoded, &members); err != nil {
			return facts, NewValidationError("AuthorizationDetails must be one JSON object (a map or a struct)")
		}
		_ = json.Unmarshal(members["call_sha256"], &facts.callSHA256)
		if json.Unmarshal(members["amount"], &facts.amount) != nil || json.Unmarshal(members["currency"], &facts.currency) != nil ||
			facts.amount == "" || facts.currency == "" {
			facts.amount, facts.currency = "", ""
		}
	}
	if p.Call == nil {
		return facts, nil
	}

	digest, err := p.Call.digest()
	if err != nil {
		return facts, err
	}
	if own, stated := members["call_sha256"]; stated {
		var text string
		if json.Unmarshal(own, &text) != nil || text != digest {
			return facts, NewValidationError(
				"AuthorizationDetails holds a call_sha256 that is not the digest of Call: leave the member out, or give the same call")
		}
		return facts, nil
	}
	if members == nil {
		// No facts from the caller: the name of the call is the type.
		name, err := json.Marshal(p.Call.Name)
		if err != nil {
			return facts, NewValidationError("the name of the call has no JSON form")
		}
		members = map[string]json.RawMessage{"type": name}
	}
	members["call_sha256"] = json.RawMessage(`"` + digest + `"`)
	encoded, err := json.Marshal(members)
	if err != nil {
		return facts, NewValidationError("AuthorizationDetails has no JSON form")
	}
	facts.details, facts.callSHA256 = encoded, digest
	return facts, nil
}

// jsonObject encodes a value that must be one JSON object. The bytes are
// sent as they are, so a member keeps the spelling that the caller wrote.
func jsonObject(value any, name string) (json.RawMessage, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, validationErrorf("%s has no JSON form", name)
	}
	if trimmed := bytes.TrimSpace(encoded); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, validationErrorf("%s must be one JSON object (a map or a struct)", name)
	}
	return encoded, nil
}

// RedeemApprovalParams names the call that is about to run. Every field is
// optional, and an empty one is not sent.
type RedeemApprovalParams struct {
	// CallSHA256 is the digest of the exact call (CallDigest), when the
	// approval states one in its authorization details: 64 lower-case
	// hexadecimal characters.
	CallSHA256 string
	// Call is the call itself, in place of CallSHA256: the SDK computes the
	// digest from the name and the arguments.
	Call *ActionCall
	// Amount is the amount of this call as a decimal string ("20.00"), and
	// Currency is its currency. LumoAuth compares them with the approved
	// amount.
	Amount   string
	Currency string
}

// ApprovalRedemption is the answer to Redeem: one use of the approval is
// spent.
type ApprovalRedemption struct {
	// Use is the number of this use, MaxUses is how often the approval may
	// be redeemed, and UsesRemaining is what is left after this use.
	Use           int `json:"use"`
	MaxUses       int `json:"max_uses"`
	UsesRemaining int `json:"uses_remaining"`
	// ExpiresAt is until when the remaining uses can be redeemed.
	ExpiresAt string `json:"expires_at,omitempty"`
	// AuthorizationDetails are the facts of the approval, as LumoAuth
	// stored them.
	AuthorizationDetails map[string]any `json:"authorization_details,omitempty"`
	CallSHA256           string         `json:"call_sha256,omitempty"`
	Amount               string         `json:"amount,omitempty"`
	Currency             string         `json:"currency,omitempty"`
	AgentID              string         `json:"agent_id,omitempty"`
	TaskID               string         `json:"task_id,omitempty"`
}

// Redeem spends one use of an approved request. Call it right before the
// action, when the approval states the action as facts or when the action
// must run at most once:
//
//	if _, err := agent.Approvals.Redeem(ctx, approval.Token, lumoauth.RedeemApprovalParams{
//	    Amount: "50.00", Currency: "USD",
//	}); err != nil {
//	    return err // not redeemed: the action must not run
//	}
//	createRefund()
//
// Redeem returns a result only when LumoAuth answered 200 with `redeemed`
// set to true. Every other answer is an error, and the action must not run:
//
//   - an error status is an *APIError whose code is the reason: not_approved,
//     call_mismatch, amount_mismatch, grant_used, grant_not_active,
//     call_required, amount_required, or limit_exceeded (which matches
//     ErrLimitExceeded and ErrRateLimited, and carries a *LimitError);
//   - another 2xx answer is an *ApprovalError that matches ErrApprovalDenied;
//   - a failed connection matches ErrNetwork.
//
// The SDK sends one request and never repeats it, because a second request
// spends a second use. After a failed connection the use may be spent: read
// UsesRemaining with Status before you decide. Require redeems one use
// before it returns, so call Redeem after Require only for a second use, or
// when WaitOptions.NoRedeem is set. RequestAndWait does not redeem.
func (r *ApprovalsResource) Redeem(ctx context.Context, approvalToken string, params RedeemApprovalParams) (*ApprovalRedemption, error) {
	if approvalToken == "" {
		return nil, NewValidationError("an approval token is required")
	}
	body, err := redemptionMembers(params.CallSHA256, params.Call, params.Amount, params.Currency)
	if err != nil {
		return nil, err
	}
	raw, err := r.http.redeem(ctx, RouteApprovalsRedeem, map[string]string{"token": approvalToken}, &request{JSON: body})
	if err != nil {
		return nil, err
	}
	var redemption ApprovalRedemption
	if err := json.Unmarshal(raw, &redemption); err != nil {
		return nil, NewValidationError("could not decode the answer to the redemption: " + err.Error())
	}
	return &redemption, nil
}

// notDeliveredFromAPIError turns the server's 428 no_enrolled_device answer
// into an *ApprovalError. Other errors pass through unchanged. The result
// does not wrap the *APIError, so it matches only ErrApprovalNotDelivered.
func notDeliveredFromAPIError(err error, taskID string) error {
	apiErr, ok := AsAPIError(err)
	if !ok {
		return err
	}
	body, _ := apiErr.Body.(map[string]any)
	code, _ := body["error"].(string)
	if apiErr.StatusCode != 428 && code != ApprovalReasonNoEnrolledDevice {
		return err
	}
	message, _ := body["message"].(string)
	if echoed, ok := body["task_id"].(string); ok && echoed != "" {
		taskID = echoed
	}
	return newApprovalNotDelivered(ApprovalReasonNoEnrolledDevice, message, taskID)
}
