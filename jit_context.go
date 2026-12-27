package lumoauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Defaults for human-in-the-loop approval polling on JIT requests.
const (
	DefaultJitPollInterval = 5 * time.Second
	DefaultJitPollTimeout  = 5 * time.Minute
)

// TokenSource is the minimal contract JITContext needs: where the instance
// lives, which org it belongs to, and a bearer token that stays fresh.
// *Agent satisfies it.
//
// A source that addresses its organization on a custom domain also has the
// method CustomDomain() string, as *Agent does. JITContext then sends its
// requests to that domain without the /orgs/{orgId} segment. Without that
// method the paths are in the platform form, which a custom domain answers
// with 404.
//
// A source whose tokens are DPoP-bound also has the method
// DPoP() *DPoPSigner, as *Agent does (AgentConfig.DPoP). JITContext and
// DelegationChain then present its tokens with the DPoP scheme and a proof,
// and exchange them with a proof. LumoAuth refuses a bound token without one.
type TokenSource interface {
	BaseURL() string
	OrgID() string
	AccessToken(ctx context.Context) (string, error)
}

// JITContext manages one ephemeral task and the scoped permissions
// requested under it.
//
// The lifecycle is: create a task, request permissions against it, exchange
// approved requests for short-lived tokens, then complete the task — which
// revokes every token issued under it. Close makes that cleanup a defer:
//
//	jit, err := lumoauth.NewJITContext(agent)
//	if err != nil {
//	    return err
//	}
//	defer jit.Close(ctx)
//
//	if _, err := jit.CreateTask(ctx, lumoauth.CreateTaskParams{Name: "Analyse Q4 report"}); err != nil {
//	    return err
//	}
//	result, err := jit.RequestPermission(ctx, map[string]any{
//	    "type": "file_access", "actions": []string{"read"}, "identifier": "report_q4.pdf",
//	}, nil)
//	if err != nil {
//	    return err
//	}
//	if result.Approved() {
//	    token, err := jit.Token(ctx, result.RequestID)
//	    …
//	}
type JITContext struct {
	source         TokenSource
	client         *Client
	resource       *JitResource
	delegatedToken string

	taskID        string
	caepSessionID string
	parentTaskID  string
}

// JITContextOption configures a JITContext.
type JITContextOption func(*JITContext)

// WithDelegatedToken makes JIT calls under an on-behalf-of token (from
// DelegateOnBehalfOf or a DelegationChain) instead of the agent's own.
func WithDelegatedToken(token string) JITContextOption {
	return func(j *JITContext) { j.delegatedToken = token }
}

// NewJITContext builds a JIT context over any authenticated token source.
func NewJITContext(source TokenSource, opts ...JITContextOption) (*JITContext, error) {
	if source == nil {
		return nil, NewConfigError("a token source is required (pass an *Agent)")
	}
	jit := &JITContext{source: source}
	for _, opt := range opts {
		opt(jit)
	}

	if agent, ok := source.(*Agent); ok && agent.apiKey != "" && jit.delegatedToken == "" {
		// An API-key agent has no access token. LumoAuth accepts the key on
		// the JIT routes, so the context sends its requests through the
		// agent's own client, which adds the key for LumoAuth's origin only.
		// The context never reads the key.
		jit.client = agent.client
		jit.resource = agent.client.Jit
		return jit, nil
	}

	customDomain, err := customDomainOf(source)
	if err != nil {
		return nil, err
	}
	jit.client = newClient(&clientConfig{
		baseURL:         source.BaseURL(),
		customDomain:    customDomain,
		orgID:           source.OrgID(),
		tokenProvider:   jit.bearer,
		dpop:            dpopOf(source),
		userAgent:       userAgent(),
		traceparentFunc: traceparentFuncOf(source),
	})
	jit.resource = jit.client.Jit
	return jit, nil
}

// TaskID returns the current task's ID, or "" when no task is open.
func (j *JITContext) TaskID() string { return j.taskID }

// CaepSessionID returns the CAEP session ID for the current task, when the
// server issued one.
func (j *JITContext) CaepSessionID() string { return j.caepSessionID }

// ParentTaskID returns the task that the current task is a step of, as
// LumoAuth answered it, or "" when the current task has no parent.
func (j *JITContext) ParentTaskID() string { return j.parentTaskID }

// traceparentFuncOf is the TraceparentFunc of a token source that has one
// (an *Agent with AgentConfig.TraceparentFunc), or nil.
func traceparentFuncOf(source any) TraceparentFunc {
	if traced, ok := source.(interface{ traceparentSource() TraceparentFunc }); ok {
		return traced.traceparentSource()
	}
	return nil
}

// dpopOf is the DPoP signer of a token source, or nil.
func dpopOf(source any) *DPoPSigner {
	if bound, ok := source.(interface{ DPoP() *DPoPSigner }); ok {
		return bound.DPoP()
	}
	return nil
}

// bearer resolves the token for JIT calls: the delegated token when one is
// set, otherwise the source's own.
func (j *JITContext) bearer(ctx context.Context) (string, error) {
	if j.delegatedToken != "" {
		return j.delegatedToken, nil
	}
	token, err := j.source.AccessToken(ctx)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", NewConfigError("no access token available — authenticate first")
	}
	return token, nil
}

// ── Delegation ────────────────────────────────────────────────────────

// DelegateOnBehalfOf exchanges the agent's token and a user's token for a
// delegated one (RFC 8693), and uses it for subsequent JIT calls. The
// delegated token carries an `act` claim, so the audit trail names both
// the user and the agent.
func (j *JITContext) DelegateOnBehalfOf(ctx context.Context, userToken string) error {
	if userToken == "" {
		return NewValidationError("a user token is required")
	}
	agentToken, err := j.source.AccessToken(ctx)
	if err != nil {
		return err
	}

	response, err := j.client.Auth.TokenExchange(ctx, TokenExchangeParams{
		SubjectToken: userToken,
		ActorToken:   agentToken,
	})
	if err != nil {
		return err
	}
	j.delegatedToken = response.AccessToken
	return nil
}

// ── Task lifecycle ────────────────────────────────────────────────────

// CreateTask opens an ephemeral task and makes it the context's current
// task. Set CreateTaskParams.ParentTaskID to make it one step of a task that
// is open, for example the task of the orchestrator that started this agent:
//
//	step, err := jit.CreateTask(ctx, lumoauth.CreateTaskParams{
//	    Name:         "Fetch the Q4 report",
//	    ParentTaskID: parent.TaskID,
//	})
func (j *JITContext) CreateTask(ctx context.Context, params CreateTaskParams) (*JitTask, error) {
	task, err := j.resource.CreateTask(ctx, params)
	if err != nil {
		return nil, err
	}
	j.taskID = task.TaskID
	j.caepSessionID = task.CaepSessionID
	j.parentTaskID = task.ParentTaskID
	return task, nil
}

// CompleteTask closes the current task and revokes its JIT tokens. It is a
// no-op when no task is open, and clears the task either way — a failed
// cleanup should not strand the context on a dead task.
func (j *JITContext) CompleteTask(ctx context.Context) error {
	taskID := j.taskID
	if taskID == "" {
		return nil
	}
	j.taskID = ""
	j.caepSessionID = ""
	j.parentTaskID = ""
	return j.resource.CompleteTask(ctx, taskID)
}

// Close is CompleteTask under the name defer expects.
func (j *JITContext) Close(ctx context.Context) error { return j.CompleteTask(ctx) }

// EvaluateTask runs the risk evaluation of a task, by default the current
// one; see JitResource.EvaluateTask. LumoAuth accepts it only from a user
// with the jit:approve scope. The context of an *Agent gets a 401: call it on
// a client that holds the reviewer's token.
func (j *JITContext) EvaluateTask(ctx context.Context, taskID string, params EvaluateTaskParams) (map[string]any, error) {
	if taskID == "" {
		taskID = j.taskID
	}
	if taskID == "" {
		return nil, NewConfigError("no active task — call CreateTask first")
	}
	return j.resource.EvaluateTask(ctx, taskID, params)
}

// ── Permission requests ───────────────────────────────────────────────

// RequestPermissionOptions tunes a JIT permission request.
type RequestPermissionOptions struct {
	// Justification is the human-readable reason shown to an approver.
	Justification string
	// TTL is the requested token lifetime in seconds, capped at JitMaxTTL.
	TTL int
	// NoWait returns a pending request immediately instead of polling for
	// the human decision.
	NoWait bool
	// PollInterval is the delay between status polls.
	// Defaults to DefaultJitPollInterval.
	PollInterval time.Duration
	// PollTimeout bounds the wait for approval.
	// Defaults to DefaultJitPollTimeout.
	PollTimeout time.Duration
	// TaskID overrides the context's current task.
	TaskID string

	// AllowedDetails lists the permissions that CallWithEscalation may request
	// when an API asks for one. The permission must be no broader than one
	// entry: the same type, every item of a list (actions, locations) in the
	// entry's list, and every other member equal to the entry's. The two must
	// have the same members: a permission that leaves out a member of the
	// entry, or has one that the entry does not name, is refused. No value is
	// a wildcard. This is stricter than VerifyJITToken. Use AllowDetails for
	// other rules, such as a largest amount. An empty list that is not nil
	// allows nothing. RequestPermission does not use this field.
	AllowedDetails []map[string]any
	// AllowDetails decides instead of AllowedDetails: it gets the permission
	// that the API asks for and the origin of the API (https://host), and
	// returns whether to request it.
	AllowDetails func(details map[string]any, origin string) bool

	// AllowedOrigins lists the APIs, other than LumoAuth, that
	// CallWithEscalation may send the agent's token to, for example
	// "https://api.example.com". An entry is an exact origin without a path:
	// https, or http on a loopback host. Write the list in your code, and
	// never build it from the URL of the call. RequestPermission does not use
	// this field.
	AllowedOrigins []string
}

// RequestPermission asks for a Just-in-Time permission against the current
// task.
//
// Low-risk requests come back approved. Higher-risk ones enter
// human-in-the-loop review; by default this polls until the request
// resolves or the deadline passes, and returns the last state seen — a
// still-pending result means the wait timed out, not a denial. Set NoWait
// to poll yourself with Status.
//
// Check the result with Approved: only the exact status "approved" is a
// grant. When the call returns an error, the result is nil.
func (j *JITContext) RequestPermission(ctx context.Context, authorizationDetails map[string]any, opts *RequestPermissionOptions) (*JitRequest, error) {
	if opts == nil {
		opts = &RequestPermissionOptions{}
	}
	// One trace for the request and every status poll.
	ctx = j.client.http.traceContext(ctx)
	taskID := opts.TaskID
	if taskID == "" {
		taskID = j.taskID
	}
	if taskID == "" {
		return nil, NewConfigError("no active task — call CreateTask first")
	}

	result, err := j.resource.Request(ctx, RequestPermissionParams{
		TaskID:               taskID,
		AuthorizationDetails: authorizationDetails,
		Justification:        opts.Justification,
		TTL:                  opts.TTL,
	})
	if err != nil {
		return nil, err
	}

	if result.Pending() && !opts.NoWait {
		return j.waitForApproval(ctx, result, opts)
	}
	return result, nil
}

// waitForApproval polls a pending request until it resolves or the
// deadline passes, returning the last state observed.
func (j *JITContext) waitForApproval(ctx context.Context, initial *JitRequest, opts *RequestPermissionOptions) (*JitRequest, error) {
	interval := opts.PollInterval
	if interval <= 0 {
		interval = DefaultJitPollInterval
	}
	timeout := opts.PollTimeout
	if timeout <= 0 {
		timeout = DefaultJitPollTimeout
	}
	deadline := time.Now().Add(timeout)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, newNetworkError(
				"JIT approval polling cancelled: "+ctx.Err().Error(), ctx.Err())
		case <-ticker.C:
		}

		result, err := j.resource.Status(ctx, initial.RequestID)
		if err != nil {
			return nil, err
		}
		if !result.Pending() {
			return result, nil
		}
	}
	return initial, nil // still pending
}

// Status fetches the current state of a permission request.
func (j *JITContext) Status(ctx context.Context, requestID string) (*JitRequest, error) {
	return j.resource.Status(ctx, requestID)
}

// Token exchanges an approved request for a short-lived JIT access token.
func (j *JITContext) Token(ctx context.Context, requestID string) (string, error) {
	token, err := j.resource.Token(ctx, requestID)
	if err != nil {
		return "", err
	}
	return token.AccessToken, nil
}

// Redeem asks LumoAuth to count one use of a grant, right before the action
// runs; see JitResource.Redeem. With params.Token the JIT token is the
// credential of the request. Without it the request carries the agent's
// credential (or the delegated token) and params.GrantID is required.
func (j *JITContext) Redeem(ctx context.Context, params RedeemGrantParams) (*JitRedemption, error) {
	return j.resource.Redeem(ctx, params)
}

// PendingRequests lists the requests awaiting human approval. LumoAuth
// accepts it only from a user with the jit:approve scope. The context of an
// *Agent gets a 401: call JitResource.Pending on a client that holds the
// reviewer's token.
func (j *JITContext) PendingRequests(ctx context.Context) ([]JitRequest, error) {
	return j.resource.Pending(ctx)
}

// ── Making calls with JIT tokens ──────────────────────────────────────

// Call makes a request to any URL using a JIT token. The caller owns the
// returned response and must close its body.
func (j *JITContext) Call(ctx context.Context, jitToken, method, url string, body any) (*http.Response, error) {
	if jitToken == "" {
		return nil, NewValidationError("a JIT token is required")
	}
	return j.client.http.doRaw(ctx, method, url, &request{
		JSON:    body,
		Headers: map[string]string{"Authorization": "Bearer " + jitToken},
	})
}

// CallWithEscalation makes a request and, if the server answers 403 with an
// Insufficient-Authorization-Details header, requests the permission that
// the header names, obtains a JIT token, and retries once.
//
// The API that is called writes that header, and a low-risk request can be
// approved without a person. So opts must say which permissions the agent may
// request here, with AllowedDetails or AllowDetails. Without either, such a
// 403 is a *ConfigError; a permission outside them is an *APIError that
// matches ErrPermissionDenied. In both cases nothing is requested. A call
// that needs no escalation works without AllowedDetails and AllowDetails.
//
// The first request carries the agent's token. It goes to LumoAuth, and to
// the origins in opts.AllowedOrigins. A URL with another origin is a
// *ValidationError, and nothing is sent.
//
//	response, err := jit.CallWithEscalation(ctx, http.MethodGet, reportURL, nil,
//	    &lumoauth.RequestPermissionOptions{
//	        AllowedOrigins: []string{"https://api.example.com"},
//	        AllowedDetails: []map[string]any{
//	            {"type": "file_access", "actions": []string{"read"}, "identifier": "report_q4.pdf"},
//	        },
//	    })
//
// When the escalation is not approved, the original 403 is returned
// unchanged. The URL must be https, or http on a loopback host, and a
// redirect is returned instead of followed.
//
// The caller owns the returned response and must close its body. With an
// error the response is nil.
func (j *JITContext) CallWithEscalation(ctx context.Context, method, url string, body any, opts *RequestPermissionOptions) (*http.Response, error) {
	if opts == nil {
		opts = &RequestPermissionOptions{}
	}
	if opts.AllowedDetails != nil && opts.AllowDetails != nil {
		return nil, NewValidationError("set AllowedDetails or AllowDetails, not both")
	}
	target, _, err := j.client.http.requestTarget(url)
	if err != nil {
		return nil, err
	}
	origin, err := escalationOrigin(target)
	if err != nil {
		return nil, err
	}
	if err := j.client.http.checkTokenDestination(url, opts.AllowedOrigins); err != nil {
		return nil, err
	}
	// One trace for the call, the permission request, its polls, the token
	// request and the second call.
	ctx = j.client.http.traceContext(ctx)
	token, err := j.bearer(ctx)
	if err != nil {
		return nil, err
	}

	response, err := j.escalationCall(ctx, token, method, url, body)
	if err != nil {
		return nil, err
	}
	header := response.Header.Get("Insufficient-Authorization-Details")
	if response.StatusCode != http.StatusForbidden || header == "" {
		return response, nil
	}
	required, err := decodeAuthorizationDetails(header)
	if err != nil {
		// The server's hint is unusable; hand back the original 403
		// rather than failing on a header we could not read.
		return response, nil
	}

	jitToken, err := j.escalate(ctx, required, origin, opts)
	if err != nil {
		response.Body.Close()
		return nil, err
	}
	if jitToken == "" {
		return response, nil // escalation refused — original 403 stands
	}
	response.Body.Close()
	return j.escalationCall(ctx, jitToken, method, url, body)
}

// escalationOrigin is the origin of an address that CallWithEscalation may
// send a token to.
func escalationOrigin(target string) (string, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" {
		return "", NewValidationError("the URL of CallWithEscalation is not valid")
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLoopbackHost(parsed.Hostname())) {
		return "", NewValidationError("CallWithEscalation sends tokens, so the URL must be https (http only on a loopback host)")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func (j *JITContext) escalationCall(ctx context.Context, token, method, url string, body any) (*http.Response, error) {
	return j.client.http.doRaw(ctx, method, url, &request{
		JSON:       body,
		Headers:    map[string]string{"Authorization": "Bearer " + token},
		NoRedirect: true,
	})
}

// escalate requests the permission that the API at origin asked for, when
// opts allow it. It returns "" when the request was not approved.
func (j *JITContext) escalate(ctx context.Context, required map[string]any, origin string, opts *RequestPermissionOptions) (string, error) {
	var allowed bool
	requiredType, _ := required["type"].(string)
	switch {
	case opts.AllowDetails != nil:
		allowed = requiredType != "" && opts.AllowDetails(required, origin)
	case opts.AllowedDetails != nil:
		allowed = requiredType != "" && slices.ContainsFunc(opts.AllowedDetails, func(entry map[string]any) bool {
			return escalationWithin(entry, required)
		})
	default:
		return "", configErrorf("the API at %s asks for a permission, and nothing says which ones the agent may request: "+
			"set RequestPermissionOptions.AllowedDetails or AllowDetails", origin)
	}
	if !allowed {
		return "", newAPIError(http.StatusForbidden, "", fmt.Sprintf(
			"the API at %s asks for a permission that AllowedDetails or AllowDetails does not allow, so it was not requested", origin), nil)
	}

	permission := *opts
	if permission.Justification == "" {
		permission.Justification = "Requested by the API at " + origin
	}
	result, err := j.RequestPermission(ctx, required, &permission)
	if err != nil || !result.Approved() {
		return "", err
	}
	jitToken, err := j.Token(ctx, result.RequestID)
	if err == nil && jitToken == "" {
		err = NewValidationError("LumoAuth answered the approved permission request without a token")
	}
	return jitToken, err
}

// escalationWithin reports whether a requested permission is no broader than
// one allowed entry. It is not the rule of detailCovers: there a member that
// is left out asks for nothing, and here it would ask for everything.
func escalationWithin(entry, requested map[string]any) bool {
	// The entry in its JSON form, so that []string and int compare with what
	// the header holds.
	encoded, err := json.Marshal(entry)
	if err != nil {
		return false
	}
	var allowed map[string]any
	if json.Unmarshal(encoded, &allowed) != nil || len(allowed) != len(requested) {
		return false
	}
	for member, limit := range allowed {
		value, present := requested[member]
		if !present || value == nil {
			return false
		}
		if member == "actions" || member == "locations" {
			if _, isList := stringList(value); !isList {
				return false
			}
		}
		limits, isList := limit.([]any)
		if !isList {
			if !reflect.DeepEqual(value, limit) {
				return false
			}
			continue
		}
		items, isList := value.([]any)
		if !isList || len(items) == 0 {
			return false
		}
		for _, item := range items {
			if !slices.ContainsFunc(limits, func(l any) bool { return reflect.DeepEqual(item, l) }) {
				return false
			}
		}
	}
	return true
}

// checkMemberNames refuses JSON in which an object has two members whose
// names are equal or differ only in upper and lower case. Readers disagree
// about which of the two counts.
func checkMemberNames(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	var names []string
	for decoder.More() {
		if delim == '{' {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, _ := token.(string)
			if slices.ContainsFunc(names, func(other string) bool { return strings.EqualFold(name, other) }) {
				return errors.New("an object has the same member twice")
			}
			names = append(names, name)
		}
		if err := checkMemberNames(decoder); err != nil {
			return err
		}
	}
	_, err = decoder.Token() // the closing bracket
	return err
}

// decodeAuthorizationDetails reads the base64-encoded RFC 9396 object a
// resource server sends in Insufficient-Authorization-Details.
func decodeAuthorizationDetails(header string) (map[string]any, error) {
	decoded, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		if decoded, err = base64.RawStdEncoding.DecodeString(header); err != nil {
			return nil, NewValidationError(
				"could not base64-decode Insufficient-Authorization-Details: " + err.Error())
		}
	}
	var details map[string]any
	if err := json.Unmarshal(decoded, &details); err != nil {
		return nil, NewValidationError(
			"could not decode Insufficient-Authorization-Details as JSON: " + err.Error())
	}
	if err := checkMemberNames(json.NewDecoder(bytes.NewReader(decoded))); err != nil {
		return nil, NewValidationError("Insufficient-Authorization-Details is not usable: " + err.Error())
	}
	return details, nil
}
