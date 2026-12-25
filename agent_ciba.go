package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Agent-initiated CIBA: the agent asks a named user for authorization while
// the user is somewhere else, and collects a short-lived JIT token after the
// user (and, for some requests, a reviewer) approved.
//
// This is another call than the application CIBA of
// Auth.BackchannelAuthorize: here the agent authenticates, and
// authorization details are required.

const (
	defaultUserAuthorizationInterval  = 5
	defaultUserAuthorizationExpiresIn = 300
	maxBindingMessageChars            = 255
)

// The states of UserAuthorizationPoll.Status.
const (
	// UserAuthorizationComplete: the request was approved, and Token is set.
	UserAuthorizationComplete = "complete"
	// UserAuthorizationPending: nobody answered yet. Poll again after the
	// interval.
	UserAuthorizationPending = "pending"
	// UserAuthorizationSlowDown: nobody answered yet, and LumoAuth asks for
	// a longer interval. Add 5 seconds to the interval and poll again.
	UserAuthorizationSlowDown = "slow_down"
)

// UserAuthorizationParams describes what an agent asks a user to authorize.
type UserAuthorizationParams struct {
	// LoginHint names the user, for example by email address. Set exactly
	// one of LoginHint and IDTokenHint.
	LoginHint string
	// IDTokenHint names the user by an ID token that LumoAuth issued.
	IDTokenHint string
	// AuthorizationDetails is the one permission that the agent asks for
	// (RFC 9396): an object with a non-empty string member "type". Pass a
	// map[string]any, a struct with json tags, or a list that holds exactly
	// one such object. Required.
	AuthorizationDetails any
	// BindingMessage is a short text that the user sees with the request,
	// at most 255 characters.
	BindingMessage string
	// RequestedExpiry is how long the request stays open, in seconds. Zero
	// leaves the choice to LumoAuth.
	RequestedExpiry int
	// RequestedTTL is how long the issued token is valid, in seconds. Zero
	// leaves the choice to LumoAuth.
	RequestedTTL int
}

// form validates the parameters and builds the form of the start request.
// It never holds client_id, client_secret, agent_id or scope: the agent's
// credential in the Authorization header names the initiator.
func (p UserAuthorizationParams) form() (url.Values, error) {
	if (p.LoginHint == "") == (p.IDTokenHint == "") {
		return nil, NewValidationError("set exactly one of LoginHint and IDTokenHint")
	}
	details, err := oneAuthorizationDetail(p.AuthorizationDetails)
	if err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(p.BindingMessage) > maxBindingMessageChars {
		return nil, validationErrorf("BindingMessage is longer than %d characters", maxBindingMessageChars)
	}
	if p.RequestedExpiry < 0 || p.RequestedTTL < 0 {
		return nil, NewValidationError("RequestedExpiry and RequestedTTL must not be negative")
	}
	form := url.Values{}
	setIfNotEmpty(form, "login_hint", p.LoginHint)
	setIfNotEmpty(form, "id_token_hint", p.IDTokenHint)
	form.Set("authorization_details", details)
	setIfNotEmpty(form, "binding_message", p.BindingMessage)
	if p.RequestedExpiry > 0 {
		form.Set("requested_expiry", strconv.Itoa(p.RequestedExpiry))
	}
	if p.RequestedTTL > 0 {
		form.Set("requested_ttl", strconv.Itoa(p.RequestedTTL))
	}
	return form, nil
}

// oneAuthorizationDetail returns the JSON text of the one object in value:
// the object itself, or the only member of a list.
func oneAuthorizationDetail(value any) (string, error) {
	if value == nil {
		return "", NewValidationError("AuthorizationDetails is required: one object with a `type`")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", NewValidationError("AuthorizationDetails has no JSON form")
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return "", NewValidationError("AuthorizationDetails has no JSON form")
	}
	if list, ok := decoded.([]any); ok {
		if len(list) != 1 {
			return "", validationErrorf("AuthorizationDetails must hold exactly one object, and it holds %d", len(list))
		}
		decoded = list[0]
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		return "", NewValidationError("AuthorizationDetails must be one object with a `type`")
	}
	if kind, ok := object["type"].(string); !ok || kind == "" {
		return "", NewValidationError("AuthorizationDetails needs a non-empty string `type`")
	}
	text, err := json.Marshal(object)
	if err != nil {
		return "", NewValidationError("AuthorizationDetails has no JSON form")
	}
	return string(text), nil
}

// UserAuthorizationStart is the answer to StartUserAuthorization.
type UserAuthorizationStart struct {
	// AuthReqID identifies the request at the token endpoint. It works for
	// one token only.
	AuthReqID string
	// ExpiresIn is how long the request stays open, in seconds.
	ExpiresIn int
	// Interval is the number of seconds to wait between two polls.
	Interval int
}

// UserAuthorizationToken is the token that LumoAuth issued for an approved
// request. There is no refresh token: start a new request for a new token.
type UserAuthorizationToken struct {
	// AccessToken is the short-lived JIT token. Send it with the one action
	// that the user approved, and do not store it.
	AccessToken string
	// TokenType is "Bearer" or "DPoP".
	TokenType string
	// ExpiresIn is the lifetime of the token in seconds.
	ExpiresIn int
	// AuthorizationDetails is the list that was approved.
	AuthorizationDetails []map[string]any
	// JitRequestID is the JIT request of this authorization.
	JitRequestID string
	// TaskID is the task that the token belongs to.
	TaskID string
}

// String keeps the access token out of fmt output.
func (t UserAuthorizationToken) String() string {
	return fmt.Sprintf("UserAuthorizationToken{TokenType: %s, ExpiresIn: %d, JitRequestID: %s, TaskID: %s, AccessToken: [redacted]}",
		t.TokenType, t.ExpiresIn, t.JitRequestID, t.TaskID)
}

// GoString keeps the access token out of %#v.
func (t UserAuthorizationToken) GoString() string { return t.String() }

// LogValue keeps the access token out of log/slog output.
func (t UserAuthorizationToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("token_type", t.TokenType),
		slog.Int("expires_in", t.ExpiresIn),
		slog.String("jit_request_id", t.JitRequestID),
		slog.String("task_id", t.TaskID),
	)
}

// UserAuthorizationPoll is the result of one poll.
type UserAuthorizationPoll struct {
	// Status is UserAuthorizationComplete, UserAuthorizationPending or
	// UserAuthorizationSlowDown.
	Status string
	// Description is LumoAuth's text for a request that is still open. It
	// names who has not answered yet: the user or a reviewer.
	Description string
	// Token is set when Status is UserAuthorizationComplete.
	Token *UserAuthorizationToken
}

// Complete reports whether the request was approved and a token was issued.
func (p *UserAuthorizationPoll) Complete() bool {
	return p != nil && p.Status == UserAuthorizationComplete && p.Token != nil && p.Token.AccessToken != ""
}

// UserAuthorizationOptions tunes RequireUserAuthorization.
type UserAuthorizationOptions struct {
	// OnPending is called after each poll that found the request still
	// open, with LumoAuth's description of what the request waits for. The
	// description may be empty.
	OnPending func(description string)
}

// StartUserAuthorization asks a user to authorize one action of this agent
// while the user is somewhere else (CIBA). The agent signs in first when it
// holds no token. Poll with PollUserAuthorization, or use
// RequireUserAuthorization for both steps.
//
// It returns a ValidationError before any request when the parameters are
// not valid: no hint or two hints, authorization details that are not one
// object with a `type`, or a binding message of more than 255 characters.
func (a *Agent) StartUserAuthorization(ctx context.Context, params UserAuthorizationParams) (*UserAuthorizationStart, error) {
	form, err := params.form()
	if err != nil {
		return nil, err
	}
	var answer map[string]any
	// The agent's access token goes in the Authorization header, with a
	// DPoP proof when the token is bound to a key.
	if err := a.client.http.call(ctx, RouteOAuthBackchannelAuthorize, nil, &request{Form: form}, &answer); err != nil {
		return nil, err
	}
	authReqID, _ := answer["auth_req_id"].(string)
	if authReqID == "" {
		return nil, NewValidationError("the backchannel authentication endpoint returned no auth_req_id")
	}
	start := &UserAuthorizationStart{
		AuthReqID: authReqID,
		ExpiresIn: defaultUserAuthorizationExpiresIn,
		Interval:  defaultUserAuthorizationInterval,
	}
	if value, ok := positiveWholeNumber(answer["expires_in"]); ok {
		start.ExpiresIn = value
	}
	if value, ok := positiveWholeNumber(answer["interval"]); ok {
		start.Interval = value
	}
	return start, nil
}

// positiveWholeNumber reads a JSON number that is a whole number above zero.
func positiveWholeNumber(value any) (int, bool) {
	number, ok := value.(float64)
	if !ok || number <= 0 || number != float64(int(number)) {
		return 0, false
	}
	return int(number), true
}

// PollUserAuthorization asks the token endpoint once whether the request of
// StartUserAuthorization was answered. The agent authenticates as it does
// for its own token requests.
//
// A request that is still open is a value, not an error: Status is
// UserAuthorizationPending or UserAuthorizationSlowDown. A denial is an
// error that matches ErrApprovalDenied, and an expired request one that
// matches ErrApprovalTimeout. Every other error answer is the usual error.
//
// An auth_req_id works for one token: do not poll again after the status
// UserAuthorizationComplete.
func (a *Agent) PollUserAuthorization(ctx context.Context, authReqID string) (*UserAuthorizationPoll, error) {
	if strings.TrimSpace(authReqID) == "" {
		return nil, NewValidationError("an auth_req_id is required")
	}
	var answer map[string]any
	err := a.client.Auth.postOAuthForm(ctx, RouteOAuthToken, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		form.Set("grant_type", GrantTypeCIBA)
		form.Set("auth_req_id", authReqID)
		return form, nil, a.addClientAuth(form)
	}, true, &answer)
	if err != nil {
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			return nil, err
		}
		switch apiErr.Code {
		case "authorization_pending", "slow_down":
			status := UserAuthorizationPending
			if apiErr.Code == "slow_down" {
				status = UserAuthorizationSlowDown
			}
			description := ""
			if body, ok := apiErr.Body.(map[string]any); ok {
				description, _ = body["error_description"].(string)
			}
			return &UserAuthorizationPoll{Status: status, Description: description}, nil
		case "access_denied":
			return nil, pollDenied(apiErr.Message)
		case "expired_token":
			return nil, pollTimeout(apiErr.Message)
		default:
			return nil, err
		}
	}

	accessToken, _ := answer["access_token"].(string)
	if accessToken == "" {
		return nil, NewValidationError("the token endpoint returned no access_token")
	}
	token := &UserAuthorizationToken{AccessToken: accessToken}
	token.TokenType, _ = answer["token_type"].(string)
	token.ExpiresIn, _ = positiveWholeNumber(answer["expires_in"])
	token.JitRequestID, _ = answer["jit_request_id"].(string)
	token.TaskID, _ = answer["task_id"].(string)
	if list, ok := answer["authorization_details"].([]any); ok {
		for _, item := range list {
			if detail, ok := item.(map[string]any); ok {
				token.AuthorizationDetails = append(token.AuthorizationDetails, detail)
			}
		}
	}
	return &UserAuthorizationPoll{Status: UserAuthorizationComplete, Token: token}, nil
}

// RequireUserAuthorization starts a request, polls until the user answered,
// and returns the token. It returns a token only when the request was
// approved and LumoAuth issued one; every other outcome is an error and a
// nil token:
//
//	token, err := agent.RequireUserAuthorization(ctx, lumoauth.UserAuthorizationParams{
//	    LoginHint:            "ada@acme.com",
//	    AuthorizationDetails: map[string]any{"type": "email_access", "actions": []string{"send"}},
//	    BindingMessage:       "Send Q3 report to board list",
//	}, nil)
//	if err != nil {
//	    return err // ErrApprovalDenied, ErrApprovalTimeout, or a request error
//	}
//
// A denial matches ErrApprovalDenied. A request that expired, at LumoAuth or
// by the expires_in of the start answer, matches ErrApprovalTimeout. The
// token is for the one request: the SDK does not keep it.
func (a *Agent) RequireUserAuthorization(ctx context.Context, params UserAuthorizationParams, opts *UserAuthorizationOptions) (*UserAuthorizationToken, error) {
	if opts == nil {
		opts = &UserAuthorizationOptions{}
	}
	// One trace for the start request, the agent's token request and every
	// poll.
	ctx = a.client.http.traceContext(ctx)
	start, err := a.StartUserAuthorization(ctx, params)
	if err != nil {
		return nil, err
	}
	clock := a.client.Auth.pollClock()
	interval := seconds(start.Interval)
	deadline := clock.Now().Add(seconds(start.ExpiresIn))
	for {
		wait := interval
		remaining := deadline.Sub(clock.Now())
		if remaining <= 0 {
			return nil, pollTimeout("the request expired before the user answered")
		}
		if remaining < wait {
			wait = remaining
		}
		if err := clock.Sleep(ctx, wait); err != nil {
			return nil, err
		}
		if !clock.Now().Before(deadline) {
			return nil, pollTimeout("the request expired before the user answered")
		}

		poll, err := a.PollUserAuthorization(ctx, start.AuthReqID)
		if err != nil {
			return nil, err
		}
		if poll.Complete() {
			return poll.Token, nil
		}
		if poll.Status == UserAuthorizationSlowDown {
			interval += slowDownStep
		}
		if opts.OnPending != nil {
			opts.OnPending(poll.Description)
		}
	}
}
