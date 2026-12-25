package lumoauth

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"time"
)

// The device authorization grant (RFC 8628) and OpenID CIBA for an
// application (poll mode): both start a request that a person answers on
// another device, then poll the token endpoint until they did.

// Grant types of the two polling flows.
const (
	GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTypeCIBA       = "urn:openid:params:grant-type:ciba"
)

const (
	// DefaultPollInterval is the wait between two polls when the server
	// names none (RFC 8628 §3.2).
	DefaultPollInterval = 5 * time.Second
	// slowDownStep is added to the interval on each slow_down answer
	// (RFC 8628 §3.5, CIBA Core §11).
	slowDownStep = 5 * time.Second
)

// PollOptions configures PollDeviceToken and PollBackchannelToken.
//
// With a DPoP signer on the client (WithDPoP), each poll carries a proof and
// the tokens are bound to its key. The API that a device token is for is
// chosen when the request starts (DeviceAuthorizationParams.Resource).
type PollOptions struct {
	// ClientAuth authenticates the application at the token endpoint, as
	// when it started the request. A public client (device flow only) sets
	// ClientID alone. Use AssertionSigner rather than ClientAssertion: each
	// poll needs a new assertion.
	ClientAuth ClientAuth
	// Interval is the wait before each poll. Defaults to
	// DefaultPollInterval. Each slow_down answer adds 5 seconds.
	Interval time.Duration
	// ExpiresIn bounds the polling: after it, the poll ends with an error
	// that matches ErrApprovalTimeout. Use the expires_in of the start
	// answer. 0 means until the server answers expired_token or ctx ends.
	ExpiresIn time.Duration
}

// pollClock is the time source of the polling loops; tests replace it.
type pollClock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return newNetworkError("polling cancelled: "+ctx.Err().Error(), ctx.Err())
	case <-timer.C:
		return nil
	}
}

func (r *AuthResource) pollClock() pollClock {
	if r.clock != nil {
		return r.clock
	}
	return realClock{}
}

// ── Device authorization (RFC 8628) ───────────────────────────────────

// DeviceAuthorizationParams starts a device authorization grant.
type DeviceAuthorizationParams struct {
	// ClientAuth names the application. A public client (a CLI, a TV app)
	// sets ClientID alone; a confidential client authenticates as at the
	// token endpoint. The application must allow the device code grant.
	ClientAuth ClientAuth
	// Scopes are the scopes asked for. Empty means openid, profile and email,
	// as far as the application allows them.
	Scopes []string
	// Resource is the RFC 8707 resource indicator: the absolute URL of the
	// API that the token is for.
	Resource string
	// AuthorizationDetails asks for fine-grained permissions (RFC 9396);
	// see AuthorizationURLParams.AuthorizationDetails.
	AuthorizationDetails []map[string]any
}

// DeviceAuthorizationResponse is the answer of the device authorization
// endpoint (RFC 8628 §3.2). Show UserCode and VerificationURI (or
// VerificationURIComplete, for example as a QR code) to the person, then
// call PollDeviceToken with DeviceCode.
type DeviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	// ExpiresIn is the lifetime of the codes in seconds.
	ExpiresIn int `json:"expires_in"`
	// Interval is the minimum wait between polls in seconds.
	Interval int `json:"interval,omitempty"`
}

// PollOptions returns the options for PollDeviceToken from this answer:
// its interval and lifetime, with the given client authentication.
func (d *DeviceAuthorizationResponse) PollOptions(auth ClientAuth) PollOptions {
	return PollOptions{ClientAuth: auth, Interval: seconds(d.Interval), ExpiresIn: seconds(d.ExpiresIn)}
}

// DeviceAuthorization starts the device authorization grant (RFC 8628):
//
//	start, err := client.Auth.DeviceAuthorization(ctx, lumoauth.DeviceAuthorizationParams{
//	    ClientAuth: lumoauth.ClientAuth{ClientID: "lumo_cli_client"},
//	    Scopes:     []string{"openid", "profile", "offline_access"},
//	})
//	if err != nil {
//	    return err
//	}
//	fmt.Printf("Open %s and enter %s\n", start.VerificationURI, start.UserCode)
//	tokens, err := client.Auth.PollDeviceToken(ctx, start.DeviceCode, start.PollOptions(auth))
func (r *AuthResource) DeviceAuthorization(ctx context.Context, params DeviceAuthorizationParams) (*DeviceAuthorizationResponse, error) {
	if err := validateResource(params.Resource); err != nil {
		return nil, err
	}
	if err := validateScopeTokens(params.Scopes); err != nil {
		return nil, err
	}
	var details string
	if len(params.AuthorizationDetails) > 0 {
		encoded, err := encodeAuthorizationDetails(params.AuthorizationDetails)
		if err != nil {
			return nil, err
		}
		details = encoded
	}
	var answer DeviceAuthorizationResponse
	err := r.postOAuthForm(ctx, RouteOAuthDeviceAuthorization, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		if len(params.Scopes) > 0 {
			form.Set("scope", joinScopes(params.Scopes))
		}
		if params.Resource != "" {
			form.Set("resource", params.Resource)
		}
		setIfNotEmpty(form, "authorization_details", details)
		headers, err := r.clientAuthForm(form, params.ClientAuth, false)
		return form, headers, err
	}, false, &answer)
	if err != nil {
		return nil, err
	}
	if answer.DeviceCode == "" || answer.UserCode == "" || answer.VerificationURI == "" {
		return nil, NewValidationError("the device authorization endpoint returned no device_code, user_code or verification_uri")
	}
	return &answer, nil
}

// PollDeviceToken polls the token endpoint with a device code until the
// person approved (tokens), denied (an *ApprovalError that matches
// ErrApprovalDenied) or the code expired (an *ApprovalError that matches
// ErrApprovalTimeout: the server's expired_token, or opts.ExpiresIn
// passed). It waits opts.Interval before each poll, keeps polling on
// authorization_pending and waits 5 seconds longer after each slow_down.
// Other answers are returned as usual API errors; a cancelled ctx ends it
// with a *NetworkError.
func (r *AuthResource) PollDeviceToken(ctx context.Context, deviceCode string, opts PollOptions) (*TokenResponse, error) {
	if deviceCode == "" {
		return nil, NewValidationError("a device code is required")
	}
	return r.pollToken(ctx, GrantTypeDeviceCode, "device_code", deviceCode, opts, false)
}

// ── CIBA for an application (poll mode) ───────────────────────────────

// BackchannelAuthorizeParams starts an OpenID CIBA request: LumoAuth asks
// the person on their own device (push or e-mail) to approve the sign-in.
type BackchannelAuthorizeParams struct {
	// ClientAuth authenticates the application, which must be confidential
	// and have CIBA switched on. Required.
	ClientAuth ClientAuth
	// LoginHint names the person: an e-mail address or a user ID. Set it,
	// IDTokenHint or LoginHintToken (exactly one).
	LoginHint string
	// IDTokenHint is an ID token that LumoAuth issued to the application for
	// the person.
	IDTokenHint string
	// LoginHintToken is a token that names the person.
	LoginHintToken string
	// Scopes are the scopes asked for. Required; include openid.
	Scopes []string
	// BindingMessage is shown to the person on both devices, so that they
	// can tell that the request is the one they started (at most 255
	// characters).
	BindingMessage string
	// RequestedExpiry asks for a lifetime of the request (whole seconds).
	RequestedExpiry time.Duration
	// ACRValues are the requested authentication context classes.
	ACRValues []string
}

// BackchannelAuthorizeResponse is the answer of the backchannel
// authentication endpoint (CIBA Core §7.3). LumoAuth gives the same answer
// for a person it does not know, so the answer never confirms the hint.
type BackchannelAuthorizeResponse struct {
	AuthReqID string `json:"auth_req_id"`
	// ExpiresIn is the lifetime of the request in seconds.
	ExpiresIn int `json:"expires_in"`
	// Interval is the minimum wait between polls in seconds.
	Interval int `json:"interval,omitempty"`
}

// PollOptions returns the options for PollBackchannelToken from this
// answer: its interval and lifetime, with the given client authentication.
func (b *BackchannelAuthorizeResponse) PollOptions(auth ClientAuth) PollOptions {
	return PollOptions{ClientAuth: auth, Interval: seconds(b.Interval), ExpiresIn: seconds(b.ExpiresIn)}
}

// BackchannelAuthorize starts an OpenID CIBA request for the application
// (poll mode):
//
//	auth := lumoauth.ClientAuth{ClientID: clientID, ClientSecret: clientSecret}
//	start, err := client.Auth.BackchannelAuthorize(ctx, lumoauth.BackchannelAuthorizeParams{
//	    ClientAuth:     auth,
//	    LoginHint:      "ada@acme.com",
//	    Scopes:         []string{"openid", "profile"},
//	    BindingMessage: "Order 4412",
//	})
//	if err != nil {
//	    return err
//	}
//	tokens, err := client.Auth.PollBackchannelToken(ctx, start.AuthReqID, start.PollOptions(auth))
func (r *AuthResource) BackchannelAuthorize(ctx context.Context, params BackchannelAuthorizeParams) (*BackchannelAuthorizeResponse, error) {
	hints := 0
	for _, hint := range []string{params.LoginHint, params.IDTokenHint, params.LoginHintToken} {
		if hint != "" {
			hints++
		}
	}
	if hints != 1 {
		return nil, NewValidationError("set exactly one of LoginHint, IDTokenHint and LoginHintToken")
	}
	if len(params.Scopes) == 0 {
		return nil, NewValidationError("Scopes is required for a CIBA request (include openid)")
	}
	if err := validateScopeTokens(params.Scopes); err != nil {
		return nil, err
	}
	if params.RequestedExpiry < 0 || (params.RequestedExpiry > 0 && params.RequestedExpiry < time.Second) {
		return nil, NewValidationError("RequestedExpiry must be at least one second")
	}
	var answer BackchannelAuthorizeResponse
	err := r.postOAuthForm(ctx, RouteOAuthBackchannelAuthorize, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		form.Set("scope", joinScopes(params.Scopes))
		setIfNotEmpty(form, "login_hint", params.LoginHint)
		setIfNotEmpty(form, "id_token_hint", params.IDTokenHint)
		setIfNotEmpty(form, "login_hint_token", params.LoginHintToken)
		setIfNotEmpty(form, "binding_message", params.BindingMessage)
		if params.RequestedExpiry > 0 {
			form.Set("requested_expiry", strconv.FormatInt(int64(params.RequestedExpiry/time.Second), 10))
		}
		if len(params.ACRValues) > 0 {
			form.Set("acr_values", joinScopes(params.ACRValues))
		}
		headers, err := r.clientAuthForm(form, params.ClientAuth, true)
		return form, headers, err
	}, false, &answer)
	if err != nil {
		return nil, err
	}
	if answer.AuthReqID == "" {
		return nil, NewValidationError("the backchannel authentication endpoint returned no auth_req_id")
	}
	return &answer, nil
}

// PollBackchannelToken polls the token endpoint with the CIBA grant
// (urn:openid:params:grant-type:ciba) until the person approved, denied or
// the request expired. The polling rules and errors are those of
// PollDeviceToken. The client must authenticate (opts.ClientAuth with a
// credential).
func (r *AuthResource) PollBackchannelToken(ctx context.Context, authReqID string, opts PollOptions) (*TokenResponse, error) {
	if authReqID == "" {
		return nil, NewValidationError("an auth_req_id is required")
	}
	return r.pollToken(ctx, GrantTypeCIBA, "auth_req_id", authReqID, opts, true)
}

// ── Shared polling loop ───────────────────────────────────────────────

func (r *AuthResource) pollToken(ctx context.Context, grantType, codeField, code string, opts PollOptions, requireCredential bool) (*TokenResponse, error) {
	if opts.ClientAuth.ClientAssertion != "" {
		return nil, NewValidationError("ClientAssertion works once, and polling sends many requests: use AssertionSigner")
	}
	if opts.Interval < 0 || opts.ExpiresIn < 0 {
		return nil, NewValidationError("Interval and ExpiresIn must not be negative")
	}
	// Check the client authentication before the first wait.
	if err := opts.ClientAuth.validate(requireCredential); err != nil {
		return nil, err
	}
	// One trace for every poll.
	ctx = r.http.traceContext(ctx)
	clock := r.pollClock()
	interval := opts.Interval
	if interval == 0 {
		interval = DefaultPollInterval
	}
	var deadline time.Time
	if opts.ExpiresIn > 0 {
		deadline = clock.Now().Add(opts.ExpiresIn)
	}

	for {
		wait := interval
		if !deadline.IsZero() {
			remaining := deadline.Sub(clock.Now())
			if remaining <= 0 {
				return nil, pollTimeout("the request expired before the person answered")
			}
			if remaining < wait {
				wait = remaining
			}
		}
		if err := clock.Sleep(ctx, wait); err != nil {
			return nil, err
		}
		if !deadline.IsZero() && !clock.Now().Before(deadline) {
			return nil, pollTimeout("the request expired before the person answered")
		}

		token, err := r.tokenRequestBuilt(ctx, func() (url.Values, map[string]string, error) {
			form := url.Values{}
			form.Set("grant_type", grantType)
			form.Set(codeField, code)
			headers, err := r.clientAuthForm(form, opts.ClientAuth, requireCredential)
			return form, headers, err
		})
		if err == nil {
			return token, nil
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			return nil, err
		}
		switch apiErr.Code {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += slowDownStep
			continue
		case "access_denied":
			return nil, pollDenied(apiErr.Message)
		case "expired_token":
			return nil, pollTimeout(apiErr.Message)
		default:
			return nil, err
		}
	}
}

// pollDenied is the error of a request that the person refused.
func pollDenied(serverMessage string) *ApprovalError {
	err := newApprovalDenied(nil)
	if serverMessage != "" {
		err.Message = "the request was denied: " + serverMessage
	}
	return err
}

// pollTimeout is the error of a request that expired unanswered.
func pollTimeout(message string) *ApprovalError {
	err := newApprovalTimeout(nil)
	err.Message = "the request timed out: " + message
	return err
}

func seconds(n int) time.Duration {
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

func setIfNotEmpty(form url.Values, key, value string) {
	if value != "" {
		form.Set(key, value)
	}
}

// validateScopeTokens checks that each scope is one RFC 6749 scope token.
func validateScopeTokens(scopes []string) error {
	for _, scope := range scopes {
		if !isScopeToken(scope) {
			return validationErrorf("%q is not a scope value: one scope per entry, without spaces", scope)
		}
	}
	return nil
}
