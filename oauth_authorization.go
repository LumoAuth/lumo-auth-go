package lumoauth

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Pushed authorization requests (RFC 9126), signed request objects (JAR,
// RFC 9101) and signed authorization responses (JARM).

// RequestObjectTyp is the typ header of a request object (RFC 9101 §10.8).
const RequestObjectTyp = "oauth-authz-req+jwt"

// Lifetimes of a request object: LumoAuth accepts at most 60 minutes, and
// this SDK signs at most 10.
const (
	defaultRequestObjectLifetime = 5 * time.Minute
	maxRequestObjectLifetime     = 10 * time.Minute
)

// JARM response modes (the answer comes back as a signed `response` JWT).
const (
	ResponseModeJWT         = "jwt"
	ResponseModeQueryJWT    = "query.jwt"
	ResponseModeFragmentJWT = "fragment.jwt"
	ResponseModeFormPostJWT = "form_post.jwt"
)

// IsJARMResponseMode reports whether a response mode returns the answer as
// a signed JWT in a single `response` parameter.
func IsJARMResponseMode(mode string) bool {
	switch mode {
	case ResponseModeJWT, ResponseModeQueryJWT, ResponseModeFragmentJWT, ResponseModeFormPostJWT:
		return true
	default:
		return false
	}
}

// ── Pushed authorization requests (RFC 9126) ──────────────────────────

// PushedAuthorizationResponse is the answer of the PAR endpoint.
type PushedAuthorizationResponse struct {
	// RequestURI goes into the authorization URL (AuthorizationURL with
	// ClientID and RequestURI). It works once.
	RequestURI string `json:"request_uri"`
	// ExpiresIn is its lifetime in seconds.
	ExpiresIn int `json:"expires_in"`
}

// PushAuthorizationRequest sends the parameters of an authorization request
// to LumoAuth first (RFC 9126), so that they never pass through the
// browser, and returns the request_uri to redirect with. Applications with
// "Require PAR" or a FAPI profile must start every sign-in this way.
//
//	auth := lumoauth.ClientAuth{ClientID: clientID, ClientSecret: clientSecret}
//	pushed, err := client.Auth.PushAuthorizationRequest(ctx, lumoauth.AuthorizationURLParams{
//	    RedirectURI:   "https://app.example.com/callback",
//	    Scope:         "openid profile",
//	    State:         state,
//	    CodeChallenge: challenge,
//	}, auth)
//	if err != nil {
//	    return err
//	}
//	redirect, err := client.Auth.AuthorizationURL(lumoauth.AuthorizationURLParams{
//	    ClientID: clientID, RequestURI: pushed.RequestURI,
//	})
//
// params.ClientID defaults to auth.ClientID. Set params.Request (with
// ClientID only) to push a signed request object instead of the plain
// parameters. A confidential client authenticates with auth; a public
// client sends its client_id. With WithDPoP, the request carries a DPoP
// proof, which binds the authorization code to the key.
func (r *AuthResource) PushAuthorizationRequest(ctx context.Context, params AuthorizationURLParams, auth ClientAuth) (*PushedAuthorizationResponse, error) {
	if auth.ClientID == "" {
		auth.ClientID = params.ClientID
	}
	if params.ClientID == "" {
		params.ClientID = auth.ClientID
	}
	if params.ClientID != auth.ClientID {
		return nil, validationErrorf("params.ClientID %q and auth.ClientID %q differ", params.ClientID, auth.ClientID)
	}
	if params.RequestURI != "" {
		return nil, NewValidationError("a pushed authorization request cannot carry a request_uri (RFC 9126 §2.1)")
	}
	var base url.Values
	if params.Request != "" {
		if params.hasRequestParameters() {
			return nil, NewValidationError("with Request, push only ClientID and the request object: the parameters are in the object")
		}
		base = url.Values{"request": {params.Request}}
	} else {
		query, err := authorizationParameters(params)
		if err != nil {
			return nil, err
		}
		// client_id is part of the client authentication below.
		query.Del("client_id")
		base = query
	}
	if err := auth.validate(false); err != nil {
		return nil, err
	}

	var answer PushedAuthorizationResponse
	err := r.postOAuthForm(ctx, RouteOAuthPAR, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		for key, values := range base {
			form[key] = append([]string(nil), values...)
		}
		headers, err := r.clientAuthForm(form, auth, false)
		return form, headers, err
	}, true, &answer)
	if err != nil {
		return nil, err
	}
	if answer.RequestURI == "" {
		return nil, NewValidationError("the PAR endpoint returned no request_uri")
	}
	return &answer, nil
}

// ── Signed request objects (JAR, RFC 9101) ────────────────────────────

// RequestObjectOptions configures CreateRequestObject.
type RequestObjectOptions struct {
	// Signer holds the application's private key; its algorithm (RS256–RS512,
	// PS256–PS512 or ES256–ES512) and key ID become the object's alg and
	// kid. Register the public key (Signer.JWKS) on the application.
	// Required.
	Signer *ClientAssertionSigner
	// Lifetime is the time until exp: 1 second to 10 minutes. Default 5
	// minutes.
	Lifetime time.Duration
}

// CreateRequestObject signs the parameters of an authorization request as a
// request object (JAR, RFC 9101): a JWT with the header typ
// oauth-authz-req+jwt, alg and kid, and the claims = the authorization
// parameters plus iss (the client ID), aud (the organization's issuer
// identifier), iat, nbf, exp and a random jti.
//
//	object, err := client.Auth.CreateRequestObject(lumoauth.AuthorizationURLParams{
//	    ClientID:      clientID,
//	    RedirectURI:   "https://app.example.com/callback",
//	    Scope:         "openid profile",
//	    State:         state,
//	    CodeChallenge: challenge,
//	    ResponseMode:  lumoauth.ResponseModeJWT,
//	}, lumoauth.RequestObjectOptions{Signer: signer})
//	// Push it (FAPI 2), or send it by value:
//	pushed, err := client.Auth.PushAuthorizationRequest(ctx,
//	    lumoauth.AuthorizationURLParams{ClientID: clientID, Request: object}, auth)
func (r *AuthResource) CreateRequestObject(params AuthorizationURLParams, opts RequestObjectOptions) (string, error) {
	if opts.Signer == nil {
		return "", NewValidationError("RequestObjectOptions.Signer is required: the application's private key")
	}
	if !requestObjectAlgorithms[opts.Signer.Algorithm()] {
		return "", validationErrorf("LumoAuth does not accept %s for request objects: use RS256–RS512, PS256–PS512 or ES256–ES512", opts.Signer.Algorithm())
	}
	lifetime := opts.Lifetime
	if lifetime == 0 {
		lifetime = defaultRequestObjectLifetime
	}
	if lifetime < time.Second || lifetime > maxRequestObjectLifetime {
		return "", NewValidationError("the request object lifetime must be between 1 second and 10 minutes")
	}
	if params.RequestURI != "" || params.Request != "" {
		return "", NewValidationError("a request object cannot carry request or request_uri")
	}
	query, err := authorizationParameters(params)
	if err != nil {
		return "", err
	}
	issuer, err := r.http.issuer()
	if err != nil {
		return "", err
	}
	jti, err := newJTI()
	if err != nil {
		return "", err
	}
	claims := map[string]any{}
	for key := range query {
		claims[key] = query.Get(key)
	}
	if len(params.AuthorizationDetails) > 0 {
		// Inside a request object the member is a JSON array, not text.
		claims["authorization_details"] = params.AuthorizationDetails
	}
	now := opts.Signer.now().Unix()
	claims["iss"] = params.ClientID
	claims["aud"] = issuer
	claims["iat"] = now
	claims["nbf"] = now
	claims["exp"] = now + int64(lifetime/time.Second)
	claims["jti"] = jti
	header := map[string]any{"typ": RequestObjectTyp}
	if opts.Signer.KeyID() != "" {
		header["kid"] = opts.Signer.KeyID()
	}
	return opts.Signer.signCompact(header, claims)
}

// ── Signed authorization responses (JARM) ─────────────────────────────

// AuthorizationResponse holds the parameters of a verified authorization
// response. Either Code (and State) or Error is set.
type AuthorizationResponse struct {
	Code  string
	State string
	// Issuer is the response's iss: the organization's issuer identifier.
	Issuer           string
	Error            string
	ErrorDescription string
	ErrorURI         string
	// Claims are every claim of the response JWT.
	Claims map[string]any
}

// AuthorizationResponseOptions configures VerifyAuthorizationResponse.
type AuthorizationResponseOptions struct {
	// ClientID is your application's client ID: the response's aud.
	// Required.
	ClientID string
	// ExpectedState, when set, must equal the response's state (the value
	// that you sent and kept for this sign-in).
	ExpectedState string
	// JWKS supplies the organization's keys directly. When nil, the keys
	// are read through the issuer's discovery document and cached on this
	// client, with one refetch for an unknown kid.
	JWKS *JWKS
	// ClockSkew tolerated on exp. The default (0) means 60 seconds; a
	// negative value means none.
	ClockSkew time.Duration
}

// VerifyAuthorizationResponse verifies the `response` parameter of a
// callback that a JARM response mode (jwt, query.jwt, form_post.jwt,
// fragment.jwt) produced, and returns its parameters. It checks, in order:
// the compact JWS form; alg (RSA or EC families, never none or HMAC) and
// kid; iss = the organization's issuer identifier; the signature against
// the issuer's keys (from the discovery document); aud = opts.ClientID;
// exp; and state when opts.ExpectedState is set. Use the code only after
// this.
//
// Failures are a *ValidationError whose Reason is a TokenRejected* constant
// (TokenRejectedState for a state that is not the expected one). A verified
// response that carries an error (the person denied, say) is returned with
// Error set and a nil error: check Error before you read Code.
func (r *AuthResource) VerifyAuthorizationResponse(ctx context.Context, responseJWT string, opts AuthorizationResponseOptions) (*AuthorizationResponse, error) {
	if opts.ClientID == "" {
		return nil, NewConfigError("ClientID is required to verify an authorization response")
	}
	issuer, err := r.http.issuer()
	if err != nil {
		return nil, err
	}
	token, err := parseCompactJWT(responseJWT)
	if err != nil {
		return nil, err
	}
	if typ, _ := token.header["typ"].(string); strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt") {
		return nil, rejectToken(TokenRejectedType, "an access token is not an authorization response")
	}
	if iss, _ := token.claims["iss"].(string); strings.TrimRight(iss, "/") != issuer {
		return nil, rejectToken(TokenRejectedIssuer, fmt.Sprintf("the response comes from the issuer %q, not %q", token.claims["iss"], issuer))
	}
	keys := orgKeyLookup(opts.JWKS, r.signingKeyCache(issuer))
	if err := token.verifySignature(ctx, keys); err != nil {
		return nil, err
	}

	aud := audienceOf(token.claims["aud"])
	if !aud.Contains(opts.ClientID) {
		return nil, rejectToken(TokenRejectedAudience, fmt.Sprintf("the response is for %v, not for the client %q", []string(aud), opts.ClientID))
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = defaultTokenClockSkew
	} else if skew < 0 {
		skew = 0
	}
	exp, ok := jsonInt64(token.claims["exp"])
	if !ok {
		return nil, rejectToken(TokenRejectedExpired, "the response has no exp claim")
	}
	if time.Now().Add(-skew).Unix() >= exp {
		return nil, rejectToken(TokenRejectedExpired, "the authorization response has expired")
	}

	response := &AuthorizationResponse{Claims: token.claims}
	response.Code, _ = token.claims["code"].(string)
	response.State, _ = token.claims["state"].(string)
	response.Issuer, _ = token.claims["iss"].(string)
	response.Error, _ = token.claims["error"].(string)
	response.ErrorDescription, _ = token.claims["error_description"].(string)
	response.ErrorURI, _ = token.claims["error_uri"].(string)
	if opts.ExpectedState != "" && response.State != opts.ExpectedState {
		return nil, rejectToken(TokenRejectedState, "the response's state is not the one of this sign-in")
	}
	if response.Code == "" && response.Error == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the response has neither a code nor an error")
	}
	return response, nil
}

// signingKeyCache is this client's cache of the organization's signing
// keys, made on first use with the client's HTTP client.
func (r *AuthResource) signingKeyCache(issuer string) *AccessTokenKeyCache {
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	if r.keys == nil || r.keys.issuer != issuer {
		discoveryURL := issuer + openIDConfigurationPath
		if r.http.customDomain != "" {
			discoveryURL = customDomainDiscoveryURL(r.http.customDomain)
		}
		r.keys = newAccessTokenKeyCache(issuer, discoveryURL, 0, r.http.doer)
	}
	return r.keys
}
