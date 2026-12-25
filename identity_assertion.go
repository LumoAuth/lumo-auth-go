package lumoauth

import (
	"context"
	"log/slog"
	"net/url"
	"strconv"
)

// Cross App Access with the Identity Assertion Authorization Grant (ID-JAG,
// draft-ietf-oauth-identity-assertion-authz-grant).
//
// RequestIdentityAssertion is the call of the requesting application at the
// identity provider: it exchanges the user's ID token for an assertion that
// names the authorization server of another application.
// RedeemIdentityAssertion is the call at that authorization server: the
// application presents the assertion with its own credentials and gets an
// access token, with no second consent screen. LumoAuth takes both roles,
// and an organization switches each one on in its settings.

const (
	// IdentityAssertionTokenType is the requested_token_type of a request
	// for an identity assertion, and the issued_token_type of the answer.
	IdentityAssertionTokenType = "urn:ietf:params:oauth:token-type:id-jag"
	// IdentityAssertionTyp is the `typ` header of an identity assertion.
	IdentityAssertionTyp = "oauth-id-jag+jwt"
	// IdentityAssertionGrantProfile is the value that an authorization
	// server lists in its metadata member
	// authorization_grant_profiles_supported when it accepts assertions.
	IdentityAssertionGrantProfile = "urn:ietf:params:oauth:grant-profile:id-jag"
)

// RequestIdentityAssertionParams describes a request for an identity
// assertion.
type RequestIdentityAssertionParams struct {
	// IDToken is the user's ID token, which LumoAuth issued to your
	// application. Required.
	IDToken string
	// Audience is the issuer of the other application's authorization
	// server, exactly as its discovery document publishes it. It is sent as
	// given: a trailing slash and the letter case count. Required.
	Audience string
	// Scopes asks for these scopes at the other authorization server. Empty
	// leaves the choice to the organization's policy for that server.
	Scopes []string
	// Resource (RFC 8707) names the one API or MCP server that the access
	// token is for.
	Resource string
	// ClientAuth authenticates your application. Leave it empty to use the
	// credentials of WithClientCredentials.
	ClientAuth ClientAuth
}

// IdentityAssertion is the answer of RequestIdentityAssertion.
//
// Assertion is a grant, not an access token: present it at the token
// endpoint of the authorization server that it names, and never send it as
// a bearer token. An assertion lasts five minutes and works once. Printing
// an IdentityAssertion (fmt, log/slog) shows no assertion.
type IdentityAssertion struct {
	// Assertion is the signed assertion (a JWT with typ "oauth-id-jag+jwt").
	Assertion string
	// ExpiresIn is the lifetime in seconds; 0 when the answer names none.
	ExpiresIn int
	// Scope is the scope that LumoAuth put into the assertion, or "".
	Scope string
	// Audience is the authorization server that the assertion was requested
	// for, as the caller gave it.
	Audience string
}

// String shows the audience, lifetime and scope, never the assertion.
func (a IdentityAssertion) String() string {
	return "IdentityAssertion{Assertion: [redacted], ExpiresIn: " + strconv.Itoa(a.ExpiresIn) +
		", Scope: " + a.Scope + ", Audience: " + a.Audience + "}"
}

// GoString keeps the assertion out of %#v.
func (a IdentityAssertion) GoString() string { return a.String() }

// LogValue keeps the assertion out of log/slog output.
func (a IdentityAssertion) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("audience", a.Audience),
		slog.Int("expires_in", a.ExpiresIn),
		slog.String("scope", a.Scope),
	)
}

// RequestIdentityAssertion exchanges the user's ID token for an identity
// assertion that names the authorization server of another application.
// Your application authenticates with params.ClientAuth, or with the
// credentials of WithClientCredentials:
//
//	assertion, err := client.Auth.RequestIdentityAssertion(ctx, lumoauth.RequestIdentityAssertionParams{
//	    IDToken:  tokens.IDToken,
//	    Audience: "https://auth.wiki-app.example.com",
//	    Scopes:   []string{"mcp:read"},
//	})
//
// A call without a client credential is a ConfigError before any request.
// An empty ID token or audience, and an answer that is not an assertion,
// are a ValidationError. A refusal by LumoAuth is an APIError with the
// server's code: invalid_target (the organization has no policy for the
// audience), invalid_scope, invalid_grant, unauthorized_client,
// access_denied.
func (r *AuthResource) RequestIdentityAssertion(ctx context.Context, params RequestIdentityAssertionParams) (*IdentityAssertion, error) {
	if params.IDToken == "" {
		return nil, NewValidationError("IDToken is required: the user's ID token")
	}
	if params.Audience == "" {
		return nil, NewValidationError("Audience is required: the issuer of the other authorization server")
	}
	if err := validateScopeTokens(params.Scopes); err != nil {
		return nil, err
	}
	if err := validateResource(params.Resource); err != nil {
		return nil, err
	}
	auth, err := r.applicationAuth(params.ClientAuth, "RequestIdentityAssertion")
	if err != nil {
		return nil, err
	}

	grant := url.Values{}
	grant.Set("grant_type", GrantTypeTokenExchange)
	grant.Set("requested_token_type", IdentityAssertionTokenType)
	grant.Set("subject_token", params.IDToken)
	// LumoAuth makes an assertion from an ID token only.
	grant.Set("subject_token_type", TokenTypeIDToken)
	grant.Set("audience", params.Audience)
	if len(params.Scopes) > 0 {
		grant.Set("scope", joinScopes(params.Scopes))
	}
	setIfNotEmpty(grant, "resource", params.Resource)

	var answer map[string]any
	err = r.postOAuthForm(ctx, RouteOAuthToken, func() (url.Values, map[string]string, error) {
		form := cloneForm(grant)
		headers, err := r.clientAuthForm(form, auth, true)
		return form, headers, err
	}, true, &answer)
	if err != nil {
		return nil, err
	}
	assertion, _ := answer["access_token"].(string)
	if issued, _ := answer["issued_token_type"].(string); assertion == "" || issued != IdentityAssertionTokenType {
		// The answer is not shown: it may hold a token.
		return nil, NewValidationError("unexpected answer to an identity assertion request: no assertion of type " + IdentityAssertionTokenType)
	}
	result := &IdentityAssertion{Assertion: assertion, Audience: params.Audience}
	result.ExpiresIn, _ = positiveWholeNumber(answer["expires_in"])
	result.Scope, _ = answer["scope"].(string)
	return result, nil
}

// RedeemIdentityAssertionParams describes the presentation of an identity
// assertion.
type RedeemIdentityAssertionParams struct {
	// Assertion is the assertion, as a string: IdentityAssertion.Assertion.
	// Required.
	Assertion string
	// Scopes narrows the scope of the access token. Empty keeps the scope of
	// the assertion.
	Scopes []string
	// ClientAuth authenticates your application at this organization. Leave
	// it empty to use the credentials of WithClientCredentials.
	ClientAuth ClientAuth
}

// RedeemIdentityAssertion presents an identity assertion at the token
// endpoint of the organization that the client is configured for, and
// returns the access token. The assertion carries the audience and the
// resource, so the call sends neither.
//
//	tokens, err := wikiClient.Auth.RedeemIdentityAssertion(ctx, lumoauth.RedeemIdentityAssertionParams{
//	    Assertion: assertion.Assertion,
//	})
//
// With a DPoP signer on the client (WithDPoP) the request carries a proof
// and the access token is bound to the key. An assertion works once: the
// SDK sends it a second time only for the answer use_dpop_nonce, and it
// keeps no assertion. The answer holds no refresh token. When the access
// token expires, request a new assertion and redeem it.
//
// A call without a client credential is a ConfigError before any request,
// and an empty assertion is a ValidationError. A refusal is an APIError
// with the server's code, for example invalid_grant for an assertion that
// was used before or has expired.
func (r *AuthResource) RedeemIdentityAssertion(ctx context.Context, params RedeemIdentityAssertionParams) (*TokenResponse, error) {
	if params.Assertion == "" {
		return nil, NewValidationError("Assertion is required: the identity assertion")
	}
	if err := validateScopeTokens(params.Scopes); err != nil {
		return nil, err
	}
	auth, err := r.applicationAuth(params.ClientAuth, "RedeemIdentityAssertion")
	if err != nil {
		return nil, err
	}
	grant := url.Values{}
	grant.Set("grant_type", GrantTypeJWTBearer)
	grant.Set("assertion", params.Assertion)
	if len(params.Scopes) > 0 {
		grant.Set("scope", joinScopes(params.Scopes))
	}
	return r.tokenRequestBuilt(ctx, func() (url.Values, map[string]string, error) {
		form := cloneForm(grant)
		headers, err := r.clientAuthForm(form, auth, true)
		return form, headers, err
	})
}
