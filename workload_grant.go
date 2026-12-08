package lumoauth

import (
	"context"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
)

// Workload Authorization Grant (draft-carleton-workload-authz-grant-02;
// sdk-contract/vectors/workload-grant.json).
//
// A platform's Workload Identity Provider signs a short-lived grant for one
// agent, and an authorization server that trusts the provider gives the
// agent an access token for it. LumoAuth takes both roles:
//
//   - RequestWorkloadGrant: an agent of the organization asks LumoAuth for a
//     grant that names it at another authorization server;
//   - RedeemWorkloadGrant: a grant is presented at a token endpoint (of the
//     organization, or of another authorization server) for an access token.
//
// A grant is a credential. The SDK never caches one, never logs one and
// never puts one in an error message.
const (
	// GrantTypeJWTBearer is the grant_type that presents a grant at a token
	// endpoint (RFC 7523).
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// WorkloadGrantTokenType is the RFC 8693 token type of a grant: the
	// requested_token_type that asks LumoAuth for one, and the
	// issued_token_type of the answer. It is never a subject or actor token
	// type.
	WorkloadGrantTokenType = "urn:ietf:params:oauth:token-type:wag"
	// WorkloadGrantAssertionType is the `typ` header of a grant.
	WorkloadGrantAssertionType = "oauth-wag+jwt"
	// WorkloadGrantProfile is the value that an authorization server lists
	// in its metadata member authorization_grant_profiles_supported when it
	// accepts grants.
	WorkloadGrantProfile = "urn:ietf:params:oauth:grant-profile:wag"
)

// WorkloadGrant is the answer of RequestWorkloadGrant.
//
// Grant is the signed statement (a JWT with typ "oauth-wag+jwt") that names
// the agent at one authorization server. It is not an access token: present
// it at that server's token endpoint with RedeemWorkloadGrant. A grant is
// valid for a few minutes and works once.
//
// Printing a WorkloadGrant (fmt, log/slog) shows no grant; read Grant to
// use it, and never log it.
type WorkloadGrant struct {
	// Grant is the grant itself. Send it to the token endpoint of the
	// authorization server it is for, and nowhere else.
	Grant string
	// ExpiresIn is the lifetime in seconds; 0 when the answer names none.
	ExpiresIn int
	// Scope is what LumoAuth asserted in the grant, when the organization
	// lists scopes for that authorization server; "" otherwise.
	Scope string
	// Audience is the authorization server that the grant was requested
	// for, as the caller gave it.
	Audience string
}

// String shows the audience, lifetime and scope, never the grant.
func (g WorkloadGrant) String() string {
	return "WorkloadGrant{Grant: [redacted], ExpiresIn: " + strconv.Itoa(g.ExpiresIn) +
		", Scope: " + g.Scope + ", Audience: " + g.Audience + "}"
}

// GoString keeps the grant out of %#v.
func (g WorkloadGrant) GoString() string { return g.String() }

// LogValue keeps the grant out of log/slog output.
func (g WorkloadGrant) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("audience", g.Audience),
		slog.Int("expires_in", g.ExpiresIn),
		slog.String("scope", g.Scope),
	)
}

// RequestWorkloadGrantParams describes a request for a Workload
// Authorization Grant.
type RequestWorkloadGrantParams struct {
	// SubjectToken is the agent's own access token. It is the credential of
	// the call: no client authentication is sent. Required.
	SubjectToken string
	// Audience is the issuer identifier of the other authorization server,
	// exactly as an administrator listed it under Agents › Agent platforms.
	// It is sent as given: a trailing slash and the letter case count.
	// Required.
	Audience string
	// Scopes asks for some of the scopes that the organization lists for
	// that server. Empty means all of them.
	Scopes []string
	// SubjectTokenType declares what SubjectToken is; empty means
	// TokenTypeAccessToken.
	SubjectTokenType string
}

// RequestWorkloadGrant asks LumoAuth for a Workload Authorization Grant for
// an agent.
//
// The organization is the agent's platform and LumoAuth its Workload
// Identity Provider: the answer is a short-lived signed statement that
// names the agent at one other authorization server. The agent presents it
// there (RedeemWorkloadGrant) and gets an access token from that server.
//
//	grant, err := client.Auth.RequestWorkloadGrant(ctx, lumoauth.RequestWorkloadGrantParams{
//	    SubjectToken: agentToken,
//	    Audience:     "https://auth.tickets.example",
//	})
//
// With a DPoP signer on the client (WithDPoP) the request carries a proof
// for the token endpoint, as every token request of the client does: a
// DPoP-bound agent token is accepted only with it. Agent.RequestWorkloadGrant
// does all of this with the agent's own token.
//
// An empty token or audience, and an answer that is not a grant, are a
// *ValidationError. A refusal by LumoAuth is an *APIError with the server's
// code: invalid_target (the server is not listed, or the agent is not named
// for it), invalid_scope, invalid_grant, budget_exceeded.
func (r *AuthResource) RequestWorkloadGrant(ctx context.Context, params RequestWorkloadGrantParams) (*WorkloadGrant, error) {
	return r.requestWorkloadGrant(ctx, params, true)
}

// requestWorkloadGrant is RequestWorkloadGrant; withDPoP false sends no
// proof even when the client has a signer (an agent whose own token is not
// bound to the key).
func (r *AuthResource) requestWorkloadGrant(ctx context.Context, params RequestWorkloadGrantParams, withDPoP bool) (*WorkloadGrant, error) {
	if params.SubjectToken == "" {
		return nil, NewValidationError("SubjectToken is required: the agent's own access token")
	}
	if params.Audience == "" {
		return nil, NewValidationError("Audience is required: the issuer identifier of the authorization server")
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("requested_token_type", WorkloadGrantTokenType)
	form.Set("audience", params.Audience)
	form.Set("subject_token", params.SubjectToken)
	form.Set("subject_token_type", tokenTypeOrDefault(params.SubjectTokenType))
	if scope := grantScope(params.Scopes); scope != "" {
		form.Set("scope", scope)
	}
	endpoint, err := r.http.routeURL(RouteOAuthToken, nil)
	if err != nil {
		return nil, err
	}

	var answer map[string]any
	build := func() (url.Values, map[string]string, error) { return form, nil, nil }
	if err := r.postOAuthFormTo(ctx, endpoint, build, withDPoP, request{NoCredentialHeaders: true}, &answer); err != nil {
		return nil, err
	}
	grant, _ := answer["access_token"].(string)
	if issued, _ := answer["issued_token_type"].(string); grant == "" || issued != WorkloadGrantTokenType {
		// The answer is not shown: it may hold a token.
		return nil, NewValidationError(
			"unexpected answer to a Workload Authorization Grant request: no grant of type " + WorkloadGrantTokenType)
	}
	result := &WorkloadGrant{Grant: grant, Audience: params.Audience}
	if seconds, ok := answer["expires_in"].(float64); ok && seconds > -(1<<31) && seconds < 1<<31 {
		result.ExpiresIn = int(seconds)
	}
	result.Scope, _ = answer["scope"].(string)
	return result, nil
}

// RedeemWorkloadGrantParams describes the presentation of a Workload
// Authorization Grant at a token endpoint.
type RedeemWorkloadGrantParams struct {
	// Assertion is the grant, as a string. Set it or Grant.
	Assertion string
	// Grant is the answer of RequestWorkloadGrant, in place of Assertion.
	Grant *WorkloadGrant
	// Resource (RFC 8707) is the one API or MCP server that the token is
	// for. Required.
	Resource string
	// Scopes narrows what the authorization server would give.
	Scopes []string
	// TokenEndpoint is the token endpoint of the authorization server that
	// the grant was requested for: an absolute URL that starts with
	// "https://" in lower case, without a fragment, without user information
	// (user:password@) and without white space ("http://" only for
	// localhost, 127.0.0.1 and [::1]). The grant goes to that
	// URL and nowhere else; a redirect is an error. Empty means the token
	// endpoint of the organization that the client is configured for: use
	// that when the organization registered the agent's platform.
	TokenEndpoint string
}

// RedeemWorkloadGrant presents a Workload Authorization Grant at a token
// endpoint and returns the access token for Resource.
//
//	token, err := client.Auth.RedeemWorkloadGrant(ctx, lumoauth.RedeemWorkloadGrantParams{
//	    Grant:         grant,
//	    Resource:      "https://tickets.example/mcp",
//	    TokenEndpoint: "https://auth.tickets.example/oauth/token",
//	})
//
// The grant is the only credential of the call. No client authentication,
// API key or bearer token is sent, whatever the client is configured with.
// With a DPoP signer on the client (WithDPoP) the request carries a proof
// for the token endpoint it goes to, and the issued token is bound to the
// key: check TokenType in the answer.
//
// A grant can be used once, and the SDK never sends it a second time after
// a refusal. The answer never holds a refresh token: request a new grant
// when the access token expires.
//
// An empty grant or resource, and a TokenEndpoint that is not an acceptable
// URL, are a *ValidationError before any request. A refusal by the
// authorization server is an *APIError with its error code.
func (r *AuthResource) RedeemWorkloadGrant(ctx context.Context, params RedeemWorkloadGrantParams) (*TokenResponse, error) {
	assertion := params.Assertion
	if params.Grant != nil {
		if assertion != "" && assertion != params.Grant.Grant {
			return nil, NewValidationError("set Assertion or Grant, not both")
		}
		assertion = params.Grant.Grant
	}
	if assertion == "" {
		return nil, NewValidationError("Assertion is required: the Workload Authorization Grant")
	}
	if params.Resource == "" {
		return nil, NewValidationError("Resource is required: the one API or MCP server the token is for")
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeJWTBearer)
	form.Set("assertion", assertion)
	form.Set("resource", params.Resource)
	if scope := grantScope(params.Scopes); scope != "" {
		form.Set("scope", scope)
	}

	transport := request{NoCredentialHeaders: true}
	var endpoint string
	var err error
	if params.TokenEndpoint == "" {
		endpoint, err = r.http.routeURL(RouteOAuthToken, nil)
	} else {
		// Another authorization server: this URL and no other (a redirect
		// is an error, not a second request with the grant).
		endpoint, err = externalTokenEndpoint(params.TokenEndpoint)
		transport.NoRedirect = true
	}
	if err != nil {
		return nil, err
	}

	var token TokenResponse
	build := func() (url.Values, map[string]string, error) { return form, nil, nil }
	if err := r.postOAuthFormTo(ctx, endpoint, build, true, transport, &token); err != nil {
		return nil, err
	}
	return checkTokenResponse(&token)
}

// externalTokenEndpoint checks a token endpoint that the caller names for a
// grant. A grant is a credential, so it goes only to an absolute https URL
// (http for localhost, 127.0.0.1 and [::1]) without a fragment, without
// user information (user:password@) and without white space or control
// characters, and with its scheme written in lower case. Nothing is trimmed
// or rewritten: such a URL is refused, and an accepted one comes back as
// given.
func externalTokenEndpoint(raw string) (string, error) {
	// The scheme as it is written: url.Parse would lower its case.
	secure := strings.HasPrefix(raw, "https://")
	if (secure || strings.HasPrefix(raw, "http://")) && tokenEndpointIsClean(raw) && !strings.Contains(raw, "#") {
		if parsed, err := url.Parse(raw); err == nil && parsed.User == nil {
			host := strings.ToLower(parsed.Hostname())
			loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
			if host != "" && (secure || loopback) {
				return raw, nil
			}
		}
	}
	return "", NewValidationError(
		"TokenEndpoint must be an absolute https:// URL (lower case) without a fragment, without user " +
			"information and without white space (http:// only for localhost, 127.0.0.1 and [::1])")
}

// tokenEndpointIsClean reports whether raw holds no white space and no
// control character (a byte up to 0x20, or 0x7F), at its ends or inside.
func tokenEndpointIsClean(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7F {
			return false
		}
	}
	return true
}

// grantScope renders the scopes of a grant call as one value, in the
// caller's order; empty values are left out.
func grantScope(scopes []string) string {
	named := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if scope != "" {
			named = append(named, scope)
		}
	}
	return strings.Join(named, " ")
}
