package lumoauth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// RFC 8693 token-exchange constants.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// TokenTypeAccessToken is an opaque or at+jwt access token issued by the
	// organization — the default subject/actor type.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeJWT is an at+jwt access token, or an external workload identity
	// token (Kubernetes, AWS, GCP, Azure, GitHub, SPIFFE) presented by a
	// registered agent.
	TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"
	// TokenTypeIDToken is an OpenID Connect ID token issued by the organization
	// to the exchanging client.
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"
	// TokenTypeRefreshToken is a refresh token issued to the exchanging client.
	// It is refused as the subject when an agent acts on a user's behalf
	// (ActorToken is an agent access token): 400 invalid_request.
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
)

// AuthResource covers the org-scoped OAuth 2.1 endpoints: authorize, token,
// userinfo, and revoke.
type AuthResource struct {
	http *httpClient
	// clientID and clientSecret are the credentials of
	// WithClientCredentials: the default client authentication of the calls
	// that an application makes at the token endpoint.
	clientID     string
	clientSecret string
	// clock is the time source of the polling calls; nil means real time.
	clock pollClock

	// keysMu guards keys: the organization's signing keys, fetched on the
	// first VerifyAuthorizationResponse.
	keysMu sync.Mutex
	keys   *AccessTokenKeyCache
}

// AuthorizationURLParams describes an authorization-code redirect. The same
// parameters make a pushed authorization request (PushAuthorizationRequest)
// and a signed request object (CreateRequestObject).
type AuthorizationURLParams struct {
	// ClientID is the OAuth client initiating the flow. Required.
	ClientID string
	// RedirectURI must match one registered on the client. Required, except
	// with RequestURI or Request.
	RedirectURI string
	// Scope defaults to "openid profile email".
	Scope string
	// State is the CSRF token echoed back to the redirect URI.
	State string
	// Nonce is the OpenID Connect nonce that the ID token carries back.
	Nonce string
	// ResponseType defaults to "code".
	ResponseType string
	// ResponseMode is how the answer comes back: "query" (the default for
	// code), or a JARM mode ("jwt", "query.jwt", "form_post.jwt",
	// "fragment.jwt") that signs it. Verify a JARM answer with
	// VerifyAuthorizationResponse.
	ResponseMode string
	// CodeChallenge enables PKCE. When set and CodeChallengeMethod is
	// empty, "S256" is used.
	CodeChallenge       string
	CodeChallengeMethod string
	// Prompt is the OIDC prompt parameter ("consent", "login", "none").
	Prompt string
	// AccessType set to "offline" requests a refresh token.
	AccessType string
	// Resource is the RFC 8707 resource indicator: the absolute URL of the
	// API that the token is for.
	Resource string
	// Extra adds arbitrary query parameters.
	Extra map[string]string
	// AuthorizationDetails asks for fine-grained permissions (RFC 9396):
	// a list of objects, each with a non-empty "type", for example
	// {"type": "payment_initiation", "actions": ["initiate"], "instructedAmount": …}.
	// It is sent as a JSON string, and as a JSON array claim in a request
	// object. LumoAuth checks the types; the SDK checks only the shape.
	AuthorizationDetails []map[string]any

	// RequestURI is the request_uri of a pushed authorization request
	// (PushAuthorizationRequest). The URL then carries only client_id and
	// request_uri, and every other field must be empty.
	RequestURI string
	// Request is a signed request object (CreateRequestObject), sent by
	// value. The URL then carries only client_id and request, and every
	// other field must be empty: the parameters are in the object.
	Request string
}

// AuthorizationURL builds the URL to redirect a user to in order to start
// the authorization-code flow.
//
// After a pushed authorization request, pass only ClientID and its
// RequestURI: the URL then carries client_id and request_uri alone.
func (r *AuthResource) AuthorizationURL(params AuthorizationURLParams) (string, error) {
	if params.ClientID == "" {
		return "", NewValidationError("ClientID is required to build an authorization URL")
	}
	authorizeURL, err := r.http.routeURL(RouteOAuthAuthorize, nil)
	if err != nil {
		return "", err
	}
	query := url.Values{}
	switch {
	case params.RequestURI != "" || params.Request != "":
		if params.RequestURI != "" && params.Request != "" {
			return "", NewValidationError("set RequestURI or Request, not both")
		}
		if params.hasRequestParameters() {
			return "", NewValidationError("with RequestURI or Request, the authorization URL carries only client_id and the request: leave the other fields empty (they are in the pushed request or the request object)")
		}
		query.Set("client_id", params.ClientID)
		if params.RequestURI != "" {
			query.Set("request_uri", params.RequestURI)
		} else {
			query.Set("request", params.Request)
		}
	default:
		query, err = authorizationParameters(params)
		if err != nil {
			return "", err
		}
	}
	return authorizeURL + "?" + query.Encode(), nil
}

// hasRequestParameters reports whether any authorization parameter other
// than ClientID, RequestURI and Request is set.
func (p AuthorizationURLParams) hasRequestParameters() bool {
	return p.RedirectURI != "" || p.Scope != "" || p.State != "" || p.Nonce != "" || p.ResponseType != "" ||
		p.ResponseMode != "" || p.CodeChallenge != "" || p.CodeChallengeMethod != "" || p.Prompt != "" ||
		p.AccessType != "" || p.Resource != "" || len(p.Extra) > 0 || len(p.AuthorizationDetails) > 0
}

// authorizationParameters is the parameter set of an authorization request:
// the query of the authorization URL, the body of a pushed request, the
// claims of a request object.
func authorizationParameters(params AuthorizationURLParams) (url.Values, error) {
	if params.ClientID == "" {
		return nil, NewValidationError("ClientID is required for an authorization request")
	}
	if params.RedirectURI == "" {
		return nil, NewValidationError("RedirectURI is required for an authorization request")
	}
	if err := validateResource(params.Resource); err != nil {
		return nil, err
	}
	scope := params.Scope
	if scope == "" {
		scope = "openid profile email"
	}
	responseType := params.ResponseType
	if responseType == "" {
		responseType = "code"
	}

	query := url.Values{}
	query.Set("response_type", responseType)
	query.Set("client_id", params.ClientID)
	query.Set("redirect_uri", params.RedirectURI)
	query.Set("scope", scope)
	setIfNotEmpty(query, "state", params.State)
	setIfNotEmpty(query, "nonce", params.Nonce)
	setIfNotEmpty(query, "response_mode", params.ResponseMode)
	if params.CodeChallenge != "" {
		method := params.CodeChallengeMethod
		if method == "" {
			method = "S256"
		}
		query.Set("code_challenge", params.CodeChallenge)
		query.Set("code_challenge_method", method)
	}
	setIfNotEmpty(query, "prompt", params.Prompt)
	setIfNotEmpty(query, "access_type", params.AccessType)
	setIfNotEmpty(query, "resource", params.Resource)
	if len(params.AuthorizationDetails) > 0 {
		details, err := encodeAuthorizationDetails(params.AuthorizationDetails)
		if err != nil {
			return nil, err
		}
		query.Set("authorization_details", details)
	}
	for key, value := range params.Extra {
		query.Set(key, value)
	}
	return query, nil
}

// ExchangeCodeParams describes an authorization-code exchange.
type ExchangeCodeParams struct {
	// Code is the authorization code from the callback. Required.
	Code string
	// RedirectURI must match the one used to obtain the code. Required.
	RedirectURI string
	// ClientID is the OAuth client. Required.
	ClientID string
	// ClientSecret is required for confidential clients.
	ClientSecret string
	// CodeVerifier is the PKCE verifier matching the challenge sent to
	// the authorization endpoint.
	CodeVerifier string
	// ClientAuth, when set, authenticates the client instead of ClientID and
	// ClientSecret (leave those empty): private_key_jwt with an
	// AssertionSigner, attestation, HTTP Basic. FAPI applications need it.
	ClientAuth *ClientAuth
	// AuthorizationDetails asks for a part of the granted fine-grained
	// permissions (RFC 9396). nil sends nothing: the token gets the whole
	// grant. An empty, non-nil list sends [] (none). A wider request is
	// refused with invalid_authorization_details.
	AuthorizationDetails []map[string]any
}

// ExchangeCode trades an authorization code for tokens.
func (r *AuthResource) ExchangeCode(ctx context.Context, params ExchangeCodeParams) (*TokenResponse, error) {
	if params.Code == "" {
		return nil, NewValidationError("Code is required to exchange an authorization code")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", params.Code)
	form.Set("redirect_uri", params.RedirectURI)
	if params.CodeVerifier != "" {
		form.Set("code_verifier", params.CodeVerifier)
	}
	if err := setTokenRequestDetails(form, params.AuthorizationDetails); err != nil {
		return nil, err
	}
	if params.ClientAuth != nil {
		return r.tokenRequestWithClientAuth(ctx, form, params.ClientID, params.ClientSecret, *params.ClientAuth)
	}
	form.Set("client_id", params.ClientID)
	if params.ClientSecret != "" {
		form.Set("client_secret", params.ClientSecret)
	}
	return r.tokenRequest(ctx, form)
}

// tokenRequestWithClientAuth posts a grant with a ClientAuth, which signs new
// single-use values on every attempt. The older ClientID/ClientSecret
// fields must then be empty.
func (r *AuthResource) tokenRequestWithClientAuth(ctx context.Context, grant url.Values, clientID, clientSecret string, auth ClientAuth) (*TokenResponse, error) {
	if clientSecret != "" || (clientID != "" && clientID != auth.ClientID) {
		return nil, NewValidationError("with ClientAuth, leave ClientID and ClientSecret empty")
	}
	if err := auth.validate(false); err != nil {
		return nil, err
	}
	return r.tokenRequestBuilt(ctx, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		for key, values := range grant {
			form[key] = append([]string(nil), values...)
		}
		headers, err := r.clientAuthForm(form, auth, false)
		return form, headers, err
	})
}

// RefreshTokenParams describes a refresh-token grant.
type RefreshTokenParams struct {
	// RefreshToken is the token to redeem. Required.
	RefreshToken string
	// ClientID is the OAuth client. Required.
	ClientID string
	// ClientSecret is required for confidential clients.
	ClientSecret string
	// Scopes optionally narrows the refreshed token; must be a subset of
	// the original grant.
	Scopes []string
	// ClientAuth, when set, authenticates the client instead of ClientID and
	// ClientSecret (leave those empty); see ExchangeCodeParams.ClientAuth.
	ClientAuth *ClientAuth
	// AuthorizationDetails asks for a part of the granted fine-grained
	// permissions; see ExchangeCodeParams.AuthorizationDetails.
	AuthorizationDetails []map[string]any
}

// RefreshToken exchanges a refresh token for a new access token.
func (r *AuthResource) RefreshToken(ctx context.Context, params RefreshTokenParams) (*TokenResponse, error) {
	if params.RefreshToken == "" {
		return nil, NewValidationError("RefreshToken is required")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", params.RefreshToken)
	if len(params.Scopes) > 0 {
		form.Set("scope", joinScopes(params.Scopes))
	}
	if err := setTokenRequestDetails(form, params.AuthorizationDetails); err != nil {
		return nil, err
	}
	if params.ClientAuth != nil {
		return r.tokenRequestWithClientAuth(ctx, form, params.ClientID, params.ClientSecret, *params.ClientAuth)
	}
	form.Set("client_id", params.ClientID)
	if params.ClientSecret != "" {
		form.Set("client_secret", params.ClientSecret)
	}
	return r.tokenRequest(ctx, form)
}

// setTokenRequestDetails adds authorization_details to a token request: nil
// adds nothing (the whole grant), an empty list adds [] (none).
func setTokenRequestDetails(form url.Values, details []map[string]any) error {
	if details == nil {
		return nil
	}
	encoded, err := encodeAuthorizationDetails(details)
	if err != nil {
		return err
	}
	form.Set("authorization_details", encoded)
	return nil
}

// ClientCredentials performs the machine-to-machine client-credentials
// grant. Passing no scopes lets the server grant the client's defaults. To
// send a resource indicator, use ClientCredentialsWithParams.
func (r *AuthResource) ClientCredentials(ctx context.Context, clientID, clientSecret string, scopes ...string) (*TokenResponse, error) {
	if clientID == "" || clientSecret == "" {
		return nil, NewValidationError("clientID and clientSecret are both required for the client-credentials grant")
	}
	return r.ClientCredentialsWithParams(ctx, ClientCredentialsParams{
		ClientID: clientID, ClientSecret: clientSecret, Scopes: scopes,
	})
}

// ClientCredentialsWithAssertion performs the client-credentials grant with a
// private_key_jwt client assertion (RFC 7523) instead of a secret: the
// authentication of an agent registered with the "Private key JWT" identity
// type. Build clientAssertion with ClientAssertionSigner.Assertion; it is
// single-use.
func (r *AuthResource) ClientCredentialsWithAssertion(ctx context.Context, clientID, clientAssertion string, scopes ...string) (*TokenResponse, error) {
	if clientID == "" || clientAssertion == "" {
		return nil, NewValidationError("clientID and clientAssertion are both required for the client-credentials grant")
	}
	return r.ClientCredentialsWithParams(ctx, ClientCredentialsParams{
		ClientID: clientID, ClientAssertion: clientAssertion, Scopes: scopes,
	})
}

// ClientCredentialsParams describes a client-credentials grant.
type ClientCredentialsParams struct {
	// ClientID is the OAuth client or the agent. Required.
	ClientID string
	// ClientSecret authenticates a client with a secret. Set it or
	// ClientAssertion, not both.
	ClientSecret string
	// ClientAuthMethod is how ClientSecret is sent: ClientSecretPost (the
	// default, as ClientCredentials does) or ClientSecretBasic.
	ClientAuthMethod string
	// ClientAssertion is a private_key_jwt client assertion (RFC 7523),
	// built with ClientAssertionSigner.Assertion; it is single-use.
	ClientAssertion string
	// Scopes optionally narrows the token; empty means the client's
	// defaults.
	Scopes []string
	// Resource is the RFC 8707 resource indicator: the absolute URL of the
	// API that the token is for. It becomes the token's aud; without it,
	// aud is the client ID. The client's allowed audiences, when set, must
	// cover it, and a registered MCP server applies its own policy.
	Resource string
}

// ClientCredentialsWithParams performs the client-credentials grant with a
// secret or an assertion, and optionally a resource indicator:
//
//	token, err := client.Auth.ClientCredentialsWithParams(ctx, lumoauth.ClientCredentialsParams{
//	    ClientID:     clientID,
//	    ClientSecret: clientSecret,
//	    Scopes:       []string{"reports:read"},
//	    Resource:     "https://api.example.com/",
//	})
func (r *AuthResource) ClientCredentialsWithParams(ctx context.Context, params ClientCredentialsParams) (*TokenResponse, error) {
	if params.ClientID == "" {
		return nil, NewValidationError("ClientID is required for the client-credentials grant")
	}
	if err := validateResource(params.Resource); err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	basic, err := applyClientAuth(form, clientAuth{
		clientID: params.ClientID, secret: params.ClientSecret, assertion: params.ClientAssertion,
		method: params.ClientAuthMethod, defaultMethod: ClientSecretPost,
	})
	if err != nil {
		return nil, err
	}
	if len(params.Scopes) > 0 {
		form.Set("scope", joinScopes(params.Scopes))
	}
	if params.Resource != "" {
		form.Set("resource", params.Resource)
	}
	return r.tokenRequestWith(ctx, form, basic)
}

// validateResource accepts "" or an absolute URL without a fragment
// (RFC 8707 §2).
func validateResource(resource string) error {
	if resource == "" {
		return nil
	}
	parsed, err := url.Parse(resource)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.Fragment != "" {
		return NewValidationError("Resource must be an absolute URL without a fragment (RFC 8707)")
	}
	return nil
}

// TokenExchangeParams describes an RFC 8693 token exchange.
type TokenExchangeParams struct {
	// SubjectToken is the token representing the principal being acted
	// for. Required. The subject must still be active: a deactivated or
	// blocked user, or a suspended agent, gets invalid_grant. A JIT task
	// token is never accepted as the subject.
	SubjectToken string
	// ActorToken is the token of the party doing the acting (the agent);
	// set it to build a delegation chain with an `act` claim.
	ActorToken string
	// Audience is sent as the RFC 8693 `audience` parameter. LumoAuth binds
	// the issued token's `aud` from Resource, not from Audience.
	Audience string
	// Resource is the RFC 8707 resource indicator — the absolute https URL
	// of the API the issued token is for. It becomes its `aud`; without it
	// an agent on-behalf-of token is bound to the acting agent's id.
	Resource string
	// Scopes optionally narrows the issued token.
	Scopes []string
	// SubjectTokenType declares what SubjectToken is (TokenTypeAccessToken,
	// TokenTypeJWT, TokenTypeIDToken or TokenTypeRefreshToken). Empty means
	// TokenTypeAccessToken. The server refuses a token that does not match
	// its declared type (sdk-contract/token-types.json).
	SubjectTokenType string
	// ActorTokenType declares what ActorToken is; empty means
	// TokenTypeAccessToken.
	ActorTokenType string

	// ClientID, with ClientSecret or ClientAssertion, authenticates your
	// application at the token endpoint: the exchange of a confidential
	// application (token exchange switched on for it). Leave all three empty
	// for the agent on-behalf-of exchange, where the actor token
	// authenticates the agent.
	ClientID string
	// ClientSecret is the application's secret.
	ClientSecret string
	// ClientAuthMethod is how ClientSecret is sent: ClientSecretBasic (the
	// default, an Authorization header) or ClientSecretPost (form fields).
	ClientAuthMethod string
	// ClientAssertion is a private_key_jwt client assertion (RFC 7523),
	// built with ClientAssertionSigner.Assertion, instead of a secret. It
	// works once; with a DPoP signer on the client, set ClientAuth with an
	// AssertionSigner, which signs a new one when the request is repeated.
	ClientAssertion string
	// ClientAuth, when set, authenticates the application instead of the
	// four fields above (leave those empty); see
	// ExchangeCodeParams.ClientAuth.
	ClientAuth *ClientAuth
}

// TokenExchange performs an RFC 8693 exchange — the primitive behind
// delegation and MCP audience scoping. A confidential application
// authenticates with ClientID and ClientSecret (Basic by default),
// ClientAssertion or ClientAuth; an agent's on-behalf-of exchange needs none.
func (r *AuthResource) TokenExchange(ctx context.Context, params TokenExchangeParams) (*TokenResponse, error) {
	if params.SubjectToken == "" {
		return nil, NewValidationError("SubjectToken is required for a token exchange")
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("subject_token", params.SubjectToken)
	form.Set("subject_token_type", tokenTypeOrDefault(params.SubjectTokenType))
	if params.ActorToken != "" {
		form.Set("actor_token", params.ActorToken)
		form.Set("actor_token_type", tokenTypeOrDefault(params.ActorTokenType))
	}
	if params.Audience != "" {
		form.Set("audience", params.Audience)
	}
	if params.Resource != "" {
		form.Set("resource", params.Resource)
	}
	if len(params.Scopes) > 0 {
		form.Set("scope", joinScopes(params.Scopes))
	}
	if params.ClientAuth != nil {
		if params.ClientAssertion != "" || params.ClientAuthMethod != "" {
			return nil, NewValidationError("with ClientAuth, leave ClientAssertion and ClientAuthMethod empty")
		}
		return r.tokenRequestWithClientAuth(ctx, form, params.ClientID, params.ClientSecret, *params.ClientAuth)
	}
	basic, err := applyClientAuth(form, clientAuth{
		clientID: params.ClientID, secret: params.ClientSecret, assertion: params.ClientAssertion,
		method: params.ClientAuthMethod, defaultMethod: ClientSecretBasic, optional: true,
	})
	if err != nil {
		return nil, err
	}
	return r.tokenRequestWith(ctx, form, basic)
}

// Methods of sending a client secret to the token endpoint (RFC 6749
// §2.3.1). A client assertion (private_key_jwt) is chosen by setting
// ClientAssertion instead.
const (
	// ClientSecretBasic sends the client ID and secret in an HTTP Basic
	// Authorization header.
	ClientSecretBasic = "client_secret_basic"
	// ClientSecretPost sends them as the client_id and client_secret form
	// fields.
	ClientSecretPost = "client_secret_post"
)

// clientAuth is the client authentication of one token request.
type clientAuth struct {
	clientID, secret, assertion string
	method, defaultMethod       string
	// optional allows a request without client authentication.
	optional bool
}

// applyClientAuth validates the client authentication and adds it to the
// form, or returns the Basic credentials to send in the header.
func applyClientAuth(form url.Values, auth clientAuth) (*basicCredentials, error) {
	if auth.secret == "" && auth.assertion == "" {
		if auth.method != "" {
			return nil, NewValidationError("ClientAuthMethod is set, but there is no ClientSecret")
		}
		if auth.optional {
			if auth.clientID != "" {
				form.Set("client_id", auth.clientID)
			}
			return nil, nil
		}
		return nil, NewValidationError("ClientSecret or ClientAssertion is required")
	}
	if auth.clientID == "" {
		return nil, NewValidationError("ClientID is required with ClientSecret or ClientAssertion")
	}
	if auth.secret != "" && auth.assertion != "" {
		return nil, NewValidationError("set ClientSecret or ClientAssertion, not both: a client authenticates with one method")
	}
	if err := checkClientSecret("the client secret", auth.secret); err != nil {
		return nil, err
	}
	if auth.assertion != "" {
		if auth.method != "" {
			return nil, NewValidationError("ClientAuthMethod applies to a ClientSecret, not to a ClientAssertion")
		}
		form.Set("client_id", auth.clientID)
		form.Set("client_assertion_type", ClientAssertionType)
		form.Set("client_assertion", auth.assertion)
		return nil, nil
	}
	method := auth.method
	if method == "" {
		method = auth.defaultMethod
	}
	switch method {
	case ClientSecretBasic:
		return &basicCredentials{id: auth.clientID, secret: auth.secret}, nil
	case ClientSecretPost:
		form.Set("client_id", auth.clientID)
		form.Set("client_secret", auth.secret)
		return nil, nil
	default:
		return nil, validationErrorf("ClientAuthMethod %q is not supported: use ClientSecretBasic or ClientSecretPost", method)
	}
}

// RevokeParams describes a token revocation.
type RevokeParams struct {
	// Token is the access or refresh token to revoke. Required.
	Token string
	// TokenTypeHint is "access_token" or "refresh_token".
	TokenTypeHint string
	// ClientID and ClientSecret authenticate the revocation.
	ClientID     string
	ClientSecret string
	// ClientAuth, when set, authenticates the client instead of ClientID and
	// ClientSecret (leave those empty); see ExchangeCodeParams.ClientAuth.
	ClientAuth *ClientAuth
}

// Revoke invalidates an access or refresh token. Revoking a refresh token
// also invalidates the tokens derived from it.
func (r *AuthResource) Revoke(ctx context.Context, params RevokeParams) error {
	if params.Token == "" {
		return NewValidationError("Token is required to revoke")
	}
	form := url.Values{}
	form.Set("token", params.Token)
	if params.TokenTypeHint != "" {
		form.Set("token_type_hint", params.TokenTypeHint)
	}
	if params.ClientAuth != nil {
		auth := *params.ClientAuth
		if params.ClientSecret != "" || (params.ClientID != "" && params.ClientID != auth.ClientID) {
			return NewValidationError("with ClientAuth, leave ClientID and ClientSecret empty")
		}
		if err := auth.validate(false); err != nil {
			return err
		}
		return r.postOAuthForm(ctx, RouteOAuthRevoke, func() (url.Values, map[string]string, error) {
			attempt := url.Values{}
			for key, values := range form {
				attempt[key] = append([]string(nil), values...)
			}
			headers, err := r.clientAuthForm(attempt, auth, false)
			return attempt, headers, err
		}, false, nil)
	}
	if params.ClientID != "" {
		form.Set("client_id", params.ClientID)
	}
	if params.ClientSecret != "" {
		form.Set("client_secret", params.ClientSecret)
	}
	// The revocation endpoint authenticates through the form body.
	return r.http.call(ctx, RouteOAuthRevoke, nil, &request{Form: form, NoAuth: true}, nil)
}

// EndSessionURLParams describes an RP-initiated logout (OpenID Connect
// RP-Initiated Logout 1.0) at the organization's end-session endpoint.
type EndSessionURLParams struct {
	// IDTokenHint is the last ID token that LumoAuth issued to your client
	// for this user; an expired one is accepted. With it, LumoAuth ends the
	// session at once and honours PostLogoutRedirectURI. Without it, the
	// user confirms the sign-out on a LumoAuth page and stays there.
	IDTokenHint string
	// PostLogoutRedirectURI is where LumoAuth sends the browser afterwards.
	// It must be an absolute URL registered on the client as a post-logout
	// redirect URI.
	PostLogoutRedirectURI string
	// State is passed back to PostLogoutRedirectURI unchanged.
	State string
}

// EndSessionURL builds the address to send a browser to so that it signs
// out of LumoAuth as well (the discovery document's end_session_endpoint).
// Clear your own session first. WebAuth's logout route does this for you.
//
//	logout, err := client.Auth.EndSessionURL(lumoauth.EndSessionURLParams{
//	    IDTokenHint:           tokens.IDToken,
//	    PostLogoutRedirectURI: "https://app.example.com/",
//	})
//	if err != nil {
//	    return err
//	}
//	http.Redirect(w, req, logout, http.StatusFound)
func (r *AuthResource) EndSessionURL(params EndSessionURLParams) (string, error) {
	if params.PostLogoutRedirectURI != "" {
		parsed, err := url.Parse(params.PostLogoutRedirectURI)
		if err != nil || !parsed.IsAbs() || parsed.Host == "" {
			return "", NewValidationError("PostLogoutRedirectURI must be an absolute URL, as registered on the client")
		}
	}
	logoutURL, err := r.http.routeURL(RouteOAuthLogout, nil)
	if err != nil {
		return "", err
	}
	query := url.Values{}
	if params.IDTokenHint != "" {
		query.Set("id_token_hint", params.IDTokenHint)
	}
	if params.PostLogoutRedirectURI != "" {
		query.Set("post_logout_redirect_uri", params.PostLogoutRedirectURI)
	}
	if params.State != "" {
		query.Set("state", params.State)
	}
	if len(query) == 0 {
		return logoutURL, nil
	}
	return logoutURL + "?" + query.Encode(), nil
}

// UserInfo fetches the OIDC UserInfo claims. Pass an empty accessToken to
// use the client's own credentials. For the token of a person, use
// UserInfoForToken, which refuses an empty one.
func (r *AuthResource) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	if accessToken != "" && strings.TrimSpace(accessToken) == "" {
		return nil, NewValidationError("the access token holds only white space")
	}
	req := &request{}
	if accessToken != "" {
		req.Headers = map[string]string{"Authorization": "Bearer " + accessToken}
	}
	var info UserInfo
	if err := r.http.call(ctx, RouteOAuthUserInfo, nil, req, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// UserInfoForToken is UserInfo for one access token. An empty or blank token
// is a *ValidationError, never a question about the client itself.
func (r *AuthResource) UserInfoForToken(ctx context.Context, accessToken string) (*UserInfo, error) {
	if strings.TrimSpace(accessToken) == "" {
		return nil, NewValidationError("an access token is required")
	}
	return r.UserInfo(ctx, accessToken)
}

// tokenRequest posts to the token endpoint. Token endpoints authenticate
// through the form body, so the client's own credentials are never
// injected — sending both would be ambiguous.
//
// With a DPoP signer configured, the request carries a proof over the token
// endpoint (RFC 9449 §5). A 400 use_dpop_nonce answer is retried once with
// the DPoP-Nonce the server supplied; the nonce from any answer is kept for
// the following proofs.
func (r *AuthResource) tokenRequest(ctx context.Context, form url.Values) (*TokenResponse, error) {
	return r.tokenRequestWith(ctx, form, nil)
}

// tokenRequestWith is tokenRequest with the client authenticated by HTTP
// Basic (client_secret_basic) when basic is set. The header is the only
// credential of the request, and a DPoP proof still goes with it.
func (r *AuthResource) tokenRequestWith(ctx context.Context, form url.Values, basic *basicCredentials) (*TokenResponse, error) {
	headers := map[string]string{}
	if basic != nil {
		headers["Authorization"] = basic.header()
	}
	return r.tokenRequestBuilt(ctx, func() (url.Values, map[string]string, error) { return form, headers, nil })
}

// tokenRequestBuilt posts to the token endpoint with a form that build makes
// for each attempt (a DPoP nonce retry gets new single-use values).
func (r *AuthResource) tokenRequestBuilt(ctx context.Context, build oauthFormBuilder) (*TokenResponse, error) {
	var token TokenResponse
	if err := r.postOAuthForm(ctx, RouteOAuthToken, build, true, &token); err != nil {
		return nil, err
	}
	return checkTokenResponse(&token)
}

// checkTokenResponse rejects a 2xx token response without an access_token.
func checkTokenResponse(token *TokenResponse) (*TokenResponse, error) {
	if token.AccessToken == "" {
		return nil, NewValidationError("the token endpoint returned no access_token")
	}
	return token, nil
}

// isUseDPoPNonce reports whether err is the token endpoint's 400
// use_dpop_nonce answer (RFC 9449 §8).
func isUseDPoPNonce(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusBadRequest && apiErr.Code == "use_dpop_nonce"
}

// tokenTypeOrDefault returns the declared RFC 8693 token type, or the
// access-token type when none was chosen.
func tokenTypeOrDefault(tokenType string) string {
	if tokenType == "" {
		return TokenTypeAccessToken
	}
	return tokenType
}
