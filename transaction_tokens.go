package lumoauth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Transaction tokens (draft-ietf-oauth-transaction-tokens).
//
// The entry service of a call chain exchanges the token of an incoming
// request for a signed token that lasts 300 seconds. That token carries the
// user, the scope, the purpose and the requesting workload to the internal
// services behind the entry service. An organization switches the feature
// on in its settings; while it is off, LumoAuth refuses the request with
// invalid_request.

const (
	// TransactionTokenType is the requested_token_type of a request for a
	// transaction token, and the issued_token_type of the answer.
	TransactionTokenType = "urn:ietf:params:oauth:token-type:txn_token"
	// TransactionTokenTyp is the `typ` header of a transaction token.
	TransactionTokenTyp = "txn_token+jwt"
	// transactionAudienceSuffix follows the organization's issuer in the
	// audience of a transaction token.
	transactionAudienceSuffix = "/txn"
	// transactionTokenLeeway is the tolerance on exp, iat and nbf.
	transactionTokenLeeway = 60 * time.Second
	maxPurposeChars        = 64
)

// TransactionTokenParams describes a request for a transaction token.
type TransactionTokenParams struct {
	// SubjectToken is the token of the incoming request. Required.
	SubjectToken string
	// SubjectTokenType says what SubjectToken is: TokenTypeAccessToken (the
	// default), TokenTypeIDToken or TokenTypeJWT. A refresh token is not
	// accepted.
	SubjectTokenType string
	// Purpose names what the transaction is for, for example
	// "schedule-meeting": 1 to 64 printable ASCII characters without a
	// space. Empty leaves the choice to LumoAuth.
	Purpose string
	// Scopes narrows the scope of the transaction token to some of the
	// scopes of the subject token. Empty keeps all of them.
	Scopes []string
	// ClientAuth authenticates your application for
	// Auth.RequestTransactionToken. Leave it empty to use the credentials of
	// WithClientCredentials. Agent.RequestTransactionToken does not use it:
	// the agent authenticates as itself.
	ClientAuth ClientAuth
}

// form validates the parameters and builds the grant of the request. It
// never holds resource, audience, actor_token, scope or
// requested_token_lifetime: LumoAuth fixes the audience and the lifetime,
// and the scope comes from the subject token.
func (p TransactionTokenParams) form() (url.Values, error) {
	if p.SubjectToken == "" {
		return nil, NewValidationError("SubjectToken is required: the token of the incoming request")
	}
	subjectType := tokenTypeOrDefault(p.SubjectTokenType)
	switch subjectType {
	case TokenTypeAccessToken, TokenTypeIDToken, TokenTypeJWT:
	case TokenTypeRefreshToken:
		return nil, NewValidationError("a refresh token cannot be exchanged for a transaction token")
	default:
		return nil, NewValidationError("SubjectTokenType must be TokenTypeAccessToken, TokenTypeIDToken or TokenTypeJWT")
	}
	if p.Purpose != "" && !validPurpose(p.Purpose) {
		return nil, validationErrorf("Purpose must be 1 to %d printable ASCII characters without a space", maxPurposeChars)
	}
	if err := validateScopeTokens(p.Scopes); err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("subject_token", p.SubjectToken)
	form.Set("subject_token_type", subjectType)
	form.Set("requested_token_type", TransactionTokenType)
	setIfNotEmpty(form, "purpose", p.Purpose)
	if len(p.Scopes) > 0 {
		// `scope` is the only member that the server accepts in azd.
		azd, err := json.Marshal(map[string]string{"scope": joinScopes(p.Scopes)})
		if err != nil {
			return nil, NewValidationError("could not encode the scopes")
		}
		form.Set("azd", string(azd))
	}
	return form, nil
}

func validPurpose(purpose string) bool {
	if len(purpose) == 0 || len(purpose) > maxPurposeChars {
		return false
	}
	for i := 0; i < len(purpose); i++ {
		if purpose[i] < 0x21 || purpose[i] > 0x7e {
			return false
		}
	}
	return true
}

// TransactionToken is the answer to a request for a transaction token.
//
// Token is not an access token. Pass it to the internal services of the
// call chain, which check it with VerifyTransactionToken; never send it in
// an Authorization header. Printing a TransactionToken (fmt, log/slog)
// shows no token.
type TransactionToken struct {
	// Token is the signed transaction token.
	Token string
	// ExpiresIn is the lifetime in seconds; 0 when the answer names none.
	ExpiresIn int
	// IssuedTokenType is TransactionTokenType.
	IssuedTokenType string
}

// String shows the lifetime and the type, never the token.
func (t TransactionToken) String() string {
	return "TransactionToken{Token: [redacted], ExpiresIn: " + strconv.Itoa(t.ExpiresIn) + ", IssuedTokenType: " + t.IssuedTokenType + "}"
}

// GoString keeps the token out of %#v.
func (t TransactionToken) GoString() string { return t.String() }

// LogValue keeps the token out of log/slog output.
func (t TransactionToken) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("expires_in", t.ExpiresIn), slog.String("issued_token_type", t.IssuedTokenType))
}

// RequestTransactionToken exchanges the token of an incoming request for a
// transaction token. Your application authenticates with params.ClientAuth,
// or with the credentials of WithClientCredentials:
//
//	txn, err := client.Auth.RequestTransactionToken(ctx, lumoauth.TransactionTokenParams{
//	    SubjectToken: incomingToken,
//	    Purpose:      "schedule-meeting",
//	    Scopes:       []string{"calendar:read"},
//	})
//
// The application needs token exchange switched on. A call without a client
// credential is a ConfigError before any request. Parameters that are not
// valid, and an answer that is not a transaction token, are a
// ValidationError. A refusal by LumoAuth is an APIError with the server's
// code: invalid_request (the organization has not switched transaction
// tokens on), unauthorized_client, invalid_scope.
func (r *AuthResource) RequestTransactionToken(ctx context.Context, params TransactionTokenParams) (*TransactionToken, error) {
	grant, err := params.form()
	if err != nil {
		return nil, err
	}
	auth, err := r.applicationAuth(params.ClientAuth, "RequestTransactionToken")
	if err != nil {
		return nil, err
	}
	return r.transactionToken(ctx, grant, func(form url.Values) (map[string]string, error) {
		return r.clientAuthForm(form, auth, true)
	})
}

// transactionToken posts the grant with the authentication that
// authenticate adds for each attempt, and reads the answer.
func (r *AuthResource) transactionToken(ctx context.Context, grant url.Values, authenticate func(url.Values) (map[string]string, error)) (*TransactionToken, error) {
	var answer map[string]any
	err := r.postOAuthForm(ctx, RouteOAuthToken, func() (url.Values, map[string]string, error) {
		form := cloneForm(grant)
		headers, err := authenticate(form)
		return form, headers, err
	}, true, &answer)
	if err != nil {
		return nil, err
	}
	token, _ := answer["access_token"].(string)
	issued, _ := answer["issued_token_type"].(string)
	if token == "" || issued != TransactionTokenType {
		// The answer is not shown: it may hold a token.
		return nil, NewValidationError("unexpected answer to a transaction token request: no token of type " + TransactionTokenType)
	}
	result := &TransactionToken{Token: token, IssuedTokenType: issued}
	result.ExpiresIn, _ = positiveWholeNumber(answer["expires_in"])
	return result, nil
}

func cloneForm(form url.Values) url.Values {
	clone := url.Values{}
	for key, values := range form {
		clone[key] = append([]string(nil), values...)
	}
	return clone
}

// applicationAuth returns the client authentication of a call that an
// application makes at the token endpoint: the given ClientAuth, or the
// credentials of WithClientCredentials. A call without a credential is a
// ConfigError.
func (r *AuthResource) applicationAuth(given ClientAuth, call string) (ClientAuth, error) {
	auth := given
	if auth.ClientID == "" && auth.isPublic() && r.clientID != "" {
		auth = ClientAuth{ClientID: r.clientID, ClientSecret: r.clientSecret}
	}
	if auth.ClientID == "" || auth.isPublic() {
		return ClientAuth{}, configErrorf("%s needs the client credential of your application: set ClientAuth "+
			"(a client ID with a client secret, an AssertionSigner or an Attestation), "+
			"or build the client with WithClientCredentials", call)
	}
	if err := auth.validate(true); err != nil {
		return ClientAuth{}, err
	}
	return auth, nil
}

// addClientAuth adds the agent's own client authentication to a token
// request at LumoAuth's token endpoint: its client ID with the secret or
// with a new client assertion, or its API key as the client ID.
func (a *Agent) addClientAuth(form url.Values) error {
	if a.apiKey != "" {
		form.Set("client_id", a.apiKey)
		return nil
	}
	form.Set("client_id", a.clientID)
	if a.assertion == nil {
		form.Set("client_secret", a.clientSecret)
		return nil
	}
	// An assertion works once: a new one for each request.
	assertion, err := a.ClientAssertion()
	if err != nil {
		return err
	}
	form.Set("client_assertion_type", ClientAssertionType)
	form.Set("client_assertion", assertion)
	return nil
}

// RequestTransactionToken exchanges the token of an incoming request for a
// transaction token, with this agent as the requesting workload. The agent
// authenticates as itself; leave params.ClientAuth empty. See
// AuthResource.RequestTransactionToken.
//
//	txn, err := agent.RequestTransactionToken(ctx, lumoauth.TransactionTokenParams{
//	    SubjectToken: incomingToken,
//	    Purpose:      "schedule-meeting",
//	})
func (a *Agent) RequestTransactionToken(ctx context.Context, params TransactionTokenParams) (*TransactionToken, error) {
	if params.ClientAuth.ClientID != "" || !params.ClientAuth.isPublic() {
		return nil, NewValidationError("leave ClientAuth empty: the agent authenticates as itself")
	}
	if a.apiKey != "" {
		return nil, NewConfigError("an agent with an API key cannot request a transaction token: " +
			"give the agent a client secret, a private key or an enrollment")
	}
	grant, err := params.form()
	if err != nil {
		return nil, err
	}
	return a.client.Auth.transactionToken(ctx, grant, func(form url.Values) (map[string]string, error) {
		return nil, a.addClientAuth(form)
	})
}

// TransactionTokenClaims are the verified claims of a transaction token.
type TransactionTokenClaims struct {
	// Transaction is the identifier of the transaction (`txn`). It is the
	// same in every service of the call chain: write it to your logs.
	Transaction string
	// Subject is the user or workload that the transaction is for (`sub`).
	Subject string
	// Purpose is what the transaction is for (`purp`).
	Purpose string
	// Scope is the scope of the transaction (`azd.scope`), as one string of
	// values with a space between them.
	Scope string
	// RequestingWorkload is the application or agent that asked for the
	// token (`req_ctx.req_wl`).
	RequestingWorkload string
	// RequestingIP is the address that the request came from
	// (`req_ctx.req_ip`), or "" when the token has none.
	RequestingIP string
	// Issuer and Audience are the checked `iss` and `aud`.
	Issuer   string
	Audience string
	// IssuedAt and Expires are `iat` and `exp`, in seconds since 1970.
	IssuedAt int64
	Expires  int64
	// Raw holds every claim of the token.
	Raw map[string]any
}

// Scopes splits Scope.
func (c *TransactionTokenClaims) Scopes() []string { return splitScopes(c.Scope) }

// HasScope reports whether the transaction carries a scope. The comparison
// is exact.
func (c *TransactionTokenClaims) HasScope(scope string) bool {
	for _, held := range c.Scopes() {
		if held == scope {
			return true
		}
	}
	return false
}

// TransactionTokenVerifyOptions names the organization whose transaction
// tokens a service accepts. No option switches a check off.
type TransactionTokenVerifyOptions struct {
	// Issuer is the organization's issuer URL. Set it, or OrgID, or
	// CustomDomain. When all three are empty, the organization comes from
	// LUMOAUTH_CUSTOM_DOMAIN, or from LUMOAUTH_ORG_ID with LUMOAUTH_URL.
	Issuer string
	// OrgID is the organization's slug; the issuer then is
	// IssuerFor(BaseURL, OrgID).
	OrgID string
	// BaseURL is the address of the LumoAuth deployment, used with OrgID.
	// The default is $LUMOAUTH_URL, then DefaultBaseURL.
	BaseURL string
	// CustomDomain is the organization's custom domain. The issuer then is
	// the bare domain.
	CustomDomain string
	// JWKS supplies the organization's keys directly. When nil, the keys
	// are fetched through the issuer's discovery document and cached, as
	// for access tokens.
	JWKS *JWKS
	// KeyCache is the cache to fetch keys through when JWKS is nil.
	KeyCache *AccessTokenKeyCache
	// HTTPClient fetches discovery and keys.
	HTTPClient *http.Client
}

// keyOptions are the options of the access token verifier that name the
// same organization and keys. Without an issuer and a custom domain, the
// organization comes from the environment, as RequireAccessToken reads it.
func (o TransactionTokenVerifyOptions) keyOptions() (AccessTokenVerifyOptions, error) {
	opts := AccessTokenVerifyOptions{
		Issuer: o.Issuer, OrgID: o.OrgID, BaseURL: o.BaseURL, CustomDomain: o.CustomDomain,
		JWKS: o.JWKS, KeyCache: o.KeyCache, HTTPClient: o.HTTPClient,
	}
	if strings.TrimSpace(o.Issuer) == "" && strings.TrimSpace(o.CustomDomain) == "" {
		customDomain, err := customDomainFrom("")
		if err != nil {
			return opts, err
		}
		if customDomain != "" && strings.TrimSpace(o.OrgID) == "" {
			opts.CustomDomain = customDomain
		} else {
			opts.OrgID = firstNonEmpty(strings.TrimSpace(o.OrgID), envValue(EnvOrgID))
			opts.BaseURL = firstNonEmpty(strings.TrimSpace(o.BaseURL), envValue(EnvBaseURL))
		}
	}
	return opts, nil
}

// VerifyTransactionToken verifies a transaction token in an internal
// service and returns its claims:
//
//	claims, err := lumoauth.VerifyTransactionToken(ctx, token, lumoauth.TransactionTokenVerifyOptions{
//	    OrgID: "acme-corp",
//	})
//	if err != nil {
//	    http.Error(w, "forbidden", http.StatusForbidden)
//	    return
//	}
//
// It checks, in this order: the compact form has three parts; the `typ`
// header is exactly txn_token+jwt; the algorithm is an asymmetric one of
// the SDK's list (never none, never HMAC); the signature verifies with the
// organization's key of that kid; `iss` is the organization's issuer; `aud`
// is exactly the issuer followed by "/txn"; `exp` is in the future, and
// `iat` and `nbf` are not in the future, each with 60 seconds of leeway.
//
// A transaction token is not an access token: VerifyAccessToken refuses a
// transaction token, and this function refuses an access token.
//
// A failed check is a *ValidationError whose Reason is a TokenRejected*
// constant, and the claims are nil. A failure to fetch the keys is a
// *NetworkError or an *APIError. Options that name no organization are a
// *ConfigError.
func VerifyTransactionToken(ctx context.Context, token string, opts TransactionTokenVerifyOptions) (*TransactionTokenClaims, error) {
	keyOptions, err := opts.keyOptions()
	if err != nil {
		return nil, err
	}
	issuer, discoveryURL, err := keyOptions.trustedIssuer()
	if err != nil {
		return nil, err
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, rejectToken(TokenRejectedMalformed, "invalid JWT: expected three dot-separated segments")
	}
	header, err := decodeJWTSegment(parts[0])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, err.Error())
	}
	if typ, _ := header["typ"].(string); typ != TransactionTokenTyp {
		return nil, rejectToken(TokenRejectedType, fmt.Sprintf("unexpected token type %q: expected %s", typ, TransactionTokenTyp))
	}
	alg, _ := header["alg"].(string)
	if !accessTokenAlgAllowed(alg) {
		return nil, rejectToken(TokenRejectedAlgorithm, fmt.Sprintf("algorithm %q is not accepted for transaction tokens", alg))
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the JOSE header has no kid")
	}
	claims, err := decodeJWTSegment(parts[1])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, err.Error())
	}

	// The keys always come from the configured issuer, never from the
	// address that the token names.
	jwk, err := accessTokenKey(ctx, kid, discoveryURL, issuer, keyOptions)
	if err != nil {
		return nil, err
	}
	if !algMatchesKeyType(alg, jwk.Kty) || (jwk.Alg != "" && jwk.Alg != alg) {
		return nil, rejectToken(TokenRejectedAlgorithm, fmt.Sprintf("algorithm %s does not match the organization's key", alg))
	}
	publicKey, err := jwk.PublicKey()
	if err != nil {
		return nil, rejectToken(TokenRejectedUnknownKey, err.Error())
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, "could not decode the JWT signature")
	}
	if !verifyJWS(alg, []byte(parts[0]+"."+parts[1]), signature, publicKey) {
		return nil, rejectToken(TokenRejectedSignature, "signature verification failed")
	}

	// The claims are read only after the signature is verified.
	if iss, _ := claims["iss"].(string); iss != issuer {
		return nil, rejectToken(TokenRejectedIssuer, "the token names another issuer")
	}
	// The server signs one string. A list is refused, also one that holds
	// the right value.
	audience := issuer + transactionAudienceSuffix
	if aud, ok := claims["aud"].(string); !ok || aud != audience {
		return nil, rejectToken(TokenRejectedAudience, "the audience is not that of a transaction token of this organization")
	}
	now := time.Now()
	expires, ok := jsonInt64(claims["exp"])
	if !ok {
		return nil, rejectToken(TokenRejectedExpired, "the token has no exp claim")
	}
	if now.Add(-transactionTokenLeeway).Unix() >= expires {
		return nil, rejectToken(TokenRejectedExpired, "the transaction token has expired")
	}
	issuedAt, hasIssuedAt := jsonInt64(claims["iat"])
	if _, present := claims["iat"]; present && !hasIssuedAt {
		return nil, rejectToken(TokenRejectedMalformed, "the iat claim is not a number")
	}
	if hasIssuedAt && issuedAt > now.Add(transactionTokenLeeway).Unix() {
		return nil, rejectToken(TokenRejectedNotYetValid, "the transaction token was issued in the future (iat)")
	}
	if raw, present := claims["nbf"]; present {
		notBefore, ok := jsonInt64(raw)
		if !ok {
			return nil, rejectToken(TokenRejectedMalformed, "the nbf claim is not a number")
		}
		if notBefore > now.Add(transactionTokenLeeway).Unix() {
			return nil, rejectToken(TokenRejectedNotYetValid, "the transaction token is not valid yet (nbf)")
		}
	}

	result := &TransactionTokenClaims{Issuer: issuer, Audience: audience, IssuedAt: issuedAt, Expires: expires, Raw: claims}
	result.Transaction, _ = claims["txn"].(string)
	result.Subject, _ = claims["sub"].(string)
	if result.Transaction == "" || result.Subject == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the transaction token has no txn or no sub claim")
	}
	result.Purpose, _ = claims["purp"].(string)
	if azd, ok := claims["azd"].(map[string]any); ok {
		result.Scope, _ = azd["scope"].(string)
	}
	if requestContext, ok := claims["req_ctx"].(map[string]any); ok {
		result.RequestingWorkload, _ = requestContext["req_wl"].(string)
		result.RequestingIP, _ = requestContext["req_ip"].(string)
	}
	return result, nil
}
