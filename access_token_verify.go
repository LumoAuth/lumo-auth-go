package lumoauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Access-token verification for resource servers — MCP servers in
// particular.
//
// VerifyAccessToken checks a LumoAuth core access token (`at+jwt`, RFC
// 9068) the way the LumoAuth server itself does, revocation excepted: the
// JWS signature against the organization's JWKS, the issuer, the audience
// (your resource URI), the time window, the token_use marker, and — for a
// sender-constrained token — the DPoP proof that accompanies it (RFC
// 9449). VerifyAuthToken is the AAuth (`auth+jwt`) counterpart and stays
// separate: the two token formats share no claims beyond iss/aud/exp.

// AccessTokenClaims are the claims of a verified LumoAuth access token.
type AccessTokenClaims struct {
	Issuer string `json:"iss"`
	// Subject is "agent_agt_…" for an agent, a user id for a user token or a
	// delegated token.
	Subject   string        `json:"sub"`
	Audience  AudienceClaim `json:"aud"`
	Expires   int64         `json:"exp"`
	NotBefore int64         `json:"nbf,omitempty"`
	IssuedAt  int64         `json:"iat,omitempty"`
	JTI       string        `json:"jti"`
	// ClientID is the OAuth client that obtained the token.
	ClientID string `json:"client_id,omitempty"`
	// Scope is the space-separated scope string; see Scopes and HasScope.
	Scope string `json:"scope,omitempty"`
	// IsAgent is true for tokens issued to an agent identity.
	IsAgent bool `json:"is_agent,omitempty"`
	// Capabilities are the agent's capability slugs, when IsAgent.
	Capabilities []string `json:"capabilities,omitempty"`
	// Act is the RFC 8693 actor claim of a delegated token: the agent acting
	// for Subject, with any deeper sub-agents nested in Act.Act.
	Act *ActorClaim `json:"act,omitempty"`
	// Confirmation is the RFC 7800 key binding; JKT is set for a DPoP-bound
	// token.
	Confirmation *TokenConfirmation `json:"cnf,omitempty"`
	// TokenUse marks special-purpose tokens. "test" tokens are refused.
	TokenUse string `json:"token_use,omitempty"`
	// AuthorizationDetails are the token's fine-grained permissions
	// (RFC 9396 authorization_details), when it has some. Members that the
	// SDK does not model are kept.
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`
	// Roles are the role slugs of the `roles` claim, when the token carries
	// them as a list of strings.
	Roles []string `json:"-"`

	// Raw is every claim in the token, including ones not modelled above.
	Raw map[string]any `json:"-"`
}

// agentSubjectPrefix starts the `sub` of an agent's own token.
const agentSubjectPrefix = "agent_"

// AgentID returns the id of the agent that the token names ("agt_..."), or
// "" when it names none. It is the agent_id claim; without that claim it is
// taken from the subject of an agent's own token, and for a delegated token
// from the actor that acts for the subject.
func (c *AccessTokenClaims) AgentID() string {
	if id, ok := c.Raw["agent_id"].(string); ok && id != "" {
		return id
	}
	if c.IsAgent && strings.HasPrefix(c.Subject, agentSubjectPrefix) {
		return strings.TrimPrefix(c.Subject, agentSubjectPrefix)
	}
	if c.Act != nil && strings.HasPrefix(c.Act.Subject, agentSubjectPrefix) {
		return strings.TrimPrefix(c.Act.Subject, agentSubjectPrefix)
	}
	return ""
}

// HasRole reports whether the token's roles claim names a role.
func (c *AccessTokenClaims) HasRole(role string) bool {
	for _, granted := range c.Roles {
		if granted == role {
			return true
		}
	}
	return false
}

// ActorClaim is one link of a delegation chain (`act`).
type ActorClaim struct {
	Subject        string `json:"sub"`
	Issuer         string `json:"iss,omitempty"`
	SubjectProfile string `json:"sub_profile,omitempty"`
	Name           string `json:"name,omitempty"`
	// Act is the next actor down the chain, when there is one.
	Act *ActorClaim `json:"act,omitempty"`
}

// TokenConfirmation is the `cnf` claim.
type TokenConfirmation struct {
	// JKT is the RFC 7638 thumbprint of the DPoP key the token is bound to.
	JKT string `json:"jkt,omitempty"`
}

// AudienceClaim is a JWT `aud` claim, which may be a string or an array.
type AudienceClaim []string

// UnmarshalJSON accepts a single string or an array of strings.
func (a *AudienceClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = AudienceClaim{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("aud must be a string or an array of strings")
	}
	*a = AudienceClaim(many)
	return nil
}

// Contains reports whether the audience names value.
func (a AudienceClaim) Contains(value string) bool {
	for _, aud := range a {
		if aud == value {
			return true
		}
	}
	return false
}

// Scopes splits the space-separated scope claim.
func (c *AccessTokenClaims) Scopes() []string { return splitScopes(c.Scope) }

// HasScope reports whether the token carries a scope.
func (c *AccessTokenClaims) HasScope(scope string) bool {
	for _, granted := range c.Scopes() {
		if granted == scope {
			return true
		}
	}
	return false
}

// HasCapability reports whether the agent's capabilities claim covers a
// capability. Names match as on the server ("web.search" matches
// "web:search"; "invoices:*" covers "invoices:read"). Scopes are
// different: HasScope compares them exactly.
func (c *AccessTokenClaims) HasCapability(capability string) bool {
	return AnyCapabilityCovers(c.Capabilities, capability)
}

// IsDPoPBound reports whether the token is sender-constrained (cnf.jkt).
func (c *AccessTokenClaims) IsDPoPBound() bool {
	return c.Confirmation != nil && c.Confirmation.JKT != ""
}

// ActorChain returns the `sub` of each actor in the delegation chain,
// outermost first: the agent acting for Subject, then its sub-agents. It
// is empty for a token with no `act` claim.
func (c *AccessTokenClaims) ActorChain() []string {
	var chain []string
	for act := c.Act; act != nil; act = act.Act {
		if act.Subject != "" {
			chain = append(chain, act.Subject)
		}
	}
	return chain
}

// Rejection reasons carried by the *ValidationError that VerifyAccessToken
// returns, in ValidationError.Reason. They are stable; match on them rather
// than on the message.
const (
	TokenRejectedMalformed    = "malformed"
	TokenRejectedType         = "wrong_type"
	TokenRejectedAlgorithm    = "bad_algorithm"
	TokenRejectedIssuer       = "wrong_issuer"
	TokenRejectedUnknownKey   = "unknown_key"
	TokenRejectedSignature    = "bad_signature"
	TokenRejectedExpired      = "expired"
	TokenRejectedNotYetValid  = "not_yet_valid"
	TokenRejectedAudience     = "wrong_audience"
	TokenRejectedTestToken    = "test_token"
	TokenRejectedDPoPRequired = "dpop_required"
	TokenRejectedDPoPScheme   = "dpop_scheme"
	TokenRejectedDPoPProof    = "dpop_proof"
	TokenRejectedDPoPBinding  = "dpop_binding"
	TokenRejectedDPoPReplay   = "dpop_replay"
	// TokenRejectedDPoPNonce: the proof lacks the nonce that the resource
	// server expects (DPoPRequest.Nonce), or carries another one. Answer it
	// with use_dpop_nonce and the expected value in DPoP-Nonce (RFC 9449
	// §9); RequireAccessToken does this.
	TokenRejectedDPoPNonce = "dpop_nonce"
	// TokenRejectedScope: a valid token that lacks a scope of
	// AccessTokenVerifyOptions.RequiredScopes. RequireAccessToken answers it
	// with 403 insufficient_scope.
	TokenRejectedScope = "insufficient_scope"
	// TokenRejectedState: a verified authorization response whose state is
	// not the one that the sign-in sent (VerifyAuthorizationResponse).
	TokenRejectedState = "state_mismatch"
	// TokenRejectedNotJIT: a verified token that is not a LumoAuth JIT
	// approval (jit is not true, or it names no agent or no approved
	// authorization details).
	TokenRejectedNotJIT = "not_jit"
	// TokenRejectedJITNotForCaller: a JIT token issued to another caller
	// (another person, or another agent).
	TokenRejectedJITNotForCaller = "jit_token_not_for_caller"
	// TokenRejectedJITInsufficient: a valid JIT token that does not approve
	// what the call needs (JitTokenVerifyOptions.RequiredDetails).
	TokenRejectedJITInsufficient = "insufficient_authorization_details"
)

// RejectionReason returns the TokenRejected* reason carried by err, or ""
// when err is not a token rejection.
func RejectionReason(err error) string {
	var verr *ValidationError
	if errors.As(err, &verr) {
		return verr.Reason
	}
	return ""
}

// rejectToken builds the *ValidationError for a failed verification.
func rejectToken(reason, message string) *ValidationError {
	err := NewValidationError(message)
	err.Reason = reason
	return err
}

// DPoPRequest describes the incoming request a DPoP-bound token arrived
// with, so the proof can be checked against it. Build one with
// DPoPRequestFromHTTP.
type DPoPRequest struct {
	// Method is the HTTP method of the request.
	Method string
	// URL is the absolute request URL. Query and fragment are ignored.
	URL string
	// Proof is the value of the DPoP header ("" when absent).
	Proof string
	// Scheme is the Authorization scheme the token came with: "DPoP" or
	// "Bearer".
	Scheme string
	// Nonce is the nonce that this resource server expects in the proof
	// (RFC 9449 §9), when it issues nonces. "" means no nonce check. A
	// proof without it, or with another value, is refused with
	// TokenRejectedDPoPNonce.
	Nonce string
}

// DPoPRequestFromHTTP reads the DPoP-relevant parts of an incoming request.
// The scheme of the URL is https when the connection is TLS or an
// X-Forwarded-Proto header says so, http otherwise; the host is r.Host.
// Behind a proxy that rewrites the host, set DPoPRequest.URL yourself.
func DPoPRequestFromHTTP(r *http.Request) *DPoPRequest {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := r.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = strings.ToLower(strings.TrimSpace(strings.Split(forwarded, ",")[0]))
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	authScheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return &DPoPRequest{
		Method: r.Method,
		URL:    scheme + "://" + r.Host + path,
		Proof:  r.Header.Get(DPoPHeader),
		Scheme: authScheme,
	}
}

// ReplayCache remembers DPoP proof identifiers so a captured proof cannot
// be presented twice. Seen records jti and reports whether it was already
// present; entries may be forgotten after ttl. Implementations must be
// safe for concurrent use. A shared store (Redis, say) is the right choice
// for a resource server with several replicas.
type ReplayCache interface {
	Seen(jti string, ttl time.Duration) bool
}

// MemoryReplayCache is an in-process ReplayCache. The zero value is ready
// to use.
type MemoryReplayCache struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	nextGC  time.Time
	now     func() time.Time
	maxSize int
}

// NewMemoryReplayCache returns an empty in-process replay cache.
func NewMemoryReplayCache() *MemoryReplayCache { return &MemoryReplayCache{} }

// Seen implements ReplayCache.
func (c *MemoryReplayCache) Seen(jti string, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	current := now()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	if current.After(c.nextGC) || (c.maxSize > 0 && len(c.seen) >= c.maxSize) {
		for key, expires := range c.seen {
			if current.After(expires) {
				delete(c.seen, key)
			}
		}
		c.nextGC = current.Add(ttl)
	}
	if expires, ok := c.seen[jti]; ok && current.Before(expires) {
		return true
	}
	if c.maxSize > 0 && len(c.seen) >= c.maxSize {
		// Fail closed: a flooded cache must not turn into a replay window.
		return true
	}
	c.seen[jti] = current.Add(ttl)
	return false
}

// defaultReplayCache backs VerifyAccessToken when no ReplayCache is given.
var defaultReplayCache = &MemoryReplayCache{maxSize: 100_000}

// AccessTokenVerifyOptions configures VerifyAccessToken.
type AccessTokenVerifyOptions struct {
	// Issuer is the organization's issuer URL, e.g.
	// "https://app.lumoauth.dev/orgs/acme-corp/api/v1". Set it, or OrgID,
	// or CustomDomain. RequireAccessToken can also take the organization
	// from the environment.
	Issuer string
	// OrgID is the organization's slug. When Issuer and CustomDomain are
	// empty, the issuer is IssuerFor(BaseURL, OrgID).
	OrgID string
	// BaseURL is the address of the LumoAuth deployment, used with OrgID.
	// The default is DefaultBaseURL.
	BaseURL string
	// CustomDomain is the organization's custom domain, for example
	// "auth.acme.com". When it is set, the trusted issuer is the bare
	// domain ("https://auth.acme.com") and Issuer is not used: a token
	// that names the platform issuer is refused. The keys are read from
	// the domain's discovery document. The value follows the rules of
	// WithCustomDomain; an invalid one is a *ConfigError from
	// VerifyAccessToken. VerifyAccessToken does not read the environment;
	// RequireAccessToken reads LUMOAUTH_CUSTOM_DOMAIN when no organization
	// is set.
	CustomDomain string
	// Resource is the audience of this API: its Resource URI, the value
	// that a client sends as `resource` when it asks for a token and that
	// the token's `aud` must name. For a registered MCP server it is the
	// server's Resource URI. Required: a token for another resource is
	// refused, whoever signed it, and no setting switches this check off.
	// RequireAccessToken reads LUMOAUTH_AUDIENCE when the field is empty.
	Resource string
	// RequiredScopes are scopes that every token must carry. They are
	// compared exactly. A valid token that lacks one is refused with the
	// reason TokenRejectedScope; RequireAccessToken answers it with 403
	// insufficient_scope.
	RequiredScopes []string
	// PublicOrigin is the address under which clients reach this API, for
	// example "https://api.acme.com". RequireAccessToken builds the URL of
	// a DPoP proof check (htu) from it and the path of the request. Set it
	// when the application sits behind a proxy or a load balancer. Without
	// it the URL comes from the request's Host header and scheme (see
	// DPoPRequestFromHTTP). VerifyAccessToken does not read it: set DPoP.URL.
	PublicOrigin string
	// JWKS supplies the issuer's keys directly. When nil, the keys are
	// fetched through the issuer's discovery document and cached (KeyCache,
	// or a process-wide cache per issuer), with one refetch on an unknown
	// kid.
	JWKS *JWKS
	// KeyCache is the cache to fetch keys through when JWKS is nil.
	KeyCache *AccessTokenKeyCache
	// HTTPClient fetches discovery and keys. Defaults to a 30s-timeout
	// client.
	HTTPClient *http.Client
	// ClockSkew is the tolerance on exp and nbf. The default (0) means 60
	// seconds, which is also the largest value: a larger one is a
	// *ConfigError. A negative value means no tolerance. The window of a
	// DPoP proof is a separate value: see DPoPMaxAge.
	ClockSkew time.Duration
	// DPoPMaxAge is how old the iat of a DPoP proof may be. The default (0)
	// means 60 seconds. The largest value is 300 seconds, which is
	// LumoAuth's own; a larger or a negative one is a *ConfigError. A proof
	// whose iat lies more than 60 seconds in the future is always refused.
	// The verifier keeps the jti of an accepted proof for longer than the
	// whole time in which the proof is accepted.
	DPoPMaxAge time.Duration
	// ResourceMetadataURL is the address of this API's protected resource
	// metadata (RFC 9728), for example
	// "https://api.acme.com/.well-known/oauth-protected-resource". When it
	// is set, RequireAccessToken writes it into the WWW-Authenticate
	// challenge of a refused request as resource_metadata, so that a client
	// finds the authorization server. VerifyAccessToken does not read it.
	ResourceMetadataURL string

	// now replaces the clock in tests.
	now func() time.Time
	// RequireDPoP rejects tokens that are not sender-constrained. Set it
	// when the MCP server is registered with "Require DPoP".
	RequireDPoP bool
	// DPoP describes the request the token arrived with. Required for a
	// DPoP-bound token; RequireAccessToken fills it from the request.
	DPoP *DPoPRequest
	// ReplayCache stores proof identifiers. Defaults to a process-wide
	// in-memory cache.
	ReplayCache ReplayCache
	// DPoPNonce gives RequireAccessToken the nonce that this resource
	// server expects in the DPoP proof of a request (DPoPRequest.Nonce), for
	// a server that issues nonces. A proof without it gets 401 with
	// error="use_dpop_nonce" and the value in a DPoP-Nonce header, so the
	// client can retry. Nil (or "") means no nonce check. VerifyAccessToken
	// does not call it: set DPoP.Nonce there.
	DPoPNonce func(r *http.Request) string
}

// Verification windows of a resource server.
const (
	// defaultTokenClockSkew is the tolerance on exp and nbf, and the
	// largest value that ClockSkew accepts.
	defaultTokenClockSkew = 60 * time.Second
	// dpopProofWindow is how far a proof's iat may lie in the future, and
	// the default of how far it may lie in the past (DPoPMaxAge).
	dpopProofWindow = 60 * time.Second
	// dpopMaxAgeLimit is the largest DPoPMaxAge: LumoAuth's own value.
	dpopMaxAgeLimit = 300 * time.Second
	// dpopReplayMargin is added to the time in which a proof is accepted,
	// to get the time for which its jti is remembered.
	dpopReplayMargin = 30 * time.Second
	// The jti of a DPoP proof has 16 to 512 characters, as at LumoAuth.
	dpopJTIMinChars = 16
	dpopJTIMaxChars = 512
)

// dpopMaxAge returns how old a proof's iat may be, or a *ConfigError for a
// value that is negative or above the limit. An option never widens the
// window beyond LumoAuth's own.
func (o AccessTokenVerifyOptions) dpopMaxAge() (time.Duration, error) {
	switch {
	case o.DPoPMaxAge == 0:
		return dpopProofWindow, nil
	case o.DPoPMaxAge < 0 || o.DPoPMaxAge > dpopMaxAgeLimit:
		return 0, NewConfigError("DPoPMaxAge must be between 1 and 300 seconds: a longer time accepts a proof that was captured long before")
	default:
		return o.DPoPMaxAge, nil
	}
}

// dpopReplayTTL is how long the jti of a proof is remembered. A proof is
// accepted from iat-60s (a clock that runs ahead) to iat+maxAge, so the
// time between its first and its last possible use is maxAge plus the
// future window. The cache keeps the jti for longer than that: a proof
// cannot be used a second time.
func dpopReplayTTL(maxAge time.Duration) time.Duration {
	return maxAge + dpopProofWindow + dpopReplayMargin
}

// VerifyAccessToken verifies a LumoAuth access token for this resource and
// returns its claims.
//
//	claims, err := lumoauth.VerifyAccessToken(ctx, token, lumoauth.AccessTokenVerifyOptions{
//	    Issuer:   "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
//	    Resource: "https://mcp.example.com/mcp",
//	    DPoP:     lumoauth.DPoPRequestFromHTTP(r),
//	})
//
// It checks, in order: the compact JWS shape; the `typ` header (exactly
// at+jwt, so an ID token or a transaction token is refused); the algorithm
// (RSA and EC families only — HMAC and none are refused, and the algorithm
// must match the published key); `iss`; the signature; `exp` and `nbf`;
// `aud` contains Resource; `token_use` is not "test"; for a token with
// cnf.jkt, the DPoP proof: scheme, signature, htm/htu, iat within 60
// seconds, ath, key thumbprint and jti replay; and RequiredScopes.
//
// The check is local. It never asks UserInfo or another endpoint whether a
// token is valid, and a token that is not a JWT is refused.
//
// Failures are a *ValidationError whose Reason is a TokenRejected*
// constant. Fetch failures are *NetworkError or *APIError. Options that are
// not valid (no Resource, no issuer, a ClockSkew above 60 seconds) are a
// *ConfigError.
func VerifyAccessToken(ctx context.Context, token string, opts AccessTokenVerifyOptions) (*AccessTokenClaims, error) {
	issuer, discoveryURL, err := opts.trustedIssuer()
	if err != nil {
		return nil, err
	}
	if opts.Resource == "" {
		return nil, NewConfigError(missingAudienceMessage)
	}
	skew, err := opts.clockSkew()
	if err != nil {
		return nil, err
	}
	if _, err := opts.dpopMaxAge(); err != nil {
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
	typ, _ := header["typ"].(string)
	if typ != "at+jwt" {
		return nil, rejectToken(TokenRejectedType,
			fmt.Sprintf("unexpected token type %q: expected at+jwt", typ))
	}
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if alg == "" || kid == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the JOSE header is missing alg or kid")
	}
	if !accessTokenAlgAllowed(alg) {
		return nil, rejectToken(TokenRejectedAlgorithm,
			fmt.Sprintf("algorithm %q is not accepted for access tokens", alg))
	}

	claimsMap, err := decodeJWTSegment(parts[1])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, err.Error())
	}
	// Check the issuer before fetching anything from it.
	if iss, _ := claimsMap["iss"].(string); strings.TrimRight(iss, "/") != issuer {
		return nil, rejectToken(TokenRejectedIssuer, fmt.Sprintf("untrusted issuer %q", claimsMap["iss"]))
	}

	jwk, err := accessTokenKey(ctx, kid, discoveryURL, issuer, opts)
	if err != nil {
		return nil, err
	}
	if !algMatchesKeyType(alg, jwk.Kty) {
		return nil, rejectToken(TokenRejectedAlgorithm,
			fmt.Sprintf("algorithm %s is incompatible with key type %s", alg, jwk.Kty))
	}
	if jwk.Alg != "" && jwk.Alg != alg {
		return nil, rejectToken(TokenRejectedAlgorithm,
			fmt.Sprintf("algorithm %s does not match the key's declared alg %s", alg, jwk.Alg))
	}
	publicKey, err := jwk.PublicKey()
	if err != nil {
		return nil, rejectToken(TokenRejectedUnknownKey, err.Error())
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, "could not decode the JWT signature: "+err.Error())
	}
	if !verifyJWS(alg, []byte(parts[0]+"."+parts[1]), signature, publicKey) {
		return nil, rejectToken(TokenRejectedSignature, "signature verification failed")
	}

	// Claim checks come after the signature, as on the server: never act
	// on claim values from an unverified token.
	var claims AccessTokenClaims
	if err := json.Unmarshal([]byte(mustJSON(claimsMap)), &claims); err != nil {
		return nil, rejectToken(TokenRejectedMalformed, "could not decode the token claims: "+err.Error())
	}
	claims.Raw = claimsMap
	claims.Roles, _ = stringsOnly(claimsMap["roles"])

	now := time.Now()
	if opts.now != nil {
		now = opts.now()
	}
	if claims.Expires == 0 {
		return nil, rejectToken(TokenRejectedExpired, "the token has no exp claim")
	}
	if now.Add(-skew).Unix() >= claims.Expires {
		return nil, rejectToken(TokenRejectedExpired, "the access token has expired")
	}
	if claims.NotBefore != 0 && now.Add(skew).Unix() < claims.NotBefore {
		return nil, rejectToken(TokenRejectedNotYetValid, "the access token is not valid yet (nbf)")
	}
	if !claims.Audience.Contains(opts.Resource) {
		return nil, rejectToken(TokenRejectedAudience,
			fmt.Sprintf("invalid audience %v: this resource is %q", []string(claims.Audience), opts.Resource))
	}
	if claims.TokenUse == "test" {
		return nil, rejectToken(TokenRejectedTestToken,
			"this is a test token (token_use=test); resource servers must refuse it")
	}
	if claims.Subject == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the token has no sub claim")
	}

	if !claims.IsDPoPBound() {
		if opts.RequireDPoP {
			return nil, rejectToken(TokenRejectedDPoPRequired,
				"this resource requires DPoP-bound tokens, and the token has no cnf.jkt")
		}
		if err := requireScopes(&claims, opts.RequiredScopes); err != nil {
			return nil, err
		}
		return &claims, nil
	}
	if err := verifyDPoPBinding(token, claims.Confirmation.JKT, opts, now); err != nil {
		return nil, err
	}
	if err := requireScopes(&claims, opts.RequiredScopes); err != nil {
		return nil, err
	}
	return &claims, nil
}

// missingAudienceMessage is the configuration error of a verifier without
// an audience.
const missingAudienceMessage = "an audience is required to verify access tokens. Set it to the Resource URI of this API: " +
	"pass AccessTokenVerifyOptions.Resource, or set LUMOAUTH_AUDIENCE for RequireAccessToken. " +
	"There is no default audience, because a token for another API must be refused"

// clockSkew returns the tolerance on exp and nbf, or a *ConfigError for a
// value above the 60 seconds that a resource server may allow.
func (o AccessTokenVerifyOptions) clockSkew() (time.Duration, error) {
	switch {
	case o.ClockSkew == 0:
		return defaultTokenClockSkew, nil
	case o.ClockSkew < 0:
		return 0, nil
	case o.ClockSkew > defaultTokenClockSkew:
		return 0, NewConfigError("ClockSkew must be 60 seconds or less: a longer tolerance accepts tokens that have expired")
	default:
		return o.ClockSkew, nil
	}
}

// requireScopes refuses a verified token that lacks a required scope.
func requireScopes(claims *AccessTokenClaims, required []string) error {
	for _, scope := range required {
		if !claims.HasScope(scope) {
			return rejectToken(TokenRejectedScope, fmt.Sprintf("the access token does not carry the required scope %q", scope))
		}
	}
	return nil
}

// stringsOnly reads a claim that is a list of strings. A value of another
// shape gives nil and false: a claim is never coerced.
func stringsOnly(value any) ([]string, bool) {
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, isString := item.(string)
		if !isString {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

// accessTokenAlgAllowed lists the JWS algorithms a LumoAuth access token
// may be signed with.
func accessTokenAlgAllowed(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}

// accessTokenKey finds the signing key for kid: in the supplied JWKS, or
// through a cache with one refetch (throttled) for an unknown kid.
func accessTokenKey(ctx context.Context, kid, discoveryURL, issuer string, opts AccessTokenVerifyOptions) (*JWK, error) {
	if opts.JWKS != nil {
		if jwk, found := opts.JWKS.Find(kid); found {
			return jwk, nil
		}
		return nil, rejectToken(TokenRejectedUnknownKey,
			fmt.Sprintf("no key with kid %q in the supplied JWKS", kid))
	}
	cache := opts.KeyCache
	if cache == nil {
		cache = sharedAccessTokenKeyCache(issuer, discoveryURL, opts.HTTPClient)
	}
	keys, err := cache.Get(ctx)
	if err != nil {
		return nil, err
	}
	if jwk, found := keys.Find(kid); found {
		return jwk, nil
	}
	// The issuer may have rotated keys since the last fetch.
	if keys, err = cache.refetchForUnknownKid(); err != nil {
		return nil, err
	}
	if jwk, found := keys.Find(kid); found {
		return jwk, nil
	}
	return nil, rejectToken(TokenRejectedUnknownKey,
		fmt.Sprintf("no key with kid %q in the issuer JWKS", kid))
}

// verifyDPoPBinding checks the proof that accompanies a bound token.
func verifyDPoPBinding(token, jkt string, opts AccessTokenVerifyOptions, now time.Time) error {
	req := opts.DPoP
	if req == nil {
		return rejectToken(TokenRejectedDPoPRequired,
			"the token is DPoP-bound (cnf.jkt), but no DPoP request details were given — pass AccessTokenVerifyOptions.DPoP")
	}
	if !strings.EqualFold(req.Scheme, DPoPTokenType) {
		return rejectToken(TokenRejectedDPoPScheme,
			fmt.Sprintf("a DPoP-bound token must be presented with the DPoP authorization scheme, not %q", req.Scheme))
	}
	if req.Proof == "" {
		return rejectToken(TokenRejectedDPoPProof, "the request carries no DPoP proof")
	}

	parts := strings.Split(req.Proof, ".")
	if len(parts) != 3 {
		return rejectToken(TokenRejectedDPoPProof, "invalid DPoP proof: expected three dot-separated segments")
	}
	header, err := decodeJWTSegment(parts[0])
	if err != nil {
		return rejectToken(TokenRejectedDPoPProof, "invalid DPoP proof header: "+err.Error())
	}
	if typ, _ := header["typ"].(string); typ != "dpop+jwt" {
		return rejectToken(TokenRejectedDPoPProof, fmt.Sprintf("unexpected DPoP proof type %q", typ))
	}
	alg, _ := header["alg"].(string)
	if !dpopAlgAllowed(alg) {
		return rejectToken(TokenRejectedDPoPProof, fmt.Sprintf("DPoP proof algorithm %q is not accepted", alg))
	}
	rawJWK, ok := header["jwk"].(map[string]any)
	if !ok {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof header has no jwk")
	}
	if _, private := rawJWK["d"]; private {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof jwk carries a private key")
	}
	var jwk JWK
	if err := json.Unmarshal([]byte(mustJSON(rawJWK)), &jwk); err != nil {
		return rejectToken(TokenRejectedDPoPProof, "invalid DPoP proof jwk: "+err.Error())
	}
	if !algMatchesKeyType(alg, jwk.Kty) || !dpopCurveMatches(alg, jwk) {
		return rejectToken(TokenRejectedDPoPProof,
			fmt.Sprintf("DPoP proof algorithm %s does not match the jwk (%s %s)", alg, jwk.Kty, jwk.Crv))
	}
	if jwk.Alg != "" && jwk.Alg != alg {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof jwk declares a different alg")
	}
	publicKey, err := jwk.PublicKey()
	if err != nil {
		return rejectToken(TokenRejectedDPoPProof, "invalid DPoP proof jwk: "+err.Error())
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return rejectToken(TokenRejectedDPoPProof, "could not decode the DPoP proof signature")
	}
	if !verifyJWS(alg, []byte(parts[0]+"."+parts[1]), signature, publicKey) {
		return rejectToken(TokenRejectedDPoPProof, "DPoP proof signature verification failed")
	}

	// The key in the proof must be the key the token is bound to. Checked
	// right after the signature so no later claim is read from a proof
	// signed by the wrong key.
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		return rejectToken(TokenRejectedDPoPProof, err.Error())
	}
	if subtle.ConstantTimeCompare([]byte(thumbprint), []byte(jkt)) != 1 {
		return rejectToken(TokenRejectedDPoPBinding, "the DPoP proof key does not match the token's cnf.jkt")
	}

	claims, err := decodeJWTSegment(parts[1])
	if err != nil {
		return rejectToken(TokenRejectedDPoPProof, "invalid DPoP proof claims: "+err.Error())
	}
	htm, _ := claims["htm"].(string)
	if !strings.EqualFold(htm, req.Method) || htm == "" {
		return rejectToken(TokenRejectedDPoPProof,
			fmt.Sprintf("DPoP proof htm %q does not match the request method %s", htm, req.Method))
	}
	htu, _ := claims["htu"].(string)
	expectedHTU, err := dpopHTU(req.URL)
	if err != nil {
		return err
	}
	if gotHTU, err := dpopHTU(htu); err != nil || gotHTU != expectedHTU {
		return rejectToken(TokenRejectedDPoPProof,
			fmt.Sprintf("DPoP proof htu %q does not match the request URL %s", htu, expectedHTU))
	}
	iat, ok := jsonInt64(claims["iat"])
	if !ok {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof has no iat claim")
	}
	maxAge, err := opts.dpopMaxAge()
	if err != nil {
		return err
	}
	if iat > now.Add(dpopProofWindow).Unix() || iat < now.Add(-maxAge).Unix() {
		return rejectToken(TokenRejectedDPoPProof, fmt.Sprintf(
			"the DPoP proof iat is more than %d seconds old or more than 60 seconds ahead", int(maxAge/time.Second)))
	}
	ath, _ := claims["ath"].(string)
	if ath == "" {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof has no ath claim")
	}
	if subtle.ConstantTimeCompare([]byte(ath), []byte(DPoPAccessTokenHash(token))) != 1 {
		return rejectToken(TokenRejectedDPoPProof, "the DPoP proof ath does not match the presented token")
	}
	// A jti is a string of 16 to 512 characters, as at LumoAuth: a short one
	// can be guessed or can repeat, and a long one fills the replay record.
	jti, _ := claims["jti"].(string)
	if length := utf8.RuneCountInString(jti); length < dpopJTIMinChars || length > dpopJTIMaxChars {
		return rejectToken(TokenRejectedDPoPProof, fmt.Sprintf(
			"the DPoP proof has no jti claim of %d to %d characters", dpopJTIMinChars, dpopJTIMaxChars))
	}
	// Checked before the replay cache, so a proof refused for its nonce
	// does not use up its jti.
	if req.Nonce != "" {
		nonce, _ := claims["nonce"].(string)
		if subtle.ConstantTimeCompare([]byte(nonce), []byte(req.Nonce)) != 1 {
			return rejectToken(TokenRejectedDPoPNonce, "the DPoP proof does not carry the nonce that this server expects")
		}
	}
	cache := opts.ReplayCache
	if cache == nil {
		cache = defaultReplayCache
	}
	// Scope the identifier to the key: two clients may pick the same jti.
	if cache.Seen(thumbprint+":"+jti, dpopReplayTTL(maxAge)) {
		return rejectToken(TokenRejectedDPoPReplay, "the DPoP proof has already been used (jti replay)")
	}
	return nil
}

func dpopAlgAllowed(alg string) bool {
	for _, allowed := range dpopProofAlgorithms {
		if alg == allowed {
			return true
		}
	}
	return false
}

// dpopCurveMatches enforces the curve a proof algorithm requires.
func dpopCurveMatches(alg string, jwk JWK) bool {
	switch alg {
	case "ES256":
		return jwk.Crv == "P-256"
	case "ES384":
		return jwk.Crv == "P-384"
	case "ES512":
		return jwk.Crv == "P-521"
	case "EdDSA":
		return jwk.Crv == "Ed25519"
	default:
		return true
	}
}

// jsonInt64 reads an integer claim decoded as float64 by encoding/json.
func jsonInt64(value any) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		return int64(typed), true
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

// ── Key discovery ─────────────────────────────────────────────────────

// openIDConfigurationPath is the path of the discovery document below an
// issuer on the platform host, and below /api/v1 on a custom domain.
const openIDConfigurationPath = "/.well-known/openid-configuration"

// trustedIssuer returns the issuer that a token must name and the address
// of that issuer's discovery document. With CustomDomain the issuer is the
// bare domain and nothing else is accepted.
func (o AccessTokenVerifyOptions) trustedIssuer() (issuer, discoveryURL string, err error) {
	customDomain, err := normalizeCustomDomain(o.CustomDomain)
	if err != nil {
		return "", "", err
	}
	if customDomain != "" {
		return customDomain, customDomainDiscoveryURL(customDomain), nil
	}
	issuer = strings.TrimRight(strings.TrimSpace(o.Issuer), "/")
	if issuer == "" && strings.TrimSpace(o.OrgID) != "" {
		baseURL := strings.TrimRight(firstNonEmpty(strings.TrimSpace(o.BaseURL), DefaultBaseURL), "/")
		issuer = IssuerFor(baseURL, strings.TrimSpace(o.OrgID))
	}
	if issuer == "" {
		return "", "", NewConfigError("the organization is required to verify an access token: set OrgID " +
			"(or LUMOAUTH_ORG_ID for RequireAccessToken), or CustomDomain for an organization on its own domain, or Issuer")
	}
	return issuer, issuer + openIDConfigurationPath, nil
}

// customDomainDiscoveryURL is the discovery document of a custom domain in
// its route form: {domain}/api/v1/.well-known/openid-configuration.
func customDomainDiscoveryURL(customDomain string) string {
	transport := &httpClient{baseURL: customDomain, customDomain: customDomain}
	discoveryURL, _ := transport.orgPrefixed(openIDConfigurationPath)
	return discoveryURL
}

// FetchAccessTokenJWKS retrieves an organization's token-signing keys: it
// reads jwks_uri from {issuer}/.well-known/openid-configuration and fetches
// that document.
//
// For an organization on a custom domain, the issuer is the bare domain.
// NewAccessTokenKeyCacheForCustomDomain and
// AccessTokenVerifyOptions.CustomDomain read the domain's discovery
// document at /api/v1/.well-known/openid-configuration.
func FetchAccessTokenJWKS(ctx context.Context, issuer string, httpClient *http.Client) (*JWKS, error) {
	issuer = strings.TrimRight(issuer, "/")
	return fetchAccessTokenJWKS(ctx, issuer, issuer+openIDConfigurationPath, httpClient)
}

// fetchAccessTokenJWKS reads jwks_uri from the discovery document at
// discoveryURL and fetches the key set, which must be on the issuer's
// origin.
func fetchAccessTokenJWKS(ctx context.Context, issuer, discoveryURL string, httpClient *http.Client) (*JWKS, error) {
	if _, err := url.ParseRequestURI(issuer); err != nil {
		return nil, configErrorf("invalid issuer URL %q", issuer)
	}
	transport := newHTTPClient(issuer)
	transport.userAgent = userAgent()
	if httpClient != nil {
		transport.doer = httpClient
	}

	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := transport.do(ctx, http.MethodGet, discoveryURL, &request{NoAuth: true}, &discovery); err != nil {
		return nil, err
	}
	if discovery.JWKSURI == "" {
		return nil, NewValidationError("the discovery document has no jwks_uri")
	}
	// Only follow a jwks_uri that stays with the issuer: a discovery
	// document pointing elsewhere must not become a key-injection path.
	if !sameOrigin(discovery.JWKSURI, issuer) {
		return nil, validationErrorf("the discovery document's jwks_uri %q is not on the issuer's origin", discovery.JWKSURI)
	}

	var jwks JWKS
	if err := transport.do(ctx, http.MethodGet, discovery.JWKSURI, &request{NoAuth: true}, &jwks); err != nil {
		return nil, err
	}
	if len(jwks.Keys) == 0 {
		return nil, NewValidationError("the issuer JWKS contains no keys")
	}
	return &jwks, nil
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// AccessTokenKeyCache caches an organization's token-signing keys for a
// TTL. Build one with NewAccessTokenKeyCache and pass it as
// AccessTokenVerifyOptions.KeyCache, or let VerifyAccessToken use its
// process-wide cache.
type AccessTokenKeyCache struct {
	issuer       string
	discoveryURL string
	ttl          time.Duration
	httpClient   *http.Client

	mu        sync.Mutex
	keys      *JWKS
	expiresAt time.Time

	// The last refetch for an unknown kid. refetchMu is held while it runs,
	// so that concurrent requests share one fetch.
	refetchMu  sync.Mutex
	refetchAt  time.Time
	refetchErr error
}

// NewAccessTokenKeyCache builds a cache for one issuer. A ttl of 0 means
// one hour.
func NewAccessTokenKeyCache(issuer string, ttl time.Duration, httpClient *http.Client) *AccessTokenKeyCache {
	issuer = strings.TrimRight(issuer, "/")
	return newAccessTokenKeyCache(issuer, issuer+openIDConfigurationPath, ttl, httpClient)
}

// NewAccessTokenKeyCacheForCustomDomain builds a cache for an organization
// on its custom domain, for example "auth.acme.com". The issuer is the bare
// domain. It returns a *ConfigError for a value that is empty or not valid
// (see WithCustomDomain). A ttl of 0 means one hour.
func NewAccessTokenKeyCacheForCustomDomain(customDomain string, ttl time.Duration, httpClient *http.Client) (*AccessTokenKeyCache, error) {
	normalized, err := normalizeCustomDomain(customDomain)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, NewConfigError("a custom domain is required, for example \"auth.acme.com\"")
	}
	return newAccessTokenKeyCache(normalized, customDomainDiscoveryURL(normalized), ttl, httpClient), nil
}

func newAccessTokenKeyCache(issuer, discoveryURL string, ttl time.Duration, httpClient *http.Client) *AccessTokenKeyCache {
	if ttl <= 0 {
		ttl = time.Hour
	}
	return &AccessTokenKeyCache{issuer: issuer, discoveryURL: discoveryURL, ttl: ttl, httpClient: httpClient}
}

// Get returns the cached key set, fetching it when absent or stale.
func (c *AccessTokenKeyCache) Get(ctx context.Context) (*JWKS, error) {
	c.mu.Lock()
	if c.keys != nil && time.Now().Before(c.expiresAt) {
		keys := c.keys
		c.mu.Unlock()
		return keys, nil
	}
	c.mu.Unlock()

	keys, err := fetchAccessTokenJWKS(ctx, c.issuer, c.discoveryURL, c.httpClient)
	if err != nil {
		return nil, err
	}

	c.store(keys)
	return keys, nil
}

func (c *AccessTokenKeyCache) store(keys *JWKS) {
	c.mu.Lock()
	c.keys = keys
	c.expiresAt = time.Now().Add(c.ttl)
	c.mu.Unlock()
}

// refetchForUnknownKid fetches the key set again, because a token names a
// kid that the cached set does not have. Anyone can send such a token, so:
//   - it fetches at most once per unknownKidRefetchInterval, and gives the
//     outcome of the last fetch in between;
//   - a failed fetch keeps the cached keys, which still verify other tokens;
//   - the fetch does not end with the request that caused it.
func (c *AccessTokenKeyCache) refetchForUnknownKid() (*JWKS, error) {
	c.refetchMu.Lock()
	defer c.refetchMu.Unlock()
	if c.refetchAt.IsZero() || time.Since(c.refetchAt) >= unknownKidRefetchInterval {
		ctx, cancel := context.WithTimeout(context.Background(), unknownKidRefetchTimeout)
		defer cancel()
		keys, err := fetchAccessTokenJWKS(ctx, c.issuer, c.discoveryURL, c.httpClient)
		if err == nil {
			c.store(keys)
		}
		c.refetchAt, c.refetchErr = time.Now(), err
	}
	if c.refetchErr != nil {
		return nil, c.refetchErr
	}
	return c.Get(context.Background())
}

// Invalidate drops the cached keys, forcing the next Get to refetch.
func (c *AccessTokenKeyCache) Invalidate() {
	c.mu.Lock()
	c.keys = nil
	c.expiresAt = time.Time{}
	c.mu.Unlock()
}

var (
	sharedKeyCachesMu sync.Mutex
	sharedKeyCaches   = map[string]*AccessTokenKeyCache{}
)

// sharedAccessTokenKeyCache returns the process-wide cache for an issuer
// and its discovery document.
func sharedAccessTokenKeyCache(issuer, discoveryURL string, httpClient *http.Client) *AccessTokenKeyCache {
	sharedKeyCachesMu.Lock()
	defer sharedKeyCachesMu.Unlock()
	if cache, ok := sharedKeyCaches[discoveryURL]; ok {
		return cache
	}
	cache := newAccessTokenKeyCache(issuer, discoveryURL, 0, httpClient)
	sharedKeyCaches[discoveryURL] = cache
	return cache
}

// ── net/http middleware ───────────────────────────────────────────────

type (
	accessTokenContextKey    struct{}
	rawAccessTokenContextKey struct{}
)

// AccessTokenFromContext returns the claims RequireAccessToken stored for
// the request. They come from the verified token only.
func AccessTokenFromContext(ctx context.Context) (*AccessTokenClaims, bool) {
	claims, ok := ctx.Value(accessTokenContextKey{}).(*AccessTokenClaims)
	return claims, ok
}

// ContextWithAccessToken stores verified claims in a context, for handlers
// that verify tokens themselves but share downstream code with
// RequireAccessToken.
func ContextWithAccessToken(ctx context.Context, claims *AccessTokenClaims) context.Context {
	return context.WithValue(ctx, accessTokenContextKey{}, claims)
}

// RawAccessTokenFromContext returns the access token that RequireAccessToken
// verified for the request, for a call that the API makes as the caller (a
// token exchange, for example). The token is a credential: do not log it.
func RawAccessTokenFromContext(ctx context.Context) (string, bool) {
	token, ok := ctx.Value(rawAccessTokenContextKey{}).(string)
	return token, ok && token != ""
}

// RequireAccessToken is net/http middleware that lets an API accept
// LumoAuth access tokens. It verifies the token of every request and stores
// its claims in the context:
//
//	protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
//	    OrgID:    "acme-corp",
//	    Resource: "https://api.acme.com", // the Resource URI of this API
//	})
//	if err != nil {
//	    log.Fatal(err) // do not start without a valid configuration
//	}
//	mux.Handle("/orders", protect(ordersHandler))
//
//	// in ordersHandler:
//	claims, _ := lumoauth.AccessTokenFromContext(r.Context())
//
// The audience is required. RequireAccessToken returns a *ConfigError when
// opts.Resource and LUMOAUTH_AUDIENCE are both empty, when no organization
// is configured, or when another option is not valid. The option wins over
// the environment. When Issuer, OrgID and CustomDomain are all empty, the
// organization comes from LUMOAUTH_CUSTOM_DOMAIN, or from LUMOAUTH_URL and
// LUMOAUTH_ORG_ID.
//
// The token is read from the Authorization header (Bearer or DPoP scheme)
// and verified locally by VerifyAccessToken. For a DPoP-bound token the
// DPoP header is checked against the request: the URL is opts.PublicOrigin
// and the path of the request, or the request's own host without
// PublicOrigin. The answers to a refused request:
//
//   - no token, or a token that is not valid for this API: 401 with a
//     WWW-Authenticate challenge (RFC 6750 and RFC 9449 §7.1) and the body
//     {"error": "invalid_token", ...}. The answer does not say which check
//     failed, and it never repeats the token. The reason goes to the default
//     log/slog logger at debug level.
//   - a valid token without a scope of opts.RequiredScopes: 403 with
//     error="insufficient_scope" and the required scopes.
//   - with opts.DPoPNonce, a proof without the expected nonce: 401 with
//     error="use_dpop_nonce" and the nonce in a DPoP-Nonce header (RFC 9449
//     §9).
//   - a token that cannot be checked because the organization's keys cannot
//     be read: 503 with the body {"error": "temporarily_unavailable", ...}.
//     No token is accepted meanwhile. The cause goes to the logger.
//
// When opts.JWKS is nil the middleware keeps one key cache for the issuer.
func RequireAccessToken(opts AccessTokenVerifyOptions) (func(http.Handler) http.Handler, error) {
	opts, err := opts.forMiddleware()
	if err != nil {
		return nil, err
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			token = strings.TrimSpace(token)
			if token == "" || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, DPoPTokenType)) {
				writeTokenChallenge(w, opts, "")
				return
			}
			perRequest := opts
			perRequest.DPoP = DPoPRequestFromHTTP(r)
			if opts.PublicOrigin != "" {
				// The address comes from the configuration, never from the
				// Host header of the request.
				path := r.URL.EscapedPath()
				if path == "" {
					path = "/"
				}
				perRequest.DPoP.URL = opts.PublicOrigin + path
			}
			if opts.DPoPNonce != nil {
				perRequest.DPoP.Nonce = opts.DPoPNonce(r)
			}
			claims, err := VerifyAccessToken(r.Context(), token, perRequest)
			if err != nil {
				reason := RejectionReason(err)
				switch reason {
				case "":
					// Not a verdict about the token. The cause names addresses
					// and network errors: it is for the log only.
					slog.ErrorContext(r.Context(), "lumoauth: an access token could not be checked", "error", err)
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, tokenUncheckedBody)
				case TokenRejectedDPoPNonce:
					// RFC 9449 §9: ask for a proof with the nonce to use.
					w.Header().Set(DPoPNonceHeader, perRequest.DPoP.Nonce)
					writeTokenChallenge(w, opts, "use_dpop_nonce")
				case TokenRejectedScope:
					slog.DebugContext(r.Context(), "lumoauth: an access token was refused", "reason", reason)
					writeTokenChallenge(w, opts, "insufficient_scope")
				default:
					// The reason is for the operator. The client learns the
					// error code only.
					slog.DebugContext(r.Context(), "lumoauth: an access token was refused", "reason", reason, "detail", err.Error())
					writeTokenChallenge(w, opts, "invalid_token")
				}
				return
			}
			ctx := ContextWithAccessToken(r.Context(), claims)
			ctx = context.WithValue(ctx, rawAccessTokenContextKey{}, token)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}

// forMiddleware resolves and validates the options of RequireAccessToken:
// the audience and the organization from the options or the environment,
// and every value that a request would otherwise find invalid.
func (o AccessTokenVerifyOptions) forMiddleware() (AccessTokenVerifyOptions, error) {
	o.Resource = firstNonEmpty(strings.TrimSpace(o.Resource), strings.TrimSpace(envValue(EnvAudience)))
	if o.Resource == "" {
		return o, NewConfigError(missingAudienceMessage)
	}
	if strings.TrimSpace(o.Issuer) == "" && strings.TrimSpace(o.CustomDomain) == "" {
		// The organization of this application, as the client reads it.
		customDomain, err := customDomainFrom("")
		if err != nil {
			return o, err
		}
		if customDomain != "" && strings.TrimSpace(o.OrgID) == "" {
			o.CustomDomain = customDomain
		} else {
			o.OrgID = firstNonEmpty(strings.TrimSpace(o.OrgID), envValue(EnvOrgID))
			o.BaseURL = firstNonEmpty(strings.TrimSpace(o.BaseURL), envValue(EnvBaseURL))
		}
	}
	issuer, discoveryURL, err := o.trustedIssuer()
	if err != nil {
		return o, err
	}
	if _, err := o.clockSkew(); err != nil {
		return o, err
	}
	if _, err := o.dpopMaxAge(); err != nil {
		return o, err
	}
	o.ResourceMetadataURL = strings.TrimSpace(o.ResourceMetadataURL)
	if o.ResourceMetadataURL != "" {
		parsed, err := url.Parse(o.ResourceMetadataURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil ||
			parsed.Fragment != "" || strings.ContainsAny(o.ResourceMetadataURL, "\"\\") ||
			!visibleASCIIPattern.MatchString(o.ResourceMetadataURL) {
			return o, NewConfigError("ResourceMetadataURL must be the full http(s) address of this API's protected resource " +
				"metadata, for example \"https://api.acme.com/.well-known/oauth-protected-resource\"")
		}
	}
	for _, scope := range o.RequiredScopes {
		if scope == "" || strings.ContainsAny(scope, " \t\r\n\"\\") {
			return o, configErrorf("RequiredScopes holds %q, which is not one scope value", scope)
		}
	}
	if strings.TrimSpace(o.PublicOrigin) != "" {
		origin, err := publicOrigin(o.PublicOrigin)
		if err != nil {
			return o, err
		}
		o.PublicOrigin = origin
	} else {
		o.PublicOrigin = ""
	}
	if o.JWKS == nil && o.KeyCache == nil {
		o.KeyCache = newAccessTokenKeyCache(issuer, discoveryURL, 0, o.HTTPClient)
	}
	return o, nil
}

// publicOrigin validates a configured public origin (scheme, host and
// optional port) and removes its trailing slashes.
func publicOrigin(value string) (string, error) {
	origin := strings.TrimRight(strings.TrimSpace(value), "/")
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" ||
		parsed.User != nil || parsed.Path != "" || strings.ContainsAny(origin, "?#") {
		return "", NewConfigError("PublicOrigin must be an http(s) origin without a path, credentials, query or fragment, " +
			"for example \"https://api.acme.com\"")
	}
	return origin, nil
}

// tokenUncheckedBody is the answer of RequireAccessToken when a token cannot
// be checked.
const tokenUncheckedBody = `{"error":"temporarily_unavailable","error_description":"The access token cannot be checked right now."}`

// The fixed descriptions of a refusal. They never say which check failed.
const (
	tokenMissingDescription = "An access token is required."
	tokenInvalidDescription = "The access token is not valid for this API."
	tokenScopeDescription   = "The access token does not carry a scope that this API requires."
	tokenNonceDescription   = "Send a DPoP proof with the nonce of the DPoP-Nonce header."
)

// writeTokenChallenge answers a refused request with the RFC 6750 and
// RFC 9449 challenges: 403 for insufficient_scope, 401 otherwise. errorCode
// is "" for a request without a token.
func writeTokenChallenge(w http.ResponseWriter, opts AccessTokenVerifyOptions, errorCode string) {
	status := http.StatusUnauthorized
	description := tokenInvalidDescription
	scope := ""
	switch errorCode {
	case "":
		description = tokenMissingDescription
	case "insufficient_scope":
		status = http.StatusForbidden
		description = tokenScopeDescription
		scope = strings.Join(opts.RequiredScopes, " ")
	case "use_dpop_nonce":
		description = tokenNonceDescription
	}

	realm := strings.NewReplacer(`"`, "", `\`, "", "\r", "", "\n", "").Replace(opts.Resource)
	params := `realm="` + realm + `"`
	if errorCode != "" {
		params += `, error="` + errorCode + `", error_description="` + description + `"`
	}
	if scope != "" {
		params += `, scope="` + scope + `"`
	}
	if opts.ResourceMetadataURL != "" {
		// RFC 9728 §5.1: where a client finds this API's metadata, and
		// through it the authorization server. forMiddleware validated the
		// address.
		params += `, resource_metadata="` + opts.ResourceMetadataURL + `"`
	}
	algs := `algs="` + strings.Join(dpopProofAlgorithms, " ") + `"`
	if errorCode == "use_dpop_nonce" || opts.RequireDPoP {
		// use_dpop_nonce belongs to the DPoP scheme (RFC 9449 §9).
		w.Header().Add("WWW-Authenticate", "DPoP "+params+", "+algs)
	} else {
		w.Header().Add("WWW-Authenticate", "Bearer "+params)
		w.Header().Add("WWW-Authenticate", "DPoP "+algs)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]string{"error": "invalid_token", "error_description": description}
	if errorCode != "" {
		body["error"] = errorCode
	}
	if scope != "" {
		body["scope"] = scope
	}
	_ = json.NewEncoder(w).Encode(body)
}
