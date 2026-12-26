package lumoauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Auth-token verification for resource servers.
//
// VerifyAuthToken checks an `auth+jwt` against the issuing organization's
// JWKS plus typ, iss, aud, and exp — the same checks the LumoAuth server
// performs, revocation excepted.
//
// AAuth auth tokens are proof-of-possession tokens. Verifying the JWT is
// only half the job: the resource MUST also verify the request's RFC 9421
// signature against the key in cnf.jwk. Claims.VerifyProofOfPossession
// does that second half.

// AAuthClaims are the claims carried by an `auth+jwt`.
type AAuthClaims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Expires  int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	JTI      string `json:"jti"`
	// Subject is the user. It is a pseudonym for this resource, not the
	// user ID, when the resource's default auth level is `pseudonymous`, or
	// `authorized` without a consent record.
	Subject string `json:"sub,omitempty"`
	// Agent identifies the agent the token was issued to. The claim is
	// present only when the audience differs from the agent identifier.
	Agent string `json:"agent,omitempty"`
	// AgentDelegate is the delegate (the `sub` of the agent token) that
	// made the request for the agent, if any.
	AgentDelegate string `json:"agent_delegate,omitempty"`
	// Scope lists resource scopes only: openid, profile, email, phone and
	// address are never listed.
	Scope string `json:"scope,omitempty"`
	// Confirmation binds the token to the holder's key (RFC 7800). Auth
	// tokens carry the agent's full public JWK and no cnf.jkt.
	Confirmation struct {
		JWK JWK `json:"jwk"`
	} `json:"cnf"`
	// Act is the actor chain of an exchanged token: {agent,
	// agent_delegate?, sub?, act?}. act.agent names the upstream agent and
	// act.sub the upstream user; a nested act holds the earlier hops (at
	// most 5).
	Act map[string]any `json:"act,omitempty"`

	// Raw is every claim in the token, including ones not modelled above.
	Raw map[string]any `json:"-"`
}

// Scopes splits the space-separated scope claim.
func (c *AAuthClaims) Scopes() []string { return splitScopes(c.Scope) }

// HasScope reports whether the token carries a scope.
func (c *AAuthClaims) HasScope(scope string) bool {
	for _, granted := range c.Scopes() {
		if granted == scope {
			return true
		}
	}
	return false
}

// VerifyOptions configures VerifyAuthToken.
type VerifyOptions struct {
	// Issuer is the trusted issuer URL, e.g.
	// "https://app.lumoauth.dev/orgs/acme-corp/api/v1". Required unless
	// CustomDomain is set.
	Issuer string
	// CustomDomain is the organization's custom domain, for example
	// "auth.acme.com". When it is set, the key set is fetched from
	// {domain}/api/v1/aauth/jwks.json. The value follows the rules of
	// WithCustomDomain. The environment is not read.
	//
	// The trusted issuer is NOT the bare domain: LumoAuth names the AAuth
	// issuer with the platform address on every host. With CustomDomain
	// and an empty Issuer, VerifyAuthToken reads the issuer from the
	// issuer metadata document of the custom domain
	// ({domain}/api/v1/.well-known/aauth-issuer) and keeps it for an hour.
	// A non-empty Issuer is used as it is, and no document is read.
	CustomDomain string
	// Resource is your resource identifier; it must equal the token's
	// audience. Required.
	Resource string
	// JWKS supplies the issuer's keys directly, skipping the fetch. Without
	// it the keys are kept in a process-wide cache for 10 minutes, with one
	// refetch in 30 seconds for an unknown kid.
	JWKS *JWKS
	// HTTPClient fetches the JWKS. Defaults to a 30s-timeout client.
	HTTPClient *http.Client
	// ClockSkew tolerated on the expiry check. Default: 0, like the server.
	ClockSkew time.Duration
}

// VerifyAuthToken verifies an AAuth auth token against the issuing
// organization's JWKS and returns its claims.
//
//	claims, err := lumoauth.VerifyAuthToken(ctx, bearer, lumoauth.VerifyOptions{
//	    Issuer:   "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
//	    Resource: "https://api.example.com",
//	})
//	if err != nil {
//	    return err
//	}
//	// Then enforce proof-of-possession over the incoming request:
//	if err := claims.VerifyProofOfPossession(r, body); err != nil {
//	    return err
//	}
//
// HMAC and "none" algorithms are always rejected, and the algorithm must
// match the key type published in the JWKS.
func VerifyAuthToken(ctx context.Context, token string, opts VerifyOptions) (*AAuthClaims, error) {
	source, err := opts.issuerSource()
	if err != nil {
		return nil, err
	}
	if opts.Resource == "" {
		return nil, NewConfigError("Resource is required to verify an auth token")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, NewValidationError("invalid JWT: expected three dot-separated segments")
	}

	header, err := decodeJWTSegment(parts[0])
	if err != nil {
		return nil, err
	}
	if typ, _ := header["typ"].(string); typ != "auth+jwt" {
		return nil, validationErrorf("unexpected token type %q: expected auth+jwt", header["typ"])
	}
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if alg == "" || kid == "" {
		return nil, NewValidationError("the JOSE header is missing alg or kid")
	}

	claimsMap, err := decodeJWTSegment(parts[1])
	if err != nil {
		return nil, err
	}
	// Check the issuer before fetching any key. With a custom domain and no
	// configured issuer, the trusted issuer is read from the domain's own
	// metadata document first; nothing is fetched from an address that the
	// token names.
	trustedIssuer, err := source.issuer(ctx, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	if issuer, _ := claimsMap["iss"].(string); issuer != trustedIssuer {
		return nil, validationErrorf("untrusted issuer %q", claimsMap["iss"])
	}

	jwks := opts.JWKS
	if jwks == nil {
		cache := sharedAAuthKeys.at(source.jwksURL)
		fetch := func(ctx context.Context) (*JWKS, error) {
			return fetchAAuthJWKS(ctx, source.jwksURL, opts.HTTPClient)
		}
		if jwks, err = cache.get(ctx, fetch); err != nil {
			return nil, err
		}
		if _, known := jwks.Find(kid); !known {
			// The issuer may have rotated its keys since the last fetch.
			if jwks, err = cache.refetch(ctx, fetch); err != nil {
				return nil, err
			}
		}
	}
	jwk, found := jwks.Find(kid)
	if !found {
		return nil, validationErrorf("no key with kid %q in the issuer JWKS", kid)
	}
	if !algMatchesKeyType(alg, jwk.Kty) {
		return nil, validationErrorf("algorithm %s is incompatible with key type %s", alg, jwk.Kty)
	}
	if jwk.Alg != "" && jwk.Alg != alg {
		return nil, validationErrorf("algorithm %s does not match the key's declared alg %s", alg, jwk.Alg)
	}

	publicKey, err := jwk.PublicKey()
	if err != nil {
		return nil, err
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, NewValidationError("could not decode the JWT signature: " + err.Error())
	}
	if !verifyJWS(alg, []byte(parts[0]+"."+parts[1]), signature, publicKey) {
		return nil, NewValidationError("signature verification failed")
	}

	// Temporal and audience checks come after the signature, as on the
	// server: never trust claim values from an unverified token.
	var claims AAuthClaims
	if err := json.Unmarshal([]byte(mustJSON(claimsMap)), &claims); err != nil {
		return nil, NewValidationError("could not decode the token claims: " + err.Error())
	}
	claims.Raw = claimsMap

	if claims.Expires == 0 {
		return nil, NewValidationError("the token has no exp claim")
	}
	if time.Now().Add(-opts.ClockSkew).Unix() > claims.Expires {
		return nil, NewValidationError("the auth token has expired")
	}
	if claims.Audience != opts.Resource {
		return nil, validationErrorf("invalid audience %q: this resource is %q",
			claims.Audience, opts.Resource)
	}
	if claims.Confirmation.JWK.Kty == "" {
		return nil, NewValidationError("the token has no cnf.jwk claim, so it cannot be bound to a key")
	}
	return &claims, nil
}

// VerifyProofOfPossession checks that an incoming request was signed by the
// key the token is bound to (cnf.jwk) — the second half of AAuth
// verification, without which a stolen token would be replayable.
//
// body must be the exact bytes the request carried, since Content-Digest
// is computed over them.
//
// As LumoAuth does for its own endpoints, it requires the signature to cover
// @method, @authority, @path, signature-key, content-digest, content-type and
// authorization, and @query when the URL has a query. Its `created` must be at
// most 300 seconds old, and its nonce works once: a second call with the same
// request is refused, so verify each request once. The nonces are kept in
// this process. For an API with several processes, or for a shorter time, use
// VerifyProofOfPossessionWithOptions.
func (c *AAuthClaims) VerifyProofOfPossession(r *http.Request, body []byte) error {
	return c.VerifyProofOfPossessionWithOptions(r, body, ProofOfPossessionOptions{})
}

// ProofOfPossessionOptions configures VerifyProofOfPossessionWithOptions.
type ProofOfPossessionOptions struct {
	// MaxAge is how old the `created` value of the signature may be. The
	// default (0) means 300 seconds, which is also the largest value; a larger
	// or a negative one is a *ConfigError. A value of more than 30 seconds in
	// the future is always refused.
	MaxAge time.Duration
	// ReplayCache stores the nonces that were used. The default is an
	// in-memory cache of this process. An API with several processes needs a
	// shared store.
	ReplayCache ReplayCache

	// now replaces the clock in tests.
	now func() time.Time
}

const (
	// proofMaxAge is the default and the largest ProofOfPossessionOptions.MaxAge.
	proofMaxAge = 300 * time.Second
	// proofMaxFuture is how far `created` may lie in the future.
	proofMaxFuture = 30 * time.Second
	// proofNonceMinBytes is the least entropy of a nonce, as at LumoAuth.
	proofNonceMinBytes = 12
)

// defaultProofReplayCache backs VerifyProofOfPossession. It is separate from
// the cache of the DPoP proofs, so that neither can fill the other.
var defaultProofReplayCache = &MemoryReplayCache{maxSize: 100_000}

// VerifyProofOfPossessionWithOptions is VerifyProofOfPossession with another
// time window or another store for the nonces.
func (c *AAuthClaims) VerifyProofOfPossessionWithOptions(r *http.Request, body []byte, opts ProofOfPossessionOptions) error {
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = proofMaxAge
	}
	if maxAge < 0 || maxAge > proofMaxAge {
		return NewConfigError("MaxAge must be between 1 and 300 seconds: a longer time accepts a request that was captured long before")
	}
	if c.Confirmation.JWK.Kty == "" {
		return NewValidationError("the token has no cnf.jwk claim to verify against")
	}

	signatureInput := r.Header.Get("Signature-Input")
	signatureHeader := r.Header.Get("Signature")
	if signatureInput == "" || signatureHeader == "" {
		return NewValidationError("the request carries no RFC 9421 signature")
	}

	components, created, nonce, err := parseSignatureInput(signatureInput)
	if err != nil {
		return err
	}
	signature, err := parseSignatureHeader(signatureHeader)
	if err != nil {
		return err
	}
	if err := checkCoveredComponents(components, r.URL.RawQuery != ""); err != nil {
		return err
	}
	now := time.Now()
	if opts.now != nil {
		now = opts.now()
	}
	if created < now.Add(-maxAge).Unix() || created > now.Add(proofMaxFuture).Unix() {
		return validationErrorf("the signature was created more than %d seconds ago or more than 30 seconds ahead", int(maxAge/time.Second))
	}
	if raw, err := b64urlDecode(nonce); err != nil || len(raw) < proofNonceMinBytes {
		return validationErrorf("the nonce of the signature must be base64url of at least %d bytes", proofNonceMinBytes)
	}

	// Content-Digest must match the body actually received, or an
	// attacker could replay a signature over different content.
	if r.Header.Get("Content-Digest") != ContentDigestSHA256(body) {
		return NewValidationError("Content-Digest is missing or does not match the request body")
	}

	// The AAuth profile covers @authority and @path, never the scheme.
	query := ""
	if r.URL.RawQuery != "" {
		query = "?" + r.URL.RawQuery
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	values := map[string]string{
		"@method":    strings.ToUpper(r.Method),
		"@authority": strings.ToLower(r.Host),
		"@path":      path,
		"@query":     query,
	}
	for _, component := range components {
		if !strings.HasPrefix(component, "@") {
			values[component] = r.Header.Get(component)
		}
	}

	publicKey, err := c.Confirmation.JWK.PublicKey()
	if err != nil {
		return err
	}
	base := BuildSignatureBase(components, values, created, nonce)
	if !VerifySignatureBase(base, signature, publicKey) {
		return NewValidationError("proof-of-possession signature verification failed")
	}

	// Recorded only after the signature verified, so that a request that is
	// not signed by the agent uses up no nonce and no memory.
	thumbprint, err := c.Confirmation.JWK.Thumbprint()
	if err != nil {
		return err
	}
	cache := opts.ReplayCache
	if cache == nil {
		cache = defaultProofReplayCache
	}
	// A digest: the sender chooses the length of the nonce.
	used := sha256.Sum256([]byte(values["@authority"] + "\n" + thumbprint + "\n" + nonce))
	if cache.Seen("aauth:"+b64url(used[:]), maxAge+proofMaxFuture+dpopReplayMargin) {
		return NewValidationError("this signed request was already used (nonce replay)")
	}
	return nil
}

// checkCoveredComponents requires the components that every AAuth signer
// covers, and refuses a derived component that is not known here.
func checkCoveredComponents(components []string, hasQuery bool) error {
	covered := map[string]bool{}
	for _, component := range components {
		if strings.HasPrefix(component, "@") && component != "@query" && !slices.Contains(AAuthCoveredComponents, component) {
			return validationErrorf("the signature covers %q, which this SDK cannot check", component)
		}
		covered[component] = true
	}
	for _, required := range AAuthCoveredComponents {
		if !covered[required] {
			return validationErrorf("the signature does not cover %q", required)
		}
	}
	if covered["@query"] != hasQuery {
		return NewValidationError("the signature must cover @query when the URL has a query, and only then")
	}
	return nil
}

// aauthIssuerSource says where the trusted AAuth issuer and its key set
// come from. It is built from the options without a request.
type aauthIssuerSource struct {
	// configured is VerifyOptions.Issuer.
	configured string
	// metadataURL is the issuer metadata document of a custom domain. The
	// issuer is read from it when configured is empty.
	metadataURL string
	// jwksURL is the address of the key set.
	jwksURL string
}

// issuerSource validates the options. On the platform host the issuer is
// Issuer and the key set is below it. On a custom domain the key set and
// the metadata document are the routes aauth.jwks and aauth.issuerMetadata
// as that domain serves them; the issuer is never the domain itself.
func (o VerifyOptions) issuerSource() (*aauthIssuerSource, error) {
	customDomain, err := normalizeCustomDomain(o.CustomDomain)
	if err != nil {
		return nil, err
	}
	if customDomain != "" {
		transport := &httpClient{baseURL: customDomain, customDomain: customDomain}
		jwksURL, err := transport.routeURL(RouteAAuthJWKS, nil)
		if err != nil {
			return nil, err
		}
		metadataURL, err := transport.routeURL(RouteAAuthIssuerMetadata, nil)
		if err != nil {
			return nil, err
		}
		return &aauthIssuerSource{configured: o.Issuer, metadataURL: metadataURL, jwksURL: jwksURL}, nil
	}
	if o.Issuer == "" {
		return nil, NewConfigError("Issuer is required to verify an auth token (or CustomDomain, for an organization on its own domain)")
	}
	return &aauthIssuerSource{configured: o.Issuer, jwksURL: strings.TrimRight(o.Issuer, "/") + aauthJWKSPath}, nil
}

// issuer returns the issuer that an auth token must name: the configured
// one, or the `issuer` member of the custom domain's metadata document.
func (s *aauthIssuerSource) issuer(ctx context.Context, httpClient *http.Client) (string, error) {
	if s.configured != "" {
		return s.configured, nil
	}
	return sharedAAuthIssuers.at(s.metadataURL).get(ctx, func(ctx context.Context) (string, error) {
		return fetchAAuthIssuer(ctx, s.metadataURL, httpClient)
	})
}

// aauthIssuerTTL is how long an issuer that was read from a metadata
// document is used before the document is read again.
const aauthIssuerTTL = time.Hour

var (
	// sharedAAuthIssuers keeps the issuer that each metadata document named.
	sharedAAuthIssuers = &fetchCaches[string]{maxAge: aauthIssuerTTL, maxStale: aauthIssuerTTL}
	// sharedAAuthKeys keeps the key set of each address.
	sharedAAuthKeys = &fetchCaches[*JWKS]{maxAge: keySetMaxAge, maxStale: keySetMaxStale}
)

// fetchAAuthIssuer reads the issuer from a metadata document.
func fetchAAuthIssuer(ctx context.Context, metadataURL string, httpClient *http.Client) (string, error) {
	transport := newHTTPClient("")
	transport.userAgent = userAgent()
	if httpClient != nil {
		transport.doer = httpClient
	}
	var metadata AAuthIssuerMetadata
	if err := transport.do(ctx, http.MethodGet, metadataURL, &request{NoAuth: true, MaxBody: maxMetadataBody}, &metadata); err != nil {
		return "", err
	}
	return aauthIssuerFromMetadata(metadata.Issuer)
}

// aauthJWKSPath is the path of the AAuth key set below a platform issuer.
const aauthJWKSPath = "/aauth/jwks.json"

// customDomainAAuthJWKSURL is the AAuth key set of a custom domain: the
// route aauth.jwks as that domain serves it.
func customDomainAAuthJWKSURL(customDomain string) (string, error) {
	transport := &httpClient{baseURL: customDomain, customDomain: customDomain}
	return transport.routeURL(RouteAAuthJWKS, nil)
}

// FetchIssuerJWKS retrieves an AAuth issuer's signing keys from
// {issuer}/aauth/jwks.json. The AAuth issuer has the platform form on
// every host, so this address is on the platform host. To read the keys
// from an organization's custom domain, use NewJWKSCacheForCustomDomain or
// VerifyOptions.CustomDomain.
func FetchIssuerJWKS(ctx context.Context, issuer string, httpClient *http.Client) (*JWKS, error) {
	return fetchAAuthJWKS(ctx, strings.TrimRight(issuer, "/")+aauthJWKSPath, httpClient)
}

// fetchAAuthJWKS retrieves an AAuth key set from its address.
func fetchAAuthJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKS, error) {
	transport := newHTTPClient("")
	transport.userAgent = userAgent()
	if httpClient != nil {
		transport.doer = httpClient
	}

	var jwks JWKS
	if err := transport.do(ctx, http.MethodGet, jwksURL, &request{NoAuth: true, MaxBody: maxMetadataBody}, &jwks); err != nil {
		return nil, err
	}
	if len(jwks.Keys) == 0 {
		return nil, NewValidationError("the issuer JWKS contains no keys")
	}
	return &jwks, nil
}

// JWKSCache caches an issuer's JWKS for a TTL of at most 10 minutes. While
// the keys cannot be read again, the last ones stay usable until one hour
// after they were fetched. VerifyAuthToken keeps such a cache by itself, so
// you need this type only to hold the keys yourself. The zero value is not
// usable — build one with NewJWKSCache.
type JWKSCache struct {
	jwksURL    string
	httpClient *http.Client

	fetchCache[*JWKS]
}

func newJWKSCache(jwksURL string, ttl time.Duration, httpClient *http.Client) *JWKSCache {
	return &JWKSCache{
		jwksURL: jwksURL, httpClient: httpClient,
		fetchCache: fetchCache[*JWKS]{maxAge: keySetTTL(ttl), maxStale: keySetMaxStale},
	}
}

// NewJWKSCache builds a cache for one issuer. A ttl of 0, or one above 10
// minutes, means 10 minutes.
func NewJWKSCache(issuer string, ttl time.Duration, httpClient *http.Client) *JWKSCache {
	return newJWKSCache(strings.TrimRight(issuer, "/")+aauthJWKSPath, ttl, httpClient)
}

// NewJWKSCacheForCustomDomain builds a cache that reads the AAuth key set
// from an organization's custom domain, for example "auth.acme.com", at
// /api/v1/aauth/jwks.json. It returns a *ConfigError for a value that is
// empty or not valid (see WithCustomDomain). A ttl of 0, or one above 10
// minutes, means 10 minutes.
func NewJWKSCacheForCustomDomain(customDomain string, ttl time.Duration, httpClient *http.Client) (*JWKSCache, error) {
	normalized, err := normalizeCustomDomain(customDomain)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, NewConfigError("a custom domain is required, for example \"auth.acme.com\"")
	}
	jwksURL, err := customDomainAAuthJWKSURL(normalized)
	if err != nil {
		return nil, err
	}
	return newJWKSCache(jwksURL, ttl, httpClient), nil
}

// Get returns the cached key set, fetching it when absent or stale. A failed
// fetch is not repeated for 30 seconds.
func (c *JWKSCache) Get(ctx context.Context) (*JWKS, error) {
	return c.get(ctx, func(ctx context.Context) (*JWKS, error) {
		return fetchAAuthJWKS(ctx, c.jwksURL, c.httpClient)
	})
}

// Invalidate drops the cached keys, forcing the next Get to refetch. Do not
// call it for each token with an unknown kid: anyone can send one.
func (c *JWKSCache) Invalidate() { c.drop() }

// ── Internal ──────────────────────────────────────────────────────────

// decodeJWTSegment base64url-decodes one JWT segment as a JSON object.
func decodeJWTSegment(segment string) (map[string]any, error) {
	decoded, err := b64urlDecode(segment)
	if err != nil {
		return nil, NewValidationError("could not base64url-decode the JWT segment: " + err.Error())
	}
	var parsed map[string]any
	if err := json.Unmarshal(decoded, &parsed); err != nil {
		return nil, NewValidationError("could not decode the JWT segment as JSON: " + err.Error())
	}
	return parsed, nil
}

// mustJSON re-encodes a decoded claim map. The input came from
// json.Unmarshal, so it always round-trips.
func mustJSON(value map[string]any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// parseSignatureInput reads a Signature-Input header value of the form
//
//	sig1=("@method" "@authority" …);created=1700000000;nonce="…"
func parseSignatureInput(header string) (components []string, created int64, nonce string, err error) {
	open := strings.Index(header, "(")
	close := strings.Index(header, ")")
	if open < 0 || close < open {
		return nil, 0, "", NewValidationError("malformed Signature-Input: no covered component list")
	}

	for _, field := range strings.Fields(header[open+1 : close]) {
		components = append(components, strings.Trim(field, `"`))
	}

	for _, param := range strings.Split(header[close+1:], ";") {
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if !found {
			continue
		}
		value = strings.Trim(value, `"`)
		switch name {
		case "created":
			var seconds int64
			for _, char := range value {
				if char < '0' || char > '9' {
					return nil, 0, "", NewValidationError("malformed Signature-Input: non-numeric created")
				}
				seconds = seconds*10 + int64(char-'0')
			}
			created = seconds
		case "nonce":
			nonce = value
		}
	}
	if created == 0 || nonce == "" {
		return nil, 0, "", NewValidationError("malformed Signature-Input: created and nonce are both required")
	}
	return components, created, nonce, nil
}

// parseSignatureHeader reads a Signature header value of the form
// `sig1=:<base64url>:`.
func parseSignatureHeader(header string) (string, error) {
	_, value, found := strings.Cut(header, "=")
	if !found {
		return "", NewValidationError("malformed Signature header")
	}
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, ":") || !strings.HasSuffix(value, ":") || len(value) < 2 {
		return "", NewValidationError("malformed Signature header: expected a :…: byte sequence")
	}
	return value[1 : len(value)-1], nil
}
