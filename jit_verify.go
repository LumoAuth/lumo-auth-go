package lumoauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Verification of the JIT token that LumoAuth issues for an approved JIT
// request (POST /orgs/{org}/api/v1/jit/request/{id}/token), for a resource
// server or MCP server that a client calls with the approval. The rules are
// the same in every LumoAuth SDK and MCP package:
//
//  1. A compact JWS: three base64url parts; header and claims are JSON
//     objects.
//  2. Header typ is JWT (any case). at+jwt, another value or none: refused.
//  3. Header alg is RS256–RS512, PS256–PS512 or ES256–ES512; kid is set.
//  4. The key with that kid comes from the organization's key set (through
//     the discovery document; an unknown kid is fetched again once). Its use
//     is sig or absent, its kty and curve fit the alg, its own alg (when
//     set) is the header's. The signature verifies.
//  5. iss is the organization's issuer (a trailing / ignored).
//  6. aud is the organization ID (slug), or a list that holds it.
//  7. jit is the JSON boolean true.
//  8. exp is a number and lies ahead (60 s skew); nbf and iat, when present,
//     are numbers no later than now + skew.
//  9. sub is a non-empty string; permissions is an object whose agent_id is
//     a non-empty string and whose authorization_details hold at least one
//     object with a string type. Those objects are the approval.
//  10. It belongs to the caller: sub is the caller's sub, and "agent_" +
//     permissions.agent_id is the caller's agent (act.sub of a delegated
//     access token, else its sub); a permissions.act.sub is that agent too.
//  11. A required detail is covered by an approved one when the type is the
//     same (or the approved type is *); its actions and locations, when it
//     names any, are all in the approved lists (or the list holds *); its
//     identifier, when set, is the approved one (or that is *).
//
// Not checked: revocation before exp (introspect the token for that) and
// replay (a JIT token works until it expires, by design).

// JITTokenTyp is the typ header of a LumoAuth JIT token.
const JITTokenTyp = "JWT"

// JitTokenVerifyOptions configures VerifyJitToken.
type JitTokenVerifyOptions struct {
	// Issuer is the organization's issuer, e.g.
	// "https://app.lumoauth.dev/orgs/acme-corp/api/v1". Required unless
	// CustomDomain is set.
	Issuer string
	// OrgID is the organization ID (slug): the aud of its JIT tokens. When
	// empty it is read from an Issuer of the form …/orgs/{slug}/api/v1.
	// Required with CustomDomain.
	OrgID string
	// CustomDomain is the organization's custom domain ("auth.acme.com"):
	// the issuer is then the bare domain, and Issuer is not used.
	CustomDomain string

	// Caller is the verified access token of the request (for example from
	// VerifyAccessToken or AccessTokenFromContext). The JIT token must
	// belong to it (rule 10). Set Caller, or ExpectedSubject and
	// ExpectedAgent; with neither, the binding is not checked.
	Caller *AccessTokenClaims
	// ExpectedSubject is the sub that the JIT token must carry: the user, or
	// "agent_agt_…" for an agent that acts on its own.
	ExpectedSubject string
	// ExpectedAgent is the agent that must hold the approval: "agt_…" or
	// "agent_agt_…".
	ExpectedAgent string
	// RequiredDetails are the RFC 9396 entries that the call needs; each
	// must be covered by the approval (rule 11). Empty means no check.
	RequiredDetails []map[string]any

	// JWKS supplies the organization's keys directly. When nil, they are
	// fetched through the discovery document and cached (KeyCache, or a
	// process-wide cache per issuer).
	JWKS *JWKS
	// KeyCache is the cache to fetch keys through when JWKS is nil.
	KeyCache *AccessTokenKeyCache
	// HTTPClient fetches discovery and keys. Defaults to a 30s-timeout
	// client.
	HTTPClient *http.Client
	// ClockSkew tolerated on exp, nbf and iat. The default (0) means 60
	// seconds; a negative value means none.
	ClockSkew time.Duration
}

// JitTokenClaims is a verified JIT token: the approval of one JIT request.
type JitTokenClaims struct {
	// AuthorizationDetails are the approved RFC 9396 entries
	// (permissions.authorization_details).
	AuthorizationDetails []map[string]any
	// Subject is the token's sub: the user, or "agent_agt_…" for an agent
	// that acts on its own.
	Subject string
	// AgentID is the agent that the approval was issued to ("agt_…").
	AgentID string
	// TaskID is the task of the approval ("task_…"), when there is one.
	TaskID string
	// RequestID is the approved request ("jit_…"), when the token names it.
	RequestID string
	JTI       string
	Expires   int64
	// Raw is every claim of the token.
	Raw map[string]any
}

// Covers reports whether the approval allows every required entry
// (rule 11).
func (c *JitTokenClaims) Covers(required ...map[string]any) bool {
	return detailsCovered(c.AuthorizationDetails, required)
}

// VerifyJitToken verifies a LumoAuth JIT token and returns the approval:
//
//	approval, err := lumoauth.VerifyJitToken(ctx, r.Header.Get("X-LumoAuth-Jit-Token"), lumoauth.JitTokenVerifyOptions{
//	    Issuer: "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
//	    Caller: claims, // the verified access token of this request
//	    RequiredDetails: []map[string]any{{"type": "invoice", "actions": []string{"refund"}, "identifier": "INV-1001"}},
//	})
//
// Failures are a *ValidationError whose Reason is a TokenRejected*
// constant: TokenRejectedJITNotForCaller for an approval of another person
// or agent, TokenRejectedJITInsufficient when RequiredDetails are not
// covered, TokenRejectedNotJIT for a token that is no approval. Fetch
// failures are *NetworkError or *APIError.
func VerifyJitToken(ctx context.Context, token string, opts JitTokenVerifyOptions) (*JitTokenClaims, error) {
	issuer, discoveryURL, err := (AccessTokenVerifyOptions{Issuer: opts.Issuer, CustomDomain: opts.CustomDomain}).trustedIssuer()
	if err != nil {
		return nil, err
	}
	orgID := opts.OrgID
	if orgID == "" {
		orgID = OrgIDFromIssuer(issuer)
	}
	if orgID == "" {
		return nil, NewConfigError("OrgID is required to verify JIT tokens: their aud is the organization ID (set LUMOAUTH_ORG_ID)")
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = defaultTokenClockSkew
	} else if skew < 0 {
		skew = 0
	}

	// Rules 1–3.
	jwt, err := parseCompactJWT(token)
	if err != nil {
		return nil, err
	}
	if typ, _ := jwt.header["typ"].(string); !strings.EqualFold(typ, JITTokenTyp) {
		return nil, rejectToken(TokenRejectedType, fmt.Sprintf("the JIT token's typ must be JWT, got %q", jwt.header["typ"]))
	}
	// Rule 5, before anything is fetched from the issuer.
	if iss, _ := jwt.claims["iss"].(string); strings.TrimRight(iss, "/") != issuer {
		return nil, rejectToken(TokenRejectedIssuer, "the JIT token comes from another issuer")
	}
	// Rules 3 and 4.
	cache := opts.KeyCache
	if opts.JWKS == nil && cache == nil {
		cache = sharedAccessTokenKeyCache(issuer, discoveryURL, opts.HTTPClient)
	}
	if err := jwt.verifySignature(ctx, orgKeyLookup(opts.JWKS, cache)); err != nil {
		return nil, err
	}

	claims := jwt.claims
	// Rule 6.
	if !audienceOf(claims["aud"]).Contains(orgID) {
		return nil, rejectToken(TokenRejectedAudience, "the JIT token is for another organization")
	}
	// Rule 7.
	if isJIT, _ := claims["jit"].(bool); !isJIT {
		return nil, rejectToken(TokenRejectedNotJIT, "the token is not a JIT token (jit is not true)")
	}
	// Rule 8.
	now := time.Now()
	exp, isNumber := claims["exp"].(float64)
	if !isNumber || float64(now.Add(-skew).Unix()) >= exp {
		return nil, rejectToken(TokenRejectedExpired, "the JIT token has expired")
	}
	for _, name := range []string{"nbf", "iat"} {
		value, present := claims[name]
		if !present {
			continue
		}
		if number, ok := value.(float64); !ok || number > float64(now.Add(skew).Unix()) {
			return nil, rejectToken(TokenRejectedNotYetValid, "the JIT token is not valid yet ("+name+")")
		}
	}
	// Rule 9.
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return nil, rejectToken(TokenRejectedMalformed, "the JIT token has no sub")
	}
	permissions, ok := claims["permissions"].(map[string]any)
	if !ok {
		return nil, rejectToken(TokenRejectedNotJIT, "the JIT token has no permissions")
	}
	agentID, _ := permissions["agent_id"].(string)
	if agentID == "" {
		return nil, rejectToken(TokenRejectedNotJIT, "the JIT token names no agent")
	}
	var details []map[string]any
	if list, ok := permissions["authorization_details"].([]any); ok {
		for _, item := range list {
			if entry, ok := item.(map[string]any); ok {
				if _, typed := entry["type"].(string); typed {
					details = append(details, entry)
				}
			}
		}
	}
	if len(details) == 0 {
		return nil, rejectToken(TokenRejectedNotJIT, "the JIT token approves nothing (no authorization_details)")
	}

	// Rule 10.
	if err := checkJITBinding(subject, agentID, permissions, opts); err != nil {
		return nil, err
	}

	result := &JitTokenClaims{AuthorizationDetails: details, Subject: subject, AgentID: agentID, Expires: int64(exp), Raw: claims}
	result.TaskID, _ = permissions["task_id"].(string)
	result.RequestID, _ = permissions["jit_request_id"].(string)
	result.JTI, _ = claims["jti"].(string)

	// Rule 11.
	if len(opts.RequiredDetails) > 0 && !result.Covers(opts.RequiredDetails...) {
		return nil, rejectToken(TokenRejectedJITInsufficient, "the JIT token does not approve what this call needs")
	}
	return result, nil
}

// checkJITBinding applies rule 10 to the caller that opts names.
func checkJITBinding(subject, agentID string, permissions map[string]any, opts JitTokenVerifyOptions) error {
	holder := "agent_" + agentID
	var delegatedAgent any
	var hasDelegatedAgent bool
	if act, ok := permissions["act"].(map[string]any); ok {
		delegatedAgent, hasDelegatedAgent = act["sub"]
	}
	refused := rejectToken(TokenRejectedJITNotForCaller, "the JIT token was issued to another caller")

	check := func(callerSubject, callerAgent string) error {
		if subject != callerSubject || holder != callerAgent {
			return refused
		}
		if hasDelegatedAgent && delegatedAgent != callerAgent {
			return refused
		}
		return nil
	}
	if opts.Caller != nil {
		callerAgent := opts.Caller.Subject
		if opts.Caller.Act != nil && opts.Caller.Act.Subject != "" {
			callerAgent = opts.Caller.Act.Subject
		}
		if err := check(opts.Caller.Subject, callerAgent); err != nil {
			return err
		}
	}
	if opts.ExpectedSubject != "" && subject != opts.ExpectedSubject {
		return refused
	}
	if opts.ExpectedAgent != "" {
		expected := opts.ExpectedAgent
		if !strings.HasPrefix(expected, "agent_") {
			expected = "agent_" + expected
		}
		if holder != expected || (hasDelegatedAgent && delegatedAgent != expected) {
			return refused
		}
	}
	return nil
}

// detailsCovered reports whether every required entry is covered by at
// least one approved entry (rule 11).
func detailsCovered(approved, required []map[string]any) bool {
	for _, need := range required {
		covered := false
		for _, have := range approved {
			if detailCovers(have, need) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func detailCovers(have, need map[string]any) bool {
	needType, _ := need["type"].(string)
	if needType == "" {
		return false
	}
	if haveType, _ := have["type"].(string); haveType != "*" && haveType != needType {
		return false
	}
	for _, member := range []string{"actions", "locations"} {
		needed, wellFormed := stringList(need[member])
		if need[member] != nil && !wellFormed {
			return false // not a list of strings: nobody can say what it asks for
		}
		if len(needed) == 0 {
			continue
		}
		granted, isList := stringList(have[member])
		if !isList || !containsAllOrWildcard(granted, needed) {
			return false
		}
	}
	identifier, isString := need["identifier"].(string)
	if need["identifier"] != nil && !isString {
		return false
	}
	if identifier != "" {
		approved, _ := have["identifier"].(string)
		if approved != identifier && approved != "*" {
			return false
		}
	}
	return true
}

// stringList reads a JSON list ([]any or []string) as strings, reporting
// whether value is a list of strings at all.
func stringList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return typed, true
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			text, isString := item.(string)
			if !isString {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}

func containsAllOrWildcard(granted, needed []string) bool {
	set := map[string]bool{}
	for _, g := range granted {
		set[g] = true
	}
	if set["*"] {
		return true
	}
	for _, n := range needed {
		if !set[n] {
			return false
		}
	}
	return true
}

var orgIDPattern = regexp.MustCompile(`/orgs/([^/]+)/api/v1/?$`)

// OrgIDFromIssuer returns the organization ID of a platform issuer of the
// form …/orgs/{slug}/api/v1, or "".
func OrgIDFromIssuer(issuer string) string {
	match := orgIDPattern.FindStringSubmatch(issuer)
	if match == nil {
		return ""
	}
	slug, err := url.PathUnescape(match[1])
	if err != nil {
		return ""
	}
	return slug
}
