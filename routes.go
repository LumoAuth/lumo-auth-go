package lumoauth

import (
	"net/url"
	"sort"
	"strings"
)

// Central registry of every LumoAuth endpoint this SDK talks to.
//
// Paths use OpenAPI `{param}` placeholders and are asserted against
// `server/openapi.json` by the route-drift test (routes_drift_test.go).
// Add new endpoints HERE — never as inline string literals in a resource.
// This mirrors `sdk-js/packages/shared/src/routes.ts` and
// `sdk-python/src/lumoauth/_routes.py`; the three registries are meant to
// stay in lockstep.
//
// Entries the server serves but the OpenAPI spec does not document are
// listed in the drift test's knownDrift allowlist with an explanation.

// Route is a single endpoint: an HTTP method and a path template.
type Route struct {
	Method string
	Path   string
}

// Route names. Using constants rather than bare strings means a typo is a
// compile error, and every call site is greppable.
const (
	// ── Permissions (RBAC) — bearer-scoped, unprefixed ────────────────
	RoutePermissionsCheck     = "permissions.check"
	RoutePermissionsCheckBulk = "permissions.checkBulk"
	RoutePermissionsCheckAny  = "permissions.checkAny"
	RoutePermissionsCheckAll  = "permissions.checkAll"
	RoutePermissionsList      = "permissions.list"

	// ── Zanzibar (ReBAC) ──────────────────────────────────────────────
	RouteZanzibarCheck  = "zanzibar.check"
	RouteZanzibarExpand = "zanzibar.expand"

	// ── ABAC — org-scoped ─────────────────────────────────────────────
	RouteAbacCheck                = "abac.check"
	RouteAbacCheckBulk            = "abac.checkBulk"
	RouteAbacMyAttributes         = "abac.myAttributes"
	RouteAbacSetUserAttribute     = "abac.setUserAttribute"
	RouteAbacResourceAttributes   = "abac.resourceAttributes"
	RouteAbacSetResourceAttribute = "abac.setResourceAttribute"
	RouteAbacAttributeDefinitions = "abac.attributeDefinitions"

	// ── OAuth 2.1 / OIDC ──────────────────────────────────────────────
	RouteOAuthAuthorize = "oauth.authorize"
	RouteOAuthToken     = "oauth.token"
	RouteOAuthRevoke    = "oauth.revoke"
	RouteOAuthUserInfo  = "oauth.userinfo"
	RouteOAuthLogout    = "oauth.logout"
	RouteOAuthLoginJSON = "oauth.loginJson"
	// Device authorization grant (RFC 8628).
	RouteOAuthDeviceAuthorization = "oauth.deviceAuthorization"
	// Pushed authorization requests (RFC 9126).
	RouteOAuthPAR = "oauth.par"
	// OpenID CIBA, backchannel authentication request.
	RouteOAuthBackchannelAuthorize = "oauth.backchannelAuthorize"
	// Token introspection (RFC 7662).
	RouteOAuthIntrospect = "oauth.introspect"
	// Dynamic client registration (RFC 7591) and its read (RFC 7592).
	RouteOAuthRegisterClient         = "oauth.registerClient"
	RouteOAuthGetClientConfiguration = "oauth.getClientConfiguration"

	// ── Web (HTML) routes used by identifier-first sign-in ────────────
	RouteWebCheckEmail = "web.checkEmail"
	RouteWebMagicLink  = "web.magicLink"

	// ── Agents (identity) ─────────────────────────────────────────────
	RouteAgentsAsk              = "agents.ask"
	RouteAgentsAttest           = "agents.attest"
	RouteAgentsAuthorizeMcpTool = "agents.authorizeMcpTool"
	RouteAgentsMe               = "agents.me"
	RouteAgentsRegister         = "agents.register"
	RouteAgentsReportUsage      = "agents.reportUsage"
	// Tool-call receipts: which tool calls the agent made and how each was
	// decided.
	RouteAgentsReportToolCalls = "agents.reportToolCalls"
	// Enrollment by code. Both calls carry no credential.
	RouteAgentsStartEnrollment = "agents.startEnrollment"
	RouteAgentsPollEnrollment  = "agents.pollEnrollment"
	// Token vault: the agent's outbound connections and their tokens.
	RouteAgentsListConnections    = "agents.listConnections"
	RouteAgentsGetConnectionToken = "agents.getConnectionToken"

	// ── MCP (per-tool checks asked by an MCP server) ──────────────────
	RouteMcpAuthorizeTool = "mcp.authorizeTool"

	// ── Personal Agent Protocol (Session verification for your own API) ─
	RoutePoppyVerifyRequest    = "poppy.verifyRequest"
	RoutePoppyGetSessionStatus = "poppy.getSessionStatus"
	RoutePoppyEndSession       = "poppy.endSession"

	// ── Approvals (push-approval-for-actions) ─────────────────────────
	RouteApprovalsCreate = "approvals.create"
	RouteApprovalsStatus = "approvals.status"
	RouteApprovalsRedeem = "approvals.redeem"

	// ── JIT (just-in-time permissions) ────────────────────────────────
	RouteJitCreateTask    = "jit.createTask"
	RouteJitCompleteTask  = "jit.completeTask"
	RouteJitEvaluateTask  = "jit.evaluateTask"
	RouteJitRequest       = "jit.request"
	RouteJitRequestStatus = "jit.requestStatus"
	RouteJitToken         = "jit.token"
	RouteJitPending       = "jit.pending"
	RouteJitRedeem        = "jit.redeem"

	// ── AAuth (agent auth protocol) ───────────────────────────────────
	RouteAAuthAgentToken     = "aauth.agentToken"
	RouteAAuthAgentAuth      = "aauth.agentAuth"
	RouteAAuthTokenRevoke    = "aauth.tokenRevoke"
	RouteAAuthJWKS           = "aauth.jwks"
	RouteAAuthIssuerMetadata = "aauth.issuerMetadata"
	RouteAAuthAgentMetadata  = "aauth.agentMetadata"

	// ── Root discovery ────────────────────────────────────────────────
	RouteWellKnownAAuthIssuer = "wellknown.aauthIssuer"
)

// orgBase is the org-scoped API prefix shared by most routes.
const orgBase = "/orgs/{orgId}/api/v1"

// orgSegment is the path segment that names the organization on the
// platform host. A custom domain serves every route without it.
const orgSegment = "/orgs/{orgId}"

// pathOnCustomDomain returns a route's path template as an organization's
// custom domain serves it: without the leading /orgs/{orgId} segment. A
// template without that segment is returned unchanged. The registry keeps
// the platform form; this is the only place that knows the other one.
func pathOnCustomDomain(template string) string {
	if rest, ok := strings.CutPrefix(template, orgSegment); ok && strings.HasPrefix(rest, "/") {
		return rest
	}
	return template
}

// Routes maps every route name to its method and path template.
var Routes = map[string]Route{
	// ── Permissions (RBAC) — bearer-scoped, unprefixed ────────────────
	RoutePermissionsCheck:     {"POST", "/api/v1/authz/check"},
	RoutePermissionsCheckBulk: {"POST", "/api/v1/authz/check-bulk"},
	RoutePermissionsCheckAny:  {"POST", "/api/v1/authz/check-any"},
	RoutePermissionsCheckAll:  {"POST", "/api/v1/authz/check-all"},
	RoutePermissionsList:      {"GET", "/api/v1/authz/permissions"},

	// ── Zanzibar (ReBAC) ──────────────────────────────────────────────
	RouteZanzibarCheck:  {"POST", "/api/v1/authz/zanzibar/check"},
	RouteZanzibarExpand: {"POST", "/api/v1/authz/zanzibar/expand"},

	// ── ABAC — org-scoped ─────────────────────────────────────────────
	RouteAbacCheck:              {"POST", orgBase + "/abac/check"},
	RouteAbacCheckBulk:          {"POST", orgBase + "/abac/check-bulk"},
	RouteAbacMyAttributes:       {"GET", orgBase + "/abac/my-attributes"},
	RouteAbacSetUserAttribute:   {"PUT", orgBase + "/abac/users/{userId}/attributes/{attributeSlug}"},
	RouteAbacResourceAttributes: {"GET", orgBase + "/abac/resources/{resourceType}/{resourceId}/attributes"},
	RouteAbacSetResourceAttribute: {"PUT",
		orgBase + "/abac/resources/{resourceType}/{resourceId}/attributes/{attributeSlug}"},
	RouteAbacAttributeDefinitions: {"GET", orgBase + "/abac/attribute-definitions"},

	// ── OAuth 2.1 / OIDC ──────────────────────────────────────────────
	RouteOAuthAuthorize: {"GET", orgBase + "/oauth/authorize"},
	RouteOAuthToken:     {"POST", orgBase + "/oauth/token"},
	RouteOAuthRevoke:    {"POST", orgBase + "/oauth/revoke"},
	RouteOAuthUserInfo:  {"GET", orgBase + "/oauth/userinfo"},
	RouteOAuthLogout:    {"GET", orgBase + "/oauth/logout"},
	// JSON credential login used by identifier-first sign-in.
	RouteOAuthLoginJSON: {"POST", orgBase + "/oauth/login/json"},
	// Form-encoded OAuth endpoints; the client authenticates in the request.
	RouteOAuthDeviceAuthorization:  {"POST", orgBase + "/oauth/device_authorization"},
	RouteOAuthPAR:                  {"POST", orgBase + "/oauth/par"},
	RouteOAuthBackchannelAuthorize: {"POST", orgBase + "/oauth/bc-authorize"},
	RouteOAuthIntrospect:           {"POST", orgBase + "/oauth/introspect"},
	// JSON; an initial access token or an API key authorizes a registration,
	// the registration access token the read.
	RouteOAuthRegisterClient:         {"POST", orgBase + "/connect/register"},
	RouteOAuthGetClientConfiguration: {"GET", orgBase + "/connect/register/{clientId}"},

	// ── Sign-in from the application's own form (JSON API) ───────────
	RouteWebCheckEmail: {"POST", "/orgs/{orgId}/api/v1/oauth/check-email"},
	RouteWebMagicLink:  {"POST", "/orgs/{orgId}/api/v1/oauth/magic-link"},

	// ── Agents (identity) ─────────────────────────────────────────────
	RouteAgentsAsk: {"POST", orgBase + "/agents/ask"},
	// Workload attestation: public, the attestation token is the credential.
	RouteAgentsAttest:           {"POST", orgBase + "/agents/{agentId}/attest"},
	RouteAgentsAuthorizeMcpTool: {"POST", orgBase + "/agents/me/mcp/authorize"},
	RouteAgentsMe:               {"GET", orgBase + "/agents/me"},
	RouteAgentsRegister:         {"POST", orgBase + "/agents/register"},
	RouteAgentsReportUsage:      {"POST", orgBase + "/agents/me/usage"},
	RouteAgentsReportToolCalls:  {"POST", orgBase + "/agents/me/tool-calls"},
	// Enrollment by code: public, and the server refuses a request that
	// carries a credential.
	RouteAgentsStartEnrollment: {"POST", orgBase + "/agents/enrollments"},
	RouteAgentsPollEnrollment:  {"POST", orgBase + "/agents/enrollments/token"},
	// Token vault, with the agent's own token.
	RouteAgentsListConnections:    {"GET", orgBase + "/agents/me/connections"},
	RouteAgentsGetConnectionToken: {"POST", orgBase + "/agents/me/connections/{connectionId}/token"},

	// ── MCP ───────────────────────────────────────────────────────────
	RouteMcpAuthorizeTool: {"POST", orgBase + "/mcp/servers/{serverId}/tools/authorize"},

	// ── Personal Agent Protocol ───────────────────────────────────────
	// Authenticated with HTTP Basic (client ID and secret), never with the
	// client's bearer token or API key. See PoppyResource.
	RoutePoppyVerifyRequest:    {"POST", orgBase + "/poppy/sessions/verify"},
	RoutePoppyGetSessionStatus: {"POST", orgBase + "/poppy/sessions/status"},
	RoutePoppyEndSession:       {"POST", orgBase + "/poppy/sessions/end"},

	// ── Approvals ─────────────────────────────────────────────────────
	RouteApprovalsCreate: {"POST", orgBase + "/agents/me/approvals"},
	RouteApprovalsStatus: {"GET", orgBase + "/agents/me/approvals/{token}/status"},
	// knownDrift: the server serves it; openapi.json does not list it yet.
	RouteApprovalsRedeem: {"POST", orgBase + "/agents/me/approvals/{token}/redeem"},

	// ── JIT (just-in-time permissions) ────────────────────────────────
	RouteJitCreateTask:    {"POST", orgBase + "/jit/task"},
	RouteJitCompleteTask:  {"POST", orgBase + "/jit/task/{taskId}/complete"},
	RouteJitEvaluateTask:  {"POST", orgBase + "/jit/task/{taskId}/evaluate"},
	RouteJitRequest:       {"POST", orgBase + "/jit/request"},
	RouteJitRequestStatus: {"GET", orgBase + "/jit/request/{requestId}/status"},
	RouteJitToken:         {"POST", orgBase + "/jit/request/{requestId}/token"},
	RouteJitPending:       {"GET", orgBase + "/jit/pending"},
	RouteJitRedeem:        {"POST", orgBase + "/jit/redeem"},

	// ── AAuth (agent auth protocol) ───────────────────────────────────
	RouteAAuthAgentToken:     {"POST", orgBase + "/aauth/agent/token"},
	RouteAAuthAgentAuth:      {"GET", orgBase + "/aauth/agent/auth"},
	RouteAAuthTokenRevoke:    {"POST", orgBase + "/aauth/token/revoke"},
	RouteAAuthJWKS:           {"GET", orgBase + "/aauth/jwks.json"},
	RouteAAuthIssuerMetadata: {"GET", orgBase + "/.well-known/aauth-issuer"},
	RouteAAuthAgentMetadata:  {"GET", orgBase + "/.well-known/aauth-agent"},

	// ── Root discovery ────────────────────────────────────────────────
	// knownDrift: served at the instance root; the spec only documents the
	// org-scoped variant above.
	RouteWellKnownAAuthIssuer: {"GET", "/.well-known/aauth-issuer"},
}

// RouteNames returns every registered route name, sorted. Useful for
// diagnostics and for the drift test.
func RouteNames() []string {
	names := make([]string, 0, len(Routes))
	for name := range Routes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// BuildPath fills `{param}` placeholders in a path template. Values are
// URL-escaped. The registry's templates are in the platform form, with the
// /orgs/{orgId} segment; a client with a custom domain removes that segment
// before it builds the path.
//
//	BuildPath("/orgs/{orgId}/api/v1/abac/check", map[string]string{"orgId": "acme-corp"})
//	// → "/orgs/acme-corp/api/v1/abac/check"
//
// A missing or empty placeholder value is a ConfigError rather than a
// server-side 404: an absent org ID should fail loudly at the call site. The
// values "." and ".." are a ValidationError: in a path they name another
// route, also when they are percent-encoded.
func BuildPath(template string, params map[string]string) (string, error) {
	var b strings.Builder
	rest := template
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		close := strings.IndexByte(rest[open:], '}')
		if close < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		close += open

		name := rest[open+1 : close]
		value := params[name]
		if value == "" {
			return "", configErrorf(
				"missing route parameter %q for path %s", name, template)
		}
		if err := checkPathParameter(name, value); err != nil {
			return "", err
		}
		b.WriteString(rest[:open])
		b.WriteString(url.PathEscape(value))
		rest = rest[close+1:]
	}
}

// checkPathParameter refuses a value that is a dot segment of a path.
func checkPathParameter(name, value string) error {
	if value == "." || value == ".." {
		return validationErrorf("the route parameter %q must not be a dot segment (\".\" or \"..\")", name)
	}
	return nil
}

// RoutePath looks up a route and builds its concrete path in one call. The
// path is in the platform form. A client with a custom domain does not
// use this function: it resolves routes without the /orgs/{orgId} segment.
func RoutePath(name string, params map[string]string) (string, error) {
	route, ok := Routes[name]
	if !ok {
		return "", configErrorf("unknown route %q", name)
	}
	return BuildPath(route.Path, params)
}
