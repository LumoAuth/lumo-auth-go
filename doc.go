/*
Package lumoauth is the official Go SDK for LumoAuth — authentication and
authorization for applications and AI agents.

It exposes these entry points, one per kind of caller:

  - [Client] — the general-purpose API client. Permission checks (RBAC,
    ReBAC, ABAC), agent identity, delegation, JIT permissions, approvals,
    and MCP tokens, credentialed with an API key or a bearer token.

  - [Agent] — for AI agents acting under their own identity. Wraps Client
    with an OAuth 2.0 client-credentials token it refreshes transparently,
    plus preflight authorization (Ask), capabilities, and budgets.

  - [AAuthClient] — for the AAuth protocol: cryptographic agent identity,
    proof-of-possession tokens, and RFC 9421 HTTP message signing.
    [VerifyAuthToken] is the resource-server side of the same protocol.

  - [VerifyAccessToken] and [RequireAccessToken] — for an MCP server or
    API that receives LumoAuth access tokens: local verification against
    the organization's keys, including DPoP sender-constraint checks.
    [DPoPSigner] is the client side of DPoP (RFC 9449). [VerifyJitToken]
    verifies a JIT approval that a client sends with its access token.

  - [MCPTransport] — an http.RoundTripper for the official MCP Go SDK that
    adds an agent's MCP token to each request.

  - [WebAuth] — browser sign-in. Wires the OAuth 2.1 Authorization Code +
    PKCE flow into any net/http-compatible router, with sessions in an
    encrypted cookie or in a session store of your choice
    (WebConfig.Store), optionally with pushed and signed requests
    (WebConfig.UsePAR, WebConfig.ResponseMode).

  - [AuthResource] (client.Auth) — the OAuth endpoints for your own flows:
    device authorization, PAR, CIBA, introspection, dynamic client
    registration, signed request objects (JAR) and answers (JARM).

  - [PoppyResource] (client.Poppy) — for an API that personal agents call
    (Personal Agent Protocol). It asks LumoAuth to verify the Poppy-Session
    header of a request, and [PoppyResource.Middleware] does that for a
    net/http route.

# Client

	client, err := lumoauth.New(
	    lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
	    lumoauth.WithOrgID("acme-corp"),
	)
	if err != nil {
	    return err
	}

	ok, err := client.Permissions.Check(ctx, "document.edit", nil)
	ok, err = client.Zanzibar.IsViewer(ctx, "document:readme", "user:bob")

An organization API key works only on the admin API, client registration
and the permission checks. ABAC, agent and JIT routes refuse it. Call ABAC
with a user access token that has the abac:read scope (abac:write for
writes):

	userClient, err := lumoauth.New(
	    lumoauth.WithAccessToken(userAccessToken), // has abac:read
	    lumoauth.WithOrgID("acme-corp"),
	)
	decision, err := userClient.Abac.Check(ctx, lumoauth.AbacCheckParams{
	    ResourceType: "document",
	    Action:       "read",
	    ResourceID:   "doc-123",
	})

Resource namespaces cover the surface an application reaches for. For the
rest of the REST API — admin endpoints, SCIM, audit logs — use
[Client.Do], or hand [Client.APIConfig] to the generated OpenAPI client.

# Agent

	// NewAgent loads the enrollment that EnrollAgent stored on this machine,
	// or reads the agent's credential from the environment.
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
	    return err
	}

	if err := agent.RequireCapability(ctx, "web:search"); err != nil {
	    return err
	}
	allowed, err := agent.IsAllowed(ctx, "document:read", map[string]any{"id": "doc_99"})

Before an irreversible action, ask a human:

	approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
	    TaskID:     "wire-2026-05-07-001",
	    Reason:     "Wire $4,500 to vendor INV-7741",
	    Impact:     lumoauth.ImpactHigh,
	    OnBehalfOf: "ada@acme.com",
	}, nil)
	if err != nil {
	    return err // not approved, or not redeemed: the action must not run
	}

Require returns a result only for an approval of which LumoAuth counted one
use: Require redeems that use before it returns. A denial, an expiry, a wait
that ended, a request that reached no device, a status that this SDK does
not know and a refused redemption are all errors, and the result is nil. Set
ApprovalParams.Call to bind the approval to one exact call (see
[CallDigest]). RequestAndWait returns the outcome as a value instead, and it
does not redeem.

For narrowly scoped, short-lived permissions, open a [JITContext]; for
acting on behalf of a user, use a [DelegationChain].

# Web sign-in

	auth, err := lumoauth.NewWebAuth(lumoauth.WebConfig{
	    Organization:  os.Getenv("LUMOAUTH_ORG_ID"),
	    ClientID:      os.Getenv("LUMOAUTH_CLIENT_ID"),
	    ClientSecret:  os.Getenv("LUMOAUTH_CLIENT_SECRET"),
	    SessionSecret: os.Getenv("LUMOAUTH_SECRET"),
	})
	if err != nil {
	    return err
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", auth.Router())
	mux.Handle("/", auth.Middleware(auth.RequireAuth(dashboard)))

	// In a handler:
	user := lumoauth.UserFromContext(req.Context())

# Personal agents

An API that personal agents call verifies each request with LumoAuth. The
client authenticates as a confidential application whose allowed scopes
include poppy:verify:

	client, err := lumoauth.New(
	    lumoauth.WithOrgID("acme-corp"),
	    lumoauth.WithClientCredentials(clientID, clientSecret),
	)
	if err != nil {
	    return err
	}

	verified, err := client.Poppy.Middleware(lumoauth.PoppyMiddlewareOptions{
	    PublicOrigin:  "https://shop.example.com", // from your configuration
	    RequiredScope: []string{"orders:read"},
	})
	if err != nil {
	    return err
	}
	mux.Handle("GET /api/orders", verified(ordersHandler))

	// In a handler:
	who, _ := lumoauth.PoppyFromContext(req.Context())

A refused request gets LumoAuth's response, unchanged. A failed
verification call is never sent to the personal agent. [PoppyResource.VerifyRequest]
and [WritePoppyRefusal] are the same steps without the middleware, and
[PoppyResource.GetSessionStatus] and [PoppyResource.EndSession] look up and
end a Session.

# Errors

Every error this package returns is matched with the standard library
rather than by type switch:

	if errors.Is(err, lumoauth.ErrPermissionDenied) {
	    // 403
	}

	var apiErr *lumoauth.APIError
	if errors.As(err, &apiErr) {
	    log.Printf("HTTP %d: %v", apiErr.StatusCode, apiErr.Body)
	}

The sentinels are [ErrAuthentication], [ErrPermissionDenied],
[ErrNotFound], [ErrRateLimited], [ErrValidation], [ErrConfig],
[ErrNetwork], [ErrApprovalDenied], [ErrApprovalTimeout], and
[ErrBudgetExceeded]; [ErrAPI] matches any non-2xx response and
[ErrLumoAuth] matches all of them. The names and codes are shared with the
JS and Python SDKs.

# Custom domains

An organization can serve LumoAuth on its own domain. Pass the domain with
[WithCustomDomain], or with the CustomDomain field of [AgentConfig],
[WebConfig] and [AAuthConfig]:

	client, err := lumoauth.New(
	    lumoauth.WithCustomDomain("auth.acme.com"),
	    lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
	)

The client then sends every request to that domain, and no path carries the
/orgs/{orgId} segment. The organization ID is not needed. The issuer is the
bare domain, https://auth.acme.com, and [Client.Issuer] returns it. To
verify access tokens of such an organization, set CustomDomain in
[AccessTokenVerifyOptions] in place of Issuer.

AAuth is the one exception. LumoAuth names the AAuth issuer with the
platform address on every host, so the SDK never derives it from the
domain. [AAuthClient.ResolveIssuer] and [VerifyAuthToken] with
VerifyOptions.CustomDomain read it from the issuer metadata document of the
custom domain.

# Configuration

Options fall back to the environment:

	LUMOAUTH_URL                 instance URL (default https://app.lumoauth.dev)
	LUMOAUTH_ORG_ID              organization slug
	LUMOAUTH_CUSTOM_DOMAIN       the organization's own domain (wins over LUMOAUTH_URL)
	LUMOAUTH_API_KEY             organization API key (sent as X-API-Key)
	LUMOAUTH_CLIENT_ID           client ID of your application
	LUMOAUTH_CLIENT_SECRET       client secret of that application
	LUMOAUTH_AGENT_CLIENT_ID     the agent's client ID            (Agent only)
	LUMOAUTH_AGENT_CLIENT_SECRET the agent's client secret        (Agent only)
	LUMOAUTH_AGENT_PRIVATE_KEY   the agent's PEM private key      (Agent only)
	LUMOAUTH_AGENT_KEY_ID        the kid of that key              (Agent only)
	LUMOAUTH_AGENT_API_KEY       the key of an API-key agent      (Agent only)
	LUMOAUTH_AGENT_PROFILE       name of the stored enrollment    (Agent only)
	LUMOAUTH_HOME                directory of LumoAuth's files on this machine
	LUMOAUTH_AGENT_ID            the agent's ID for AttestWorkload
	LUMOAUTH_AUDIENCE            Resource URI of an API (RequireAccessToken)
	LUMOAUTH_REPORT_USAGE        1 or true switches on usage tracking

A value that an earlier release read under another name is still read when
the standard name is unset or empty.

Every endpoint this SDK calls is registered in [Routes]; a drift test
checks the registry against the server's OpenAPI spec, so a renamed route
fails the build rather than 404ing in production.
*/
package lumoauth
