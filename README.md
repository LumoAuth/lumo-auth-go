# lumo-auth-go

The Go SDK for [LumoAuth](https://lumoauth.dev). Use it to check what a user or an AI agent
is allowed to do, to sign users in to a `net/http` app, and to give AI agents their own
identity. It covers the following:

- Authorization checks: roles and permissions (RBAC), relationships (Zanzibar) and
  attribute policies (ABAC).
- Sign-in for web apps with OAuth 2.1 and PKCE.
- AI agents: agent credentials, human approvals, Just-in-Time (JIT) permissions, delegation
  and MCP tokens.
- AAuth, the protocol for cryptographic agent identity, with RFC 9421 request signing.
- Verification of AAuth tokens on your own resource server.
- Verification of requests that personal agents send to your API (Personal Agent Protocol).

The SDK has the same namespaces and the same error codes as the [JS](../sdk-js) and
[Python](../sdk-python) SDKs. Its RFC 9421 signatures match theirs byte for byte.

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Core concepts](#core-concepts)
  - [Use a custom domain](#use-a-custom-domain)
- [Configuration](#configuration)
- [Guides](#guides)
  - [Check permissions](#check-permissions)
  - [Check relationships (Zanzibar)](#check-relationships-zanzibar)
  - [Check attribute policies (ABAC)](#check-attribute-policies-abac)
  - [Sign users in](#sign-users-in)
  - [Protect `net/http` routes](#protect-nethttp-routes)
  - [OAuth flows without the web helper](#oauth-flows-without-the-web-helper)
  - [Sign in on a device without a browser](#sign-in-on-a-device-without-a-browser)
  - [Push the authorization request first (PAR)](#push-the-authorization-request-first-par)
  - [Sign the request and the answer (JAR, JARM, FAPI 2)](#sign-the-request-and-the-answer-jar-jarm-fapi-2)
  - [Ask a person to approve a sign-in on their phone (CIBA)](#ask-a-person-to-approve-a-sign-in-on-their-phone-ciba)
  - [Check a token at LumoAuth (introspection)](#check-a-token-at-lumoauth-introspection)
  - [Register clients (dynamic client registration)](#register-clients-dynamic-client-registration)
  - [Authenticate an app instance with an attestation](#authenticate-an-app-instance-with-an-attestation)
  - [Enroll an agent](#enroll-an-agent)
  - [Run an AI agent](#run-an-ai-agent)
  - [Track model usage](#track-model-usage)
  - [Report tool calls](#report-tool-calls)
  - [Ask a human to approve an action](#ask-a-human-to-approve-an-action)
  - [Just-in-Time permissions](#just-in-time-permissions)
  - [Ask a user to authorize an agent's action](#ask-a-user-to-authorize-an-agents-action)
  - [Act on behalf of a user (delegation)](#act-on-behalf-of-a-user-delegation)
  - [Use tokens of other services (token vault)](#use-tokens-of-other-services-token-vault)
  - [Get a token for an MCP server](#get-a-token-for-an-mcp-server)
  - [Connect to an MCP server with the official MCP Go SDK](#connect-to-an-mcp-server-with-the-official-mcp-go-sdk)
  - [Workload Authorization Grant: tokens at another authorization server](#workload-authorization-grant-tokens-at-another-authorization-server)
  - [Transaction tokens: carry the user through a call chain](#transaction-tokens-carry-the-user-through-a-call-chain)
  - [Cross App Access: identity assertions (ID-JAG)](#cross-app-access-identity-assertions-id-jag)
  - [Sign in without a secret: private key JWT](#sign-in-without-a-secret-private-key-jwt)
  - [Sign in with the workload's identity: attestation](#sign-in-with-the-workloads-identity-attestation)
  - [Bind tokens to a key with DPoP](#bind-tokens-to-a-key-with-dpop)
  - [Accept LumoAuth access tokens in your API or MCP server](#accept-lumoauth-access-tokens-in-your-api-or-mcp-server)
  - [Verify a JIT approval in your MCP server](#verify-a-jit-approval-in-your-mcp-server)
  - [Check access to an MCP tool](#check-access-to-an-mcp-tool)
  - [Verify requests from personal agents](#verify-requests-from-personal-agents)
  - [AAuth: cryptographic agent identity](#aauth-cryptographic-agent-identity)
  - [Verify AAuth tokens on a resource server](#verify-aauth-tokens-on-a-resource-server)
  - [Trace context](#trace-context)
  - [Call any other endpoint](#call-any-other-endpoint)
- [Errors](#errors)
- [API reference](#api-reference)
- [Troubleshooting](#troubleshooting)
- [Versioning and compatibility](#versioning-and-compatibility)
- [Development](#development)
- [Licence](#licence)

## Requirements

- Go 1.22 or later.
- Three direct dependencies. `github.com/gorilla/sessions` and `github.com/gorilla/securecookie`
  hold the cookie session of the web sign-in helper. `go.opentelemetry.io/otel/trace` is the
  OpenTelemetry API module, which the SDK uses to read the trace of the current span. It is
  not an OpenTelemetry SDK, and it exports nothing. Everything else uses the standard library.
- A LumoAuth organization. The hosted instances are `https://app.lumoauth.dev` (US) and
  `https://eu.app.lumoauth.dev` (EU).

## Install

```bash
go get github.com/lumoauth/lumo-auth-go/v3
```

```go
import lumoauth "github.com/lumoauth/lumo-auth-go/v3"
```

## Quick start

### Check a permission from a backend service

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    lumoauth "github.com/lumoauth/lumo-auth-go/v3"
)

func main() {
    ctx := context.Background()

    client, err := lumoauth.New(
        lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
        lumoauth.WithOrgID("acme-corp"),
    )
    if err != nil {
        log.Fatal(err)
    }

    allowed, err := client.Permissions.Check(ctx, "document.edit", nil)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("may edit documents:", allowed)
}
```

With an organization API key, the check runs for the user who created the key. To check a
different user, see [Check permissions](#check-permissions).

### Run an AI agent

Enroll the agent once on the machine that runs it. No secret goes into an environment file:

```go
agent, err := lumoauth.EnrollAgent(ctx, lumoauth.EnrollOptions{
    OrgID:        "acme-corp",
    Capabilities: lumoauth.EnrollScopes("document:read"),
})
if err != nil {
    log.Fatal(err)
}

allowed, err := agent.IsAllowed(ctx, "document:read", map[string]any{"id": "doc_99"})
if err != nil {
    log.Fatal(err)
}
fmt.Println("may read doc_99:", allowed)
```

The first run prints a link, a code and a key fingerprint. A signed-in person opens the link
and approves the agent. `EnrollAgent` then stores the agent's key on this machine, and every
later run loads it without a request. See [Enroll an agent](#enroll-an-agent).

An agent that has a client secret reads it from the environment instead:
`lumoauth.NewAgent(lumoauth.AgentConfig{})` reads `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID`,
`LUMOAUTH_CUSTOM_DOMAIN`, `LUMOAUTH_AGENT_CLIENT_ID` and `LUMOAUTH_AGENT_CLIENT_SECRET`. The
agent gets its token on the first call and renews it before it expires.

## Core concepts

### Organization and base URL

Every LumoAuth customer has an **organization**. Its slug (for example `acme-corp`) appears in
most API paths as `/orgs/{orgId}/api/v1/...`. Set it with `WithOrgID` or `LUMOAUTH_ORG_ID`.
Calls that need an organization return a `ConfigError` when it is missing.

The **base URL** is the LumoAuth instance. It defaults to `https://app.lumoauth.dev`. Set
`https://eu.app.lumoauth.dev` when your organization is in the EU region.

An organization that serves LumoAuth on its own domain needs neither of the two. See
[Use a custom domain](#use-a-custom-domain).

### Use a custom domain

An organization can serve LumoAuth on its own domain, for example `https://auth.acme.com`.
Pass that domain with `WithCustomDomain`, or set `LUMOAUTH_CUSTOM_DOMAIN`. This program is
complete:

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    lumoauth "github.com/lumoauth/lumo-auth-go/v3"
)

func main() {
    client, err := lumoauth.New(
        lumoauth.WithCustomDomain("auth.acme.com"), // or "https://auth.acme.com"
        lumoauth.WithAccessToken(os.Getenv("USER_ACCESS_TOKEN")),
    )
    if err != nil {
        log.Fatal(err) // a ConfigError when the value is not a valid domain
    }

    // POST https://auth.acme.com/api/v1/abac/check
    decision, err := client.Abac.Check(context.Background(), lumoauth.AbacCheckParams{
        ResourceType: "document",
        Action:       "read",
        ResourceID:   "doc-123",
    })
    if err != nil {
        log.Fatal(err)
    }

    issuer, _ := client.Issuer() // https://auth.acme.com
    fmt.Println(decision.Allowed, issuer)
}
```

With a custom domain, three things differ from the platform host:

- **Paths have no `/orgs/...` segment.** The SDK sends every request to the domain. A route
  without that segment, such as `/api/v1/authz/check`, keeps its path.
- **The organization ID is not needed.** When you set it too, the SDK never puts it in a
  path.
- **The issuer is the bare domain.** It is the `iss` of the organization's OAuth and OpenID
  Connect tokens, and the audience of a client assertion. `client.Issuer()` returns it.
  AAuth is the one exception; see [AAuth on a custom domain](#aauth-on-a-custom-domain).

| Address | Platform host | Custom domain |
| --- | --- | --- |
| Token endpoint | `https://app.lumoauth.dev/orgs/acme-corp/api/v1/oauth/token` | `https://auth.acme.com/api/v1/oauth/token` |
| Permission check | `https://app.lumoauth.dev/api/v1/authz/check` | `https://auth.acme.com/api/v1/authz/check` |
| Issuer | `https://app.lumoauth.dev/orgs/acme-corp/api/v1` | `https://auth.acme.com` |

A custom domain wins over the base URL: `WithBaseURL` and `LUMOAUTH_URL` are then not used
for any request.

The value is a host name or an `https://` origin. The SDK turns it into
`https://<host>[:port]` with a lower-case host. `http://` is accepted only for `localhost`,
`127.0.0.1` and `[::1]`. A value with a path, a query, a fragment or credentials is a
`ConfigError`, which the constructor returns. An empty value means "not set".

Every constructor and helper that addresses LumoAuth takes the option:

| Where | How you set it |
| --- | --- |
| `lumoauth.New` | `WithCustomDomain(domain)`, or `LUMOAUTH_CUSTOM_DOMAIN` |
| `NewAgent`, `NewWebAuth`, `NewAAuthClient` | The `CustomDomain` field of the config struct, or `LUMOAUTH_CUSTOM_DOMAIN` |
| `NewJITContext`, `NewDelegationChainForApplication`, `NewDelegationChain` | Nothing: they follow the agent that you pass |
| `VerifyAccessToken`, `RequireAccessToken` | `AccessTokenVerifyOptions.CustomDomain`, in place of `Issuer` |
| `VerifyAuthToken` | `VerifyOptions.CustomDomain` |
| Key caches | `NewAccessTokenKeyCacheForCustomDomain`, `NewJWKSCacheForCustomDomain` |

The two token verifiers do not read the environment variable. With `CustomDomain`,
`VerifyAccessToken` accepts exactly one issuer, the bare domain. An access token that names
the platform issuer is refused.

Three details matter when you build requests yourself:

- `client.OrgPath("/admin/users")` returns `/api/v1/admin/users` on a custom domain. Give
  `Do` and `DoRaw` paths in that form. A path that starts with the `/orgs/...` segment of
  your own organization also works when the client has the organization ID: the SDK removes
  the segment. It never
  changes a path of another organization.
- The generated OpenAPI client puts `/orgs/{orgId}` in every path. On a custom domain, set
  `WithOrgID` as well and pass the same ID to the generated client's calls. The HTTP client
  from `APIConfig` then removes the segment. Without the organization ID, the generated
  client cannot reach a custom domain.
- A `TokenSource` of your own that uses a custom domain must have the method
  `CustomDomain() string`, as `*Agent` has. `NewJITContext` and the delegation chain constructors read it.

#### AAuth on a custom domain

AAuth does not follow the issuer rule. LumoAuth names the AAuth issuer with the platform
address on every host, for example `https://app.lumoauth.dev/orgs/acme-corp/api/v1`. AAuth
tokens carry that value as `iss`, and an agent addresses it as the audience. The SDK
therefore never derives the AAuth issuer from the custom domain:

- `AAuthClient` sends its requests to the custom domain, without the `/orgs/...` segment,
  like every other client.
- `aauth.ResolveIssuer(ctx)` returns the AAuth issuer. With a custom domain it reads the
  `issuer` member of the issuer metadata document at
  `https://auth.acme.com/api/v1/.well-known/aauth-issuer`, once. `aauth.Issuer()` makes no
  request, so it returns an empty string until `ResolveIssuer` has run.
- `VerifyAuthToken` with `VerifyOptions.CustomDomain` reads the trusted issuer from the same
  document and keeps it for one hour. It reads the keys from
  `https://auth.acme.com/api/v1/aauth/jwks.json`. A token that names the bare domain is
  refused.
- Set `AAuthConfig.Issuer` or `VerifyOptions.Issuer` to name the AAuth issuer yourself. The
  SDK then uses that value and does not read the document.

### Credentials

The SDK sends exactly one credential with each request. Which calls work depends on the kind
of credential that you use.

| Credential | How you set it | Sent as | What it may call |
| --- | --- | --- | --- |
| Organization API key (`lmk_…`) | `WithAPIKey` or `LUMOAUTH_API_KEY` | `X-API-Key` header | The admin API, client registration, and the permission checks (`Permissions.Check*`, `Zanzibar.Check` and `Expand`). Nothing else. |
| User access token | `WithAccessToken`, `WithTokenProvider`, or `WebAuth.ClientForRequest` | `Authorization: Bearer` | Calls about the signed-in user. Some calls need a scope; see [Scopes](#scopes). |
| Agent credential | `NewAgent` (client credentials), or an `agk_…` key passed as a bearer token | `Authorization: Bearer` | The agent, approval, JIT and MCP calls, and the permission checks. The agent's capabilities determine what it may do. |
| Client credentials of a confidential application | `WithClientCredentials` | `Authorization: Basic`, on the `client.Poppy` calls only | The three `client.Poppy` calls. The application's allowed scopes must include `poppy:verify`. See [Verify requests from personal agents](#verify-requests-from-personal-agents). |

When both a token and an API key are configured, the token wins and the API key is not sent.
The server rejects requests that carry both. The `client.Poppy` calls send the client
credentials and nothing else. No other call sends the client credentials.

### Scopes

A user access token carries **scopes**. These are the permissions that the user granted to
your app when they signed in. Most calls need no special scope. A few need one:

| Call | Scope that a user access token needs |
| --- | --- |
| `Permissions.List`, `Permissions.ListSlugs` | `authz:read` |
| ABAC checks and attribute reads (`Abac.Check`, `CheckBulk`, `IsAllowed`, `MyAttributes`, `ResourceAttributes`, `AttributeDefinitions`) | `abac:read` |
| ABAC attribute writes (`Abac.SetUserAttribute`, `SetResourceAttribute`) | `abac:write` |
| `Jit.Pending` (the list for human review) | `jit:approve` |
| `Agents.Register` | `admin:agents:write`. Organization API keys cannot register agents. |
| Permission checks, `Zanzibar.Check`, `Agents.Ask`, `Agents.Me`, `Auth.UserInfo` | none |

The `admin` scope satisfies every row. A check about another user or agent (`CheckOptions.UserID`
or `AgentID`, or a Zanzibar subject other than yourself) needs `authz:check`, and so does `Zanzibar.Expand`. Agent credentials do not use these
scopes. The agent's capabilities apply instead.

Request a scope when the user signs in, for example by adding it to `WebConfig.Scope`. When
the token lacks a scope, the server answers 403. The error lists the missing scopes in
`APIError.RequiredScopes`; see [Errors](#errors).

## Configuration

### `lumoauth.New` options

| Option | What it sets | Default |
| --- | --- | --- |
| `WithBaseURL(url)` | The LumoAuth instance | `$LUMOAUTH_URL`, then `https://app.lumoauth.dev` |
| `WithOrgID(slug)` | The organization slug. Not needed with a custom domain. | `$LUMOAUTH_ORG_ID` |
| `WithCustomDomain(domain)` | The organization's own domain, for example `auth.acme.com`. It wins over the base URL. See [Use a custom domain](#use-a-custom-domain). | `$LUMOAUTH_CUSTOM_DOMAIN` |
| `WithAPIKey(key)` | An organization API key, sent as `X-API-Key`. An empty value means no key. | `$LUMOAUTH_API_KEY` |
| `WithAccessToken(token)` | A fixed bearer token. An empty one is a `ConfigError`. | none |
| `WithTokenProvider(fn)` | A function that returns a bearer token for each request; use it for tokens that you refresh. When it returns an empty token, the request fails and the API key does not take its place. | none |
| `WithClientCredentials(id, secret)` | The client ID and client secret of a confidential application, for `client.Poppy`, `Auth.RequestTransactionToken`, `Auth.RequestIdentityAssertion` and `Auth.RedeemIdentityAssertion` | none |
| `WithTimeout(d)` | The timeout of each request | 30 seconds |
| `WithHTTPClient(c)` | Your own `*http.Client`, for proxies or instrumentation | a new client |
| `WithHeader(name, value)` | An extra header on every request | none |
| `WithUserAgent(ua)` | The `User-Agent` header | `lumoauth-go/` followed by the SDK's version |
| `WithSkipCertValidation()` | Turns off TLS verification for this client only, on a copy of your `*http.Client`. Use it for local development only. | off |
| `WithDPoP(signer)` | Binds every token the client obtains to a DPoP key, and presents bound tokens with the `DPoP` scheme. See [DPoP](#bind-tokens-to-a-key-with-dpop). | off |
| `WithTraceparentFunc(fn)` | A function that gives the W3C `traceparent` of each request. See [Trace context](#trace-context). | the OpenTelemetry span of the context, then a new trace |
| `WithoutCredential()` | Lets `New` build a client without a credential, for addresses and the calls that authenticate themselves | off |

A credential with a line break, another control character or white space only is a `ConfigError`.
The message never shows the value. Clients, options and answers that hold a secret print
`[redacted]` in its place with `fmt` and `log/slog`; `encoding/json` still writes it.

The SDK reads at most 32 MiB of an answer, and at most 1 MiB of a key set or a metadata
document. A larger answer is a `ValidationError`.

`New` returns a `ConfigError` when no credential is configured. It needs an API key, an
access token, a token provider or client credentials, unless you pass `WithoutCredential()`.
A client that has only client credentials can call `client.Poppy`, the three `client.Auth`
calls that the table names for `WithClientCredentials`, and the calls that carry their own
authentication.

A client built with `WithoutCredential()` builds addresses (`Auth.AuthorizationURL`,
`Auth.EndSessionURL`, `Issuer`, `OrgPath`) and makes the calls that carry their own
authentication: the token endpoint calls of `client.Auth` (code exchange, refresh, client
credentials with a secret or a client assertion, token exchange with client authentication),
`Auth.Revoke`, `Auth.UserInfo` with a token, `Agents.Attest`, `Agents.StartEnrollment` and
`Agents.PollEnrollment`. A call that needs a credential
is sent without one, and the server's 401 matches `ErrAuthentication`. An API key from
`LUMOAUTH_API_KEY` is still used when it is set.

```go
// A sign-in that only needs addresses and the token endpoint.
client, err := lumoauth.New(lumoauth.WithOrgID("acme-corp"), lumoauth.WithoutCredential())
authorizeURL, err := client.Auth.AuthorizationURL(lumoauth.AuthorizationURLParams{
    ClientID: clientID, RedirectURI: "https://app.example.com/callback", State: state,
    CodeChallenge: challenge,
})
```

### Environment variables

| Variable | Read by | Meaning |
| --- | --- | --- |
| `LUMOAUTH_URL` | every constructor | The LumoAuth instance |
| `LUMOAUTH_ORG_ID` | every constructor | The organization slug |
| `LUMOAUTH_CUSTOM_DOMAIN` | every constructor | The organization's own domain. It wins over `LUMOAUTH_URL`. |
| `LUMOAUTH_API_KEY` | `New` | The organization API key |
| `LUMOAUTH_CLIENT_ID` | `New`, `NewWebAuth`, `NewDelegationChainForApplication` | The client ID of your application |
| `LUMOAUTH_CLIENT_SECRET` | `New`, `NewWebAuth`, `NewDelegationChainForApplication` | The client secret of that application. It is read only together with `LUMOAUTH_CLIENT_ID`. |
| `LUMOAUTH_AGENT_ID` | `AttestWorkload` | The agent's ID (`agt_…`) for workload attestation |
| `LUMOAUTH_AGENT_CLIENT_ID` | `NewAgent` | The agent's OAuth client ID. An enrolled agent needs none. |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `NewAgent` | The agent's OAuth client secret |
| `LUMOAUTH_AGENT_PRIVATE_KEY` | `NewAgent` | The PEM private key of an agent that signs in with a client assertion |
| `LUMOAUTH_AGENT_KEY_ID` | `NewAgent` | The `kid` of that key |
| `LUMOAUTH_AGENT_API_KEY` | `NewAgent` | The key (`agk_…`) of an agent of the **API key** identity type |
| `LUMOAUTH_AGENT_PROFILE` | `NewAgent`, `EnrollAgent` | The name of the stored enrollment. The default is `default`. |
| `LUMOAUTH_HOME` | `NewAgent`, `EnrollAgent` | The directory of LumoAuth's files on this machine. The default is `.lumoauth` in the user's home directory. |
| `LUMOAUTH_REPORT_USAGE` | `NewAgent`, `EnrollAgent` | `1` or `true` switches on usage tracking. See [Track model usage](#track-model-usage). |
| `LUMOAUTH_AUDIENCE` | `RequireAccessToken` | The Resource URI of an API that accepts LumoAuth access tokens |

A value that you pass in code always wins over the environment variable. The SDK never
writes an environment variable.

The client ID and the client secret of the environment are one pair. `New` uses them as the
credentials of `WithClientCredentials` when both are set and you pass no such option.
`NewWebAuth` and `NewDelegationChainForApplication` use them when you set no `ClientID`. The
secret of the environment is never sent with a client ID that you set in code.

### `AgentConfig`

| Field | Meaning | Default |
| --- | --- | --- |
| `BaseURL`, `OrgID`, `CustomDomain` | As above | the environment variables |
| `ClientID`, `ClientSecret` | The agent's OAuth client | `$LUMOAUTH_AGENT_CLIENT_ID`, `$LUMOAUTH_AGENT_CLIENT_SECRET` |
| `PrivateKey` | A `*ClientAssertionSigner` for a **Private key JWT** agent: it signs a client assertion instead of sending a secret | the PEM key in `$LUMOAUTH_AGENT_PRIVATE_KEY`, `kid` from `$LUMOAUTH_AGENT_KEY_ID` |
| `APIKey` | The key (`agk_…`) of an **API key** agent. See [API-key agents](#api-key-agents) | `$LUMOAUTH_AGENT_API_KEY` |
| `Profile`, `Home` | Which stored enrollment to load, and where LumoAuth's files are. See [Enroll an agent](#enroll-an-agent) | `$LUMOAUTH_AGENT_PROFILE` then `default`; `$LUMOAUTH_HOME` then `~/.lumoauth` |
| `Issuer` | The organization's issuer identifier, the assertion's `aud` | the custom domain when `CustomDomain` is set, `IssuerFor(BaseURL, OrgID)` otherwise |
| `Scopes` | Scopes to request when the agent authenticates | the defaults that are registered for the agent |
| `RedirectURI` | The callback URL of the consent flow for delegation | none |
| `Timeout`, `HTTPClient`, `SkipCertValidation` | As for `New` | 30 seconds, a new client, off |
| `DPoP` | A `*DPoPSigner`; the agent's tokens are then bound to its key | none; an enrolled agent creates a key in memory |
| `TraceparentFunc` | Gives the W3C `traceparent` of each request. See [Trace context](#trace-context) | none |
| `ReportUsage` | Switches on usage tracking. See [Track model usage](#track-model-usage) | off; `$LUMOAUTH_REPORT_USAGE` |

With no `ClientSecret` and no `PrivateKey`, in the configuration or in the environment,
`NewAgent` loads the stored enrollment.

`WebConfig` and `AAuthConfig` are described in [Sign users in](#sign-users-in) and
[AAuth](#aauth-cryptographic-agent-identity).

## Guides

In all of the examples, `ctx` is a `context.Context` and `client` is a `*lumoauth.Client` from
`lumoauth.New`.

### Check permissions

A permission is a slug such as `document.edit`. The user gets it through a role.

```go
// One permission.
allowed, err := client.Permissions.Check(ctx, "document.edit", nil)

// The full answer, including the user ID that the server checked.
result, err := client.Permissions.CheckDetailed(ctx, "document.edit", nil)

// Several permissions in one request. The result maps each slug to true or false.
bulk, err := client.Permissions.CheckBulk(ctx, []string{"document.read", "document.edit"}, nil)
fmt.Println(bulk.Results["document.edit"])

// True when the user has at least one of the permissions, or all of them.
anyOf, err := client.Permissions.CheckAny(ctx, []string{"billing.view", "billing.manage"}, nil)
allOf, err := client.Permissions.CheckAll(ctx, []string{"report.read", "report.export"}, nil)
```

`CheckOptions` adds optional values to any check:

- `Context` passes attributes to ABAC policies that apply to the same decision.
- `UserID` asks about another user instead of the caller. It must be the user's LumoAuth ID,
  which is a UUID. `AgentID` does the same for an agent (its `agt_…` ID). Set at most one of them.

```go
allowed, err := client.Permissions.Check(ctx, "document.edit", &lumoauth.CheckOptions{
    UserID: "01a176cb-4095-7bb1-b3fe-7a9b8943e0cf",
})
```

An empty `UserID` asks about the caller, which is your application for an API key. When the ID
comes from a variable, build the options with `CheckOptionsForUser(id)` or
`CheckOptionsForAgent(id)`. They return an error for an empty ID.

The SDK sends the ID as the request's `subject`. Asking about someone other than yourself needs
the `authz:check` scope. An organization API key can hold the
`authz:check` scope. Without that right, the server answers 403 with the code
`INSUFFICIENT_PERMISSIONS`. An ID that is not in your organization gets 404 `SUBJECT_NOT_FOUND`.

To list all of the permissions that the caller has, use `List` or `ListSlugs`. These calls
need a user access token with the `authz:read` scope. An organization API key cannot hold that
scope, so the server rejects the call with 403.

```go
slugs, err := client.Permissions.ListSlugs(ctx) // []string{"document.read", ...}
```

### Check relationships (Zanzibar)

Zanzibar checks answer questions such as "is Bob a viewer of this document?". Objects are
written `type:id` and subjects are written `user:id`.

```go
ok, err := client.Zanzibar.Check(ctx, "document:readme", "viewer", "user:bob")

// Helpers for the common relations.
ok, err = client.Zanzibar.IsViewer(ctx, "document:readme", "user:bob")
ok, err = client.Zanzibar.IsEditor(ctx, "document:readme", "user:bob")
ok, err = client.Zanzibar.IsOwner(ctx, "document:readme", "user:bob")
ok, err = client.Zanzibar.IsMember(ctx, "team:design", "user:bob")
ok, err = client.Zanzibar.IsAdmin(ctx, "workspace:acme", "user:bob")

// Expand returns the tree of everyone who holds a relation.
tree, err := client.Zanzibar.Expand(ctx, "document:readme", "viewer")
```

`Expand` returns a `ZanzibarUsersetNode`. Each node has a `Type` (`union`, `intersection` or
`leaf`), its `Children`, and for leaves the `Subjects`. Expanding needs the right to ask about
other subjects: the `authz:check` scope.

### Check attribute policies (ABAC)

ABAC policies grant or deny access based on attributes of the user, the resource and the
request. ABAC calls are made per organization, so the client needs an org ID. They need a user access token
with `abac:read` (checks and reads) or `abac:write` (writes). Organization API keys are not
accepted on these routes.

```go
client, err := lumoauth.New(
    lumoauth.WithAccessToken(userAccessToken), // a user token with abac:read
    lumoauth.WithOrgID("acme-corp"),
)
if err != nil {
    return err
}

decision, err := client.Abac.Check(ctx, lumoauth.AbacCheckParams{
    ResourceType: "document",
    Action:       "read",
    ResourceID:   "doc-123",
    Context: map[string]any{
        "pep": map[string]any{"ip": endUserIP}, // a value that your gateway forwards
    },
})
if err != nil {
    return err
}
fmt.Println(decision.Allowed, decision.Reason, decision.MatchedPolicies)
```

Each entry of `MatchedPolicies` has the policy's `ID` as text (the server sends a number, so
policy 81 gives `"81"`) and its `Name`. A caller with the `policies.view` permission also gets
`Effect` and `Priority`; the full policy is in `decision.Raw`.

The SDK sends `Context` as the request's `environment` object, which the policy engine reads.
LumoAuth sets the keys `ip`, `userAgent`, `requestMethod` and `requestPath` from the request
that it received. If you send values under those names, the server moves them under `pep`.
To use an end user's IP address in a policy, send it as `pep.ip` and write the policy against
`pep.ip`.

Other ABAC calls:

```go
// Up to 100 checks in one request (AbacMaxBulkRequests). Results come back in request order.
// The server applies one environment to every check, so give every entry the same Context (or none).
env := map[string]any{"pep": map[string]any{"ip": endUserIP}}
results, err := client.Abac.CheckBulk(ctx, []lumoauth.AbacCheckParams{
    {ResourceType: "document", Action: "read", ResourceID: "doc-1", Context: env},
    {ResourceType: "document", Action: "delete", ResourceID: "doc-2", Context: env},
})
// Each result has Index, ResourceType, Action, ResourceID, Allowed and Reason.
// Error is set when the server could not evaluate that entry.

// A plain yes or no.
ok, err := client.Abac.IsAllowed(ctx, lumoauth.AbacCheckParams{ResourceType: "document", Action: "read"})

// Read attributes.
mine, err := client.Abac.MyAttributes(ctx)
attrs, err := client.Abac.ResourceAttributes(ctx, "document", "doc-123")
defs, err := client.Abac.AttributeDefinitions(ctx, lumoauth.AttributeTypeUser) // or "" for all types

// Write attributes (needs abac:write and the abac.manage permission).
err = client.Abac.SetUserAttribute(ctx, "user_42", "department", "finance")
err = client.Abac.SetResourceAttribute(ctx, "document", "doc-123", "classification", "internal")
```

### Sign users in

`WebAuth` runs the OAuth 2.1 authorization code flow with PKCE. It stores the session in an
encrypted cookie (see [The session cookie](#the-session-cookie)).

```go
auth, err := lumoauth.NewWebAuth(lumoauth.WebConfig{
    Organization:  os.Getenv("LUMOAUTH_ORG_ID"),
    ClientID:      os.Getenv("LUMOAUTH_CLIENT_ID"),
    ClientSecret:  os.Getenv("LUMOAUTH_CLIENT_SECRET"),
    SessionSecret: os.Getenv("LUMOAUTH_SECRET"), // at least 32 random bytes
})
if err != nil {
    log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("/auth/", auth.Router()) // /auth/login, /auth/callback, /auth/logout
mux.Handle("/", auth.Middleware(auth.RequireAuth(http.HandlerFunc(dashboard))))
log.Fatal(http.ListenAndServe(":8080", mux))
```

```go
func dashboard(w http.ResponseWriter, req *http.Request) {
    user := lumoauth.UserFromContext(req.Context())
    // Plain text. In an HTML page, escape it (html/template does): an email
    // address can contain < and >.
    w.Header().Set("Content-Type", "text/plain; charset=utf-8")
    fmt.Fprintf(w, "Hi %s", user.Email)
}
```

Register `https://<your app>/auth/callback` as a redirect URI on the OAuth client in the
LumoAuth portal.

The router handles three paths:

- `/auth/login` sends the user to LumoAuth. Add `?return_to=/some/path` to come back to a page
  after sign-in. Only paths on your own site are accepted, so the parameter cannot be used as an
  open redirect.
- `/auth/callback` exchanges the code for tokens and stores the session.
- `/auth/logout` revokes the refresh token, clears the session and ends the LumoAuth session
  too: it sends the browser to the organization's end-session endpoint with the session's ID
  token (`id_token_hint`), and LumoAuth sends it on to `PostLogoutRedirect`. Register the
  absolute address of `PostLogoutRedirect` (for example `https://app.example.com/`) on the OAuth
  client as a post-logout redirect URI; a path is made absolute with the request's origin.
  Without that registration, the user lands on LumoAuth's own sign-out page. Set
  `LocalLogout: true` to end only your app's session.

Another site must not be able to sign the user out (logout CSRF), so `/auth/logout` checks where
a request comes from:

- A **GET** signs out at once when the browser says that it did not come from another site:
  `Sec-Fetch-Site` is `same-origin` (a link or button of your app) or `none` (a typed address, a
  bookmark). Otherwise, also without that header, it answers with a small page that asks "Do
  you want to sign out?" and changes nothing. Its button POSTs to the same route.
- A **POST** signs out when its `Origin` is your app's own origin, or, without an `Origin` (or
  with `Origin: null`), when `Sec-Fetch-Site` is `same-origin`. Anything else gets 403.
- Other methods get 405.

A sign-out link in your app keeps working unchanged. To let pages of another origin that you
trust POST a sign-out, list it in `LogoutAllowedOrigins`. LumoAuth's own end-session endpoint is
not affected.

`Router()` returns a plain `http.Handler`, so you can mount it in chi, gorilla/mux or
`net/http`. To mount the handlers one by one, use `LoginHandler`, `CallbackHandler` and
`LogoutHandler`.

`WebConfig` fields:

| Field | Meaning | Default |
| --- | --- | --- |
| `BaseURL` | The LumoAuth instance | `$LUMOAUTH_URL`, then `https://app.lumoauth.dev` |
| `Organization` | The organization slug that owns the OAuth client. Required unless `CustomDomain` is set. | `$LUMOAUTH_ORG_ID` |
| `CustomDomain` | The organization's own domain. The sign-in, token and UserInfo addresses are then on that domain. | `$LUMOAUTH_CUSTOM_DOMAIN` |
| `ClientID` | The OAuth client of your app (required) | none |
| `ClientSecret` | Required for confidential clients. Public clients use PKCE alone. | none |
| `SessionSecret` | The secret from which the session cookie's encryption and signing keys are derived. Required unless `Store` is set. Keep it the same across restarts, or every session ends. | none |
| `CallbackPath` | The callback path. It must match a registered redirect URI. | `/auth/callback` |
| `Scope` | The scopes to request, separated by spaces | `openid profile email` |
| `PostLoginRedirect`, `PostLogoutRedirect` | The pages that users go to after sign-in and sign-out. Register the absolute address of `PostLogoutRedirect` as a post-logout redirect URI. | `/` |
| `LocalLogout` | `/auth/logout` ends only your app's session and leaves the user signed in at LumoAuth | off |
| `LogoutAllowedOrigins` | Other origins (for example `https://portal.example.com`) whose POST to `/auth/logout` signs the user out. A GET from another site still gets the confirmation page. | your app's origin only |
| `AuthorizationDetails` | Fine-grained permissions to ask for at each sign-in (RFC 9396): a list of objects, each with a `type`. What LumoAuth granted is in `SessionTokens.AuthorizationDetails`. | none |
| `CookieName` | The name of the session cookie | `lumo_session` |
| `CookieSecure` | The `Secure` flag of the cookie. `nil` means true. | true |
| `SessionMaxAge` | The longest lifetime of the session cookie | 30 days |
| `HTTPClient` | The client for the token and UserInfo calls | a client with a 10-second timeout |
| `SkipCertValidation` | Turns off TLS verification. Use it for local development only. | off |
| `Store` | Another `sessions.Store` (gorilla/sessions), for example a server-side store. With a `Store`, `SessionSecret`, `CookieSecure` and `SessionMaxAge` are not used. | the encrypted cookie |
| `ClientAuth` | Authenticates the app with a key instead of `ClientSecret`: `AssertionSigner` (`private_key_jwt`, a new assertion for each request) or `Attestation`. The pushed request, the code exchange, the refresh and the revocation at logout use it. Leave `ClientSecret` empty. | none |
| `RequestObjectSigner` | Signs each sign-in request as a request object (JAR). With `UsePAR` it is pushed; otherwise it goes in the redirect. It may be the key of `ClientAuth.AssertionSigner`. | none |
| `DPoP` | Binds the user's tokens to this key: the pushed request, the code exchange and the refresh carry a proof, and UserInfo and `ClientForRequest` present the tokens with the DPoP scheme. Every instance of the app must load the same key (`LoadDPoPSigner`). | none |
| `UsePAR` | Pushes each sign-in request to LumoAuth first (RFC 9126). The browser then gets only `client_id` and `request_uri`. Turn it on for applications with **Require PAR**. | off |
| `ResponseMode` | `"jwt"` or `"query.jwt"`: LumoAuth signs its answer (JARM), and the callback verifies it and refuses an unsigned one. `form_post.jwt` and `fragment.jwt` are refused: the cookie does not come with a cross-site POST, and a fragment never reaches the server. | the plain answer |

Add scopes to `Scope` for the calls that your app makes as the user. Add `authz:read` when the
app lists the user's permissions or reads roles from `Agents.Me`. Add `abac:read` when it runs
ABAC checks as the user. For example: `Scope: "openid profile email authz:read"`.

Session cookies are `HttpOnly`, `SameSite=Lax` and `Secure`. For local development over plain
HTTP, set `CookieSecure: lumoauth.Bool(false)`.

#### The session cookie

The session holds the user's profile, the access token, the refresh token and the ID token.
`/auth/logout` needs the ID token to end the LumoAuth session. The cookie is encrypted with
AES-256 and signed with HMAC-SHA256 (gorilla/securecookie). Both keys are derived from
`SessionSecret`, so a person who holds the cookie cannot read the tokens or change them.

A browser keeps at most 4,096 bytes per cookie. With the default scopes the session is about
4,300 bytes, so the SDK splits it: the first part goes in `lumo_session`, the next parts in
`lumo_session.1`, `lumo_session.2`, and so on. Every save expires the parts that the session no
longer needs. A session that needs more than eight parts is refused with a `ConfigError`; use a
server-side store for it.

To keep the session on the server and only its ID in the cookie, pass a store:

```go
store := sessions.NewFilesystemStore("/var/lib/myapp/sessions",
    []byte(os.Getenv("SESSION_AUTH_KEY")),       // 32 or 64 random bytes
    []byte(os.Getenv("SESSION_ENCRYPTION_KEY"))) // 32 random bytes
store.Options = &sessions.Options{Path: "/", HttpOnly: true, Secure: true,
    SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 3600}
store.MaxLength(0) // the store keeps the data in a file, not in the cookie

auth, err := lumoauth.NewWebAuth(lumoauth.WebConfig{
    ClientID: os.Getenv("LUMOAUTH_CLIENT_ID"), ClientSecret: os.Getenv("LUMOAUTH_CLIENT_SECRET"),
    Store:    store, // a Redis or database store works the same way
})
```

At each sign-in the SDK deletes the store's old entry and saves the session under a new ID, so
a cookie from before the sign-in is never signed in. Your store must delete an entry that is
saved with a negative `Options.MaxAge` and create an ID for a session without one. The gorilla
stores do both. When the store gives no new ID, the sign-in fails.

Sessions written by v1.7.0 and earlier (a signed cookie without encryption) are still read with
the same `SessionSecret`, so an upgrade signs nobody out. The next save writes the encrypted
form.

### Protect `net/http` routes

`WebAuth` gives you middleware and helpers for handlers:

| Helper | What it does |
| --- | --- |
| `auth.Middleware(next)` | Reads the session and puts the user and tokens on the request context. It does not block anyone. |
| `auth.RequireAuth(next)` | Answers 401 when nobody is signed in. Wrap it inside `Middleware`. |
| `auth.RequireAuthRedirect("/auth/login")` | Sends anonymous users to sign in and brings them back afterwards. |
| `lumoauth.UserFromContext(ctx)` | Returns the signed-in `*User`, or nil. Use it inside `Middleware`. |
| `lumoauth.TokensFromContext(ctx)` | Returns the session's `*SessionTokens`, or nil. |
| `auth.User(req)`, `auth.Tokens(req)` | Read the session directly, without `Middleware`. |
| `auth.RefreshSession(w, req)` | Renews an expired access token with the stored refresh token. It reports whether a refresh happened. |
| `auth.ClientForRequest(req)` | Returns a `*Client` that is authenticated as the signed-in user. |

To check a permission for the signed-in user, run the check with their own token:

```go
func editDocument(w http.ResponseWriter, req *http.Request) {
    client, err := auth.ClientForRequest(req)
    if err != nil {
        http.Error(w, "sign in first", http.StatusUnauthorized)
        return
    }
    ok, err := client.Permissions.Check(req.Context(), "document.edit", nil)
    if err != nil {
        lumoauth.WriteCallerCheckError(w, req, err) // no decision: 503, 502 or 401
        return
    }
    if !ok {
        http.Error(w, "forbidden", http.StatusForbidden)
        return
    }
    // ...
}
```

#### When LumoAuth gives no decision

A request must not pass when a check returns an error, and the error is usually not the
caller's fault. `WriteCheckError` and `WriteCallerCheckError` write the right answer:

| What happened | Answer |
| --- | --- |
| LumoAuth did not answer (no connection, a timeout, a status 5xx or 429) | 503 with `{"error":"temporarily_unavailable"}`, and `Retry-After` when LumoAuth sent one |
| LumoAuth refused the application's API key or request, or its answer could not be read | 502 with `{"error":"server_error"}` |
| LumoAuth does not know the user or the agent of the check | 403 |
| The SDK is not configured for the call (`ErrConfig`) | 500 |
| `WriteCallerCheckError` only: LumoAuth refused the caller's own token | 401 |
| `WriteCallerCheckError` only: the caller's token may not make this check | 403 |

Call `WriteCheckError` when the check used your API key or another credential of the
application. Call `WriteCallerCheckError` when the client came from `ClientForRequest`. The
answer holds no text of LumoAuth. The reason goes to the default `log/slog` logger once.

The sign-in routes follow the same table. The callback answers 400 when LumoAuth refuses the
code of the sign-in. After `RefreshSession` returns an error, compare `lumoauth.ErrorCode(err)`
with `invalid_grant`: LumoAuth then refused the refresh token, and the user must sign in again.
Pass every other error to `WriteCheckError`; the session stays as it was.

The SDK does not keep the answer of a check. Each check is a request to LumoAuth, so a
permission that you revoke stops working at the next check.

### OAuth flows without the web helper

`client.Auth` exposes the OAuth endpoints directly. Use it when you manage sessions yourself.
Calls to the token and revocation endpoints authenticate with the client ID and secret in the
form body. They never send the client's API key or bearer token.

```go
// 1. Send the user to LumoAuth.
url, err := client.Auth.AuthorizationURL(lumoauth.AuthorizationURLParams{
    ClientID:      clientID,
    RedirectURI:   "https://app.example.com/callback",
    State:         state,
    CodeChallenge: challenge, // PKCE; S256 is used by default
})

// 2. Exchange the code from the callback.
tokens, err := client.Auth.ExchangeCode(ctx, lumoauth.ExchangeCodeParams{
    Code: code, RedirectURI: "https://app.example.com/callback",
    ClientID: clientID, ClientSecret: clientSecret, CodeVerifier: verifier,
})

// 3. Refresh, read the profile, revoke.
fresh, err := client.Auth.RefreshToken(ctx, lumoauth.RefreshTokenParams{
    RefreshToken: tokens.RefreshToken, ClientID: clientID, ClientSecret: clientSecret,
})
profile, err := client.Auth.UserInfo(ctx, fresh.AccessToken)
err = client.Auth.Revoke(ctx, lumoauth.RevokeParams{
    Token: fresh.RefreshToken, TokenTypeHint: "refresh_token",
    ClientID: clientID, ClientSecret: clientSecret,
})

// 4. Sign out of LumoAuth too: clear your session, then send the browser here.
logout, err := client.Auth.EndSessionURL(lumoauth.EndSessionURLParams{
    IDTokenHint:           tokens.IDToken,
    PostLogoutRedirectURI: "https://app.example.com/", // registered on the client
})

// Machine-to-machine: the client credentials grant.
m2m, err := client.Auth.ClientCredentials(ctx, clientID, clientSecret, "reports:read")

// Exchange a user's token for one that your API accepts (RFC 8693). A confidential
// application authenticates: with its secret (Basic by default, or
// ClientAuthMethod: lumoauth.ClientSecretPost), with ClientAssertion (private_key_jwt), or
// with a ClientAuth, which can sign a new assertion for each request.
// Token exchange must be switched on for the application.
apiToken, err := client.Auth.TokenExchange(ctx, lumoauth.TokenExchangeParams{
    SubjectToken: tokens.AccessToken,
    Resource:     "https://api.example.com/orders",
    ClientID:     clientID,
    ClientSecret: clientSecret,
})

// The same grant for one API: the token's aud is the resource, not the client ID.
forAPI, err := client.Auth.ClientCredentialsWithParams(ctx, lumoauth.ClientCredentialsParams{
    ClientID: clientID, ClientSecret: clientSecret,
    Scopes:   []string{"reports:read"},
    Resource: "https://api.example.com/",
})
```

Set `AccessType: "offline"` on `AuthorizationURLParams` to ask for a refresh token.

#### Ask for fine-grained permissions (authorization_details)

A rich authorization request (RFC 9396) asks for exactly what the person approves, for example
one payment:

```go
details := []map[string]any{{
    "type":             "payment_initiation",
    "actions":          []string{"initiate"},
    "instructedAmount": map[string]any{"currency": "EUR", "amount": "123.50"},
}}
url, err := client.Auth.AuthorizationURL(lumoauth.AuthorizationURLParams{
    ClientID: clientID, RedirectURI: redirectURI, State: state, CodeChallenge: challenge,
    AuthorizationDetails: details,
})
// tokens.AuthorizationDetails holds what LumoAuth granted.

// Later, a token for a part of the grant only:
fresh, err := client.Auth.RefreshToken(ctx, lumoauth.RefreshTokenParams{
    RefreshToken: tokens.RefreshToken, ClientID: clientID,
    AuthorizationDetails: []map[string]any{{"type": "payment_initiation", "actions": []string{"status"}}},
})
```

In `RefreshTokenParams` and `ExchangeCodeParams`, `AuthorizationDetails` asks for a part of the
grant: `nil` sends nothing (the token gets the whole grant), an empty list sends `[]` (none),
and a wider request is an `*APIError` with the code `invalid_authorization_details`, as is a
refused request at PAR or the device authorization endpoint. At the authorization endpoint the
refusal comes back in the callback (`WebAuth` answers it with a 400 page).

`AuthorizationDetails` works the same in `PushAuthorizationRequest`, `CreateRequestObject` (as a
JSON array claim), `DeviceAuthorizationParams` and `WebConfig`. The SDK sends it as a JSON string
and checks only that each entry is an object with a non-empty `type`; LumoAuth checks the types
and their members. `TokenResponse`, `SessionTokens`, `TokenIntrospection` and the
`AccessTokenClaims` of `VerifyAccessToken` have an `AuthorizationDetails` field, with members
that the SDK does not model kept as they are.

#### How your application authenticates

The calls below take a `lumoauth.ClientAuth`: the client ID and at most one credential.

| Field | Method |
| --- | --- |
| `ClientID` alone | A public client, which sends only `client_id` |
| `ClientSecret` | The secret in form fields, or with `ClientAuthMethod: lumoauth.ClientSecretBasic` in an HTTP Basic header |
| `AssertionSigner` | `private_key_jwt`: the SDK signs a new client assertion for each request |
| `ClientAssertion` | An assertion that you signed. It works once, so the polling calls refuse it |
| `Attestation` | Attestation-based client authentication; see [Authenticate an app instance with an attestation](#authenticate-an-app-instance-with-an-attestation) |

`ExchangeCodeParams`, `RefreshTokenParams`, `TokenExchangeParams` and `RevokeParams` take a
`ClientAuth` too, for applications that authenticate with a key. A refused client authentication is an `*APIError` with the code
`invalid_client` that matches `ErrAuthentication`, at 401 and at 400 alike.

### Sign in on a device without a browser

The device authorization grant (RFC 8628) signs a person in on a device that cannot show a
sign-in page: a CLI, a TV app, an agent on a server. The device shows a code, and the person
enters it on their phone or laptop. The application needs the device code grant.

```go
auth := lumoauth.ClientAuth{ClientID: os.Getenv("LUMOAUTH_CLIENT_ID")} // a public client
start, err := client.Auth.DeviceAuthorization(ctx, lumoauth.DeviceAuthorizationParams{
    ClientAuth: auth,
    Scopes:     []string{"openid", "profile", "offline_access"},
})
if err != nil {
    return err
}
fmt.Printf("Open %s and enter %s\n", start.VerificationURI, start.UserCode)

tokens, err := client.Auth.PollDeviceToken(ctx, start.DeviceCode, start.PollOptions(auth))
switch {
case errors.Is(err, lumoauth.ErrApprovalDenied):
    // The person denied the request.
case errors.Is(err, lumoauth.ErrApprovalTimeout):
    // The code expired before the person answered.
case err != nil:
    return err
}
```

`PollDeviceToken` waits `Interval` before each poll (5 seconds by default) and keeps polling on
`authorization_pending`. On `slow_down` it waits 5 seconds longer from then on. It stops at
`ExpiresIn`, or when the context ends. `VerificationURIComplete` holds the code already, for a
QR code. A confidential client authenticates with its credential instead of `ClientID` alone.

### Push the authorization request first (PAR)

With pushed authorization requests (RFC 9126), your server sends the parameters of a sign-in to
LumoAuth first. The browser then gets only `client_id` and a `request_uri`, so it never sees or
changes the parameters. Applications with **Require PAR** or a FAPI profile must sign in this
way.

```go
auth := lumoauth.ClientAuth{ClientID: clientID, ClientSecret: clientSecret}
pushed, err := client.Auth.PushAuthorizationRequest(ctx, lumoauth.AuthorizationURLParams{
    RedirectURI:   "https://app.example.com/callback",
    Scope:         "openid profile",
    State:         state,
    CodeChallenge: challenge,
}, auth)
if err != nil {
    return err
}
redirect, err := client.Auth.AuthorizationURL(lumoauth.AuthorizationURLParams{
    ClientID: clientID, RequestURI: pushed.RequestURI,
})
```

The callback and the code exchange stay the same. `WebAuth` does this for you with
`UsePAR: true`. With a DPoP signer on the client (`WithDPoP`), the pushed request carries a
proof, which binds the authorization code to the key.

### Sign the request and the answer (JAR, JARM, FAPI 2)

For a web app, `WebAuth` does all of it. An application with the FAPI 2.0 profile "Advanced"
signs in like this:

```go
key, err := lumoauth.LoadClientAssertionSigner(os.Getenv("LUMOAUTH_CLIENT_PRIVATE_KEY"),
    lumoauth.ClientAssertionOptions{KeyID: "app-key-1", Algorithm: "PS256"})
dpop, err := lumoauth.LoadDPoPSigner(os.Getenv("LUMOAUTH_DPOP_PRIVATE_KEY")) // the same key on every instance
auth, err := lumoauth.NewWebAuth(lumoauth.WebConfig{
    Organization:        "acme-corp",
    ClientID:            os.Getenv("LUMOAUTH_CLIENT_ID"),
    ClientAuth:          &lumoauth.ClientAuth{AssertionSigner: key}, // private_key_jwt, no secret
    RequestObjectSigner: key,                                        // JAR
    UsePAR:              true,                                       // PAR
    ResponseMode:        lumoauth.ResponseModeJWT,                   // JARM
    DPoP:                dpop,                                       // DPoP-bound tokens
    SessionSecret:       os.Getenv("LUMOAUTH_SECRET"),
})
```

The same steps without the web helper:

A signed request object (JAR, RFC 9101) proves that the parameters come from your
application. A signed answer (JARM) proves that the code comes from LumoAuth and is for your
application. The FAPI 2.0 profile "Advanced" needs both, plus PAR, DPoP and a key instead of a
secret.

```go
signer, err := lumoauth.LoadClientAssertionSigner(os.Getenv("LUMOAUTH_CLIENT_PRIVATE_KEY"),
    lumoauth.ClientAssertionOptions{KeyID: "app-key-1", Algorithm: "PS256"})
// Register signer.JWKS() (the public key) on the application.
dpop, _ := lumoauth.NewDPoPSigner()
client, _ := lumoauth.New(lumoauth.WithoutCredential(), lumoauth.WithDPoP(dpop))
auth := lumoauth.ClientAuth{ClientID: clientID, AssertionSigner: signer}

object, err := client.Auth.CreateRequestObject(lumoauth.AuthorizationURLParams{
    ClientID:      clientID,
    RedirectURI:   "https://app.example.com/callback",
    Scope:         "openid profile",
    State:         state,
    CodeChallenge: challenge,
    ResponseMode:  lumoauth.ResponseModeJWT, // ask for a signed answer
}, lumoauth.RequestObjectOptions{Signer: signer})
pushed, err := client.Auth.PushAuthorizationRequest(ctx,
    lumoauth.AuthorizationURLParams{ClientID: clientID, Request: object}, auth)
// … redirect with pushed.RequestURI as above. In the callback:
answer, err := client.Auth.VerifyAuthorizationResponse(ctx, r.URL.Query().Get("response"),
    lumoauth.AuthorizationResponseOptions{ClientID: clientID, ExpectedState: state})
if err != nil {
    return err // not signed by the organization, not for this client, expired, another state
}
if answer.Error != "" {
    return fmt.Errorf("sign-in failed: %s", answer.Error)
}
tokens, err := client.Auth.ExchangeCode(ctx, lumoauth.ExchangeCodeParams{
    Code: answer.Code, RedirectURI: "https://app.example.com/callback",
    CodeVerifier: verifier, ClientAuth: &auth,
})
```

The request object has the header `typ: oauth-authz-req+jwt` and the claims of the request plus
`iss` (the client ID), `aud` (the organization's issuer), `iat`, `nbf`, `exp` (5 minutes by
default, at most 10) and a random `jti`. LumoAuth accepts RS256–RS512, PS256–PS512 and
ES256–ES512 for it. `VerifyAuthorizationResponse` checks the signature against the
organization's keys, `iss`, `aud` and `exp`, and refuses `alg: none` and HMAC. A verified error
answer comes back with `Error` set and a nil error. `WebAuth` verifies the answer itself with
`ResponseMode: "jwt"`.

### Ask a person to approve a sign-in on their phone (CIBA)

With OpenID CIBA, your application asks LumoAuth to sign a person in on their own device, by
push or by an e-mail that links to their sign-in requests. Call centres and back offices use it:
the person approves on their phone, and your server gets their tokens. The application must be
confidential and have CIBA switched on.

```go
auth := lumoauth.ClientAuth{ClientID: clientID, ClientSecret: clientSecret}
start, err := client.Auth.BackchannelAuthorize(ctx, lumoauth.BackchannelAuthorizeParams{
    ClientAuth:     auth,
    LoginHint:      "ada@acme.com",
    Scopes:         []string{"openid", "profile"},
    BindingMessage: "Call 4412", // shown to the person on both devices
})
if err != nil {
    return err
}
tokens, err := client.Auth.PollBackchannelToken(ctx, start.AuthReqID, start.PollOptions(auth))
```

`PollBackchannelToken` follows the same rules and errors as `PollDeviceToken`. With a DPoP signer
on the client (`WithDPoP`), each poll carries a proof and the tokens are bound to its key. LumoAuth gives
the same answer for a person that it does not know, so the start never confirms the hint. Set
one of `LoginHint`, `IDTokenHint` and `LoginHintToken`.

### Check a token at LumoAuth (introspection)

A resource server that receives opaque tokens, or that must know whether a token was revoked,
asks LumoAuth (RFC 7662):

```go
info, err := client.Auth.Introspect(ctx, token, lumoauth.IntrospectOptions{
    ClientAuth: lumoauth.ClientAuth{ClientID: apiClientID, ClientSecret: apiClientSecret},
})
if err != nil {
    return err
}
if !info.Active {
    // expired, revoked, unknown, or not for this client
}
```

An inactive token is a result, never an error. LumoAuth answers only about tokens that were
issued to the calling client, or whose `aud` names it. Public clients cannot introspect. An
agent introspects with its own client ID and secret.

### Register clients (dynamic client registration)

MCP clients and agents can register themselves (RFC 7591):

```go
registered, err := client.Auth.RegisterClient(ctx, lumoauth.ClientMetadata{
    ClientName:              "Acme field app",
    RedirectURIs:            []string{"http://localhost:4400/callback"},
    ApplicationType:         "native", // a loopback redirect
    TokenEndpointAuthMethod: "client_secret_basic",
}, lumoauth.RegisterClientOptions{InitialAccessToken: os.Getenv("LUMOAUTH_INITIAL_ACCESS_TOKEN")})
if err != nil {
    return err
}
// Store registered.ClientSecret and registered.RegistrationAccessToken now.
config, err := client.Auth.GetClientConfiguration(ctx, registered.ClientID, registered.RegistrationAccessToken)
```

The initial access token is sent as the only credential. Without one, the client's API key is
sent when it has one (it needs the scope `admin:clients:register`), and nothing otherwise, for
an organization that allows open registration. A bearer token of the client is never sent:
LumoAuth reads a bearer token here as an initial access token. `RegisteredClient` does not print
its secret or its registration access token. Refused metadata is an `*APIError` with the code
`invalid_client_metadata` or `invalid_redirect_uri`.

### Authenticate an app instance with an attestation

With attestation-based client authentication (`attest_jwt_client_auth`), each installed copy of
an app has its own key. Your attester backend vouches for that key in a JWT. The app then sends
the attester's JWT and a new proof of possession with each request, instead of a secret.

```go
instanceKey, _ := lumoauth.GenerateClientAssertionSigner("ES256", "")
// Send instanceKey.PublicJWK() to your attester, and receive its JWT for this instance.
auth := lumoauth.ClientAuth{
    ClientID:    clientID,
    Attestation: &lumoauth.ClientAttestation{Attestation: attesterJWT, InstanceKey: instanceKey},
}
tokens, err := client.Auth.PollBackchannelToken(ctx, authReqID, lumoauth.PollOptions{ClientAuth: auth})
// or: client.Auth.Introspect, PushAuthorizationRequest, ExchangeCode with ClientAuth: &auth
```

The SDK sends the `OAuth-Client-Attestation` header (the attester's JWT as it is) and the
`OAuth-Client-Attestation-PoP` header, plus `client_id` in the body. The proof has the header
`typ: oauth-client-attestation-pop+jwt` and the claims `iss` (the client ID), `aud` (the
organization's issuer), `iat`, `exp` (60 seconds), a random `jti` and `challenge` when you set
one. The instance key must be an RSA or EC key: LumoAuth does not accept EdDSA here.
`client.Auth.ClientAttestationHeaders` builds the two headers for a request of your own.

### Enroll an agent

Enrollment gives an agent its identity without a secret in an environment file. The machine
creates a key pair and sends the public key. A signed-in person approves the agent on a
portal page. The private key never leaves the machine.

```go
agent, err := lumoauth.EnrollAgent(ctx, lumoauth.EnrollOptions{
    OrgID:        "acme-corp",
    Name:         "invoice-bot",
    Capabilities: lumoauth.EnrollScopes("invoices:read", "customers:read"),
})
if err != nil {
    log.Fatal(err)
}
```

The first call runs the flow:

1. `EnrollAgent` creates a P-256 key pair and sends the public key, the name and the
   capabilities to LumoAuth.
2. It writes three lines to standard error: the link, the code and the key fingerprint.
3. A person with the right to create agents opens the link and signs in. The page shows the
   name, the capabilities and the key fingerprint. The person approves only when the page
   shows the same fingerprint, and can remove capabilities first.
4. `EnrollAgent` stores the result and returns the agent client.

Every later call finds the stored enrollment, makes no request and returns the agent client.
`EnrollAgent` waits for a person, so call it from a setup step or a terminal session. In a
service, load the stored enrollment with `NewAgent`:

```go
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{}) // loads the stored enrollment
```

`NewAgent` never starts an enrollment by itself. Without a credential it returns a
`ConfigError` that lists the environment values and the file that were checked.

An enrolled agent signs in with a client assertion that the stored key signs. It also sends a
DPoP proof with every request, because LumoAuth issues only key-bound tokens to an enrolled
agent. The DPoP key lives in memory for the life of the process.

A capability is written `<resource>:<action>`. `EnrollScopes` asks for each scope with the
risk level `read`. For another level or your own label, write the entry yourself:

```go
Capabilities: []lumoauth.EnrollCapability{
    {Scope: "invoices:read"},
    {Scope: "invoices:send", Risk: lumoauth.RiskExternal, Label: "Send invoices by email", Unchecked: true},
},
```

LumoAuth grades each scope itself and can only raise the level. `Unchecked` leaves the box of
the capability without a tick when the page opens. Set `Delegation: true` when the agent
needs to act on behalf of the person who approves it.

To show the code in your own interface, set `OnCode`. It receives the code, the two links,
the key fingerprint and the time in seconds that the person has:

```go
OnCode: func(code lumoauth.EnrollmentCode) {
    fmt.Printf("Open %s and approve the agent with the fingerprint %s\n",
        code.VerificationURIComplete, code.KeyFingerprint)
},
```

`EnrollAgent` returns these errors:

| Outcome | Error |
| --- | --- |
| The person denied the agent | matches `ErrApprovalDenied` |
| The code expired before a person approved | matches `ErrApprovalTimeout` |
| The input is not valid, or LumoAuth did not register this machine's key | matches `ErrValidation`; nothing is stored |
| The store cannot be read or written | matches `ErrConfig` |
| LumoAuth refused a request | the usual errors (`ErrAPI`) |

A connection that fails during the wait is not an error: `EnrollAgent` polls again until the
code expires.

#### Where the enrollment is stored

An enrollment is two files:

```text
~/.lumoauth/agents/<deployment>/<organization>/<profile>.json
~/.lumoauth/agents/<deployment>/<organization>/<profile>.key.pem
```

| Part | Value |
| --- | --- |
| `~/.lumoauth` | `Home` in the options, else `LUMOAUTH_HOME`, else `.lumoauth` in the user's home directory |
| `<deployment>` | The host of the base URL in lower case, for example `app.lumoauth.dev`. A port follows an underscore: `localhost_8000` |
| `<organization>` | The organization's slug. With a custom domain it is `_`, and `<deployment>` is the domain |
| `<profile>` | `Profile` in the options, else `LUMOAUTH_AGENT_PROFILE`, else `default` |

The `.key.pem` file holds the private key. The `.json` file holds public values only: the
agent's ID, the issuer and what the approver granted. The SDK creates the directory with mode
`0700` and each file with mode `0600`. The CLI and the other LumoAuth SDKs read the same files.

A machine that runs two agents of one organization gives each a profile:

```go
agent, err := lumoauth.EnrollAgent(ctx, lumoauth.EnrollOptions{
    OrgID: "acme-corp", Profile: "billing",
    Capabilities: lumoauth.EnrollScopes("invoices:read"),
})
// later: lumoauth.NewAgent(lumoauth.AgentConfig{OrgID: "acme-corp", Profile: "billing"})
```

`NewAgent` applies these rules when it loads an enrollment:

- With no organization configured, it uses the one stored enrollment of the profile. When
  several exist, it returns a `ConfigError` that lists them: set `LUMOAUTH_ORG_ID`.
- It refuses a key file that the group or other users can read or write. The `ConfigError`
  names the file. Run `chmod 600` on it.
- A client secret or a private key in the configuration wins over the stored enrollment. A
  stored enrollment that is damaged is a `ConfigError`, and the SDK does not use another
  credential in its place.
- A configured client ID must be the ID of the stored agent.

`EnrollAgent` never overwrites a stored enrollment. To enroll again, set `Replace: true` or
delete the two files. `agent.Enrollment()` returns the stored details of a loaded agent.

The private key and the code of the flow never appear in an error or a log line.

#### The two requests alone

A tool with its own interface can make the two requests itself. Both carry no credential:

```go
client, err := lumoauth.New(lumoauth.WithOrgID("acme-corp"), lumoauth.WithoutCredential())
signer, err := lumoauth.GenerateClientAssertionSigner("ES256", "")
publicKey, err := signer.PublicJWK()

start, err := client.Agents.StartEnrollment(ctx, lumoauth.EnrollmentStartParams{
    Name:         "invoice-bot",
    PublicKey:    publicKey,
    Capabilities: lumoauth.EnrollScopes("invoices:read"),
})
// Compare start.KeyFingerprint with lumoauth.KeyFingerprintOf(publicKey), then show
// start.VerificationURIComplete and start.UserCode.

poll, err := client.Agents.PollEnrollment(ctx, start.EnrollmentCode)
if err == nil && poll.Complete() {
    // poll.Result is delivered once: store it now.
}
```

`PollEnrollment` returns the state as a value while the enrollment waits:
`EnrollmentPending`, or `EnrollmentSlowDown` when you should add 5 seconds to the time
between polls. Wait `start.Interval` seconds between polls. `start.EnrollmentCode` is the
secret of the flow: send it to `PollEnrollment` and do not show, log or store it.

### Run an AI agent

An `Agent` authenticates with the OAuth client credentials grant. It caches the token, renews
it 60 seconds before it expires, and shares one token request between concurrent callers. An
[enrolled agent](#enroll-an-agent) needs no configuration. An agent with a client secret
reads it from the environment:

```sh
export LUMOAUTH_ORG_ID="acme-corp"
export LUMOAUTH_AGENT_CLIENT_ID="agt_..."
export LUMOAUTH_AGENT_CLIENT_SECRET="..."
```

```go
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
if err != nil {
    log.Fatal(err)
}

// Optional: authenticate now, so that a bad credential fails at startup.
if _, err := agent.Authenticate(ctx); err != nil {
    log.Fatal(err)
}
```

Ask before an action. Use this before an LLM calls a tool:

```go
result, err := agent.Ask(ctx, "tickets:read", map[string]any{"ticket": "T-1042"})
if err != nil {
    return err
}
if !result.Allowed {
    return fmt.Errorf("not allowed: %s", result.Reason)
}
```

`AgentAskResult` holds `Allowed`, `Reason`, `DecidedBy`, `AuditID` and the `Context` that the
server evaluated. `DecidedBy` names the check that produced the answer:
`lumoauth.DecidedByCapability` (the agent's capabilities), `DecidedByPDP` (your policies and
relationships) or `DecidedByDenyOverride` (an attribute policy denied what a capability
allowed). As with ABAC, the server sets `ip`, `userAgent`, `requestMethod` and `requestPath`
itself and moves your values under `pep`.

LumoAuth stores the trace ID of each request with its audit entries. The SDK sends the trace
of your application by itself; see [Trace context](#trace-context). To name a trace for one
decision, pass it with the call:

```go
result, err := agent.AskWithOptions(ctx, "tickets:read", nil, lumoauth.AskOptions{
    Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
})
```

`IsAllowedWithOptions` is the same call reduced to a boolean.

Check capabilities and the budget:

```go
// Returns an error that matches ErrPermissionDenied when the capability is missing.
// Names match as on the server: "Web:Search" matches the held
// "web:search", and a held "web:*" covers it.
if err := agent.RequireCapability(ctx, "web:search"); err != nil {
    return err
}

// Returns an error that matches ErrBudgetExceeded when any limit of the budget is reached.
if err := agent.CheckBudget(ctx); err != nil {
    return err
}

// LumoAuth does not see your model calls: report their tokens and cost so that
// token and cost limits apply. The result's Budget also refreshes CheckBudget.
// To add the counts up and report them from time to time, see "Track model usage".
_, err = agent.ReportUsage(ctx, resp.Usage.TotalTokens, 0.0042)

caps, err := agent.Capabilities(ctx)      // []string
budget, err := agent.Budget(ctx)          // limits, usage and the server's verdict, see below
me, err := agent.Identity(ctx, false)     // identity, capabilities, workspace (cached)
```

`AgentBudget` types every key of the `budget_policy` that UserInfo and `ReportUsage` return.
A limit that is not set is 0:

| Limits | Usage in the current UTC window |
| --- | --- |
| `MaxAPICallsPerHour`, `MaxAPICallsPerDay` | `APICallsThisHour`, `APICallsToday` |
| `MaxTokensPerHour`, `MaxTokensPerDay` | `TokensUsedThisHour`, `TokensUsedToday` |
| `MaxCostPerDayUSD`, `HardLimitUSD` (both daily) | `CostTodayUSD` |
| `MaxCostPerMonthUSD` | `CostThisMonthUSD` |

`ReportedExhausted` is the server's verdict, and `budget.Exhausted()` uses it. `MaxSteps` and
`TimeoutSeconds` are settings that LumoAuth stores but does not enforce: your agent applies
them. `budget.Raw` holds the whole object.

The `Agent` has the namespaces `Agents`, `Jit`, `Delegation`, `Approvals`, `Mcp` and
`Permissions`. `agent.Client()` returns the underlying `*Client` for the rest.
`agent.Register(ctx, params)` creates or updates the agent's record in the organization's
directory. When you call `client.Agents.Register` with a user access token, the token needs
`admin:agents:write` or `admin`. Organization API keys cannot register agents.

`Agents.Me` returns the agent's capability roles when an agent calls it. A user access token
without `authz:read` gets an empty `Capabilities` list.

#### API-key agents

An agent of the **API key** identity type has one key (`agk_…`), and the key is the credential
of each request. Set `LUMOAUTH_AGENT_API_KEY`, or pass the key in code:

```go
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{APIKey: os.Getenv("LUMOAUTH_AGENT_API_KEY")})
```

The agent makes no token request and has no access token. The SDK sends the key only to
LumoAuth: as the bearer credential of a request, and as the client ID at the token endpoint
when you poll a [user authorization](#ask-a-user-to-authorize-an-agents-action). `Ask`,
capabilities, the budget, usage reports, tool-call receipts, approvals (also `Redeem`) and
the token vault work as for every agent. So do the JIT calls that go to LumoAuth: the tasks,
the permission requests, the JIT token and `Redeem` with a grant ID.

A call that hands the agent's token to another party returns a `ConfigError` and sends
nothing. These calls are `AccessToken`, `Authenticate`, `MCPToken`, `RequestWorkloadGrant`,
`RequestTransactionToken`, `Client().APIConfig`, `JITContext.CallWithEscalation`,
`JITContext.DelegateOnBehalfOf` and the exchanges of `DelegationChain`. An agent that needs
them gets a private key: see [Enroll an agent](#enroll-an-agent). The SDK also refuses a key
that is passed by hand as a subject token, an actor token or an assertion, and a request that
would carry a key to another origin. An API key together with `DPoP`, a client secret or a
private key is a `ConfigError`, because an agent authenticates with one method.

### Track model usage

LumoAuth does not see the model calls of your agent. Its token and cost budgets count only
the usage that the agent reports. `agent.ReportUsage` sends one report. Usage tracking adds
the counts up for you and reports the total from time to time.

Tracking is off by default, and the SDK then reports nothing about model usage by itself.
Switch it on with `ReportUsage: true` in `AgentConfig`, or set `LUMOAUTH_REPORT_USAGE` to `1`
or `true`. Then hand each token count to the agent:

```go
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{ReportUsage: true})
if err != nil {
    return err
}
defer agent.FlushUsage(context.Background()) // report the rest before the process ends

answer, err := model.Chat(ctx, request)
if err != nil {
    return err
}
_ = agent.TrackUsage(ctx, lumoauth.TokensFromUsage(answer), 0)
```

`TrackUsage(ctx, tokens, costUSD)` adds to a pending total. The agent reports the total
during a `TrackUsage` call when 60 seconds have passed since the first usage that is still
pending, or when 100,000 tokens are pending. `FlushUsage` reports the total at once and
returns LumoAuth's answer, or `nil` when nothing is pending.

Usage reporting never stops the work of your agent:

- `TrackUsage` returns no error for a failed report. The total is kept and sent with a later
  report. The next automatic report comes 60 seconds later at the earliest.
- `TrackUsage` returns a `ValidationError` only for a negative count or cost. It does so with
  tracking off too, so that you find the mistake during development.
- `FlushUsage` returns the usual errors. The total is kept after an error. Only a 400 answer
  drops it, because LumoAuth would refuse the same report again.
- With tracking off, `TrackUsage` and `FlushUsage` do nothing and make no request.

`TokensFromUsage` reads the total token count from a model answer and returns 0 when it finds
none. The answer can be a decoded JSON map or a struct of a model SDK. It reads these members,
in this order: `usage.total_tokens`, `usage.input_tokens` plus `usage.output_tokens`,
`usage.prompt_tokens` plus `usage.completion_tokens`, `usageMetadata.totalTokenCount`,
`usage_metadata.total_tokens`, and `usage_metadata.input_tokens` plus
`usage_metadata.output_tokens`. The SDK reads the numbers only. It never reads or sends the
text of a prompt or of an answer.

The answer of a report holds the budget. When the budget is spent, the next
`agent.CheckBudget` returns an error that matches `ErrBudgetExceeded`.
`agent.PendingUsage()` returns the total that is not reported yet.

### Report tool calls

A tool-call receipt tells LumoAuth that your agent made one tool call and how the call was
decided. LumoAuth then holds one audit entry for each call, marked as reported by the agent.
The SDK sends receipts only when you call `ReportToolCalls`.

```go
receipt := lumoauth.NewToolCallReceipt("github__create_issue", lumoauth.ToolDecisionApproved)
receipt.ServerID = "github"
receipt.ArgumentsSHA256 = lumoauth.ArgumentsSHA256(arguments)
receipt.ActionID = decision.ActionID // from agent.Ask: the report is joined to that decision

started := time.Now()
err := runTool(ctx, arguments)
receipt.Duration = time.Since(started)
receipt.Outcome = lumoauth.ToolOutcomeSucceeded
if err != nil {
    receipt.Outcome = lumoauth.ToolOutcomeFailed
    receipt.ErrorCode = "tool_error" // a short code, never the error message
}

recorded, reportErr := agent.ReportToolCalls(ctx, []lumoauth.ToolCallReceipt{receipt})
```

A receipt never holds the arguments or the result of a call. `ArgumentsSHA256` returns the
SHA-256 digest of the canonical JSON of the arguments, so you can match a receipt with a call
without sending the arguments. `ToolCallReceipt` has these fields:

| Field | Meaning |
| --- | --- |
| `Tool` | The tool's name, at most 200 characters. Required |
| `Decision` | `allowed`, `approved`, `denied`, `refused`, `expired` or `blocked` (the `ToolDecision` constants). Required |
| `Outcome` | `succeeded`, `failed` or `not_run` (the `ToolOutcome` constants) |
| `ServerID` | The MCP server or tool group of the tool |
| `Duration` | How long the call ran. It is sent in whole milliseconds. A zero value is sent only when `DurationMeasured` is `true` |
| `ArgumentsSHA256` | The result of `lumoauth.ArgumentsSHA256(arguments)` |
| `AuditID` | The `AuditID` of the `Ask` answer for this call: 16 lower-case hexadecimal characters |
| `ActionID` | The `ActionID` of the `Ask` answer for this call: `act_` and 24 lower-case hexadecimal characters |
| `TaskID` | The task of the call: at most 100 letters, digits, `_`, `.`, `:` or `-` |
| `Traceparent` | The W3C `traceparent` value of this one call, for a report that you send later or in a batch |
| `OccurredAt` | When the call was decided. `NewToolCallReceipt` sets the current time; a zero value is sent as the time of the report |
| `ErrorCode` | A short code for a failed call, at most 64 letters, digits, `_`, `.`, `:` or `-` |

A call with the decision `denied`, `refused`, `expired` or `blocked` did not run. Its outcome
becomes `not_run` when you set none, and `succeeded` or `failed` is a `ValidationError`. Every
receipt is checked before the first request, so a list with one bad receipt sends nothing.

`ReportToolCalls` returns the number of receipts that LumoAuth recorded. It sends a list of
more than 50 receipts in several requests, in order, and an empty list makes no request. It
does not retry and keeps nothing. When a request fails, it returns the count of the requests
before it together with the error. Handle that error apart from the tool call: a failed
report must not change the outcome of the call that it describes.

### Ask a human to approve an action

Before an action that cannot be undone, ask a person. LumoAuth sends a push notification to
the user's phone. `Require` blocks until the user answers.

```go
approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
    TaskID:     "wire-2026-05-07-001",
    Reason:     "Wire $4,500 to vendor INV-7741",
    Impact:     lumoauth.ImpactHigh,
    OnBehalfOf: "ada@acme.com",
    Meta:       map[string]any{"amount": 4500, "vendor": "INV-7741"},
}, nil)

switch {
case errors.Is(err, lumoauth.ErrApprovalDenied):
    return fmt.Errorf("the user declined the transfer")
case errors.Is(err, lumoauth.ErrApprovalTimeout):
    return fmt.Errorf("nobody answered in time")
case errors.Is(err, lumoauth.ErrApprovalNotDelivered):
    return fmt.Errorf("no phone got the request; ask the user to check their email")
case err != nil:
    return err
}
// Approved, and one use is counted: approval.Redemption.Use is 1. Run the action now.
```

The impact levels are `ImpactLow`, `ImpactMedium` (the default), `ImpactHigh` and
`ImpactCritical`. `Require` polls every 1.5 seconds for up to 125 seconds. Change this with
`&lumoauth.WaitOptions{PollInterval: ..., Timeout: ...}`. `ExpiresIn` sets the life of the
request in seconds (LumoAuth's default is 120), and `Require` then waits for that long and
5 seconds more, so that it reads an answer of the last second.

After the approval, `Require` redeems one use of it with one more request, and returns only
when LumoAuth counted that use. An approval with one use therefore runs the action once, also
when two processes hold the same approval. The result carries the redemption in `Redemption`.

Leave `OnBehalfOf` empty to ask the agent's owner. The owner answers in the portal, and
needs no phone. `OnCreated` gives you the page where the owner answers, before the wait starts:

```go
approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
    TaskID: "email-summary-doc-001",
    Reason: "Email the summary of doc-001 to the finance team",
}, &lumoauth.WaitOptions{
    OnCreated: func(created lumoauth.ApprovalResult) {
        fmt.Println("Approve here:", created.ApprovalURL) // created.Delivery holds "inbox"
    },
})
```

`ApprovalURL` is the page where the owner answers after signing in. The address holds no
credential, so your agent can show it. `Create` returns the same result without waiting.

`Require` returns a result only when a person approved and LumoAuth counted the use. For every
other outcome the result is `nil` and the call returns an error, so the action cannot run by
mistake:

| Outcome | Error |
| --- | --- |
| The person denied the request | matches `ErrApprovalDenied` |
| LumoAuth answered with a status that is not in the list of this SDK version, or with none | matches `ErrApprovalDenied`; the message names the status |
| The request expired, or the wait ended while it was still pending | matches `ErrApprovalTimeout` |
| No push device got the request | matches `ErrApprovalNotDelivered` |
| Too many approval requests of the agent are still pending | matches `ErrTooManyPendingApprovals` and `ErrRateLimited`; `errors.As` finds a `*PendingApprovalsError` |
| The use is over a limit that your organization set | matches `ErrLimitExceeded` and `ErrRateLimited`; `errors.As` finds a `*LimitError` |
| LumoAuth refused the redemption | an `*APIError` whose code is the reason, for example `grant_used` |
| LumoAuth refused a call, or could not be reached, or the context was cancelled | the usual errors (`ErrAPI`, `ErrNetwork`) |

The `*ApprovalError` of a denial or a timeout carries the last answer in its `Approval` field.
Its `Status` tells an expired request from a wait that ended.

To get the outcome as a value, call `RequestAndWait`. It creates the request, waits, and
returns the last status: `approved`, `denied`, `expired`, or `pending` when the wait ended
first. It does not redeem a use. You must check the result yourself:

```go
result, err := agent.Approvals.RequestAndWait(ctx, params, nil)
if err != nil {
    return err // no outcome: the action must not run
}
if !result.Approved() {
    return fmt.Errorf("not approved: %s", result.Status)
}
```

`RequestAndWait` returns an error where no outcome exists: the request was not delivered,
LumoAuth refused a call or could not be reached, or the status is one that the SDK does not
know. `Approved()` is true only for the exact status `approved`.

To create the request in one process and read the answer in another, call `Create`, then
`Wait` or `Status`:

```go
pending, err := agent.Approvals.Create(ctx, params)
if err != nil {
    return err
}
// ... later, or from another process:
result, err := agent.Approvals.Wait(ctx, pending.Token, nil)
if err != nil {
    return err
}
if !result.Approved() {
    return fmt.Errorf("not approved: %s", result.Status)
}
```

#### Approve one exact call

An approval of a sentence does not say which call it covers. Give `Require` the call itself,
and the approval holds for that call only:

```go
args := map[string]any{"to": "cfo@acme.com", "subject": "Q4 summary"}

_, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
    TaskID: "email-q4-summary",
    Reason: "Email the Q4 summary to the CFO",
    Call:   &lumoauth.ActionCall{Name: "send_email", Arguments: args},
}, nil)
if err != nil {
    return err // not approved, or not redeemed: do not send the email
}
sendEmail(args)
```

The SDK computes the digest of the call and sends it with the request as `call_sha256`. After
the approval it redeems one use with the same digest. LumoAuth refuses a redemption for
another name or other arguments with `call_mismatch`, and a second one with `grant_used`.
`lumoauth.CallDigest(name, arguments)` returns the digest. LumoAuth computes the same value:
the SHA-256 of the canonical JSON (RFC 8785) of `{"arguments": ..., "name": ...}`. The order
of the keys does not change it. A name has at most 128 characters, and the arguments are a
JSON object. Write an amount of money as a string, because a number has more than one
spelling.

You can also state the action as facts in `AuthorizationDetails`: a type, an amount, a
currency, a number of uses. The person sees the facts on the approval card. `Require` then
redeems with the amount and the currency of the facts, unless `Call` is set:

```go
approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
    TaskID:     "refund-order-8841",
    Reason:     "The customer reported a damaged item in order 8841",
    Impact:     lumoauth.ImpactHigh,
    OnBehalfOf: "ada@acme.com",
    AuthorizationDetails: map[string]any{
        "type": "refunds", "actions": []string{"create"}, "identifier": "order_8841",
        "amount": "50.00", "currency": "USD",
    },
}, nil)
if err != nil {
    return err // do not create the refund
}
createRefund()
```

Write an amount as a string, because LumoAuth refuses a JSON number. An approval can be
redeemed once, or `max_uses` times when the facts name a number.

#### Redeem a use yourself

Set `NoRedeem` when the approval has more than one use, or when another process runs the
action. `Require` then returns after the approval, and you call `Redeem` right before each
run:

```go
approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
    TaskID:               "refund-batch-12",
    Reason:               "Three refunds of at most 50.00 USD for batch 12",
    AuthorizationDetails: map[string]any{"type": "refunds", "amount": "50.00", "currency": "USD", "max_uses": 3},
}, &lumoauth.WaitOptions{NoRedeem: true})
if err != nil {
    return err
}
for _, order := range orders {
    _, err := agent.Approvals.Redeem(ctx, approval.Token, lumoauth.RedeemApprovalParams{
        Amount: order.Amount, Currency: "USD",
    })
    if err != nil {
        return err // not redeemed: do not create this refund
    }
    createRefund(order)
}
```

`Redeem` returns a result only when LumoAuth answered 200 with `redeemed` set to `true`. Every
other answer is an error, and the action must not run. The code of an `*APIError` names the
reason: `not_approved`, `call_mismatch`, `amount_mismatch`, `grant_used`, `grant_not_active`,
`call_required`, `amount_required` or `limit_exceeded`. Read it with `lumoauth.ErrorCode(err)`.
`RedeemApprovalParams` takes the digest (`CallSHA256`) or the call itself (`Call`).
The SDK sends one request and never repeats it, because a second request spends a second use.
`Status` returns `MaxUses`, `UsesRemaining` and `RedeemableUntil` of an approval.

#### Limits and waiting requests

LumoAuth answers 429 when a use is over a limit that your organization set, and when too many
approval requests are still pending. Both errors match `ErrRateLimited`, and each carries its
own details. The message is the explanation that LumoAuth wrote. The SDK does not repeat the
request.

```go
var limit *lumoauth.LimitError
var waiting *lumoauth.PendingApprovalsError
switch {
case errors.As(err, &limit):
    // limit.Limit holds the rule and its counts; limit.RetryAfter is the time until the
    // window starts again (0 for a limit per task).
    log.Printf("limit %v reached: %s", limit.Limit["limit_id"], limit.Message)
case errors.As(err, &waiting):
    log.Printf("%d of %d requests are pending", waiting.Pending, waiting.MaxPending)
}
```

Some requests never reach a phone. The SDK reports them as follows:

- If the user has no enrolled push device, the server sends them an email notice. The email
  has no approval link, so nobody can approve the action in this call. `Create` returns a
  result with the status `lumoauth.ApprovalEmailFallbackSent` and an empty `Token`. There is
  nothing to poll. `Require` does not poll either. It returns an `*ApprovalError` with the
  code `APPROVAL_NOT_DELIVERED` and the reason `email_fallback_sent`. The server gives the
  same answer for an unknown user, so the endpoint does not reveal who has an account.
- If the user has no device and the email could not be sent, the server answers 428.
  `Create` and `Require` both return an `*ApprovalError` with the code
  `APPROVAL_NOT_DELIVERED` and the reason `no_enrolled_device`.

Neither case counts as approval. Tell the user to check their email or to enrol a device:

```go
var approvalErr *lumoauth.ApprovalError
if errors.As(err, &approvalErr) && approvalErr.Code == lumoauth.CodeApprovalNotDelivered {
    switch approvalErr.Reason {
    case lumoauth.ApprovalReasonEmailFallbackSent:
        // An email notice went out. Ask the user to enrol a device, then try again.
    case lumoauth.ApprovalReasonNoEnrolledDevice:
        // Nothing reached the user. Ask them to enrol a device.
    }
}
```

A portal test token cannot create approvals. The server answers 403
`test_token_not_accepted`.

### Just-in-Time permissions

JIT permissions give an agent narrow, short-lived access for one task. Closing the task
revokes every token that was issued for it.

```go
jit, err := lumoauth.NewJITContext(agent)
if err != nil {
    return err
}
defer jit.Close(ctx) // completes the task and revokes its tokens

if _, err := jit.CreateTask(ctx, lumoauth.CreateTaskParams{Name: "Analyse Q4 report"}); err != nil {
    return err
}

result, err := jit.RequestPermission(ctx, map[string]any{
    "type":       "file_access",
    "actions":    []string{"read"},
    "identifier": "report_q4.pdf",
}, &lumoauth.RequestPermissionOptions{Justification: "The user asked for a Q4 summary"})
if err != nil {
    return err
}
if result.Approved() {
    token, err := jit.Token(ctx, result.RequestID)
    if err != nil {
        return err
    }
    resp, err := jit.Call(ctx, token, http.MethodGet, "https://files.example.com/report_q4.pdf", nil)
    // ... use resp, then close resp.Body
}
```

How a request is decided:

- LumoAuth approves low-risk requests at once.
- A higher-risk request stays pending until a person reviews it. `RequestPermission` polls every
  5 seconds for up to 5 minutes. Set `NoWait: true` to return at once and poll with `Status`.
- If the result is still pending after the wait, the wait timed out. It is not a denial.
- A JIT token lasts 300 seconds by default (`JitDefaultTTL`). Set `TTL` to ask for up to
  900 seconds (`JitMaxTTL`).

`CallWithEscalation` handles the request for you. When a resource answers 403 with an
`Insufficient-Authorization-Details` header, it requests the permission that the header names,
gets a JIT token and retries once. The API writes that header, so you say which permissions the
agent may request:

```go
resp, err := jit.CallWithEscalation(ctx, http.MethodGet, "https://api.example.com/reports/q4", nil,
    &lumoauth.RequestPermissionOptions{
        AllowedOrigins: []string{"https://api.example.com"}, // may get the agent's token
        AllowedDetails: []map[string]any{
            {"type": "file_access", "actions": []string{"read"}, "identifier": "report_q4"},
        },
    })
```

- The first request carries the agent's token. It goes to LumoAuth, and to the origins in
  `AllowedOrigins`. A URL with another origin is a `ValidationError`, and nothing is sent.
- An entry of `AllowedOrigins` is an exact origin without a path, with `https`, or `http` for a
  loopback host. Write the list in your code. Never build it from the URL of the call, because
  that URL can come from a model or from the result of a tool.
- `AllowedDetails` allows a permission that is no broader than one entry. The type is the same,
  and every action and location is in the entry's list. Every other member, such as the
  identifier or an amount, is equal.
- The permission and the entry must have the same members. A permission without a member that
  the entry names, or with one that it does not name, is refused. `"*"` is not a wildcard here.
- `AllowDetails` is a function in its place. It gets the requested permission and the origin of
  the API and returns a `bool`. Use it for other rules, such as a largest amount.
- Without either, such a 403 is a `ConfigError`. A permission that is not allowed is an error
  that matches `ErrPermissionDenied`. Nothing is requested in both cases.
- The URL must be `https`, or `http` on a loopback host. A redirect comes back as the answer.

To act for a user, call `jit.DelegateOnBehalfOf(ctx, userToken)` before you create the task.
The JIT tokens then name both the user and the agent.

#### Redeem a grant before the action

A valid JIT token shows that the action was approved. It does not show whether the action was
done already, because an API that only verifies the token accepts it again until it expires.
`Redeem` asks LumoAuth to count one use. The code that runs the action calls it right before
it acts. That code is your API or MCP server, with the JIT token that arrived with the call:

```go
// In the API that received the JIT token. The client needs no credential of its own.
client, err := lumoauth.New(lumoauth.WithOrgID("acme-corp"), lumoauth.WithoutCredential())
if err != nil {
    return err
}
_, err = client.Jit.Redeem(ctx, lumoauth.RedeemGrantParams{
    Token: jitToken,
    Call:  &lumoauth.ActionCall{Name: "create_refund", Arguments: args},
})
if err != nil {
    return err // not redeemed: do not create the refund
}
createRefund(args)
```

The JIT token is the credential of that request. The SDK sends it to LumoAuth only, and sends
no credential of the client with it. Code that runs beside the agent uses the second form: the
agent's own credential and the grant ID of the token answer.

```go
token, err := agent.Jit.Token(ctx, result.RequestID) // token.GrantID names the grant
if err != nil {
    return err
}
_, err = agent.Jit.Redeem(ctx, lumoauth.RedeemGrantParams{
    GrantID: token.GrantID, Amount: "50.00", Currency: "USD",
})
```

`JITContext.Redeem` makes the same request with the same parameters.

State the call (`Call` or `CallSHA256`) when the grant is bound to one, and the amount with
its currency when the grant carries an amount. `Redeem` returns a result only when LumoAuth
answered 200 with `redeemed` set to `true`. Every other answer is an error: the code of an
`*APIError` is the reason (`call_required`, `amount_required`, `call_mismatch`,
`amount_mismatch`, `grant_used`, `grant_not_active`), and a use over a limit is a `*LimitError`.
The SDK sends one request and never repeats it.

A task can be one step of a task that is open. Pass the ID of the open task as `ParentTaskID`,
and the audit trail shows the step below its parent. An orchestrator that starts another agent
passes its own task ID to that agent for this purpose:

```go
step, err := jit.CreateTask(ctx, lumoauth.CreateTaskParams{
    Name:         "Fetch the Q4 report",
    ParentTaskID: parentTaskID,
})
// step.ParentTaskID and jit.ParentTaskID() hold the parent that LumoAuth stored.
```

LumoAuth answers with an error when the parent is not an open task of your organization.

People who review JIT requests use `client.Jit.Pending(ctx)`. This needs a user access token
with the `jit:approve` scope. An agent's own token cannot call it.

### Ask a user to authorize an agent's action

An agent can ask a named user for authorization while the user is somewhere else. The user
gets the request on a device and answers it there. For some requests a reviewer answers too.
After the approval, the agent collects a short-lived JIT token for the one action. This is
CIBA with the agent as the initiator.

```go
token, err := agent.RequireUserAuthorization(ctx, lumoauth.UserAuthorizationParams{
    LoginHint: "ada@acme.com",
    AuthorizationDetails: map[string]any{
        "type":       "email_access",
        "actions":    []string{"send"},
        "identifier": "board@acme.com",
    },
    BindingMessage: "Send Q3 report to board list",
}, nil)
if err != nil {
    return err // not approved: nothing may be sent
}
// token.AccessToken is the JIT token for this one action.
```

`RequireUserAuthorization` returns a token only when the request was approved and LumoAuth
issued one. Every other outcome is an error and a `nil` token:

| Outcome | Error |
| --- | --- |
| The user or a reviewer denied the request | matches `ErrApprovalDenied` |
| The request expired, at LumoAuth or by the `expires_in` of the start answer | matches `ErrApprovalTimeout` |
| LumoAuth refused the request, or the connection failed | `APIError`, `NetworkError` |
| The parameters are not valid | `ValidationError`, before any request |

The parameters need exactly one of `LoginHint` and `IDTokenHint`. `AuthorizationDetails` is one
object with a non-empty string `type`: a `map[string]any`, a struct with JSON tags, or a list
that holds exactly one such object. `BindingMessage` is at most 255 characters.
`RequestedExpiry` and `RequestedTTL` are seconds, and zero leaves the choice to LumoAuth.

To show progress, pass `&lumoauth.UserAuthorizationOptions{OnPending: func(description string) { ... }}`.
The description is LumoAuth's text for a request that is still open. It names who has not
answered yet: the user or a reviewer.

To run the two steps yourself, call `agent.StartUserAuthorization` and then
`agent.PollUserAuthorization(ctx, start.AuthReqID)` every `start.Interval` seconds. A poll
returns the status `pending` or `slow_down` as a value, and you add 5 seconds to the interval
after `slow_down`. A poll returns the token with the status `complete`. An `auth_req_id` works
for one token, so do not poll again after that. The token is for the one request: the SDK
does not keep it, and there is no refresh token.

An application that signs a person in on another device uses
[`Auth.BackchannelAuthorize`](#ask-a-person-to-approve-a-sign-in-on-their-phone-ciba)
instead.

### Act on behalf of a user (delegation)

With delegation, an agent can call APIs as "agent X acting for user Y". It uses OAuth token
exchange (RFC 8693). An agent never starts a sign-in: the person signs in to an **application**
of your organization, the application redeems the code, and the agent exchanges the person's
access token. `DelegationChain` manages the whole flow for one session ID per user.

```go
chain, err := lumoauth.NewDelegationChainForApplication(agent, lumoauth.DelegationApplication{
    ClientID:      os.Getenv("LUMOAUTH_CLIENT_ID"),     // the application, never the agent's agt_… ID
    ClientSecret:  os.Getenv("LUMOAUTH_CLIENT_SECRET"), // empty for a public application
    RedirectURI:   "https://app.example.com/agent/callback", // registered on the application
    OfflineAccess: true, // a refresh token: to renew the person's token and to revoke
})

// 1. Send the person to sign in to the application. The URL asks for openid, the scopes and
//    offline_access, with a PKCE S256 challenge that the chain keeps.
consentURL, err := chain.ConsentURL("session-1", []string{"documents:read"}, "")

// 2. Your callback receives ?code=…&state=…. Compare the state with chain.ConsentState, then
//    let the application redeem the code (its client ID, its secret and the PKCE verifier).
err = chain.HandleConsentCallback(ctx, "session-1", code)

// 3. Call an API as the agent acting for the user. The exchange happens when needed.
var out map[string]any
err = chain.Do(ctx, "session-1", http.MethodGet, "/orgs/acme-corp/api/v1/documents", nil, &out)

// The delegated token goes to LumoAuth only. For another API, list its origin.
err = chain.Do(ctx, "session-1", http.MethodGet, "https://api.example.com/documents", nil, &out,
    lumoauth.WithAllowedOrigins("https://api.example.com"))

// Hand the delegation to a sub-agent. A chain holds at most 5 actors (MaxDelegationDepth).
subToken, err := chain.DelegateToSubAgent(ctx, "session-1", subAgentToken, "documents:read")

// End the delegation: the application revokes the person's refresh token, which ends every
// delegated token of that grant.
err = chain.Revoke(ctx, "session-1")
```

The scopes must be allowed for the application and held by the agent as capabilities: the
delegated token gets what the agent asks for, the agent's capabilities and the person's token
have in common. The agent also needs **May act on behalf of users**.

If your application signs the person in itself, register its tokens with
`chain.SetUserTokens(sessionID, tokenResponse)` and skip the consent step. With the refresh
token, the chain renews the person's token as the application and `Revoke` ends the grant.
`chain.SetUserToken(sessionID, accessToken)` takes an access token alone: the delegation then
lasts as long as that token, and `Revoke` can only forget the session. `Revoke` then returns
an error that matches `lumoauth.ErrDelegationNotRevoked`, because the grant at LumoAuth still
stands; revoke the person's refresh token where it is held, with `client.Auth.Revoke` and the
application's credentials. `chain.Forget(sessionID)` drops a session without any request.

`NewDelegationChain(agent, redirectURI)` is deprecated: its consent flow used the agent's
client ID, which LumoAuth refuses ("Unknown Application"). With an agent's `agt_…` ID its
`ConsentURL` and `HandleConsentCallback` return a `ConfigError`. Its exchange and
`SetUserToken` keep working. For your own flow, `client.Delegation.ApplicationConsentURL`
builds the same URL as `ConsentURL` from explicit parameters.

**Bind the token to an API.** Pass the URL of the API that will receive the token as an
RFC 8707 resource indicator. It becomes the token's `aud` claim. Without it, the delegated
token is bound to the acting agent's own ID.

```go
token, err := chain.ExchangeForResource(ctx, "session-1", "https://api.example.com", "documents:read")
```

LumoAuth does not set `aud` from the `audience` parameter. Send one resource URL per exchange.

**Low-level token exchange.** `client.Auth.TokenExchange` sends the request directly:

```go
resp, err := client.Auth.TokenExchange(ctx, lumoauth.TokenExchangeParams{
    SubjectToken:     userIDToken,
    SubjectTokenType: lumoauth.TokenTypeIDToken,
    ActorToken:       agentToken,
    Resource:         "https://api.example.com",
    Scopes:           []string{"documents:read"},
})
```

Declare what kind of token you send. The server rejects a token that does not match its
declared type.

| Constant | Use it for |
| --- | --- |
| `TokenTypeAccessToken` (default) | An access token issued by LumoAuth |
| `TokenTypeJWT` | An `at+jwt` access token, or a JWT for a workload identity from outside LumoAuth |
| `TokenTypeIDToken` | An OpenID Connect ID token |
| `TokenTypeRefreshToken` | A refresh token. It is not accepted as the subject when an agent acts for a user. |

The subject of an exchange must still be active. A deactivated or blocked user, or a
suspended agent, gets `invalid_grant`. A JIT task token is never accepted as the subject.

Delegated tokens carry an `act` claim that records the chain. `lumoauth.ParseActorChain(token)`
reads it for logs and audit. It does not verify the signature, so never use it to decide
access.

### Use tokens of other services (token vault)

The token vault keeps tokens of other services (GitHub, Google, Slack, …) for your
organization and for the people who linked their accounts. An agent asks for a live token of a
connection that allows it:

```go
connections, err := agent.ListConnections(ctx)
// Each AgentConnection has ConnectionID, Name, Provider, UserDelegated, MachineGrantStatus, …

token, err := agent.GetConnectionToken(ctx, "conn_1f3a9c2b7d8e4a5f6b0c1d2e",
    lumoauth.ConnectionTokenParams{UserID: "ada@acme.com"}) // for a user-delegated connection
if apiErr, ok := lumoauth.AsAPIError(err); ok && apiErr.Code == lumoauth.VaultGrantNotFound {
    // The person has not linked the account yet.
}
req.Header.Set("Authorization", token.Header())
```

LumoAuth renews the token when needed; the refresh token never leaves LumoAuth. For a person's
connection, the agent must be allowed to act on behalf of users, and the person must have
allowed this agent on their grant. Refusals keep the server's code: `VaultGrantNotFound`
(matches `ErrNotFound`), `VaultAgentNotAllowed` and `VaultDelegationNotAllowed` (match
`ErrPermissionDenied`), `grant_revoked`, `grant_expired` and `refresh_failed` (409), and
`budget_exceeded`. Printing a `ConnectionToken` with `fmt` or `log/slog` never shows the token,
so do not log `AccessToken` yourself. Set `Traceparent` in `ConnectionTokenParams` to put the
audit entry into your trace.

### Get a token for an MCP server

An MCP server that is secured by LumoAuth accepts only tokens issued for it. Exchange the
agent's token for one:

```go
token, err := agent.MCPToken(ctx, "https://mcp.example.com/mcp")
```

Pass the Resource URI that the MCP server is registered with. It is the server's https
URL. The SDK sends it as the RFC 8707 `resource` parameter, and LumoAuth sets the token's
`aud` to it. A plain `http` URL works only for localhost and private hosts. An ID such as
`urn:mcp:financial-data` cannot be bound to a server, so the SDK returns a
`ValidationError` before it sends the request.

The token names exactly one MCP server, and it works only at that server. LumoAuth's own
API refuses it. An MCP server that is registered with "Require DPoP" accepts only tokens
that are bound to a key. Give the agent a DPoP signer and the same call returns one; see
[Bind tokens to a key with DPoP](#bind-tokens-to-a-key-with-dpop).

With a plain `Client`, call `client.Mcp.Token(ctx, serverID, subjectToken)`. Pass an empty
`subjectToken` to exchange the client's own bearer token. `TokenDetailed` returns the full
response, including `TokenType` (`Bearer` or `DPoP`).

### Connect to an MCP server with the official MCP Go SDK

`lumoauth.NewMCPTransport` is an `http.RoundTripper` for the official MCP Go SDK
(`github.com/modelcontextprotocol/go-sdk`). It adds the agent's MCP token to each request; it
is not a second MCP client:

```go
transport, err := lumoauth.NewMCPTransport(agent, lumoauth.MCPTransportOptions{
    Resource: "https://mcp.example.com/mcp", // the registered Resource URI; "" = read it from the server
})
if err != nil {
    return err
}
client := mcp.NewClient(&mcp.Implementation{Name: "invoice-agent", Version: "1.0.0"}, nil)
session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
    Endpoint:   "https://mcp.example.com/mcp",
    HTTPClient: transport.Client(),
}, nil)
```

The transport:

- gets the token with `agent.Mcp` (a token exchange for the resource), keeps it and renews it
  60 seconds before it expires;
- adds the token only to requests for the resource's origin and path, never to another server;
- sends a DPoP-bound token (`AgentConfig.DPoP`) with the DPoP scheme and a new proof for each
  request, and sends the request again once when the server asks for a DPoP nonce;
- reads the protected resource metadata (RFC 9728) once when the server answers 401 with a
  `resource_metadata` address, which must be on the server's own origin. Without `Resource`, it
  learns the resource from there, and the resource must be the address that you called. Set
  `Resource` for a server that is registered with a shorter address, such as its origin. The
  transport sends no token when the metadata names another resource, or does not list the
  agent's organization as an authorization server. A configured `Resource` that differs from
  the server's is a `ConfigError`;
- sends a request again once with a new token after a 401, and returns the second 401 as it is.

A 403 (`insufficient_scope`) comes back unchanged: the agent's token already holds every scope
that its capabilities cover. The transport adds no dependency to this module.

### Workload Authorization Grant: tokens at another authorization server

An agent often needs a token from an authorization server that is not its own, for example the
one in front of a partner's MCP server. With a
[Workload Authorization Grant](https://docs.lumoauth.dev/agents/workload-authorization-grant)
the agent needs no client registration and no secret there. LumoAuth signs a short statement
that names the agent, the grant. The other authorization server trusts your organization and
gives the agent an access token for the grant.

The agent makes two calls:

```go
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
if err != nil {
    return err
}

// 1. Ask LumoAuth for a grant for that authorization server
grant, err := agent.RequestWorkloadGrant(ctx, "https://auth.tickets.example")
if err != nil {
    return err
}

// 2. Present the grant there and get an access token for one resource
token, err := agent.RedeemWorkloadGrant(ctx, lumoauth.RedeemWorkloadGrantParams{
    Grant:         grant,
    Resource:      "https://tickets.example/mcp",
    TokenEndpoint: "https://auth.tickets.example/oauth/token",
})
if err != nil {
    return err
}
accessToken := token.AccessToken
```

Before the first call works, an administrator does two things in the portal under
**AI Agents → Agents → Agent platforms**: lists the authorization server with the agents that get a grant
for it, and switches **Issue grants for your own agents** on.

The second argument of `RequestWorkloadGrant` is the issuer identifier of the other
authorization server. Pass it exactly as it is listed in the portal. A trailing slash counts.
More arguments ask for some of the scopes that are listed for that server:
`agent.RequestWorkloadGrant(ctx, audience, "tickets:read")`. Without them the grant carries all
of them. The call returns a `*WorkloadGrant` with `Grant`, `ExpiresIn`, `Scope` and `Audience`.
Printing a `WorkloadGrant` with `fmt` or `log/slog` never shows the grant, so do not log `Grant`
yourself.

`RedeemWorkloadGrant` sends the grant with one `Resource`, the API or MCP server that the token
is for. Set `Grant` to the answer of the first call, or `Assertion` to the grant as a string.
The grant is the only credential of this call. The SDK sends no client ID, no secret and no API
key with it. `TokenEndpoint` is the token endpoint of the other authorization server, an
absolute URL that starts with `https://` in lower case. The SDK refuses a URL with a fragment,
with a user name or password in it, or with white space, before it sends anything. The SDK
sends the grant to that URL only and does not follow a redirect. Without `TokenEndpoint` the
grant goes to the token endpoint of your own organization. The call returns a `*TokenResponse`.

A grant is valid for a few minutes and works once. The answer never holds a refresh token. When
the access token expires, request a new grant and redeem it.

Three things to know:

- Use the agent's normal token. LumoAuth refuses a grant request that comes with a
  scope-narrowed agent token (`AgentConfig.Scopes`, or `agent.Authenticate(ctx, scopes...)`).
- An agent that was created with `AgentConfig.DPoP` sends a DPoP proof with both calls, and the
  access token is bound to the agent's key when the other server supports DPoP. Check
  `token.TokenType` and send the token with `signer.AuthorizeRequest(req, token.AccessToken)`
  when it is `"DPoP"`.
- LumoAuth answers `invalid_target` when the authorization server is not listed or the agent is
  not named for it, and `invalid_scope` for a scope that is not listed. Both are an `*APIError`
  with that `Code` (`lumoauth.ErrorCode(err)`).

On a plain client the same calls are `client.Auth.RequestWorkloadGrant(ctx, params)`, which
takes the agent's access token in `RequestWorkloadGrantParams.SubjectToken`, and
`client.Auth.RedeemWorkloadGrant(ctx, params)`. A client with `WithDPoP(signer)` sends a DPoP
proof with both.

**Your organization as the authorization server.** When your organization accepts the agents of
another platform (the platform is registered under **AI Agents → Agents → Agent platforms**), an agent of
that platform redeems its grant at your token endpoint. With this SDK that is
`client.Auth.RedeemWorkloadGrant(ctx, params)` on a client that is configured for your
organization, without `TokenEndpoint`. `lumoauth.New(lumoauth.WithOrgID("acme-corp"),
lumoauth.WithoutCredential())` is enough for it.

### Transaction tokens: carry the user through a call chain

A transaction token carries the user, the scope, the purpose and the requesting workload from
the entry service of a call chain to the internal services behind it. The entry service
exchanges the token of the incoming request for a transaction token, which lasts 300 seconds.
Each internal service verifies the token locally. Your organization switches transaction
tokens on in its settings, and the application needs token exchange.

The entry service requests the token:

```go
client, err := lumoauth.New(lumoauth.WithClientCredentials(clientID, clientSecret))
if err != nil {
    return err
}
txn, err := client.Auth.RequestTransactionToken(ctx, lumoauth.TransactionTokenParams{
    SubjectToken: incomingAccessToken,
    Purpose:      "schedule-meeting",
    Scopes:       []string{"calendar:read"}, // optional: some of the scopes of the incoming token
})
if err != nil {
    return err
}
// Pass txn.Token to the internal services, for example in a Txn-Token header.
```

An agent makes the same call as itself: `agent.RequestTransactionToken(ctx, params)`. The
subject token is an access token by default. Set `SubjectTokenType` to `TokenTypeIDToken` or
`TokenTypeJWT` for another kind; a refresh token is not accepted. `Purpose` is 1 to 64
printable ASCII characters without a space. A transaction token is not an access token, and
the SDK never sends it in an `Authorization` header.

An internal service verifies the token:

```go
claims, err := lumoauth.VerifyTransactionToken(ctx, r.Header.Get("Txn-Token"),
    lumoauth.TransactionTokenVerifyOptions{OrgID: "acme-corp"})
if err != nil {
    http.Error(w, "forbidden", http.StatusForbidden)
    return
}
// claims.Transaction, claims.Subject, claims.Purpose, claims.Scope,
// claims.RequestingWorkload, claims.RequestingIP
```

`VerifyTransactionToken` checks the token type (`txn_token+jwt`), the algorithm, the signature
with your organization's keys, the issuer, the audience (the issuer followed by `/txn`) and the
times, with 60 seconds of leeway. No option switches a check off. A failed check is a
`ValidationError` with a `Reason`, and the claims are `nil`. When the options name no
organization, the function reads `LUMOAUTH_CUSTOM_DOMAIN`, or `LUMOAUTH_ORG_ID` with
`LUMOAUTH_URL`. `VerifyAccessToken` refuses a transaction token, and `VerifyTransactionToken`
refuses an access token.

### Cross App Access: identity assertions (ID-JAG)

With Cross App Access, an application gets an access token for another application's API
without a second consent screen. The application first exchanges the user's ID token for an
identity assertion at the identity provider. It then presents the assertion at the
authorization server of the other application. LumoAuth takes both roles, and an organization
switches each one on in its settings.

Request the assertion at the organization that signed the user in:

```go
client, err := lumoauth.New(lumoauth.WithClientCredentials(clientID, clientSecret))
if err != nil {
    return err
}
assertion, err := client.Auth.RequestIdentityAssertion(ctx, lumoauth.RequestIdentityAssertionParams{
    IDToken:  tokens.IDToken,
    Audience: "https://auth.wiki-app.example.com", // the issuer of the other authorization server
    Scopes:   []string{"mcp:read"},
})
```

`Audience` is sent exactly as you give it. Use the issuer as the discovery document of the
other authorization server publishes it: a trailing slash and the letter case count.
`Resource` optionally names the one API or MCP server that the token is for.

Present the assertion at the other organization, with the credentials that your application
has there:

```go
wiki, err := lumoauth.New(
    lumoauth.WithOrgID("wiki-app"),
    lumoauth.WithClientCredentials(wikiClientID, wikiClientSecret),
)
if err != nil {
    return err
}
tokens, err := wiki.Auth.RedeemIdentityAssertion(ctx, lumoauth.RedeemIdentityAssertionParams{
    Assertion: assertion.Assertion,
})
```

An assertion lasts five minutes and works once. The SDK keeps no assertion, and it sends one
a second time only when the server asks for a DPoP nonce. The answer holds no refresh token.
When the access token expires, request a new assertion and redeem it. With `WithDPoP` on the
client, the access token is bound to the key.

Both calls need the client credential of your application: `WithClientCredentials` on the
client, or `ClientAuth` in the parameters for a client assertion or an attestation. A call
without one is a `ConfigError` before any request.

### Sign in without a secret: private key JWT

An agent registered with the **Private key JWT** identity type has no client secret. Whenever
it needs a token, it signs a short-lived JWT (a client assertion, RFC 7523) with its private
key. Only the public key is registered:

```go
signer, err := lumoauth.GenerateClientAssertionSigner("ES256", "agent-2026-11")
pemData, err := signer.PrivateKeyPEM() // keep it in your secret store
jwks, err := signer.JWKS()             // register this on the agent

signer, err = lumoauth.LoadClientAssertionSigner(os.Getenv("LUMOAUTH_AGENT_PRIVATE_KEY"),
	lumoauth.ClientAssertionOptions{KeyID: "agent-2026-11"})
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{ClientID: "agt_0123456789abcdef", PrivateKey: signer})
token, err := agent.Authenticate(ctx)
```

Every token request carries a new assertion: `iss` and `sub` are the agent ID, `aud` is the
organization's issuer identifier, `exp` is 60 seconds ahead and `jti` is random. The signer
works with ECDSA (P-256, P-384, P-521), Ed25519 and RSA keys, and RSA keys can use PS256 to
PS512 through `ClientAssertionOptions.Algorithm`. `Auth.ClientCredentialsWithAssertion` sends
an assertion on a plain client. An application that holds only its private key builds that
client with `WithoutCredential()`:

```go
client, err := lumoauth.New(lumoauth.WithOrgID("acme-corp"), lumoauth.WithoutCredential())
issuer, err := client.Issuer() // the assertion's aud
assertion, err := signer.Assertion(clientID, issuer)
token, err := client.Auth.ClientCredentialsWithAssertion(ctx, clientID, assertion)
```

### Sign in with the workload's identity: attestation

An agent that runs on a platform which issues OIDC tokens (GitHub Actions, Kubernetes, AWS,
Google Cloud, Azure, SPIFFE) needs no secret at all. Register the agent with the **Workload**
identity type and its binding, then trade the platform's token for an agent access token:

```go
token, err := os.ReadFile("/var/run/secrets/tokens/lumoauth") // the platform's OIDC token
result, err := lumoauth.AttestWorkload(ctx, lumoauth.AttestWorkloadOptions{
    AgentID:          "agt_7f3c2a19b84e5d60",
    AttestationToken: strings.TrimSpace(string(token)),
    Scopes:           []string{"reports:read"}, // optional: some of the agent's capabilities
})
if err != nil {
    return err // a rejected token matches ErrAuthentication (401 attestation_rejected)
}
client, err := lumoauth.New(lumoauth.WithAccessToken(result.AccessToken))
```

`AttestWorkload` needs no LumoAuth credential: it reads the address from its options or from
`LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` and `LUMOAUTH_CUSTOM_DOMAIN`, and it never sends an API key.
`client.Agents.Attest(ctx, params)` does the same with an existing client. The token lives 15
minutes (`result.ExpiresIn`); attest again for a new one. `result.Identity` holds the provider,
subject and issuer that LumoAuth verified. Set `DPoP` (or `WithDPoP` on the client) to bind the
token to a key: the request then carries a proof and `result.TokenType` is `DPoP`.

### Bind tokens to a key with DPoP

DPoP (RFC 9449) binds a token to a private key that only the agent holds. A stolen token is
then useless without the key. Generate a signer and pass it to the agent:

```go
signer, err := lumoauth.NewDPoPSigner() // a fresh P-256 key, ES256 proofs
agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{DPoP: signer})

mcpToken, err := agent.MCPToken(ctx, "https://mcp.example.com/mcp") // bound to the key

req, _ := http.NewRequestWithContext(ctx, "POST", "https://mcp.example.com/mcp", body)
if err := signer.AuthorizeRequest(req, mcpToken); err != nil {
    return err
}
// Authorization: DPoP <token>  and  DPoP: <proof with ath>
```

With a signer in place, the SDK:

- sends a `DPoP` proof with every token request: the client-credentials grant, the MCP and
  delegation exchanges. The tokens come back with `token_type: "DPoP"`; `agent.TokenType()`
  reports it.
- retries a token request once when the server answers `use_dpop_nonce`, and remembers the
  latest `DPoP-Nonce` of each origin for the following proofs.
- presents a bound token with the `DPoP` authorization scheme and a proof that carries `ath`,
  on LumoAuth's own API as well as through `AuthorizeRequest`. An unbound token keeps the
  `Bearer` scheme.

`NewDPoPSignerEd25519` signs `EdDSA` proofs instead. `GenerateDPoPKeyPEM` and
`LoadDPoPSigner` keep one key across restarts; `NewDPoPSignerFromKey` wraps an existing
`*ecdsa.PrivateKey` (P-256) or `ed25519.PrivateKey`. `signer.Proof(method, url, opts...)`
signs a proof by hand, and `signer.Thumbprint()` is the value that appears in a bound token's
`cnf.jkt`. If a resource server answers 401 with a `DPoP-Nonce` header, call
`signer.RememberNonce(resp)` and send the request again. `WithDPoP(signer)` does the same
for a plain `Client`. `APIConfig` refuses a bound token: the generated client cannot sign
proofs.

### Accept LumoAuth access tokens in your API or MCP server

An API or an MCP server that receives LumoAuth access tokens verifies them locally.
`RequireAccessToken` is the `net/http` middleware for that:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    OrgID:    "acme-corp",
    Resource: "https://api.acme.com", // the Resource URI of this API
})
if err != nil {
    log.Fatal(err) // do not start without a valid configuration
}
mux.Handle("/orders", protect(ordersHandler))
```

`Resource` is the audience of your API. It is the value that a client sends as `resource`
when it asks for a token, and the token carries it in `aud`. For a registered MCP server it is
the server's Resource URI. The audience is required. `RequireAccessToken` returns a
`ConfigError` when `Resource` and `LUMOAUTH_AUDIENCE` are both empty, so an API without an
audience does not start. A token for another resource is refused, also when LumoAuth signed
it for the same organization. No setting switches this check off.

With the environment values set, the options can stay empty:

```sh
export LUMOAUTH_ORG_ID="acme-corp"
export LUMOAUTH_AUDIENCE="https://api.acme.com"
```

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{})
```

An option wins over the environment. The middleware reads `LUMOAUTH_AUDIENCE`, and it reads
`LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` and `LUMOAUTH_CUSTOM_DOMAIN` when `Issuer`, `OrgID` and
`CustomDomain` are all empty.

Inside the handler, the verified claims are in the context:

```go
claims, _ := lumoauth.AccessTokenFromContext(r.Context())
```

| Field or method | What it holds |
| --- | --- |
| `Subject` | `agent_agt_…` for an agent's own token, a user id otherwise |
| `ClientID` | The OAuth client that got the token |
| `Scopes()`, `HasScope(scope)` | The scopes, compared exactly |
| `IsAgent`, `AgentID()` | Whether an agent holds the token, and the agent's id |
| `Act`, `ActorChain()` | The delegation chain of a token that an agent uses for a user |
| `Roles`, `HasRole(role)` | The roles, when the token carries them |
| `Capabilities`, `HasCapability(name)` | The agent's capabilities, when the token carries them |
| `AuthorizationDetails` | The fine-grained permissions (RFC 9396) |
| `Confirmation.JKT`, `IsDPoPBound()` | The key that a DPoP-bound token is bound to |

`lumoauth.RawAccessTokenFromContext(r.Context())` returns the token itself, for a call that
your API makes as the caller. The token is a credential, so do not log it.

The middleware answers a refused request itself:

| Request | Answer |
| --- | --- |
| No token | 401 with a `WWW-Authenticate: Bearer` challenge |
| A token that is not valid for this API | 401 with `error="invalid_token"` |
| A valid token without a scope of `RequiredScopes` | 403 with `error="insufficient_scope"` and the required scopes |
| A DPoP proof without the nonce of `DPoPNonce` | 401 with `error="use_dpop_nonce"` and a `DPoP-Nonce` header |
| The organization's keys cannot be read | 503 with `error="temporarily_unavailable"`; no token is accepted meanwhile |

The answer never says which check failed, and it never repeats the token. The reason goes to
the default `log/slog` logger at debug level. The cause of a 503 goes there at error level.

To require scopes on every request, set `RequiredScopes`:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    OrgID:          "acme-corp",
    Resource:       "https://api.acme.com",
    RequiredScopes: []string{"orders:read"},
})
```

A client finds your authorization server through the protected resource metadata of your API
(RFC 9728). Set `ResourceMetadataURL` to the address of that document. The middleware then
writes it into every challenge as `resource_metadata`:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    OrgID:               "acme-corp",
    Resource:            "https://api.acme.com",
    ResourceMetadataURL: "https://api.acme.com/.well-known/oauth-protected-resource",
})
// 401: WWW-Authenticate: Bearer realm="https://api.acme.com",
//      resource_metadata="https://api.acme.com/.well-known/oauth-protected-resource"
```

The address is a full `http` or `https` URL. Another value is a `ConfigError` at start-up.

#### DPoP-bound tokens behind a proxy

A token with `cnf.jkt` is bound to a key. The middleware then requires the `DPoP`
authorization scheme and a DPoP proof for the request. The proof names the URL of the request
(`htu`). Behind a proxy or a load balancer, set `PublicOrigin` to the address that clients
call. The middleware then builds the URL from `PublicOrigin` and the path of the request, and
it does not read the `Host` header:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    OrgID:        "acme-corp",
    Resource:     "https://mcp.example.com/mcp",
    PublicOrigin: "https://mcp.example.com",
    RequireDPoP:  true, // only a token that is bound to a key is accepted
})
```

A proof is accepted when its `iat` is at most 60 seconds old and at most 60 seconds ahead, and
each proof is accepted once. `DPoPMaxAge` raises the first value up to 300 seconds, which is
LumoAuth's own. A longer time is a `ConfigError`. The `jti` of a proof has 16 to 512
characters, and a proof with a shorter or longer one is refused. An in-memory `ReplayCache`
remembers the `jti` of each proof for longer than the time in which the proof is accepted. A
server with several replicas should pass a shared implementation.

A server that issues DPoP nonces (RFC 9449 §9) sets the nonce that the next proof must
carry. `DPoPNonce` returns it for each request. A proof without it gets 401 with `error="use_dpop_nonce"` and
the nonce in a `DPoP-Nonce` header, so the client can sign a new proof:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    OrgID:     "acme-corp",
    Resource:  "https://mcp.example.com/mcp",
    DPoPNonce: func(*http.Request) string { return nonces.Current() }, // your own rotation
})
```

#### Verify a token yourself

`VerifyAccessToken` is the check that the middleware runs. Call it when you do not use
`net/http` middleware:

```go
claims, err := lumoauth.VerifyAccessToken(ctx, token, lumoauth.AccessTokenVerifyOptions{
    OrgID:    "acme-corp",
    Resource: "https://api.acme.com",
    DPoP:     lumoauth.DPoPRequestFromHTTP(r), // needed for DPoP-bound tokens
})
```

`VerifyAccessToken` does not read the environment. It checks these things in order:

1. The token is a JWT with three parts. A token of another form is refused.
2. The `typ` header is exactly `at+jwt`. An ID token or a transaction token is refused.
3. The algorithm is from the RSA or EC family. `none` and HMAC are refused.
4. The issuer is the organization's issuer.
5. The signature verifies against the organization's keys.
6. `exp` and `nbf` hold, with 60 seconds of tolerance. `ClockSkew` can lower the tolerance,
   and a negative value means none. A value above 60 seconds is a `ConfigError`.
7. `aud` contains `Resource`.
8. The token is not a test token (`token_use: "test"`).
9. For a token with `cnf.jkt`: the `DPoP` scheme, the proof's signature, `htm` and `htu`,
   `iat`, `ath`, the key thumbprint, the nonce when you set `DPoPRequest.Nonce`, and a `jti`
   that was not used before.
10. The token carries every scope of `RequiredScopes`.

The check is local. It never asks UserInfo whether a token is valid, and it does not check
revocation. A rejection is a `ValidationError` whose `Reason` is one of the `TokenRejected*`
constants. `RejectionReason(err)` reads it.

The keys come from `{issuer}/.well-known/openid-configuration` and are cached per issuer
for 10 minutes. A token that names an unknown `kid` causes at most one new fetch in 30 seconds.
While LumoAuth cannot be reached, the last keys stay usable until one hour after they were
fetched. Pass `JWKS` to supply the keys yourself, or `KeyCache` (`NewAccessTokenKeyCache`) to
control the cache. Its `ttl` is 10 minutes at most.

For an organization on a [custom domain](#use-a-custom-domain), set `CustomDomain` in place
of `OrgID`. The trusted issuer is then the bare domain, and the SDK reads the keys through
`https://auth.acme.com/api/v1/.well-known/openid-configuration`:

```go
protect, err := lumoauth.RequireAccessToken(lumoauth.AccessTokenVerifyOptions{
    CustomDomain: "auth.acme.com",
    Resource:     "https://mcp.example.com/mcp",
})
```

`VerifyAuthToken` is the separate verifier for AAuth `auth+jwt` tokens.

### Verify a JIT approval in your MCP server

When a person approves an agent's JIT request, LumoAuth issues a JIT token for the approval.
A client sends it next to its MCP access token, in the `X-LumoAuth-Jit-Token` header. Verify it
with the caller's verified access token:

```go
claims, _ := lumoauth.AccessTokenFromContext(r.Context())
approval, err := lumoauth.VerifyJitToken(r.Context(), r.Header.Get("X-LumoAuth-Jit-Token"), lumoauth.JitTokenVerifyOptions{
    Issuer: "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
    Caller: claims,
    RequiredDetails: []map[string]any{
        {"type": "payment_initiation", "actions": []string{"refund"}, "identifier": "INV-1001"},
    },
})
if err != nil {
    // lumoauth.RejectionReason(err): jit_token_not_for_caller, insufficient_authorization_details, …
}
```

A JIT token is not an access token: its `typ` is `JWT`, its `aud` is the organization ID, and
the approval is in `permissions.authorization_details`. `VerifyJitToken` checks the signature
against the organization's keys, `iss`, `aud`, `jit: true`, `exp`, `nbf` and `iat`. It also
checks that the approval belongs to the caller: the same person, and the same agent (the
access token's `act.sub` for a delegated call, else its `sub`). Without a `Caller`, set
`ExpectedSubject` and `ExpectedAgent`. `approval.Covers(details...)` tests further entries. The
SDK does not check revocation before `exp`; introspect the token for an action with
consequences. These are the rules of every LumoAuth SDK and MCP package.

This SDK has no verifier for transaction tokens: LumoAuth documents no procedure to verify them.

### Check access to an MCP tool

LumoAuth can decide whether a caller may run one tool on a registered MCP server. Two
methods ask this question. Both take the registered server ID, such as
`mcp_0123456789abcdef01234567`. Do not pass the Resource URI here.

**From the MCP server.** The MCP server first verifies the caller's token. Then it asks
LumoAuth about that caller with its own token. It must never forward the caller's token,
because the MCP specification forbids token passthrough. The server's OAuth client needs
the `mcp:authorize` scope, and it must be one of the server's tool authorizers.

`NewAgent` runs the client credentials grant and refreshes the token, so the MCP server
can use it for its own client:

```go
mcpAuth, err := lumoauth.NewAgent(lumoauth.AgentConfig{
    OrgID:        "acme-corp",
    ClientID:     os.Getenv("MCP_CLIENT_ID"),
    ClientSecret: os.Getenv("MCP_CLIENT_SECRET"),
    Scopes:       []string{"mcp:authorize"},
})
if err != nil {
    log.Fatal(err)
}

// claims holds the verified MCP token of the caller.
decision, err := mcpAuth.Mcp.AuthorizeTool(ctx, lumoauth.McpToolAuthorizeParams{
    ServerID:    "mcp_0123456789abcdef01234567",
    SubjectType: "user", // "agent" when the caller is an agent
    SubjectID:   claims.Subject,
    Tool:        "send_invoice",
})
if err != nil {
    return err
}
if !decision.Allowed {
    return errors.New("tool not allowed")
}
```

Pass the `sub` claim of the verified token as `SubjectID`. For an agent, you can pass the
claim as it is (`agent_agt_…`) or the bare agent ID (`agt_…`).

**From the agent.** An agent can ask about itself before it calls a tool. The request
uses the agent's own credential:

```go
decision, err := agent.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
```

With a plain `Client`, call `client.Agents.AuthorizeMcpTool(ctx, serverID, tool)`.

A deny is not an error. Both methods return a decision with `Allowed` set to false and a
nil error. Other failures are errors as usual. A missing scope, or a client that is not a
tool authorizer, gives `ErrPermissionDenied`. An unknown server gives `ErrNotFound`. The
SDK checks the arguments before it sends the request. A tool name or server ID must not
contain `/`, `:`, `#` or `*`, and each has at most 80 bytes in UTF-8, as LumoAuth counts them.
A longer value is a `ValidationError`. The SDK never shortens a name.

### Verify requests from personal agents

A personal agent acts for one person and calls your API with a `Poppy-Session` header
(Personal Agent Protocol). `client.Poppy` asks LumoAuth to verify that header. The answer
names the personal agent, its user and the Session, and it says whose account the access
token of the request is for.

**Set up the application.** Your API authenticates as one of your organization's
confidential applications. In LumoAuth, open **Applications** and add the `poppy:verify`
scope to the allowed scopes of that application. Without the scope, every call fails with
`ErrPermissionDenied`. Pass the application's client ID and client secret to the client:

```go
client, err := lumoauth.New(
    lumoauth.WithOrgID("acme-corp"),
    lumoauth.WithClientCredentials(os.Getenv("SHOP_API_CLIENT_ID"), os.Getenv("SHOP_API_CLIENT_SECRET")),
)
```

The `client.Poppy` calls send these credentials with HTTP Basic. They never send the
client's API key or bearer token. An app that signs users in with `NewWebAuth` and a
confidential application can use `auth.Client().Poppy`, which sends the credentials of
`WebConfig`.

**Protect routes with the middleware.** `client.Poppy.Middleware` verifies each request
before your handler runs. This program is complete:

```go
package main

import (
    "encoding/json"
    "log"
    "net/http"
    "os"

    lumoauth "github.com/lumoauth/lumo-auth-go/v3"
)

func main() {
    client, err := lumoauth.New(
        lumoauth.WithOrgID("acme-corp"),
        lumoauth.WithClientCredentials(os.Getenv("SHOP_API_CLIENT_ID"), os.Getenv("SHOP_API_CLIENT_SECRET")),
    )
    if err != nil {
        log.Fatal(err)
    }

    // verified returns the middleware for routes that need the given scopes.
    verified := func(scopes ...string) func(http.Handler) http.Handler {
        middleware, err := client.Poppy.Middleware(lumoauth.PoppyMiddlewareOptions{
            PublicOrigin:  os.Getenv("PUBLIC_ORIGIN"), // for example https://shop.example.com
            RequiredScope: scopes,
            OnError: func(w http.ResponseWriter, r *http.Request, err error) {
                log.Printf("Session verification failed: %v", err)
                http.Error(w, "not available now", http.StatusServiceUnavailable)
            },
        })
        if err != nil {
            log.Fatal(err) // PublicOrigin or the client credentials are missing
        }
        return middleware
    }

    mux := http.NewServeMux()
    mux.Handle("GET /api/catalog", verified()(http.HandlerFunc(catalog)))
    mux.Handle("GET /api/orders", verified("orders:read")(http.HandlerFunc(orders)))
    log.Fatal(http.ListenAndServe(":8787", mux))
}

// catalog works signed out. Keep signed-out state, such as a cart, under Session.ID.
func catalog(w http.ResponseWriter, r *http.Request) {
    who, _ := lumoauth.PoppyFromContext(r.Context())
    log.Printf("catalog for %s, Session %d", who.ClientID, who.Session.ID)
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]any{"items": []string{"trail-socks-3"}})
}

// orders needs a scope, so LumoAuth has checked the access token and Account is set.
func orders(w http.ResponseWriter, r *http.Request) {
    who, _ := lumoauth.PoppyFromContext(r.Context())
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]any{"account": who.Account.Subject, "orders": []string{}})
}
```

For each request, the middleware does one of three things:

- **Verified.** It stores the `*PoppyVerification` in the request context and calls the
  handler. Read it with `lumoauth.PoppyFromContext(r.Context())`.
- **Refused.** It sends LumoAuth's response to the personal agent unchanged: the status,
  every header and the body. It does not call the handler.
- **The call failed.** The SDK could not reach LumoAuth, or LumoAuth rejected your
  application (401, 403, 404 or 429). The middleware does not call the handler and relays
  nothing. It calls `OnError`. Without `OnError` it answers `503` with the fixed body
  `{"error":"temporarily_unavailable","error_description":"Requests from personal agents cannot be verified right now."}`.
  The error text never reaches the personal agent. While the organization has the protocol
  switched off, LumoAuth answers your call with `404 not_found`, so the error matches
  `ErrNotFound`.

The SDK does not log. Set `OnError` to record the error, as the example does. Never write
the error to the response: it is about your service, not about the personal agent.

| Field of `PoppyMiddlewareOptions` | Meaning |
| --- | --- |
| `PublicOrigin` | The address that personal agents call, for example `https://shop.example.com`. Required. |
| `RequiredScope` | The scopes that the routes need. Leave it empty for routes that work signed out. |
| `Resource` | The resource identifier of your service, when it takes only access tokens that were issued for it. |
| `AllowReplay` | Accepts a Session JWT that was verified before. The default is `false`. |
| `OnError` | Called when the verification call fails. It must answer the request. |

**Take the public origin from configuration.** The Session JWT names the URL that the
personal agent called, so LumoAuth must get that same URL. The middleware builds it from
`PublicOrigin` and the path of the request line (`r.RequestURI`). It drops the query. It
never reads the `Host` or `X-Forwarded-*` headers, because a caller controls them.
`PublicOrigin` may carry a base path, such as `https://example.com/shop`, when a proxy
removes that prefix before the request reaches your server. `http.StripPrefix` or a
router prefix in front of the middleware does not shorten the URL, so the order of the two
does not matter. `Middleware` returns a `ConfigError` when `PublicOrigin` is missing or is
not a valid address.

A Session JWT is good for one verification. Put the middleware on a route once, and pass
the result inward. Set `AllowReplay` only when one request is verified in several places.

Each request waits for the verification call. The call uses the client's timeout, which is
30 seconds by default. Set a shorter one with `WithTimeout`.

**Verify a request without the middleware.** Call `VerifyHTTPRequest` in a handler, and
relay a refusal with `WritePoppyRefusal`:

```go
func returnOrder(w http.ResponseWriter, r *http.Request) {
    verification, err := client.Poppy.VerifyHTTPRequest(r.Context(), publicOrigin, r,
        &lumoauth.PoppyVerifyOptions{RequiredScope: []string{"orders:write"}})
    if err != nil {
        log.Printf("Session verification failed: %v", err)
        http.Error(w, "not available now", http.StatusServiceUnavailable)
        return
    }
    if !verification.Active {
        lumoauth.WritePoppyRefusal(w, verification) // LumoAuth's response, unchanged
        return
    }
    // verification.ClientID, verification.Session.ID, verification.Account.Subject
}
```

With another router or server, pass the parts of the request to `VerifyRequest`. You can
pass all the headers of the request. The SDK sends only five of them: `Poppy-Session`,
`Poppy-Version`, `Poppy-Extensions`, `Authorization` and `DPoP`. A cookie or an API key
therefore never reaches LumoAuth.

```go
verification, err := client.Poppy.VerifyRequest(ctx, lumoauth.PoppyRequest{
    Method:  method,
    URL:     publicOrigin + path, // the path as the client sent it
    Headers: headers,
}, nil)
```

A refusal is not an error: `Active` is `false`, `Error` holds the protocol's error code and
`Response` holds the status, headers and body to send. `lumoauth.BuildPoppyVerifyBody`
builds the request body without a call, for your own transport or tests.

A verified result has these fields:

| Field | Meaning |
| --- | --- |
| `ClientID`, `ClientName` | The personal agent. LumoAuth checked `ClientID`. The name is the agent's own claim. |
| `UserID` | The agent's name for its user at your organization. It is not an account. |
| `AgentID` | Set when the personal agent runs several agents for one user. |
| `Session.ID`, `Session.SID`, `Session.IsNew`, `Session.StartedAt` | The Session. `IsNew` is true when this request started it. |
| `SignedIn`, `Account` | Whether the request carried a valid access token. `Account` is nil for a signed-out request. |
| `Account.Subject`, `Account.Scopes()`, `Account.HasScope`, `Account.Audience`, `Account.Expires`, `Account.TokenType` | The user in your organization and the access token. Find account data by `Account.Subject`, never by `UserID`. |
| `Version`, `Extensions` | The `Poppy-Version` of the request and the extensions that it declares. |
| `Raw` | The complete decoded answer. |

**Look up a Session and end one.** A website that joined a browser to a Session asks
LumoAuth about the Session on each page request:

```go
status, err := client.Poppy.GetSessionStatus(ctx, personalAgent, sid) // ClientID and Session.SID
if err != nil {
    return err
}
if !status.Active() {
    // The Session ended or is unknown: drop the cookie.
}
if !status.SignedIn || status.Account != joinedAccount {
    // Keep the Session, and treat the browser as signed out.
}
```

End a Session when your own rules call for it, for example after a fraud signal. The user
stays signed in, and the personal agent starts a new Session with its next request:

```go
ended, err := client.Poppy.EndSession(ctx, personalAgent, sid)
```

`ended` is `false` when the Session had ended before. An unknown Session gives
`ErrNotFound` from `EndSession`, and the status `unknown` from `GetSessionStatus`.

The three calls return these errors. None of them is about the personal agent, so never
relay one:

| Error | Cause |
| --- | --- |
| `ErrConfig` | The client has no client credentials, or `PublicOrigin` is missing. On the platform host, a client without an organization ID gets it too. No request is sent. |
| `ErrValidation` | An argument is empty, or LumoAuth's answer is neither a verified result nor a well-formed refusal. The SDK never returns such an answer as verified. |
| `ErrAPI` with status 400 | LumoAuth did not accept the forwarded request. One cause is a `PublicOrigin` that is not `https://`: plain `http://` is accepted only for `localhost`, `127.0.0.1` and `[::1]`. |
| `ErrAuthentication` | 401: the client ID or secret is wrong, or the application is not a confidential application of this organization. |
| `ErrPermissionDenied` | 403: the application's allowed scopes lack `poppy:verify`. |
| `ErrNotFound` | 404: unknown organization, the protocol is switched off, or `EndSession` named an unknown Session. |
| `ErrRateLimited` | 429: your application sent too many calls. `APIError.RetryAfter` says when to retry. |
| `ErrNetwork` | The SDK could not reach LumoAuth. |

See [Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify)
for the endpoints, the checks that LumoAuth runs and the protocol's error codes.

### AAuth: cryptographic agent identity

AAuth extends OAuth 2.1 for agents that hold their own signing key. Tokens are bound to the
key (proof of possession), and every request is signed with RFC 9421 HTTP message signatures.
Use AAuth instead of `Agent` when the agent must prove its identity with a key.

**1. Create a key once.** Store the private key in a secret manager. Register the JWKS with
LumoAuth, or serve it at `/.well-known/jwks.json`.

```go
keypair, err := lumoauth.GenerateKeypair("") // Ed25519; the kid defaults to "key-1"
// keypair.PrivateKeyPEM: keep it secret
// keypair.JWKS:          register it, or publish it
```

**2. Build the client.**

```go
aauth, err := lumoauth.NewAAuthClient(lumoauth.AAuthConfig{
    AgentIdentifier: "https://my-agent.example.com",
    PrivateKeyPEM:   os.Getenv("LUMOAUTH_AGENT_PRIVATE_KEY"),
    OrgID:           "acme-corp",
})
```

| `AAuthConfig` field | Meaning | Default |
| --- | --- | --- |
| `AgentIdentifier` | The HTTPS URL that identifies the agent (required) | none |
| `PrivateKeyPEM` | An Ed25519 (PKCS#8) or RSA private key (required) | none |
| `BaseURL`, `OrgID`, `CustomDomain` | As for `New` | the environment variables |
| `Issuer` | The AAuth issuer. Set it only to override the default. | `{BaseURL}/orgs/{OrgID}/api/v1`; with `CustomDomain`, the value in the issuer metadata document. See [AAuth on a custom domain](#aauth-on-a-custom-domain). |
| `Kid` | The key ID in the registered JWKS | `key-1` |
| `Timeout`, `HTTPClient`, `SkipCertValidation` | As for `New` | 30 seconds, a new client, off |

**3. Get an auth token for a resource.** The resource gives the agent a resource token. The
agent trades it for an auth token. The scope of the auth token comes from the resource token:
LumoAuth ignores `AuthTokenParams.Scope`. Set `RedirectURI` when a person may have to consent.

```go
result, err := aauth.RequestAuthToken(ctx, lumoauth.AuthTokenParams{
    ResourceToken: resourceToken,
    AgentToken:    agentToken,
})
if err != nil {
    return err
}
if result.AuthorizationRequired {
    // A person must consent first. Redirect them to result.AuthorizationURI,
    // then exchange the code that comes back:
    // result, err = aauth.ExchangeCode(ctx, code, redirectURI, agentToken)
}
```

**4. Call the resource with a signed request.**

```go
resp, err := aauth.SignedRequest(ctx, http.MethodGet,
    "https://api.example.com/v1/data", result.AuthToken, nil)
if err != nil {
    return err
}
defer resp.Body.Close()
```

The request carries the auth token as a bearer token and an RFC 9421 signature that covers it.
A stolen token is useless without the private key.

Other `AAuthClient` methods:

| Method | What it does |
| --- | --- |
| `ExchangeToken(ctx, authToken, resourceToken, agentToken)` | Gets a token for a further hop. The new token records the chain in `act`. |
| `Refresh(ctx, params)` | Renews an auth token with a refresh token and a resource token from the same resource. `Scope` only narrows: a scope outside the grant is refused with `invalid_scope` |
| `Revoke(ctx, token, tokenType, agentToken)` | Revokes an auth token (by its `jti`, with `AAuthTokenTypeAuth`) or a refresh token (with `AAuthTokenTypeRefresh`) |
| `DiscoverIssuer`, `DiscoverAgents`, `DiscoverResource`, `JWKS` | Read the metadata documents |
| `Issuer()`, `ResolveIssuer(ctx)` | The AAuth issuer. `ResolveIssuer` reads it from the metadata document on a custom domain. |
| `SignRequest(method, url, opts)` | Builds the signature headers without sending the request |
| `PublicJWK`, `PublicJWKThumbprint` | Return the agent's public key and its RFC 7638 thumbprint |

If you sign your own agent tokens (`agent+jwt`) on your agent's server, LumoAuth checks them
strictly. It rejects a token that lacks `iat` or `jti`, or that is valid for more than 24
hours. The agent's JWKS document must be served as JSON and must not be larger than 256 KB.

### Verify AAuth tokens on a resource server

When your API receives AAuth tokens, verify each token and its proof of possession:

```go
claims, err := lumoauth.VerifyAuthToken(ctx, bearerToken, lumoauth.VerifyOptions{
    Issuer:   "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
    Resource: "https://api.example.com",
})
if err != nil {
    return err
}

// The token is bound to the agent's key. Check that the request was signed with that key,
// or a stolen token would pass. body is the request body; read it with a limit
// (http.MaxBytesReader).
if err := claims.VerifyProofOfPossession(req, body); err != nil {
    return err
}

if !claims.HasScope("read") {
    return errors.New("insufficient scope")
}
```

`VerifyAuthToken` checks the following:

- the `typ` header and the `iss` claim;
- the JWS signature, against the issuer's JWKS;
- the `exp` and `aud` claims;
- the presence of `cnf.jwk`.

It always rejects HMAC and `none` algorithms. The algorithm must also match the type of the
published key.

`VerifyProofOfPossession` checks the signature of the request:

- The signature must cover the method, the host, the path, the query when there is one, the body
  digest, the content type and the `Authorization` header. The SDK's signer covers all of them.
- It must be at most 300 seconds old and at most 30 seconds in the future.
- Its nonce works once. A second call with the same request is refused, so verify each request
  one time only.

The used nonces are kept in the memory of the process. When your API runs in several processes,
call `VerifyProofOfPossessionWithOptions` with a shared `ReplayCache`. Its `MaxAge` option sets
a shorter time.

`VerifyAuthToken` keeps the issuer's keys for 10 minutes and fetches them again at most once in
30 seconds for an unknown `kid`. To hold the keys yourself, use a cache of your own:

```go
cache := lumoauth.NewJWKSCache(issuer, 5*time.Minute, nil) // 10 minutes at most
keys, err := cache.Get(ctx)
claims, err := lumoauth.VerifyAuthToken(ctx, token, lumoauth.VerifyOptions{
    Issuer: issuer, Resource: resource, JWKS: keys,
})
```

For an organization on a [custom domain](#use-a-custom-domain), set
`VerifyOptions.CustomDomain` and leave `Issuer` empty. The keys then come from
`https://auth.acme.com/api/v1/aauth/jwks.json`, and
`NewJWKSCacheForCustomDomain("auth.acme.com", 5*time.Minute, nil)` caches them. The trusted
issuer is not the bare domain: AAuth tokens name the platform form of the issuer on every
host. The SDK reads it from the domain's issuer metadata document. See
[AAuth on a custom domain](#aauth-on-a-custom-domain).

`VerifyOptions.ClockSkew` adds tolerance to the expiry check. It defaults to zero, like the
server. Local verification does not check revocation. For checks that must detect revoked
tokens, use the server's introspection endpoint.

### Trace context

Every request that the SDK sends carries a W3C `traceparent` header. LumoAuth stores the
trace ID with the audit entries of the request, so you can find the entries of one piece of
work by its trace. You write no code for this.

The SDK takes the value from the first of these sources that gives a valid one:

1. The `traceparent` of the one call: `AskOptions.Traceparent`,
   `ConnectionTokenParams.Traceparent`, or `lumoauth.ContextWithTraceparent` on the context of
   any call.
2. The function that you set on the client with `WithTraceparentFunc` or
   `AgentConfig.TraceparentFunc`. The SDK calls it for each request.
3. The OpenTelemetry span in the context of the call. An application that uses OpenTelemetry
   needs nothing else: pass the request's `ctx` to the SDK as usual.
4. A new trace that the SDK starts, with the flags `00`.

A value that is not valid is ignored and never sent, and the SDK asks the next source. One
call of the SDK uses one trace ID for all of its requests. `Approvals.Require` uses it for
the create call and every poll, `EnrollAgent` for the start call and every poll, and each
call for the token request that it causes.

To give several SDK calls one trace without OpenTelemetry, put a trace on the context:

```go
ctx = lumoauth.ContextWithTraceparent(ctx, lumoauth.NewTraceparent())

decision, err := agent.Ask(ctx, "invoices:refund", nil)
approval, err := agent.Approvals.Require(ctx, params, nil)
```

`lumoauth.TraceIDOf(value)` returns the trace ID of a value and reports whether the value is
valid. An application that keeps its trace somewhere else sets a function:

```go
client, err := lumoauth.New(
    lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
    lumoauth.WithTraceparentFunc(func(ctx context.Context) string {
        return myTracer.Traceparent(ctx) // "" when there is none
    }),
)
```

The SDK builds the header from the span itself, so a propagator with another header format
changes nothing. A `traceparent` header that you set yourself with `WithHeader` is sent as it
is. The header is not part of a DPoP proof or of an AAuth message signature.

### Call any other endpoint

The namespaces cover what most applications need. For other endpoints, such as the admin API,
SCIM or audit logs, use `Do`:

```go
path, err := client.OrgPath("/admin/users")
if err != nil {
    return err
}
var page struct {
    Data []map[string]any `json:"data"`
}
err = client.Do(ctx, http.MethodGet, path, nil, &page)
```

`DoRaw` returns the `*http.Response` instead. You must close its body.

The address is a path that starts with `/`, or a full `http(s)` URL of the client's own
origin. The client sends its credential only to the origin of its base URL. `Do` returns a
`ValidationError` for another origin and for an address of another form, and it sends nothing.
A redirect to another origin is not followed when the request holds a credential or a body:
the answer with the 3xx status comes back as the error.

On a [custom domain](#use-a-custom-domain), `OrgPath` returns the path without the
`/orgs/...` segment, so this example works unchanged.

You can also use the generated OpenAPI client, which covers the full REST API. This SDK does
not depend on it, so that your build stays small. `APIConfig` gives you its settings:

```go
import lumoauthclient "github.com/lumoauth/api-clients/go"

apiCfg, err := client.APIConfig(ctx)

cfg := lumoauthclient.NewConfiguration()
cfg.Servers = lumoauthclient.ServerConfigurations{{URL: apiCfg.BaseURL}}
cfg.DefaultHeader = apiCfg.DefaultHeader
cfg.HTTPClient = apiCfg.HTTPClient

api := lumoauthclient.NewAPIClient(cfg)
```

`APIConfig` sets exactly one credential header, the one that matches the client's credential.
It reads the current bearer token, so call it again after the token changes. Use its
`HTTPClient`: it does not follow a redirect that would take the credential to another origin.
On a custom domain the generated client also needs `WithOrgID`; see
[Use a custom domain](#use-a-custom-domain).

## Errors

Every error from this SDK matches `lumoauth.ErrLumoAuth`. Use `errors.Is` with the sentinel
errors, and `errors.As` to read the details:

```go
_, err := client.Permissions.List(ctx)

switch {
case errors.Is(err, lumoauth.ErrPermissionDenied):
    var apiErr *lumoauth.APIError
    if errors.As(err, &apiErr) && len(apiErr.RequiredScopes) > 0 {
        // The token lacks a scope. Ask the user to sign in again with these scopes.
        log.Printf("missing scopes: %v", apiErr.RequiredScopes)
    }
case errors.Is(err, lumoauth.ErrBudgetExceeded):
    // The agent's budget is spent. It is a rate limit too, so check it first.
    var budgetErr *lumoauth.BudgetError
    if errors.As(err, &budgetErr) {
        log.Printf("budget spent, the window starts again in %s", budgetErr.RetryAfter)
    }
case errors.Is(err, lumoauth.ErrRateLimited):
    var apiErr *lumoauth.APIError
    if errors.As(err, &apiErr) {
        time.Sleep(apiErr.RetryAfter)
    }
case errors.Is(err, lumoauth.ErrNetwork):
    // No HTTP response: DNS, connection, TLS or timeout.
case err != nil:
    return err
}
```

| Sentinel | Meaning | `ErrorCode(err)` |
| --- | --- | --- |
| `ErrLumoAuth` | Any error from this SDK | the code below |
| `ErrAPI` | Any response with a status that is not 2xx | `API_ERROR` |
| `ErrAuthentication` | 401: the credential is missing, invalid or expired; also `invalid_client` at any status | `AUTHENTICATION_ERROR`, or the code in the body |
| `ErrPermissionDenied` | 403: the caller may not do this; also `unauthorized_client` and `access_denied` at any status | `PERMISSION_DENIED`, or the code in the body |
| `ErrNotFound` | 404 | `NOT_FOUND` |
| `ErrRateLimited` | 429: too many requests | `RATE_LIMITED` |
| `ErrValidation` | Bad input, or a response that the SDK cannot use | `VALIDATION_ERROR` |
| `ErrConfig` | A required option is missing or invalid | `CONFIG_ERROR` |
| `ErrNetwork` | The request failed before a response arrived | `NETWORK_ERROR` |
| `ErrApprovalDenied` | A person declined an approval | `APPROVAL_DENIED` |
| `ErrApprovalTimeout` | An approval expired before anyone answered | `APPROVAL_TIMEOUT` |
| `ErrApprovalNotDelivered` | No push device got the approval request; see `ApprovalError.Reason` | `APPROVAL_NOT_DELIVERED` |
| `ErrBudgetExceeded` | The agent's budget is spent: a 429 with the body code `budget_exceeded`, or `CheckBudget` | `budget_exceeded` from the server, `BUDGET_EXCEEDED` from `CheckBudget` |
| `ErrLimitExceeded` | The use is over a limit that the organization set: the body code `limit_exceeded` | `limit_exceeded` |
| `ErrTooManyPendingApprovals` | Too many approval requests are still pending: the body code `too_many_pending_approvals` | `too_many_pending_approvals` |

`*APIError` has these fields:

- `StatusCode`: the HTTP status.
- `Code` and `Message`: taken from the response body when it has them.
- `Body`: the decoded body (`map[string]any` for JSON).
- `RetryAfter`: the `Retry-After` hint of a 429 or 5xx response.
- `RequiredScopes`: the scopes that the server named when a token lacked one. It is empty for
  other errors.

When a token lacks a scope, the server's error code is `forbidden`, so `ErrorCode(err)` returns
`forbidden`. `errors.Is(err, lumoauth.ErrPermissionDenied)` still matches.

When the server refuses a call because the agent's budget is spent, it answers 429 with the body
code `budget_exceeded`. The error is an `*APIError` that matches both `ErrRateLimited` and
`ErrBudgetExceeded`, and `errors.As` finds a `*BudgetError` in it, with the same `RetryAfter`.
Code that handles the rate limit keeps working. `Agent.CheckBudget` returns a `*BudgetError` too,
without a request; its `Budget` field holds the budget that it checked.

Two more body codes follow the same pattern, on every endpoint. `limit_exceeded` gives an
`*APIError` that matches `ErrLimitExceeded` and `ErrRateLimited`, and `errors.As` finds a
`*LimitError` in it. Its `Limit` field is the `limit` object of the answer, and `RetryAfter`
is the time until the window of the limit starts again. `too_many_pending_approvals` matches
`ErrTooManyPendingApprovals` and `ErrRateLimited`, and its `*PendingApprovalsError` has
`Scope`, `MaxPending`, `Pending` and `RetryAfter`. The message of both is the explanation that
LumoAuth wrote. The SDK repeats neither request by itself.

OAuth endpoints answer some errors with a status that depends on the request: `invalid_client`
with 401 (400 on earlier servers), `unauthorized_client` and `access_denied` with 400 (403 on
earlier servers). The class follows the code, not the status: `invalid_client` matches
`ErrAuthentication`, and the other two match `ErrPermissionDenied`. `StatusCode(err)` and
`ErrorCode(err)` still give what the server sent. In `PollDeviceToken`,
`PollBackchannelToken`, `Agent.PollUserAuthorization` and `Agent.RequireUserAuthorization`,
`access_denied` is a person's denial instead: an `*ApprovalError` that matches
`ErrApprovalDenied`.

The helpers `AsAPIError(err)`, `StatusCode(err)` and `ErrorCode(err)` read these values
without `errors.As`. Errors wrap their causes, so `errors.Is(err, context.DeadlineExceeded)`
works through a `NetworkError`.

## API reference

The tables list the scope that a **user access token** needs. Agent credentials use the
agent's capabilities instead. An organization API key works only where the table says so.

### `client.Permissions`

| Method | What it does | Needs |
| --- | --- | --- |
| `Check(ctx, permission, opts)` | One permission, as a bool | any credential |
| `CheckDetailed` | The same, with the full response | any credential |
| `CheckBulk(ctx, permissions, opts)` | Several permissions; a map of results | any credential |
| `CheckAny`, `CheckAnyDetailed` | True when at least one is granted | any credential |
| `CheckAll`, `CheckAllDetailed` | True when all of them are granted | any credential |
| `List(ctx)`, `ListSlugs(ctx)` | Every permission of the caller | user token with `authz:read` |

Checking another user or agent (`CheckOptions.UserID` or `AgentID`) needs the `authz:check`
scope.

### `client.Zanzibar`

| Method | What it does | Needs |
| --- | --- | --- |
| `Check(ctx, object, relation, subject)` | Does the subject hold the relation? | any credential |
| `CheckDetailed` | The same, with the full response | any credential |
| `IsViewer`, `IsEditor`, `IsOwner`, `IsMember`, `IsAdmin` | `Check` with a fixed relation | any credential |
| `Expand(ctx, object, relation)` | The tree of everyone who holds the relation | `authz:check` scope |

### `client.Abac`

| Method | What it does | Needs |
| --- | --- | --- |
| `Check(ctx, params)` | Evaluate the policies for one resource and action | `abac:read` |
| `CheckBulk(ctx, checks)` | Up to 100 checks in one request, with one shared environment | `abac:read` |
| `IsAllowed(ctx, params)` | `Check` as a bool | `abac:read` |
| `MyAttributes(ctx)` | The caller's attributes | `abac:read` |
| `ResourceAttributes(ctx, type, id)` | The attributes of one resource | `abac:read` |
| `AttributeDefinitions(ctx, attributeType)` | The organization's attribute definitions | `abac:read` |
| `SetUserAttribute(ctx, userID, slug, value)` | Set a user's attribute | `abac:write` and `abac.manage` |
| `SetResourceAttribute(ctx, type, id, slug, value)` | Set a resource's attribute | `abac:write` and `abac.manage` |

API keys are not accepted on ABAC routes.

### `client.Auth`

| Method | What it does |
| --- | --- |
| `AuthorizationURL(params)` | Builds the URL that starts sign-in |
| `ExchangeCode(ctx, params)` | Trades an authorization code for tokens |
| `RefreshToken(ctx, params)` | Gets a new access token with a refresh token |
| `ClientCredentials(ctx, id, secret, scopes...)` | The machine-to-machine grant |
| `ClientCredentialsWithParams(ctx, params)` | The same grant with a secret or an assertion, and a `Resource` (RFC 8707) for the token's audience |
| `TokenExchange(ctx, params)` | RFC 8693 token exchange |
| `RequestWorkloadGrant(ctx, params)`, `RedeemWorkloadGrant(ctx, params)` | Workload Authorization Grant: asks LumoAuth for a grant that names an agent at another authorization server, and presents a grant at a token endpoint for an access token |
| `RequestTransactionToken(ctx, params)` | Exchanges the token of an incoming request for a transaction token. `lumoauth.VerifyTransactionToken` checks one |
| `RequestIdentityAssertion(ctx, params)`, `RedeemIdentityAssertion(ctx, params)` | Cross App Access (ID-JAG): exchanges an ID token for an identity assertion, and presents an assertion for an access token |
| `Revoke(ctx, params)` | Revokes an access or refresh token |
| `EndSessionURL(params)` | Builds the end-session (RP-initiated logout) URL |
| `UserInfo(ctx, accessToken)`, `UserInfoForToken(ctx, accessToken)` | The OpenID Connect UserInfo claims. `UserInfo` with an empty token uses the client's own credential; `UserInfoForToken` refuses an empty token. |
| `DeviceAuthorization(ctx, params)`, `PollDeviceToken(ctx, deviceCode, opts)` | The device authorization grant (RFC 8628) |
| `PushAuthorizationRequest(ctx, params, auth)` | Pushed authorization request (RFC 9126); `AuthorizationURL` with `RequestURI` builds the redirect |
| `BackchannelAuthorize(ctx, params)`, `PollBackchannelToken(ctx, authReqID, opts)` | OpenID CIBA for an application (poll mode) |
| `Introspect(ctx, token, opts)` | Token introspection (RFC 7662) |
| `RegisterClient(ctx, metadata, opts)`, `GetClientConfiguration(ctx, clientID, registrationAccessToken)` | Dynamic client registration (RFC 7591) and its read (RFC 7592) |
| `CreateRequestObject(params, opts)` | A signed request object (JAR, RFC 9101) |
| `VerifyAuthorizationResponse(ctx, response, opts)` | Verifies a JARM answer |
| `ClientAttestationHeaders(attestation)` | The headers of attestation-based client authentication |

### `client.Agents` and `Agent`

| Method | What it does | Needs |
| --- | --- | --- |
| `Ask(ctx, action, context)`, `IsAllowed` | May the agent do this action? | agent credential |
| `Me(ctx)` | Identity, capabilities and workspace | any bearer credential; a user token without `authz:read` gets no capabilities |
| `Capabilities(ctx)`, `Budget(ctx)`, `Info(ctx)` | Capability slugs, budget policy, UserInfo claims | agent credential |
| `Register(ctx, params)` | Create or update an agent record | `admin:agents:write` on a user token; not an API key |
| `Agent.RequireCapability`, `HasCapability`, `CheckBudget` | Guards that return errors | agent credential |
| `Agent.MCPToken(ctx, serverID)` | A token for an MCP server | agent credential |
| `Agent.RequestWorkloadGrant(ctx, audience, scopes...)`, `Agent.RedeemWorkloadGrant(ctx, params)` | A Workload Authorization Grant for the agent, and the access token that another authorization server gives for it | agent credential (not a token narrowed to some scopes); the grant alone for the second call |
| `Agent.RequireUserAuthorization(ctx, params, opts)`, `Agent.StartUserAuthorization`, `Agent.PollUserAuthorization` | Asks a user to authorize one action (agent CIBA) and returns the JIT token; `Require` returns a token only for an approval | agent credential |
| `Agent.RequestTransactionToken(ctx, params)` | A transaction token with the agent as the requesting workload | agent credential |
| `AuthorizeMcpTool(ctx, serverID, tool)`, `Agent.AuthorizeMcpTool` | May the agent run this MCP tool? A deny returns `Allowed` false | agent credential |
| `Attest(ctx, params)`, `lumoauth.AttestWorkload(ctx, opts)` | Trades a workload's OIDC token for an agent access token | none: the workload's token is the credential |
| `AskWithOptions`, `IsAllowedWithOptions` | `Ask` with a `traceparent` | agent credential |
| `ReportUsage(ctx, tokens, costUSD)` | One usage report; the answer holds the budget | agent credential |
| `Agent.TrackUsage(ctx, tokens, costUSD)`, `Agent.FlushUsage(ctx)`, `Agent.PendingUsage()` | Usage tracking: add to the pending total, report it now, read it. Off unless `ReportUsage` is set | agent credential |
| `ReportToolCalls(ctx, receipts)`, `Agent.ReportToolCalls` | Send tool-call receipts; returns the number recorded | agent credential |
| `StartEnrollment(ctx, params)`, `PollEnrollment(ctx, enrollmentCode)` | The two requests of an enrollment by code. `lumoauth.EnrollAgent` runs the whole flow | none |
| `ListConnections(ctx)`, `GetConnectionToken(ctx, connectionID, params)` | The token vault: connections and a live token of one | agent credential (not a token narrowed to some scopes) |

### `client.Approvals`

| Method | What it does |
| --- | --- |
| `Require(ctx, params, opts)` | Create an approval, wait for the answer and redeem one use. It returns a result only for an approval with a counted use (`Redemption`); every other outcome is an error and a `nil` result. `params.Call` binds the approval to one exact call, and `opts.NoRedeem` switches the redemption off |
| `RequestAndWait(ctx, params, opts)` | Create and wait, with the outcome as a value: `approved`, `denied`, `expired` or `pending`. It never redeems. Check `Approved()` |
| `Create(ctx, params)` | Create an approval and return at once; the status is `email_fallback_sent` with no token when no device got it |
| `Status(ctx, token)` | Read the current state, with `MaxUses`, `UsesRemaining` and `RedeemableUntil` |
| `Redeem(ctx, token, params)` | Spend one use of an approval right before the action, for the digest, the call or the amount in `params`. It returns a result only for a confirmed redemption, and it is never repeated |
| `Wait(ctx, token, opts)` | Poll until the approval is answered or expires, and return the last status as a value. Check `Approved()` |

All of them need an agent credential. Portal test tokens are refused.

### `client.Jit` and `JITContext`

| Method | What it does | Needs |
| --- | --- | --- |
| `EvaluateTask(ctx, taskID, params)` | Runs the risk evaluation of a task now, and does not close it | user token with `jit:approve` |
| `CreateTask`, `CompleteTask` | Manage a task. `CreateTaskParams.ParentTaskID` makes the task a step of an open task | agent credential |
| `Request(ctx, params)`, `Status`, `Token` | Request a permission, read it, get its token. The token answer holds `GrantID` and `MaxUses` | agent credential |
| `Redeem(ctx, params)`, `JITContext.Redeem` | Count one use of a grant right before the action. It returns a result only for a confirmed redemption, and it is never repeated | the JIT token in `params.Token`, or an agent credential with `params.GrantID` |
| `Pending(ctx)` | Requests that are pending review by a person | user token with `jit:approve` |
| `JITContext.CreateTask`, `RequestPermission`, `Token`, `Call`, `CallWithEscalation`, `Close` | The managed task lifecycle. `TaskID()` and `ParentTaskID()` read the current task | agent credential |

### `client.Delegation` and `DelegationChain`

| Method | What it does |
| --- | --- |
| `Delegation.Exchange(ctx, subject, actor, scopes...)` | One RFC 8693 exchange |
| `Delegation.ExchangeForResource(...)` | The same, bound to one resource URL |
| `Delegation.ApplicationConsentURL(params)` | The sign-in URL of your application for a delegation (PKCE, optional `offline_access`) |
| `DelegationChain.ConsentURL`, `HandleConsentCallback`, `ConsentState` | The person signs in to your application; the application redeems the code |
| `DelegationChain.SetUserTokens`, `SetUserToken` | Register tokens that you already hold |
| `DelegationChain.Exchange`, `ExchangeForResource`, `DelegatedToken`, `Do`, `DoRaw` | Use the delegation. `WithAllowedOrigins(origins...)` lists other origins that `Do` and `DoRaw` may send the delegated token to |
| `DelegationChain.DelegateToSubAgent`, `DelegateToSubAgentForResource` | Extend the chain to a sub-agent |
| `DelegationChain.Revoke`, `RevokeAll`, `Forget` | End delegations: the application revokes the refresh token (`ErrDelegationNotRevoked` when only local state could be dropped) |
| `ParseActorChain(token)`, `TokenSubject(token)` | Read claims for audit, without verification |

### `client.Mcp`

| Method | What it does |
| --- | --- |
| `Token(ctx, serverID, subjectToken)` | A token for one MCP server; `serverID` is the server's registered Resource URI |
| `TokenDetailed(...)` | The same, with the full response |
| `AuthorizeTool(ctx, McpToolAuthorizeParams)` | May a user or agent run this tool? Called by the MCP server with its own token (`mcp:authorize`); a deny returns `Allowed` false |

### `client.Poppy`

| Method | What it does |
| --- | --- |
| `VerifyRequest(ctx, PoppyRequest, opts)` | Asks LumoAuth who a request from a personal agent is from; a refusal returns `Active` false with the response to relay |
| `VerifyHTTPRequest(ctx, publicOrigin, r, opts)` | The same for a `*http.Request` |
| `Middleware(PoppyMiddlewareOptions)` | `net/http` middleware that verifies each request and relays a refusal |
| `GetSessionStatus(ctx, personalAgent, sid)` | Whether a Session is active, ended or unknown, and whether its account is still signed in |
| `EndSession(ctx, personalAgent, sid)` | Ends a Session; false when it had ended before |

All of them need `WithClientCredentials` with a confidential application whose allowed
scopes include `poppy:verify`. They send HTTP Basic and no other credential.

### `DPoPSigner`

| Method | What it does |
| --- | --- |
| `Proof(method, url, opts...)` | Signs a DPoP proof; `WithProofAccessToken` adds `ath`, `WithProofNonce` overrides the nonce |
| `AuthorizeRequest(req, token)` | Sets `Authorization` (`DPoP` scheme for a bound token, `Bearer` otherwise) and the `DPoP` header |
| `PublicJWK()`, `Thumbprint()`, `Algorithm()` | The public key, its RFC 7638 thumbprint, `ES256` or `EdDSA` |
| `SetNonce(url, nonce)`, `Nonce(url)`, `RememberNonce(resp)` | Nonce memory per origin |

### Package functions

| Function | What it does |
| --- | --- |
| `New`, `NewAgent`, `NewWebAuth`, `NewAAuthClient` | Constructors |
| `EnrollAgent(ctx, opts)`, `EnrollScopes(scopes...)`, `KeyFingerprintOf(jwk)` | Enroll an agent by code, list the scopes that it asks for, and compute the fingerprint that the approval page shows |
| `NewTraceparent()`, `TraceIDOf(value)`, `ContextWithTraceparent(ctx, value)` | Trace context: start a trace, validate a `traceparent`, name the trace of the calls that use a context |
| `TokensFromUsage(answer)` | The total token count of a model answer, for `Agent.TrackUsage` |
| `ArgumentsSHA256(arguments)`, `NewToolCallReceipt(tool, decision)` | Tool-call receipts: the digest of a call's arguments, and a receipt with the current time |
| `CallDigest(name, arguments)` | The digest of one exact call (`call_sha256`), as LumoAuth computes it. It returns an error for a call that has no digest |
| `NewJITContext(source, opts...)` | A JIT context over an `Agent` or any `TokenSource` |
| `NewDelegationChainForApplication(agent, app)` | A delegation manager whose consent goes through your application |
| `NewDelegationChain(agent, redirectURI)` | Deprecated: its consent flow cannot work with an agent's ID |
| `VerifyAuthToken`, `AAuthClaims.VerifyProofOfPossession`, `AAuthClaims.VerifyProofOfPossessionWithOptions`, `NewJWKSCache`, `NewJWKSCacheForCustomDomain`, `FetchIssuerJWKS` | Verify AAuth tokens |
| `VerifyAccessToken`, `RequireAccessToken`, `AccessTokenFromContext`, `RawAccessTokenFromContext`, `DPoPRequestFromHTTP`, `NewAccessTokenKeyCache`, `NewAccessTokenKeyCacheForCustomDomain`, `FetchAccessTokenJWKS`, `NewMemoryReplayCache`, `RejectionReason` | Verify LumoAuth access tokens in an API or an MCP server |
| `VerifyJitToken`, `OrgIDFromIssuer` | Verify a JIT approval in an MCP server |
| `VerifyTransactionToken(ctx, token, opts)` | Verify a transaction token in an internal service |
| `NewMCPTransport(agent, opts)` | An `http.RoundTripper` that adds the agent's MCP token, for the official MCP Go SDK |
| `IsJARMResponseMode(mode)` | Whether a response mode returns a signed answer |
| `NewDPoPSigner`, `NewDPoPSignerEd25519`, `NewDPoPSignerFromKey`, `LoadDPoPSigner`, `GenerateDPoPKeyPEM`, `DPoPBound`, `DPoPAccessTokenHash` | DPoP keys and helpers |
| `GenerateKeypair`, `LoadPrivateKey`, `PublicJWK`, `SignRequest` | AAuth key and signing helpers |
| `UserFromContext`, `TokensFromContext` | Read the session in a handler |
| `WriteCheckError(w, r, err)`, `WriteCallerCheckError(w, r, err)` | Answer a request when a check returned an error: 503 or 502, never LumoAuth's own status |
| `PoppyFromContext`, `ContextWithPoppy`, `WritePoppyRefusal`, `BuildPoppyVerifyBody` | Personal Agent Protocol: read the verified result in a handler, relay a refusal, build the request body |
| `AsAPIError`, `StatusCode`, `ErrorCode` | Error helpers |
| `RoutePath`, `RouteNames`, `BuildPath` | The route registry. Its paths are in the platform form, with `/orgs/{orgId}`. |
| `IssuerFor(baseURL, orgID)` | The issuer of an organization on the platform host. `client.Issuer()` also covers a custom domain. |

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| 401 from an ABAC, agent or JIT call that uses an organization API key | API keys work only on the admin API, client registration and the permission checks | Call these routes with a user access token or an agent credential |
| 403 from `Permissions.List` with `RequiredScopes` `["authz:read"]` | The token lacks `authz:read`, or the call uses an API key, which cannot hold it | Add `authz:read` to the scopes that the app requests, and sign the user in again |
| 403 `INSUFFICIENT_PERMISSIONS` from a check with `CheckOptions.UserID` | The caller may only ask about itself | Give the API key the `authz:check` scope |
| 404 `SUBJECT_NOT_FOUND` from a check with `CheckOptions.UserID` | The ID is not a LumoAuth user ID in your organization | Pass the user's LumoAuth ID (the `sub` claim), not an email or a local ID |
| `ValidationError` from `Abac.CheckBulk` about one environment | The entries carry different `Context` values | Split the call, or give every entry the same `Context` |
| 403 from an ABAC call with `RequiredScopes` `["abac:read"]` | The user token lacks the ABAC scope | Request `abac:read`, or `abac:write` for writes |
| `Agents.Me` returns an empty `Capabilities` list | A user token without `authz:read` called it | Request `authz:read`, or call it with the agent's credential |
| `invalid_grant` from a token exchange | The declared token type does not match the token, the subject is no longer active, or the subject is a JIT token | Set `SubjectTokenType` correctly (for example `TokenTypeIDToken` for an ID token), and exchange an active user's token |
| 400 `invalid_request` when an agent exchanges a refresh token for a user | A refresh token cannot be the subject of an on-behalf-of exchange | Exchange the user's access token or ID token |
| 403 `test_token_not_accepted` from `Approvals.Create` | The agent uses a test token from the portal | Use the agent's real credential |
| `ErrApprovalNotDelivered` from `Approvals.Require` | The user has no enrolled push device | Ask the user to enrol a device in the LumoAuth app, then try again |
| `ValidationError` from `Mcp.Token` about the server ID | The ID is not an http(s) URL, for example `urn:mcp:…` | Pass the MCP server's https URL, for example `https://mcp.example.com/mcp` |
| `ValidationError` from `AuthorizeTool` or `AuthorizeMcpTool` about the server ID | The ID is a URL | Pass the registered server ID, for example `mcp_0123456789abcdef01234567` |
| 403 `insufficient_scope` or `forbidden` from `Mcp.AuthorizeTool` | The token lacks `mcp:authorize`, or its client is not a tool authorizer of the server | Request `mcp:authorize` with the MCP server's own client, and list that client as a tool authorizer |
| 400 `invalid_target` from `Mcp.Token` | The server URL uses plain `http` on a public host, or has a fragment | Use an `https` URL with no `#` part |
| `ErrConfig` from a `client.Poppy` call that mentions `poppy:verify` | The client has no client credentials | Pass `WithClientCredentials` with the client ID and secret of a confidential application |
| 403 `insufficient_scope` from a `client.Poppy` call | The application's allowed scopes lack `poppy:verify` | Add the scope to the application under **Applications** |
| Every request of a personal agent is refused with `invalid_session` and a description that names the URL (`htu`) | The URL that your API sent differs from the URL that the personal agent called | Set `PublicOrigin` to the public address, with the base path that a proxy removes |
| A personal agent gets `503` with `{"error":"temporarily_unavailable",…}` | The verification call failed, and the middleware has no `OnError`. `ErrNotFound`: the protocol is switched off for the organization | Set `OnError` to log the error, then fix the cause that it names |
| `ErrRateLimited` | Too many requests | Wait for `APIError.RetryAfter`, then retry |
| `ErrConfig` mentioning the organization | The call needs an org ID | Set `WithOrgID` or `LUMOAUTH_ORG_ID`. With a custom domain, set `WithCustomDomain` and no org ID is needed. |
| 404 from every call to an organization's own domain | The domain is set as the base URL, so the paths carry `/orgs/...` | Pass the domain with `WithCustomDomain` or `LUMOAUTH_CUSTOM_DOMAIN`, not with `WithBaseURL` |
| `ErrConfig` about an invalid custom domain | The value has a path, a query or credentials, or it uses `http://` on a public host | Pass the host name alone, for example `auth.acme.com` |
| An access token is rejected with `wrong_issuer` after a move to a custom domain | Access tokens that are issued through the custom domain name the bare domain as issuer | Set `CustomDomain` in `AccessTokenVerifyOptions` in place of `Issuer` |
| `VerifyAuthToken` answers `untrusted issuer` for an AAuth token on a custom domain | `VerifyOptions.Issuer` is set to the custom domain, but AAuth tokens name the platform form | Leave `Issuer` empty and set `CustomDomain` |
| The session is lost after every restart | `SessionSecret` changes at each start | Load a fixed secret from your configuration |
| The session cookie is not set during local development | The cookie is `Secure` and the app uses plain HTTP | Set `CookieSecure: lumoauth.Bool(false)` in development only |

## Versioning and compatibility

`go get github.com/lumoauth/lumo-auth-go/v3` installs the latest version. The
[release notes](release-notes) list every version and what changed in it. The SDK sends its
own version in the `User-Agent` header, as `lumoauth-go/` followed by the value of
`lumoauth.Version`. It needs a LumoAuth server whose API is version 1.0.0 or later.

Every endpoint that this SDK calls is listed in `routes.go`. A test compares that list with
the server's OpenAPI spec and with the shared SDK contract (`../sdk-contract`). A route that is
renamed on the server therefore fails the build instead of returning 404 in production.

## Development

```bash
go test ./...          # unit tests, contract tests and route checks
go test -race ./...    # the concurrent paths (token refresh, delegation)
go vet ./...
gofmt -l .
```

The contract tests read `../sdk-contract`, or the directory in `LUMO_SDK_CONTRACT`. They are
skipped when neither exists.

## Licence

MIT. See [LICENSE](./LICENSE).
