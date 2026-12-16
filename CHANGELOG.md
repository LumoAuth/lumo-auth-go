# Changelog

Release notes of published versions are in [release-notes/](release-notes/).

## Unreleased

- **Security:** the return address of a sign-in (`return_to`) is refused when it contains a backslash, a tab
  or a line break. A browser reads such a path as the address of another site, so a link to your
  login route could send the person there after the sign-in.
- **Fixed:** `VerifyAccessToken` and `RequireAccessToken` fetched LumoAuth's signing keys again for
  each token with an unknown `kid`, and a failed fetch dropped the keys that they had. Anyone who
  sends made-up tokens could cause this. Now they fetch at most once in 30 seconds for an unknown
  `kid`, concurrent requests share that fetch, and the cached keys stay when it fails.
- **Fixed:** `RequireAccessToken` answers 503 `temporarily_unavailable` when a token cannot be
  checked, for example because LumoAuth's signing keys cannot be read. It answered 401, with the
  address and the network error in the body. No token is accepted meanwhile, and the cause goes to
  the default `log/slog` logger.
- **Fixed:** `JITContext` and `DelegationChain` work with an agent whose tokens are DPoP-bound
  (`AgentConfig.DPoP`). They sent these tokens without a proof, so LumoAuth refused each call. A
  `TokenSource` of your own takes part with a method `DPoP() *DPoPSigner`.
- **New:** `TokenExchangeParams.ClientAuth`. An application that authenticates with a key
  (`AssertionSigner`) or an attestation can now exchange tokens as it makes its other OAuth calls.
  A new assertion is signed for each request, so the exchange also works when LumoAuth asks for a
  DPoP nonce; a single `ClientAssertion` is refused on the repeated request.
- **New:** Workload Authorization Grant: `Agent.RequestWorkloadGrant(ctx, audience, scopes...)`
  asks LumoAuth for a grant that names the agent at another authorization server, and
  `Agent.RedeemWorkloadGrant(ctx, params)` presents it there (`TokenEndpoint`) for an access
  token. The same calls are on `client.Auth` (`RequestWorkloadGrant`, `RedeemWorkloadGrant`).
  New types `WorkloadGrant` (it never prints its grant), `RequestWorkloadGrantParams` and
  `RedeemWorkloadGrantParams`, and constants `WorkloadGrantTokenType`,
  `WorkloadGrantAssertionType`, `WorkloadGrantProfile` and `GrantTypeJWTBearer`. See
  "Workload Authorization Grant: tokens at another authorization server" in the README.
- **Changed:** `/auth/logout` of `WebAuth` checks where a request comes from (logout CSRF). A
  GET signs out at once only when `Sec-Fetch-Site` is `same-origin` or `none`; otherwise it
  answers with a page that asks first and POSTs to the same route. A POST signs out only from
  the app's own origin (or `WebConfig.LogoutAllowedOrigins`), else 403. Other methods get 405.
  Links of the app and typed addresses keep working; a client that sends no `Sec-Fetch-Site`
  (curl, old browsers) now gets the page.
- **New:** `AuthorizationDetails` (RFC 9396 rich authorization requests) in
  `AuthorizationURLParams` (authorization URL, PAR, request objects), `DeviceAuthorizationParams`
  and `WebConfig`; granted details in `TokenResponse`, `SessionTokens`, `TokenIntrospection` and
  `AccessTokenClaims`. `RefreshTokenParams` and `ExchangeCodeParams` ask for a part of the grant
  (`nil` = all, an empty list = none).

- **New:** device authorization grant (RFC 8628): `Auth.DeviceAuthorization` and
  `Auth.PollDeviceToken`. The poll waits the server's interval, adds 5 seconds on `slow_down`,
  and ends with an error that matches `ErrApprovalDenied` (`access_denied`) or
  `ErrApprovalTimeout` (`expired_token`, or the deadline).
- **New:** OpenID CIBA for an application (poll mode): `Auth.BackchannelAuthorize` and
  `Auth.PollBackchannelToken`, with the same polling rules and errors.
- **New:** pushed authorization requests (RFC 9126): `Auth.PushAuthorizationRequest`, and
  `AuthorizationURLParams.RequestURI` for a redirect with only `client_id` and `request_uri`.
  `WebConfig.UsePAR` makes the web sign-in push its requests.
- **New:** signed request objects (JAR, RFC 9101): `Auth.CreateRequestObject`, sent by PAR or as
  `AuthorizationURLParams.Request`. Signed answers (JARM): `Auth.VerifyAuthorizationResponse`.
  `WebConfig.ResponseMode` (`"jwt"`, `"query.jwt"`) makes the web callback verify the signed
  answer and refuse an unsigned one.
- **New:** `WebConfig.ClientAuth` (private_key_jwt with an `AssertionSigner`, or attestation),
  `WebConfig.RequestObjectSigner` (JAR) and `WebConfig.DPoP` (DPoP-bound tokens): with `UsePAR`
  and `ResponseMode: "jwt"`, a FAPI 2 web app signs in through `WebAuth` end to end. The pushed
  request, the code exchange, the refresh and the revocation at logout authenticate with a new
  assertion each; UserInfo and `ClientForRequest` present bound tokens with a proof.
  `RevokeParams.ClientAuth` is new too.
- **Fixed:** `WebAuth.RefreshSession` keeps the session's ID token when the refresh answer has
  none (LumoAuth sends none), so `/auth/logout` still sends `id_token_hint` and returns to
  `PostLogoutRedirect` without asking the person to confirm.
- **New:** `AuthorizationURLParams` has `Nonce`, `ResponseMode` and `Resource`.
- **New:** `ClientAuth` for the OAuth calls: a secret (post or Basic), `private_key_jwt` with an
  `AssertionSigner` (a new assertion per request), or attestation-based client authentication
  (`ClientAttestation`; `Auth.ClientAttestationHeaders` builds the two headers).
  `ExchangeCodeParams` and `RefreshTokenParams` take one too, for applications that
  authenticate with a key (FAPI 2).
- **New:** token introspection (RFC 7662): `Auth.Introspect`; an inactive token is a result.
- **New:** dynamic client registration: `Auth.RegisterClient` (RFC 7591, with an initial access
  token or the client's API key) and `Auth.GetClientConfiguration` (RFC 7592).
- **New:** the agent token vault: `Agent.ListConnections` and `Agent.GetConnectionToken` (also on
  `Agents`). A `ConnectionToken` never prints its token.
- **New:** `AskWithOptions` and `IsAllowedWithOptions` send a W3C `traceparent` with the Ask call.
- **New:** `VerifyJitToken` verifies a JIT approval token in an MCP server or API, with the
  rules of the other LumoAuth SDKs, and checks that it belongs to the caller.
- **New:** `NewMCPTransport`: an `http.RoundTripper` for the official MCP Go SDK that adds the
  agent's MCP token (renewed before it expires, DPoP when the agent has a signer) and reads the
  protected resource metadata of a 401 once.
- **Changed:** an OAuth error code keeps its class whatever the status: `invalid_client` matches
  `ErrAuthentication` (LumoAuth answers 401; 400 before), and `unauthorized_client` and
  `access_denied` match `ErrPermissionDenied` (LumoAuth answers 400; 403 before). A
  `budget_exceeded` answer matches `ErrRateLimited` at any status. `StatusCode` and
  `ErrorCode` are unchanged.

- **New:** a delegation's consent goes through an application of your organization:
  `NewDelegationChainForApplication(agent, DelegationApplication{ClientID, ClientSecret,
  RedirectURI, OfflineAccess})`. `ConsentURL` builds the sign-in of that application with PKCE
  (S256), `openid`, the scopes and optional `offline_access`, and a random state
  (`ConsentState`). `HandleConsentCallback` redeems the code as the application, never with the
  agent's credentials. `SetUserTokens` registers tokens that the application got itself.
  `Delegation.ApplicationConsentURL` builds the same URL from explicit parameters.
- **Deprecated:** `NewDelegationChain` and `Delegation.ConsentURL`. They built the sign-in with the
  agent's ID, which LumoAuth answers with "Unknown Application". With an agent's `agt_…` ID they
  now return an error that says so instead of a URL that cannot work.
- **Changed:** `DelegationChain.Revoke` revokes the person's refresh token as the application, which
  ends every delegated token of that grant. When it can only forget the session (no refresh token,
  or no application credentials), it says so: the error matches `ErrDelegationNotRevoked` and
  `ErrConfig`. New `Forget` drops a session without a request.
- **Fixed:** the web sign-in (`WebAuth`) completes with the default scopes. The session cookie is
  encrypted (AES-256) and signed, with keys derived from `SessionSecret`. It is split over
  `lumo_session`, `lumo_session.1`, … when it is larger than one cookie. Sessions of earlier
  versions are still read. New `WebConfig.Store` takes any gorilla `sessions.Store`.
- **Changed:** `/auth/logout` also ends the LumoAuth session (RP-initiated logout with
  `id_token_hint`; register the absolute `PostLogoutRedirect` as a post-logout redirect URI).
  `WebConfig.LocalLogout` keeps the local-only sign-out. New `Auth.EndSessionURL`.
- **Fixed:** `Abac.Check` and `Abac.AttributeDefinitions` decode the numeric IDs that the server
  sends (`AbacMatchedPolicy.ID` and `AbacAttributeDefinition.ID` stay strings).
  `AbacAttributeDefinition` has `DefaultValue`, `IsRequired`, `IsSystem`, `BuiltIn`, `CreatedAt`
  and `UpdatedAt`; `IsActive` is deprecated (the server never sends it).
- **New:** `AgentAskResult.DecidedBy` with the constants `DecidedByCapability`, `DecidedByPDP` and
  `DecidedByDenyOverride`. `AgentBudget` types every limit and usage counter of `budget_policy`,
  plus `MaxSteps` and `TimeoutSeconds`; `Exhausted()` without the server's verdict checks every
  limit.
- **Fixed:** a response with the body code `budget_exceeded` (a spent agent budget, 429) matches
  `ErrBudgetExceeded` as well as `ErrRateLimited`. It is still an `*APIError`, and `errors.As`
  finds a `*BudgetError` in it. `BudgetError` has `RetryAfter`.
- **New:** workload attestation: `client.Agents.Attest(ctx, AttestParams)` and
  `AttestWorkload(ctx, AttestWorkloadOptions)` for a workload without a LumoAuth credential.
  The route `agents.attest` is in `Routes`.
- **New:** `Auth.ClientCredentialsWithParams` with a `Resource` (RFC 8707, the token's `aud`), a
  secret or a client assertion, and `ClientAuthMethod` (`ClientSecretPost` or
  `ClientSecretBasic`).
- **New:** client authentication for the token exchange of a confidential application:
  `TokenExchangeParams.ClientID` with `ClientSecret` (Basic by default, or `ClientSecretPost`) or
  `ClientAssertion`.
- **New:** `WithoutCredential()` builds a client without a credential, for addresses and the calls
  that authenticate themselves (token endpoint, revocation, attestation), for example an
  application that holds only a private key.
- **New:** DPoP nonces on a resource server: `DPoPRequest.Nonce`, `TokenRejectedDPoPNonce`, and
  `AccessTokenVerifyOptions.DPoPNonce`, with which `RequireAccessToken` answers
  `use_dpop_nonce` and a `DPoP-Nonce` header.
- **Fixed:** `MaxDelegationDepth` is 5, the number of actors that LumoAuth allows (it said 3).
  `DelegationChain` recognises the server's answer for a chain that is too deep (400
  `invalid_request`, "Delegation chain too deep: …").
- **Changed:** `client.Poppy.Middleware` without `OnError` answers a failed verification call with
  503 `temporarily_unavailable` instead of 500.
