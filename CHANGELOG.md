# Changelog

Release notes of published versions are in [release-notes/](release-notes/).

## Unreleased

### Changes since v3.0.0

The sections after this one are part of v3.0.0.

- **Approvals: the default wait lasts longer than the request stays open.** This holds for `Approvals.Require`, `RequestAndWait`
  and `Wait`, and for `DefaultApprovalTimeout`. The wait is
  now the `expires_in` of the request plus 5 seconds, and 125 seconds without one. Without
  `expires_in` it was 90 seconds, so an approval in the last 30 seconds of a default request was never read. A time
  that you set yourself does not change.
- **JIT, documentation:** the calls that list pending requests and evaluate a task are calls of a
  reviewer. LumoAuth answers `401` to the credential of an agent. The evaluation does not close
  the task, and LumoAuth does not read `result` and `notes`.

### Breaking changes

The next release is a major version. Each change has one migration line.

- **The module path ends in `/v3`.** Go requires the major version in the import path, so
  `go get -u` does not move a project from version 2 to version 3.
  Before: `import lumoauth "github.com/lumoauth/lumo-auth-go/v2"`. Now: run
  `go get github.com/lumoauth/lumo-auth-go/v3`, change `/v2` to `/v3` in every import, and run
  `go mod tidy`.
- **`Approvals.Require` returns no result with an error.** It returned the last result together
  with the error of a denial, a timeout or a request that was not delivered. Now the result is
  `nil` whenever the error is not `nil`, so a forgotten error check cannot use the token of a
  denied request.
  Before: `result, err := Require(...)`, then `result.Status` after a denial. Now: read
  `ApprovalError.Approval` (`errors.As`), or call `RequestAndWait` for the outcome as a value.
- **`Approvals.Require` reports an unknown status as a denial.** A status other than `approved`,
  `denied`, `expired` and `pending` (for example `cancelled`), and an answer without a status,
  gave an error that matches `ErrApprovalTimeout`. Now the error matches `ErrApprovalDenied`,
  and its message names the status.
  Before: `errors.Is(err, ErrApprovalTimeout)` also caught these answers. Now: check
  `ErrApprovalDenied` for them.
- **`Approvals.Create` reads every 202 answer as "not delivered".** A 202 answer is the status
  `email_fallback_sent` with an empty token, whatever its body says.
  Before: only the body status `email_fallback_sent` was read that way. Now: no change is
  needed unless your code read a token from a 202 answer.
- **`Approvals.Require` redeems one use of the approval before it returns.** It returned as
  soon as the status was `approved`, and code that read only the status could run the action
  twice. Now `Require` sends one `approvals.redeem` request after the approval and returns only
  when LumoAuth counted the use. The result carries the redemption in `Redemption`. A refused
  or failed redemption is an error, for example an `*APIError` with the code `grant_used`, and
  the result is `nil`.
  Before: `Require(...)`, then your own `Redeem` call. Now: remove that `Redeem` call, or pass
  `&lumoauth.WaitOptions{NoRedeem: true}` to keep it (an approval with `max_uses` above 1, or
  an action that another process runs).

- **`RequireAccessToken` returns the middleware and an error.** It checks its configuration
  when it is created. It returns a `ConfigError` when no audience is set (`Resource` or
  `LUMOAUTH_AUDIENCE`), when no organization is set, or when another option is not valid. An
  API without an audience no longer starts and then answers 503 to every request.
  Before: `protect := lumoauth.RequireAccessToken(opts)`. Now:
  `protect, err := lumoauth.RequireAccessToken(opts)`, and stop when `err` is not `nil`.
- **The answer to a refused token holds no detail.** The body and the `WWW-Authenticate` header
  of a 401 named the failed check and some claim values. Now they hold the error code and one
  fixed sentence. The reason goes to the default `log/slog` logger at debug level.
  Before: read the reason from `error_description`. Now: read it from the log, or call
  `VerifyAccessToken` and `RejectionReason` yourself.
- **The `typ` header of an access token must be exactly `at+jwt`.** The form
  `application/at+jwt` was accepted too. LumoAuth issues `at+jwt`.
  Before: both forms passed. Now: no change is needed for tokens that LumoAuth issued.
- **A DPoP proof is accepted for 60 seconds.** A resource server accepted a proof whose `iat`
  was up to 6 minutes old and remembered its `jti` for 5 minutes, so a captured proof could be
  used again in the last minute. Now `iat` must lie within 60 seconds of the present time, and
  the `jti` is remembered for longer than that.
  Before: a client could reuse the signing time of a proof for minutes. Now: sign a new proof
  for each request, as `DPoPSigner` does. A server whose clients need more time sets
  `DPoPMaxAge`, up to 300 seconds.
- **The `jti` of a DPoP proof must have 16 to 512 characters.** `VerifyAccessToken` and
  `RequireAccessToken` accepted every `jti` that was not empty. Now they refuse a shorter and a
  longer one, as LumoAuth does. `DPoPSigner` writes 22 characters.
  Before: a client with a short `jti` passed. Now: such a client writes at least 16 random
  characters, for example a UUID.
- **`ClockSkew` above 60 seconds is a `ConfigError`.** It applied to `exp`, `nbf` and the proof.
  Now it applies to `exp` and `nbf` only, and 60 seconds is its largest value.
  Before: `ClockSkew: 5 * time.Minute`. Now: leave it empty, and correct the server's clock.

- **A `Traceparent` that is not valid is ignored.** `AskWithOptions`, `IsAllowedWithOptions` and
  `GetConnectionToken` returned a `ValidationError` for such a value and sent nothing. Now the
  call is made, the value is never sent, and the SDK takes the trace from its other sources.
  A value with a part after the flags is no longer valid, and an upper-case value is sent in
  lower case.
  Before: a `ValidationError` reported a bad value. Now: check a value with
  `lumoauth.TraceIDOf` when you need to know.
- **`JITContext.RequestPermission` returns no result with an error.** When a status poll failed
  or the context ended during the wait, it returned the first, pending request together with
  the error. Now the result is `nil` whenever the error is not `nil`.
  Before: `result, err := jit.RequestPermission(...)`, then `result.RequestID` after an error.
  Now: read the request with `jit.PendingRequests`, or set `NoWait` and poll with `jit.Status`.
- **Four environment constants have new values.** `EnvAgentClientID`, `EnvAgentClientSecret`,
  `EnvAgentPrivateKey` and `EnvAgentKeyID` now hold the standard names
  `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY` and
  `LUMOAUTH_AGENT_KEY_ID`. The SDK still reads `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET`,
  `AGENT_PRIVATE_KEY` and `AGENT_KEY_ID` when the standard name is unset or empty, so a
  deployment keeps working without a change.
  Before: `os.Getenv(lumoauth.EnvAgentClientID)` read `AGENT_CLIENT_ID`. Now: it reads
  `LUMOAUTH_AGENT_CLIENT_ID`; rename the variable in your deployment when you can.
- **A request address must be a path or a full URL, and the client's credential stays on its
  own origin.** `Client.Do`, `Client.DoRaw`, `Agent.Do`, `Agent.DoRaw` and the `Do` calls of
  `DelegationChain` joined any other text to the base URL. An address such as
  `@other.example/x` then named another host, and that host received the client's API key or
  token. Now such an address is a `ValidationError`, and nothing is sent. A full URL of another
  origin is also a `ValidationError` when the client holds a credential; before, the request
  went out with the credential. A `WithHeader` value for `Authorization`, `X-API-Key` or
  `Cookie` is not sent to another origin either.
  Before: `client.Do(ctx, "GET", "orgs/acme/api/v1/users", nil, &out)`. Now: start the path
  with `/`, and build a second client for a second LumoAuth address.
- **A redirect takes no credential and no body to another origin.** Go's HTTP client removes
  only `Authorization` and `Cookie` on such a redirect, and it sends the body of a 307 or 308
  answer again. Now the SDK does not follow the redirect, and the 3xx answer is the result.
  A redirect on the same origin, and one from `http` to `https` on the same host, is followed.
  Before: the redirect was followed. Now: set the base URL to the address that answers.
- **`ToolCallReceipt.AuditID` must be 16 lower-case hexadecimal characters.** It is the
  `AuditID` of an `Ask` answer, and LumoAuth accepts no other form.
  Before: any text was sent. Now: another value is a `ValidationError` before any request.
- **The sign-in routes answer a failure at LumoAuth with a fixed text.** `/auth/login` with
  `UsePAR` and `/auth/callback` answered every failure with 502 and the text of the error, which
  held LumoAuth's message. Now an outage is 503 `temporarily_unavailable`, a refused code is 400
  `invalid_grant`, and every other failure is 502 `server_error`. The bodies are JSON, and the
  reason goes to the default `log/slog` logger. An answer without an access token or without a
  user signs nobody in.
  Before: read the reason from the body of the answer. Now: read it from the log.
- **`JITContext.CallWithEscalation` requests only the permissions that you allow.** It requested
  every permission that the called API named. Now a 403 that asks for a permission is a
  `ConfigError`, unless the options say what is allowed. The URL must be `https`, or `http` on a
  loopback host, and a redirect is returned instead of followed. With an error the response is
  `nil`.
  Before: `jit.CallWithEscalation(ctx, method, url, body, nil)`. Now: pass
  `&lumoauth.RequestPermissionOptions{AllowedDetails: ...}`, or the function `AllowDetails`.
  An entry must name every member of the permission; a list limits the items, and any other
  value must be equal. A call that needs no permission works without `AllowedDetails`.
- **A token goes to another origin only when you list it.** `JITContext.CallWithEscalation`,
  `DelegationChain.Do` and `DelegationChain.DoRaw` sent the agent's token or the delegated token
  to any URL. Now the token goes to LumoAuth, and to the origins that you list. Another origin is
  a `ValidationError`, and nothing is sent.
  Before: `chain.Do(ctx, session, method, "https://api.example.com/x", body, &out)`. Now: add
  `lumoauth.WithAllowedOrigins("https://api.example.com")` as the last argument, and set
  `RequestPermissionOptions.AllowedOrigins` for `CallWithEscalation`.
- **`VerifyProofOfPossession` accepts each signed request once, for 300 seconds.** It did not
  check the age of the signature, the covered components or a repeated nonce. Now the signature
  must cover what the SDK's signer covers, and a second check of the same request is refused.
  Before: you could verify one request twice. Now: verify it once and keep the result. With
  several processes, pass a shared `ReplayCache` to `VerifyProofOfPossessionWithOptions`.
- **An empty access token is an error.** `WithAccessToken("")` and a token provider that
  returned an empty token made the client use its API key. Now `New` returns a `ConfigError`,
  and a request with an empty provided token is a `ValidationError` that sends nothing.
  Before: an empty token meant "use the API key". Now: leave the option out for that.
- **A credential with a line break or another control character is refused.** The error does not
  show the value. API keys and access tokens must also be ASCII.
  Before: the request failed later. Now: remove the line break, for example with
  `strings.TrimSpace`.
- **`MCPTransport` without `Resource` learns only the address that you called.** It accepted a
  resource above that address. The metadata must also be on the server's own origin.
  Before: a server that is registered with its origin worked without `Resource`. Now: set
  `MCPTransportOptions.Resource` for such a server.
- **Signing keys are cached for 10 minutes at most.** `NewAccessTokenKeyCache` and `NewJWKSCache`
  accepted every `ttl`, and 0 meant one hour. A key that LumoAuth withdrew stayed in use for
  that time.
  Before: `NewJWKSCache(issuer, time.Hour, nil)` kept the keys for an hour. Now: no change is
  needed; a longer `ttl` counts as 10 minutes.
- **An RSA key must have 2048 to 8192 bits.** This holds for key sets, DPoP proofs and AAuth
  keys. `JWK.PublicKey` returns a `ValidationError` for another size.
  Before: every size was accepted. Now: replace a smaller key.
- **An access token with a binding that the SDK cannot check is refused.** A `cnf` claim without
  `jkt`, for example with a certificate thumbprint, was ignored.
  Before: such a token passed as a bearer token. Now: use DPoP-bound tokens or plain ones.
- **The HTTP client of `APIConfig` does not follow a redirect to another origin.** The generated
  client gets the 3xx answer.
  Before: `APIConfig(...).HTTPClient` was your own client. Now: it is a copy. Set the base URL
  to the address that answers.

### Changes

- **Security:** the generated OpenAPI client could send the API key and the request body to another
  origin after a redirect. `APIConfig` now gives it an HTTP client that does not.
- **Security:** with a server-side session store, the session gets a new ID at sign-in and the old
  entry is deleted. A cookie from before the sign-in could belong to another person and was then
  signed in too. The default cookie store was not affected.
- **Security:** `DelegationChain` keeps no token for a session that was revoked, forgotten or given
  to another person while LumoAuth answered. The call returns a `ConfigError`.
- **Security:** `VerifyJITToken` refuses a requirement with a malformed `actions`, `locations` or
  `identifier`. It read such a member as "nothing required".
- **Security:** a path parameter that is `.` or `..` is a `ValidationError`, because it would
  change the address of the request.
- **Security:** a DPoP proof with a key other than the token's is refused before its signature is
  computed.
- **Security:** clients, options and answers that hold a secret, for example `WebConfig`,
  `TokenResponse` and `Keypair`, print `[redacted]` in its place with `fmt` and `log/slog`. The
  JSON form is unchanged.
- **Security:** answers have a size limit: 1 MiB for key sets and metadata, 32 MiB for all others.
  A larger one is a `ValidationError`.
- **Fixed:** `WithSkipCertValidation` changed the `*http.Client` that you passed, and with it every
  other use of that client. Now it works on a copy.
- **Fixed:** `VerifyAuthToken` fetched the issuer's keys for each token. Now it keeps them for 10
  minutes, and concurrent calls share one fetch. A failed fetch is not repeated for 30 seconds.
  While fetches fail, the last keys work until one hour after they were read.
- **New:** `CheckOptionsForUser(id)` and `CheckOptionsForAgent(id)` build the options of a
  permission check and return an error for an empty ID. `Auth.UserInfoForToken` does the same for
  a token. An ID of white space only is always a `ValidationError`.
- **New:** `VerifyProofOfPossessionWithOptions` with `ProofOfPossessionOptions` (`MaxAge` and
  `ReplayCache`).
- **New: `WriteCheckError` and `WriteCallerCheckError`.** They answer a request when a check
  returned an error, so that an outage or a refused API key is not reported as the caller's own
  401 or 403. The README section "When LumoAuth gives no decision" lists the answers.

- **New: approval by the agent's owner.** `ApprovalParams.OnBehalfOf` is optional. Without it
  the SDK sends no `on_behalf_of` member, and LumoAuth asks the agent's owner. The result of
  `Create` holds `Delivery` and `ApprovalURL`, the page where the owner answers. `Create`
  returned a `ValidationError` for an empty `OnBehalfOf` before.
- **New: the facts of an action, and `Approvals.Redeem`.** `ApprovalParams.AuthorizationDetails`
  states the action as one JSON object, and `ApprovalParams.ExpiresIn` sets the life of the
  request; `Require` and `RequestAndWait` then wait for that long. `Approvals.Redeem(ctx,
  token, RedeemApprovalParams{...})` spends one use of an approval right before the action. It
  returns an `ApprovalRedemption` only for a 200 answer with `redeemed` set to `true`, every
  other answer is an error, and the SDK never repeats the request. `ApprovalResult` gained
  `MaxUses`, `UsesRemaining`, `RedeemableUntil`, `ExpiresIn` and `AuthorizationDetails`. The
  route is `RouteApprovalsRedeem`. `Redeem` checks its input before any request: `CallSHA256`
  is 64 lower-case hexadecimal characters, and `Amount` and `Currency` are given together.
- **New: the digest of one exact call.** `CallDigest(name, arguments)` returns the value of
  `call_sha256` as LumoAuth computes it: the SHA-256 of the canonical JSON (RFC 8785) of the
  name and the arguments. It returns a `ValidationError` for a call that has no digest, such
  as arguments that are not a JSON object or a number that is not finite. `ArgumentsSHA256`
  uses the same canonical JSON routine, and its results did not change.
- **New: an approval for one exact call.** `ApprovalParams.Call` takes an `ActionCall` (the
  name and the arguments). `Create`, `Require` and `RequestAndWait` then send the digest of the
  call as `call_sha256` in the authorization details, in a copy of your object, and `Require`
  redeems with the same digest. Without `AuthorizationDetails` the SDK sends the name as their
  type. A name of more than 128 characters, arguments that are not a JSON object, and a
  `call_sha256` of your own that is another digest are a `ValidationError` before any request.
  `RedeemApprovalParams.Call` takes the call in place of the digest.
- **New: `WaitOptions.NoRedeem` and `WaitOptions.OnCreated`.** `NoRedeem` switches the
  redemption of `Require` off. `OnCreated` is called once with the answer of the create call,
  before the wait starts, so that your agent can show `ApprovalURL` to its owner.
- **New: `Jit.Redeem` and `JITContext.Redeem`.** They ask LumoAuth to count one use of a JIT
  grant right before the action (`RouteJitRedeem`). With `RedeemGrantParams.Token` the JIT
  token is the credential: the SDK sends it to LumoAuth only, without a credential of the
  client and without a DPoP proof. Without it the request carries the client's credential and
  `GrantID` is required. The call returns a `JitRedemption` only for a 200 answer with
  `redeemed` set to `true`, and the SDK never repeats the request. `TokenResponse` gained
  `GrantID` and `MaxUses`, which the answer of `Jit.Token` holds.
- **New: two typed errors for a 429 answer.** The body code `limit_exceeded` gives an
  `*APIError` that matches `ErrLimitExceeded` and `ErrRateLimited` and wraps a `*LimitError`
  (`Limit`, `RetryAfter`). The body code `too_many_pending_approvals` matches
  `ErrTooManyPendingApprovals` and `ErrRateLimited` and wraps a `*PendingApprovalsError`
  (`Scope`, `MaxPending`, `Pending`, `RetryAfter`). The mapping holds on every endpoint, and
  the message is LumoAuth's explanation. Code that handles `ErrRateLimited` keeps working. The
  new codes are `CodeLimitExceeded` and `CodeTooManyPendingApprovals`.
- **Changed: the 80 limit of an MCP tool authorization is counted in bytes.**
  `Mcp.AuthorizeTool` and `Agents.AuthorizeMcpTool` counted the characters of the tool name,
  and LumoAuth counts the bytes of the UTF-8 text. The server ID has the same limit now.
  Before: a name of 41 to 80 characters with letters outside ASCII went out, and LumoAuth
  answered with an error. Now: a tool name or a server ID of more than 80 bytes is a
  `ValidationError` before any request.
- **New: `AgentAskResult.ActionID`.** It is the `action_id` of an `Ask` answer. Set it as
  `ToolCallReceipt.ActionID`, and LumoAuth joins the report to that decision.
- **New: `AccessTokenVerifyOptions.ResourceMetadataURL`.** `RequireAccessToken` writes the
  address of your API's protected resource metadata (RFC 9728) into each challenge as
  `resource_metadata`. A value that is not a full `http` or `https` URL is a `ConfigError`.
- **New: `AccessTokenVerifyOptions.DPoPMaxAge`.** It sets how old the `iat` of a DPoP proof may
  be: 60 seconds by default, 300 at most. The `jti` of a proof is remembered for that time
  plus 90 seconds.
- **New: API-key agents.** `AgentConfig.APIKey` or `LUMOAUTH_AGENT_API_KEY` (`EnvAgentAPIKey`)
  holds the key (`agk_…`) of an agent of the API key identity type. The key is the bearer
  credential of each request to LumoAuth, and the client ID when the agent polls a user
  authorization. The agent makes no token request. `Ask`, approvals, receipts, usage reports
  and the JIT calls that go to LumoAuth work with the key: tasks, permission requests, the JIT
  token and `Redeem` with a grant ID. A call that hands the agent's token to another party
  (`AccessToken`, `MCPToken`, `RequestWorkloadGrant`, `RequestTransactionToken`,
  `JITContext.CallWithEscalation`, `JITContext.DelegateOnBehalfOf`, the exchanges of
  `DelegationChain`) returns a `ConfigError`. An API key together with `DPoP`, a client secret
  or a private key is a `ConfigError`. As a second check, the SDK sends no request whose
  subject token, actor token or assertion is an agent key, and no request that would carry an
  agent key to another origin.
- **New: an `Agent` and an `AgentConfig` print without their secrets.** `String`, `GoString`
  and `LogValue` show the address, the client ID and the kind of credential only.
- **New: three more members of a tool-call receipt.** `ToolCallReceipt.ActionID`, `TaskID` and
  `Traceparent` link a receipt to a LumoAuth decision, a task and a trace. The SDK checks their
  form before any request. `DurationMeasured` sends a duration of zero milliseconds.

- **Changed: every environment value has one standard name that starts with `LUMOAUTH_`.** The
  SDK reads the standard name first. When it is unset or empty, the SDK reads the name of
  earlier releases: `LUMO_ORG_ID` for `LUMOAUTH_ORG_ID`, `LUMO_CLIENT_ID` for
  `LUMOAUTH_CLIENT_ID`, `LUMO_CLIENT_SECRET` for `LUMOAUTH_CLIENT_SECRET`, and the four agent
  names without the `LUMOAUTH_` prefix. When
  both names are set, the standard name wins. When their values differ, `slog` gets one warning
  with the two names and never a value. Error messages and examples show the standard
  names only.
- **New: the application's credentials come from the environment.** `New` uses
  `LUMOAUTH_CLIENT_ID` with `LUMOAUTH_CLIENT_SECRET` as the credentials of
  `WithClientCredentials` when both are set and no such option is given. `NewWebAuth` and
  `NewDelegationChainForApplication` use them when no `ClientID` is set; the secret of the
  environment is never sent with a client ID that is set in code. `AttestWorkload` reads the
  agent's ID from `LUMOAUTH_AGENT_ID` when `AgentID` is empty. The constants are `EnvClientID`,
  `EnvClientSecret` and `EnvAgentID`.

- **New: every request carries a W3C `traceparent` header.** LumoAuth stores its trace ID with
  the audit entries of the request. The value is the trace of the one call
  (`AskOptions.Traceparent`, `ContextWithTraceparent`), else the answer of the client's
  `TraceparentFunc` (`WithTraceparentFunc`, `AgentConfig.TraceparentFunc`), else the
  OpenTelemetry span in the context of the call, else a new trace. One call uses one trace ID
  for all of its requests. `NewTraceparent` starts a trace and `TraceIDOf` validates a value.
  A `traceparent` header that you set with `WithHeader` is kept.
- **New dependency:** `go.opentelemetry.io/otel/trace` v1.32.0, the OpenTelemetry API module,
  to read the span from a `context.Context`. The SDK depends on no OpenTelemetry SDK package,
  and the minimum Go version stays 1.22.
- **New: an agent asks a user for authorization (agent CIBA).**
  `Agent.RequireUserAuthorization` starts a request, polls, and returns the JIT token. It
  returns a token only for an approval: a denial matches `ErrApprovalDenied`, and an expired
  request matches `ErrApprovalTimeout`. `Agent.StartUserAuthorization` and
  `Agent.PollUserAuthorization` are the two steps.
- **New: transaction tokens.** `Auth.RequestTransactionToken` and
  `Agent.RequestTransactionToken` exchange the token of an incoming request for a transaction
  token. `VerifyTransactionToken` checks one in an internal service. The constants are
  `TransactionTokenType` and `TransactionTokenTyp`.
- **New: Cross App Access (ID-JAG).** `Auth.RequestIdentityAssertion` exchanges a user's ID
  token for an identity assertion, and `Auth.RedeemIdentityAssertion` presents an assertion
  for an access token. The constants are `IdentityAssertionTokenType`, `IdentityAssertionTyp`
  and `IdentityAssertionGrantProfile`.
- **Changed: `WithClientCredentials` also authenticates three `client.Auth` calls.**
  `Auth.RequestTransactionToken`, `Auth.RequestIdentityAssertion` and
  `Auth.RedeemIdentityAssertion` use these credentials when the call names no `ClientAuth`.
- **New: tool-call receipts.** `Agent.ReportToolCalls` and `Agents.ReportToolCalls` send
  `ToolCallReceipt` values, so that the audit trail holds one entry for each tool call of the
  agent. A receipt holds no arguments and no result: `ArgumentsSHA256` computes the digest of
  the arguments. A list of more than 50 receipts is sent in several requests. The SDK sends
  receipts only when you call the method.
- **New: usage tracking.** With `AgentConfig.ReportUsage` or `LUMOAUTH_REPORT_USAGE=1`,
  `Agent.TrackUsage` adds token counts and cost to a pending total, and the agent reports the
  total after 60 seconds or at 100,000 pending tokens. `Agent.FlushUsage` reports it at once.
  `TokensFromUsage` reads the token count of a model answer. Tracking is off by default, and
  a failed report never stops the agent's work.
- **New: a JIT task can be a step of an open task.** Set `CreateTaskParams.ParentTaskID` on
  `Jit.CreateTask` or `JITContext.CreateTask`. The answer's parent is in `JitTask.ParentTaskID`
  and `JITContext.ParentTaskID()`.
- **New: enroll an agent by code.** `EnrollAgent(ctx, EnrollOptions)` gives an agent its
  identity without a secret in an environment file. The machine creates a P-256 key pair,
  sends the public key, and shows a link, a code and a key fingerprint. A signed-in person
  approves the agent in the portal. The SDK stores the private key and the agent's public
  details below `LUMOAUTH_HOME` (default `~/.lumoauth`), in files that only the user can read.
  A later call loads the stored enrollment and makes no request. `Agents.StartEnrollment` and
  `Agents.PollEnrollment` are the two requests alone.
- **New:** `NewAgent` loads the stored enrollment when the configuration and the environment
  hold no client secret and no private key. `AgentConfig` has the new fields `Profile` and
  `Home`, and `Agent.Enrollment()` returns the stored details. An enrolled agent signs in with
  a client assertion and sends a DPoP proof with every request.
- **Fixed:** an agent with a private key signs a new client assertion for the retry after a
  DPoP nonce answer. It sent the first assertion again, and LumoAuth accepts an assertion once.
- **Changed:** the error of `NewAgent` without a credential lists the environment values and
  the file that were checked, and it names `EnrollAgent`.
- **New:** `RequireAccessToken` reads the audience from `LUMOAUTH_AUDIENCE`, and the
  organization from `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` or `LUMOAUTH_CUSTOM_DOMAIN`, when the
  options leave them empty. `AccessTokenVerifyOptions` has the new fields `OrgID` and `BaseURL`
  (the issuer is derived from them), `RequiredScopes` (a valid token without one of them gets
  403 `insufficient_scope`; the reason is `TokenRejectedScope`) and `PublicOrigin` (the address
  that clients call, for the URL check of a DPoP proof behind a proxy).
- **New:** `RawAccessTokenFromContext` gives a handler the verified token, for a call that the
  API makes as the caller. `AccessTokenClaims` has `AgentID()`, `Roles` and `HasRole`.
- **New:** `Approvals.RequestAndWait(ctx, params, opts)` creates an approval request, waits as
  `Require` does, and returns the outcome as a value: `approved`, `denied`, `expired`, or
  `pending` when the wait ended first. A status that the SDK does not know is an error that
  matches `ErrValidation`.
- **Security:** `ApprovalResult` reads its status strictly. A status that is missing, `null` or
  not a JSON string is the empty status, which is never an approval. `JitRequest.Approved` and
  `JitRequest.Pending` are false for a `nil` request.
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
