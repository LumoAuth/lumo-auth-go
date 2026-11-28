package lumoauth

import (
	"context"
	"log/slog"
	"regexp"
	"time"
)

// The agent token vault: outbound connections to other services (GitHub,
// Google, Slack, …) whose tokens LumoAuth keeps, and the call that hands an
// agent a live token for one of them.

// Codes of the vault's refusals (APIError.Code).
const (
	// VaultGrantNotFound (404): the person has not linked the connection,
	// or no machine grant exists. LumoAuth gives the same answer for an
	// unknown person.
	VaultGrantNotFound = "grant_not_found"
	// VaultAgentNotAllowed (403): the connection's allowed agents leave
	// this agent out.
	VaultAgentNotAllowed = "agent_not_allowed"
	// VaultDelegationNotAllowed (403): the person has not allowed this
	// agent on their grant.
	VaultDelegationNotAllowed = "delegation_not_allowed"
	// VaultDelegationNotPermitted (403): the agent may not act on behalf of
	// users at all.
	VaultDelegationNotPermitted = "delegation_not_permitted"
	// VaultConnectionNotFound (404): no connection has this ID.
	VaultConnectionNotFound = "connection_not_found"
)

// AgentConnection is one outbound connection that the agent may use. It
// holds no secret.
type AgentConnection struct {
	ConnectionID string `json:"connection_id"`
	Name         string `json:"name"`
	// Provider is the provider key ("github", "google", …); ProviderLabel
	// its name for people.
	Provider      string   `json:"provider"`
	ProviderLabel string   `json:"provider_label"`
	GrantMode     string   `json:"grant_mode"`
	Scopes        []string `json:"scopes"`
	// UserDelegated is true when each person links their own account;
	// GetConnectionToken then needs ConnectionTokenParams.UserID.
	UserDelegated bool `json:"user_delegated"`
	// MachineGrantStatus is the state of the machine grant
	// ("not_established" when there is none); "" for a user-delegated
	// connection.
	MachineGrantStatus string `json:"machine_grant_status,omitempty"`
	// LinkedUsers is the number of people with an active grant; nil for a
	// machine connection.
	LinkedUsers *int `json:"linked_users,omitempty"`
}

// ConnectionTokenParams configures GetConnectionToken.
type ConnectionTokenParams struct {
	// UserID names the person (user ID or e-mail address) of a
	// user-delegated connection. The agent must be allowed to act on behalf
	// of users, and the person must have allowed this agent on their grant.
	// Leave it empty for a machine connection.
	UserID string
	// Traceparent is a W3C trace context header value, sent as the
	// traceparent header, so that the audit entry carries your trace ID.
	Traceparent string
}

// ConnectionToken is a live access token for an outbound connection.
// Printing it (fmt, log/slog) shows no token; read AccessToken to use it,
// and never log it.
type ConnectionToken struct {
	// AccessToken is the provider's token. Send it to the provider only.
	AccessToken string
	// TokenType is "Bearer".
	TokenType string
	// ExpiresAt is when the token expires; zero when the provider's token
	// does not expire.
	ExpiresAt time.Time
	Scopes    []string
}

// String shows the token's type, expiry and scopes, never the token.
func (t ConnectionToken) String() string {
	expiry := "never"
	if !t.ExpiresAt.IsZero() {
		expiry = t.ExpiresAt.Format(time.RFC3339)
	}
	return "ConnectionToken{TokenType: " + t.TokenType + ", AccessToken: [redacted], ExpiresAt: " + expiry + "}"
}

// GoString keeps the token out of %#v.
func (t ConnectionToken) GoString() string { return t.String() }

// LogValue keeps the token out of log/slog output.
func (t ConnectionToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("token_type", t.TokenType),
		slog.Time("expires_at", t.ExpiresAt),
		slog.Any("scopes", t.Scopes),
	)
}

// Header is the Authorization header value for the provider.
func (t ConnectionToken) Header() string {
	tokenType := t.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	return tokenType + " " + t.AccessToken
}

// ListConnections lists the outbound connections that the calling agent may
// use, with the state of their grants. Agent credentials only.
func (r *AgentsResource) ListConnections(ctx context.Context) ([]AgentConnection, error) {
	var answer struct {
		Connections []AgentConnection `json:"connections"`
	}
	if err := r.http.call(ctx, RouteAgentsListConnections, nil, nil, &answer); err != nil {
		return nil, err
	}
	if answer.Connections == nil {
		return []AgentConnection{}, nil
	}
	return answer.Connections, nil
}

// GetConnectionToken returns a live token of an outbound connection,
// refreshed by LumoAuth when needed. Agent credentials only; a token that
// was narrowed to some scopes is refused (403 insufficient_scope).
//
//	token, err := agent.GetConnectionToken(ctx, "conn_1f3a9c2b7d8e4a5f6b0c1d2e",
//	    lumoauth.ConnectionTokenParams{UserID: "ada@acme.com"})
//	if apiErr, ok := lumoauth.AsAPIError(err); ok && apiErr.Code == lumoauth.VaultGrantNotFound {
//	    // ask the person to link the account
//	}
//	req.Header.Set("Authorization", token.Header())
//
// Refusals keep the server's code: VaultGrantNotFound (matches
// ErrNotFound), VaultAgentNotAllowed and VaultDelegationNotAllowed (match
// ErrPermissionDenied), grant_revoked / grant_expired / refresh_failed
// (409), budget_exceeded (matches ErrBudgetExceeded).
func (r *AgentsResource) GetConnectionToken(ctx context.Context, connectionID string, params ConnectionTokenParams) (*ConnectionToken, error) {
	if connectionID == "" {
		return nil, NewValidationError("a connection ID is required")
	}
	if err := validateTraceparent(params.Traceparent); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if params.UserID != "" {
		body["user_id"] = params.UserID
	}
	req := &request{JSON: body}
	if params.Traceparent != "" {
		req.Headers = map[string]string{"traceparent": params.Traceparent}
	}
	var answer struct {
		AccessToken string   `json:"access_token"`
		TokenType   string   `json:"token_type"`
		ExpiresAt   *string  `json:"expires_at"`
		Scopes      []string `json:"scopes"`
	}
	if err := r.http.call(ctx, RouteAgentsGetConnectionToken, map[string]string{"connectionId": connectionID}, req, &answer); err != nil {
		return nil, err
	}
	if answer.AccessToken == "" {
		return nil, NewValidationError("the token vault returned no access_token")
	}
	token := &ConnectionToken{AccessToken: answer.AccessToken, TokenType: answer.TokenType, Scopes: answer.Scopes}
	if token.TokenType == "" {
		token.TokenType = "Bearer"
	}
	if answer.ExpiresAt != nil && *answer.ExpiresAt != "" {
		expires, err := time.Parse(time.RFC3339, *answer.ExpiresAt)
		if err != nil {
			return nil, NewValidationError("the token vault returned an expires_at that is not RFC 3339")
		}
		token.ExpiresAt = expires
	}
	return token, nil
}

// ListConnections lists the outbound connections that this agent may use.
func (a *Agent) ListConnections(ctx context.Context) ([]AgentConnection, error) {
	return a.Agents.ListConnections(ctx)
}

// GetConnectionToken returns a live token of an outbound connection; see
// AgentsResource.GetConnectionToken.
func (a *Agent) GetConnectionToken(ctx context.Context, connectionID string, params ConnectionTokenParams) (*ConnectionToken, error) {
	return a.Agents.GetConnectionToken(ctx, connectionID, params)
}

// ── traceparent on the Ask API ────────────────────────────────────────

// AskOptions are per-call options of AskWithOptions.
type AskOptions struct {
	// Traceparent is a W3C trace context header value
	// ("00-<32 hex>-<16 hex>-<2 hex>"), sent as the traceparent header, so
	// that the audit entries of the decision carry your trace ID.
	Traceparent string
}

// traceparentPattern is the W3C Trace Context form: version, trace ID,
// parent ID and flags in lower-case hex; a later version may add fields.
var traceparentPattern = regexp.MustCompile(`^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}(-[0-9a-zA-Z_.-]*)?$`)

func validateTraceparent(value string) error {
	if value != "" && !traceparentPattern.MatchString(value) {
		return NewValidationError("Traceparent must be a W3C trace context value: 00-<32 hex>-<16 hex>-<2 hex>")
	}
	return nil
}

// AskWithOptions is Ask with per-call options, such as the traceparent of
// your trace:
//
//	decision, err := agent.AskWithOptions(ctx, "invoices:refund", nil,
//	    lumoauth.AskOptions{Traceparent: span.Traceparent()})
func (r *AgentsResource) AskWithOptions(ctx context.Context, action string, actionContext map[string]any, opts AskOptions) (*AgentAskResult, error) {
	if action == "" {
		return nil, NewValidationError("an action is required")
	}
	if err := validateTraceparent(opts.Traceparent); err != nil {
		return nil, err
	}
	body := map[string]any{"action": action}
	if context := copyStringMap(actionContext); context != nil {
		body["context"] = context
	}
	req := &request{JSON: body}
	if opts.Traceparent != "" {
		req.Headers = map[string]string{"traceparent": opts.Traceparent}
	}
	var result AgentAskResult
	if err := r.http.call(ctx, RouteAgentsAsk, nil, req, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// IsAllowedWithOptions is AskWithOptions reduced to a boolean.
func (r *AgentsResource) IsAllowedWithOptions(ctx context.Context, action string, actionContext map[string]any, opts AskOptions) (bool, error) {
	result, err := r.AskWithOptions(ctx, action, actionContext, opts)
	if err != nil {
		return false, err
	}
	return result.Allowed, nil
}

// AskWithOptions asks whether the agent may perform an action, with
// per-call options such as the traceparent; see AgentsResource.AskWithOptions.
func (a *Agent) AskWithOptions(ctx context.Context, action string, actionContext map[string]any, opts AskOptions) (*AgentAskResult, error) {
	return a.Agents.AskWithOptions(ctx, action, actionContext, opts)
}

// IsAllowedWithOptions is AskWithOptions reduced to a boolean.
func (a *Agent) IsAllowedWithOptions(ctx context.Context, action string, actionContext map[string]any, opts AskOptions) (bool, error) {
	return a.Agents.IsAllowedWithOptions(ctx, action, actionContext, opts)
}
