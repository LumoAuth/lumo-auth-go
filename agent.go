package lumoauth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// tokenRefreshBuffer is subtracted from expires_in so the agent refreshes
// before the token actually expires.
const tokenRefreshBuffer = 60 * time.Second

// AgentConfig configures an Agent. A field that is left empty takes its
// value from the environment, where the field's comment names a variable.
//
// The agent needs one credential: a client secret, a private key, an API
// key, or a stored enrollment (see EnrollAgent). With none of the first
// three, NewAgent loads the stored enrollment.
type AgentConfig struct {
	// BaseURL is the LumoAuth instance. Defaults to $LUMOAUTH_URL, then
	// DefaultBaseURL.
	BaseURL string
	// OrgID is the organization slug. Defaults to $LUMOAUTH_ORG_ID. Not
	// needed with CustomDomain.
	OrgID string
	// CustomDomain addresses the organization on its own domain, for
	// example "auth.acme.com". Defaults to $LUMOAUTH_CUSTOM_DOMAIN. It wins
	// over BaseURL, no path then carries the /orgs/{orgId} segment, and the
	// issuer is the bare domain. See WithCustomDomain.
	CustomDomain string
	// ClientID is the agent's OAuth client. Defaults to
	// $LUMOAUTH_AGENT_CLIENT_ID. An enrolled agent needs none: its ID comes
	// from the stored enrollment.
	ClientID string
	// ClientSecret is the agent's OAuth secret. Defaults to
	// $LUMOAUTH_AGENT_CLIENT_SECRET.
	ClientSecret string
	// Scopes are requested at authentication. Leave empty to receive the
	// agent's registered defaults.
	Scopes []string
	// RedirectURI is the OAuth callback for the delegation consent flow.
	RedirectURI string
	// Timeout is the per-request timeout. Default: 30s.
	Timeout time.Duration
	// HTTPClient overrides the *http.Client used for every request.
	HTTPClient *http.Client
	// SkipCertValidation disables TLS verification. Local development only.
	SkipCertValidation bool
	// APIKey is for an agent of the "API key" identity type: its key
	// ("agk_..."). The key is the credential of each request to LumoAuth, so
	// the agent makes no token request and has no access token. Defaults to
	// $LUMOAUTH_AGENT_API_KEY. Set one of ClientSecret, PrivateKey and
	// APIKey. An API key does not work together with DPoP, and the agent
	// cannot make a call that hands its token to another party (a token
	// exchange, a delegation, a workload grant, a JIT call): prefer a
	// private key or EnrollAgent for those.
	APIKey string
	// PrivateKey is for an agent registered with the "Private key JWT"
	// identity type: the agent then signs a client assertion (RFC 7523) for
	// every token request and needs no ClientSecret. Defaults to the PEM key
	// in $LUMOAUTH_AGENT_PRIVATE_KEY, with its kid from
	// $LUMOAUTH_AGENT_KEY_ID.
	PrivateKey *ClientAssertionSigner
	// Issuer is the organization's issuer identifier, the assertion's aud.
	// Defaults to the custom domain when CustomDomain is set, and to
	// IssuerFor(BaseURL, OrgID) otherwise.
	Issuer string
	// DPoP binds the agent's tokens to a key (RFC 9449). The client
	// credentials grant, MCP token exchanges and delegation exchanges then
	// send a DPoP proof, the tokens come back with token_type "DPoP", and
	// the agent presents them with the DPoP scheme. Needed for MCP servers
	// registered with "Require DPoP". See NewDPoPSigner. An enrolled agent
	// always binds its tokens: without this field it creates a key in memory.
	DPoP *DPoPSigner
	// Profile names the stored enrollment to load, for a machine that runs
	// several agents of one organization. Defaults to
	// $LUMOAUTH_AGENT_PROFILE, then "default". See EnrollAgent.
	Profile string
	// Home is the directory of LumoAuth's files on this machine, which
	// holds the stored enrollments. Defaults to $LUMOAUTH_HOME, then
	// ".lumoauth" in the user's home directory.
	Home string
	// TraceparentFunc gives the W3C traceparent value of each request; see
	// WithTraceparentFunc.
	TraceparentFunc TraceparentFunc
	// ReportUsage switches on usage tracking: TrackUsage then adds up the
	// model tokens that you hand to it, and the agent reports the total to
	// LumoAuth from time to time. It is off by default, and the agent then
	// reports nothing about model usage by itself. $LUMOAUTH_REPORT_USAGE
	// set to "1" or "true" also switches it on.
	ReportUsage bool
}

// AgentEnrollment describes the stored enrollment that an agent loaded. It
// holds public values only.
type AgentEnrollment struct {
	// AgentID is the agent's id ("agt_...").
	AgentID string
	// Profile is the name of the stored enrollment.
	Profile string
	// Path is the JSON file of the stored enrollment.
	Path string
	// KeyID is the kid of the agent's key, and KeyFingerprint is its short
	// form as the approval page showed it.
	KeyID          string
	KeyFingerprint string
	// Capabilities, CanActOnBehalfOfUsers, OwnerUserID and AgentURL are what
	// the approver granted at the time of the enrollment. They are for
	// display. Agent.Capabilities reads the present capabilities.
	Capabilities          []string
	CanActOnBehalfOfUsers bool
	OwnerUserID           string
	AgentURL              string
	// EnrolledAt is when the enrollment was stored (RFC 3339).
	EnrolledAt string
}

// Agent is the client for an AI agent acting under its own identity.
//
// It owns an OAuth 2.0 client-credentials token and refreshes it
// transparently, so no call has to be preceded by an explicit login:
//
//	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{}) // reads env vars
//	if err != nil {
//	    return err
//	}
//
//	allowed, err := agent.IsAllowed(ctx, "document:read", map[string]any{"id": "doc_99"})
//	if err != nil {
//	    return err
//	}
//
//	approval, err := agent.Approvals.Require(ctx, lumoauth.ApprovalParams{
//	    TaskID: "wire-001", Reason: "Wire $4,500 to INV-7741",
//	    Impact: lumoauth.ImpactHigh, OnBehalfOf: "ada@acme.com",
//	}, nil)
//	if err != nil {
//	    return err // not approved: the action must not run
//	}
//
// For the AAuth protocol — cryptographic agent identity and RFC 9421
// message signing — use AAuthClient instead.
//
// An Agent is safe for concurrent use; concurrent callers share one
// in-flight token request.
type Agent struct {
	// Agents covers ask/isAllowed, self-inspection, and registration.
	Agents *AgentsResource
	// Jit covers Just-in-Time permissions.
	Jit *JitResource
	// Delegation covers RFC 8693 delegation primitives.
	Delegation *DelegationResource
	// Approvals covers push-approval-for-agent-actions.
	Approvals *ApprovalsResource
	// Mcp covers token exchange for secured MCP servers.
	Mcp *McpResource
	// Permissions covers RBAC checks for the agent's own principal.
	Permissions *PermissionsResource

	baseURL      string
	customDomain string
	orgID        string
	clientID     string
	clientSecret string
	apiKey       string
	redirectURI  string
	scopes       []string
	assertion    *ClientAssertionSigner
	issuer       string
	enrollment   *AgentEnrollment
	usage        *usageTracker

	client *Client

	// mu guards the cached token and identity; refreshMu serialises the
	// authentication round trip so concurrent callers make one request.
	mu          sync.Mutex
	refreshMu   sync.Mutex
	accessToken string
	tokenType   string
	refreshAt   time.Time
	tokenScopes []string
	identity    *AgentIdentity
	info        *UserInfo
}

// NewAgent builds an Agent from config and environment. No network call is
// made until the first request.
//
// The agent uses the first credential that it finds: a client secret
// (AgentConfig.ClientSecret, LUMOAUTH_AGENT_CLIENT_SECRET), a private key
// (AgentConfig.PrivateKey, LUMOAUTH_AGENT_PRIVATE_KEY), an API key
// (AgentConfig.APIKey, LUMOAUTH_AGENT_API_KEY), or the enrollment that
// EnrollAgent stored on this machine. With a stored enrollment no
// environment value is needed:
//
//	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
//
// NewAgent returns a *ConfigError when it finds no credential, when it finds
// two, or when a stored enrollment cannot be used. It never starts an
// enrollment by itself, because a process without a terminal would wait for
// a person who is not there.
func NewAgent(cfg AgentConfig) (*Agent, error) { return newAgent(cfg, false) }

// newAgent builds an Agent. enrolledOnly makes it load the stored
// enrollment whatever credentials the environment holds: EnrollAgent
// returns the agent that it enrolled.
func newAgent(cfg AgentConfig, enrolledOnly bool) (*Agent, error) {
	agent := &Agent{
		baseURL:      firstNonEmpty(cfg.BaseURL, envValue(EnvBaseURL), DefaultBaseURL),
		orgID:        firstNonEmpty(cfg.OrgID, envValue(EnvOrgID)),
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		redirectURI:  cfg.RedirectURI,
		scopes:       cfg.Scopes,
		assertion:    cfg.PrivateKey,
		issuer:       cfg.Issuer,
	}
	agent.baseURL = strings.TrimRight(agent.baseURL, "/")
	customDomain, err := customDomainFrom(cfg.CustomDomain)
	if err != nil {
		return nil, err
	}
	if customDomain != "" {
		// The custom domain wins: the base URL is not used for any request.
		agent.customDomain = customDomain
		agent.baseURL = customDomain
	}
	dpop := cfg.DPoP

	if enrolledOnly {
		agent.clientSecret, agent.assertion = "", nil
	} else {
		agent.apiKey = cfg.APIKey
		agent.clientID = firstNonEmpty(agent.clientID, envValue(EnvAgentClientID))
		if agent.assertion == nil && agent.clientSecret == "" && agent.apiKey == "" {
			if pemKey := envValue(EnvAgentPrivateKey); pemKey != "" {
				signer, err := LoadClientAssertionSigner(pemKey, ClientAssertionOptions{KeyID: envValue(EnvAgentKeyID)})
				if err != nil {
					return nil, err
				}
				agent.assertion = signer
			}
		}
		// A private key JWT agent has no secret; a client secret left in the
		// environment must not become a second authentication method.
		if agent.clientSecret == "" && agent.assertion == nil && agent.apiKey == "" {
			agent.clientSecret = envValue(EnvAgentClientSecret)
		}
		if agent.clientSecret == "" && agent.assertion == nil && agent.apiKey == "" {
			agent.apiKey = envValue(EnvAgentAPIKey)
		}
		methods := 0
		for _, set := range []bool{agent.clientSecret != "", agent.assertion != nil, agent.apiKey != ""} {
			if set {
				methods++
			}
		}
		if methods > 1 {
			return nil, NewConfigError("pass one of ClientSecret, PrivateKey and APIKey: an agent authenticates with one method")
		}
	}

	if err := checkClientSecret("the agent's client secret", agent.clientSecret); err != nil {
		return nil, err
	}
	if agent.apiKey != "" {
		// The value is never shown: it may be a secret of another kind.
		if !agentAPIKeyPattern.MatchString(agent.apiKey) {
			return nil, NewConfigError("the agent API key is not valid: it starts with \"agk_\" and holds no white space " +
				"(AgentConfig.APIKey or LUMOAUTH_AGENT_API_KEY)")
		}
		if dpop != nil {
			return nil, NewConfigError("an agent API key is a bearer credential and cannot be bound to a DPoP key: " +
				"remove DPoP, or give the agent a private key (PrivateKey or EnrollAgent)")
		}
		// A client ID of the environment belongs to another credential.
		agent.clientID = cfg.ClientID
	} else if agent.clientSecret == "" && agent.assertion == nil {
		// No secret and no private key: the stored enrollment.
		explicitBaseURL := cfg.BaseURL != "" || envValue(EnvBaseURL) != ""
		loaded, err := agent.loadEnrollment(cfg, explicitBaseURL)
		if err != nil {
			return nil, err
		}
		if dpop == nil {
			// LumoAuth issues only DPoP-bound tokens to an enrolled agent.
			// The key lives in memory for the life of the process.
			if dpop, err = NewDPoPSigner(); err != nil {
				return nil, err
			}
		}
		agent.assertion = loaded.signer
	} else if agent.clientID == "" {
		return nil, NewConfigError("the agent's client ID is required with a client secret or a private key: " +
			"set LUMOAUTH_AGENT_CLIENT_ID, or pass ClientID in AgentConfig")
	}

	tokenProvider := TokenProvider(agent.AccessToken)
	if agent.apiKey != "" {
		// The key is the credential of each request; see httpClient.
		tokenProvider = nil
	}
	agent.client = newClient(&clientConfig{
		baseURL:            agent.baseURL,
		customDomain:       agent.customDomain,
		orgID:              agent.orgID,
		tokenProvider:      tokenProvider,
		agentAPIKey:        agent.apiKey,
		clientID:           agent.clientID,
		clientSecret:       agent.clientSecret,
		timeout:            cfg.Timeout,
		httpClient:         cfg.HTTPClient,
		skipCertValidation: cfg.SkipCertValidation,
		userAgent:          userAgent(),
		dpop:               dpop,
		traceparentFunc:    cfg.TraceparentFunc,
	})

	agent.Agents = agent.client.Agents
	agent.Jit = agent.client.Jit
	agent.Delegation = agent.client.Delegation
	agent.Approvals = agent.client.Approvals
	agent.Mcp = agent.client.Mcp
	agent.Permissions = agent.client.Permissions
	agent.usage = newUsageTracker(cfg.ReportUsage || usageSwitchOn(envValue(EnvReportUsage)))
	return agent, nil
}

// loadEnrollment finds and loads the stored enrollment of this agent, and
// takes the agent's ID, issuer and address from it. explicitBaseURL says
// that the base URL came from the configuration and not from the default.
func (a *Agent) loadEnrollment(cfg AgentConfig, explicitBaseURL bool) (*loadedEnrollment, error) {
	profile, err := resolveAgentProfile(cfg.Profile)
	if err != nil {
		return nil, err
	}
	home, err := resolveLumoAuthHome(cfg.Home)
	if err != nil {
		return nil, err
	}

	var jsonPath, lookedIn string
	if a.customDomain != "" || a.orgID != "" {
		location, err := enrollmentLocationFor(home, a.baseURL, a.orgID, a.customDomain, profile)
		if err != nil {
			return nil, err
		}
		jsonPath, lookedIn = location.jsonPath, location.jsonPath
		if !fileExists(jsonPath) {
			return nil, noAgentCredentialError(lookedIn)
		}
	} else {
		// No organization is configured: one stored enrollment of this
		// profile names it. A configured base URL limits the search to its
		// deployment, so that the agent never signs in somewhere else.
		deployment := ""
		if explicitBaseURL {
			if deployment, err = enrollmentDeployment(a.baseURL); err != nil {
				return nil, err
			}
		}
		pattern := "*"
		if deployment != "" {
			pattern = deployment
		}
		lookedIn = filepath.Join(home, "agents", pattern, "*", profile+".json")
		matches := findStoredEnrollments(home, deployment, profile)
		switch len(matches) {
		case 0:
			return nil, noAgentCredentialError(lookedIn)
		case 1:
			jsonPath = matches[0]
		default:
			return nil, configErrorf("%d stored enrollments have the profile %q, and no organization is configured:\n  %s\n"+
				"Set LUMOAUTH_ORG_ID (or AgentConfig.OrgID) to the organization of the agent that this process runs",
				len(matches), profile, strings.Join(matches, "\n  "))
		}
	}

	loaded, err := loadStoredEnrollment(jsonPath)
	if err != nil {
		return nil, err
	}
	stored := loaded.stored
	if a.clientID != "" && a.clientID != stored.AgentID {
		return nil, configErrorf("the configured client ID %q is not the agent of the stored enrollment %s (%q). "+
			"Remove LUMOAUTH_AGENT_CLIENT_ID, or choose the profile of that agent", a.clientID, jsonPath, stored.AgentID)
	}
	if a.customDomain == "" && a.orgID == "" {
		// The address comes from the store.
		switch {
		case stored.CustomDomain != nil && *stored.CustomDomain != "":
			customDomain, err := normalizeCustomDomain(*stored.CustomDomain)
			if err != nil || customDomain == "" {
				return nil, configErrorf("the stored enrollment %s names a custom domain that is not valid", jsonPath)
			}
			a.customDomain, a.baseURL = customDomain, customDomain
		case stored.OrgID != nil && *stored.OrgID != "" && stored.BaseURL != "":
			a.baseURL, a.orgID = strings.TrimRight(stored.BaseURL, "/"), *stored.OrgID
		default:
			return nil, configErrorf("the stored enrollment %s names no organization. Enroll the agent again", jsonPath)
		}
	}
	a.clientID = stored.AgentID
	a.issuer = stored.Issuer
	a.enrollment = &AgentEnrollment{
		AgentID: stored.AgentID, Profile: profile, Path: jsonPath,
		KeyID: stored.KeyID, KeyFingerprint: fingerprintOfThumbprint(stored.KeyID),
		Capabilities:          append([]string(nil), stored.Capabilities...),
		CanActOnBehalfOfUsers: stored.CanActOnBehalfOfUsers,
		OwnerUserID:           stored.OwnerUserID, AgentURL: stored.AgentURL, EnrolledAt: stored.EnrolledAt,
	}
	return loaded, nil
}

// noAgentCredentialError is the error of an agent without any credential. It
// says which values were looked for and how to enroll.
func noAgentCredentialError(lookedIn string) *ConfigError {
	return configErrorf("no credential was found for this agent. NewAgent looked for a client secret "+
		"(AgentConfig.ClientSecret, LUMOAUTH_AGENT_CLIENT_SECRET), a private key (AgentConfig.PrivateKey, "+
		"LUMOAUTH_AGENT_PRIVATE_KEY), both with LUMOAUTH_AGENT_CLIENT_ID, an API key (AgentConfig.APIKey, "+
		"LUMOAUTH_AGENT_API_KEY), and a stored enrollment (%s). "+
		"To give this machine an agent identity without a secret, call lumoauth.EnrollAgent once: "+
		"a person approves the agent in the portal", lookedIn)
}

// Enrollment returns the stored enrollment that the agent loaded, or nil
// for an agent that authenticates with a client secret or a configured
// private key.
func (a *Agent) Enrollment() *AgentEnrollment {
	if a.enrollment == nil {
		return nil
	}
	copied := *a.enrollment
	copied.Capabilities = append([]string(nil), a.enrollment.Capabilities...)
	return &copied
}

// Client returns the underlying general-purpose client, for the namespaces
// the agent does not surface directly (Zanzibar, ABAC, Auth) and the Do
// escape hatch.
func (a *Agent) Client() *Client { return a.client }

// BaseURL returns the address that the agent sends its requests to: the
// custom domain when one is set, the LumoAuth instance URL otherwise.
func (a *Agent) BaseURL() string { return a.baseURL }

// OrgID returns the organization slug.
func (a *Agent) OrgID() string { return a.orgID }

// CustomDomain returns the organization's custom domain as an origin, or
// "" when none is set. NewJITContext and NewDelegationChain read it, so
// their requests follow the agent's own addressing.
func (a *Agent) CustomDomain() string { return a.customDomain }

// ClientID returns the agent's OAuth client ID.
func (a *Agent) ClientID() string { return a.clientID }

// ClientSecret returns the agent's OAuth client secret. Needed by
// DelegationChain for the confidential-client consent exchange.
func (a *Agent) ClientSecret() string { return a.clientSecret }

// RedirectURI returns the configured OAuth callback URL.
func (a *Agent) RedirectURI() string { return a.redirectURI }

// DPoP returns the signer that binds the agent's tokens to a key: the one
// from AgentConfig.DPoP, or the key in memory of an enrolled agent. It is nil
// when the agent's tokens are plain bearer tokens.
func (a *Agent) DPoP() *DPoPSigner { return a.client.DPoP() }

// traceparentSource gives the clients that are built over this agent
// (JITContext, DelegationChain) the agent's TraceparentFunc.
func (a *Agent) traceparentSource() TraceparentFunc { return a.client.http.traceparentFunc }

// agentAPIKeyPattern is the form of an agent API key: the prefix and no
// white space or control character.
var agentAPIKeyPattern = regexp.MustCompile(`^agk_[\x21-\x7e]+$`)

// errNoAccessTokenWithAPIKey is the error of a call that needs the agent's
// access token, for an agent that authenticates with an API key.
func errNoAccessTokenWithAPIKey() *ConfigError {
	return NewConfigError("this agent authenticates with an API key and has no access token: the key goes only to " +
		"LumoAuth, as the credential of each request. A token exchange, a delegation, a workload grant and a JIT " +
		"call need an agent with a client secret, a private key or an enrollment")
}

// String describes the agent without its credential. GoString and LogValue
// do the same, so that a log line or a debug print never holds a secret.
func (a *Agent) String() string {
	method := "client_secret"
	switch {
	case a.apiKey != "":
		method = "api_key"
	case a.enrollment != nil:
		method = "enrollment"
	case a.assertion != nil:
		method = "private_key_jwt"
	}
	return fmt.Sprintf("lumoauth.Agent{BaseURL:%q OrgID:%q ClientID:%q Credential:%s}", a.baseURL, a.orgID, a.clientID, method)
}

// GoString is String.
func (a *Agent) GoString() string { return a.String() }

// LogValue is String, for log/slog.
func (a *Agent) LogValue() slog.Value { return slog.StringValue(a.String()) }

// String shows the configuration without ClientSecret and APIKey. GoString
// and LogValue do the same.
func (c AgentConfig) String() string {
	redact := func(value string) string {
		if value == "" {
			return ""
		}
		return "[redacted]"
	}
	return fmt.Sprintf("lumoauth.AgentConfig{BaseURL:%q OrgID:%q CustomDomain:%q ClientID:%q ClientSecret:%q APIKey:%q Profile:%q}",
		c.BaseURL, c.OrgID, c.CustomDomain, c.ClientID, redact(c.ClientSecret), redact(c.APIKey), c.Profile)
}

// GoString is String.
func (c AgentConfig) GoString() string { return c.String() }

// LogValue is String, for log/slog.
func (c AgentConfig) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ── Authentication ────────────────────────────────────────────────────

// Authenticate performs the client-credentials grant and caches the token.
//
// Every API call does this on demand, so call it directly only to fail
// fast at startup or to request non-default scopes.
func (a *Agent) Authenticate(ctx context.Context, scopes ...string) (string, error) {
	if a.apiKey != "" {
		return "", errNoAccessTokenWithAPIKey()
	}
	requested := scopes
	if len(requested) == 0 {
		requested = a.scopes
	}

	var token *TokenResponse
	var err error
	if a.assertion != nil {
		// An assertion works once. The form is built for each attempt, so
		// that the retry after a DPoP nonce answer sends a new one.
		token, err = a.client.Auth.tokenRequestBuilt(ctx, func() (url.Values, map[string]string, error) {
			assertion, err := a.ClientAssertion()
			if err != nil {
				return nil, nil, err
			}
			form := url.Values{}
			form.Set("grant_type", "client_credentials")
			form.Set("client_id", a.clientID)
			form.Set("client_assertion_type", ClientAssertionType)
			form.Set("client_assertion", assertion)
			if len(requested) > 0 {
				form.Set("scope", joinScopes(requested))
			}
			return form, nil, nil
		})
	} else {
		token, err = a.client.Auth.ClientCredentials(ctx, a.clientID, a.clientSecret, requested...)
	}
	if err != nil {
		return "", err
	}

	expiresIn := time.Duration(token.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = time.Hour
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.accessToken = token.AccessToken
	a.tokenType = tokenTypeOrBearer(token.TokenType)
	a.refreshAt = time.Now().Add(expiresIn - tokenRefreshBuffer)
	a.tokenScopes = token.Scopes()
	return a.accessToken, nil
}

// ClientAssertion signs a new private_key_jwt client assertion for this agent
// (single-use), addressed to AgentConfig.Issuer, else to the issuer of the
// stored enrollment, else to the custom domain, else to
// IssuerFor(BaseURL, OrgID). It is a *ConfigError when the agent has no
// private key.
func (a *Agent) ClientAssertion() (string, error) {
	if a.assertion == nil {
		return "", NewConfigError("this agent signs no client assertions: set AgentConfig.PrivateKey, or enroll the agent with EnrollAgent")
	}
	audience := a.issuer
	if audience == "" {
		// The issuer of the organization: the bare custom domain, or the
		// platform form, which needs the organization ID.
		switch {
		case a.customDomain != "":
			audience = a.customDomain
		case a.orgID == "":
			return "", NewConfigError("OrgID (LUMOAUTH_ORG_ID), CustomDomain or Issuer is needed to address a client assertion")
		default:
			audience = IssuerFor(a.baseURL, a.orgID)
		}
	}
	return a.assertion.Assertion(a.clientID, audience)
}

// AccessToken returns a valid access token, authenticating or refreshing
// when the cached one is missing or within a minute of expiry. It doubles
// as the TokenProvider for the underlying client.
//
// Concurrent callers collapse onto a single token request: the first one
// through refreshes while the rest wait, then all read the fresh token.
func (a *Agent) AccessToken(ctx context.Context) (string, error) {
	if a.apiKey != "" {
		// The key is never handed out as a token: a caller would send it as
		// a subject token or to another server.
		return "", errNoAccessTokenWithAPIKey()
	}
	if token, ok := a.cachedToken(); ok {
		return token, nil
	}

	// Only one refresh runs at a time. The data lock (a.mu) is never held
	// across the network call, so cached reads stay fast meanwhile.
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()

	// Another goroutine may have refreshed while we waited.
	if token, ok := a.cachedToken(); ok {
		return token, nil
	}

	a.mu.Lock()
	scopes := append([]string(nil), a.tokenScopes...)
	a.mu.Unlock()

	return a.Authenticate(ctx, scopes...)
}

// cachedToken returns the cached token when it is still comfortably valid.
func (a *Agent) cachedToken() (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.accessToken != "" && time.Now().Before(a.refreshAt) {
		return a.accessToken, true
	}
	return "", false
}

// TokenType returns the token_type of the cached token: "Bearer", or
// "DPoP" when AgentConfig.DPoP bound it to a key. It is "" before the first
// authentication.
func (a *Agent) TokenType() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tokenType
}

// TokenScopes returns the scopes granted by the last authentication.
func (a *Agent) TokenScopes() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.tokenScopes...)
}

// ── Ask API and self-inspection ───────────────────────────────────────

// Ask asks whether the agent may perform an action — the preflight check
// before an LLM tool call.
func (a *Agent) Ask(ctx context.Context, action string, actionContext map[string]any) (*AgentAskResult, error) {
	return a.Agents.Ask(ctx, action, actionContext)
}

// IsAllowed is Ask reduced to a boolean.
func (a *Agent) IsAllowed(ctx context.Context, action string, actionContext map[string]any) (bool, error) {
	return a.Agents.IsAllowed(ctx, action, actionContext)
}

// Identity returns the agent's own identity, capabilities, and workspace,
// caching the result. Pass refresh to force a fetch.
func (a *Agent) Identity(ctx context.Context, refresh bool) (*AgentIdentity, error) {
	a.mu.Lock()
	cached := a.identity
	a.mu.Unlock()
	if cached != nil && !refresh {
		return cached, nil
	}

	identity, err := a.Agents.Me(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.identity = identity
	a.mu.Unlock()
	return identity, nil
}

// Info returns the agent's UserInfo claims (capabilities, budget policy),
// caching the result. Pass refresh to force a fetch.
func (a *Agent) Info(ctx context.Context, refresh bool) (*UserInfo, error) {
	a.mu.Lock()
	cached := a.info
	a.mu.Unlock()
	if cached != nil && !refresh {
		return cached, nil
	}

	info, err := a.Agents.Info(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.info = info
	a.mu.Unlock()
	return info, nil
}

// ReportUsage reports the model tokens and cost that the agent just used, for
// example the usage that the model provider returned. LumoAuth does not see
// model calls, so token and cost limits count only reported usage. The budget
// in the result also replaces the cached one, so CheckBudget reflects the
// report without another request.
//
//	resp, _ := llm.Chat(ctx, req)
//	if _, err := agent.ReportUsage(ctx, resp.Usage.TotalTokens, 0.0042); err != nil {
//	    return err
//	}
//	if err := agent.CheckBudget(ctx); err != nil {
//	    return err // ErrBudgetExceeded
//	}
func (a *Agent) ReportUsage(ctx context.Context, tokens int, costUSD float64) (*UsageReportResult, error) {
	result, err := a.Agents.ReportUsage(ctx, tokens, costUSD)
	if err != nil {
		return nil, err
	}
	if result.Budget != nil {
		a.mu.Lock()
		if a.info != nil {
			updated := *a.info
			updated.BudgetPolicy = result.Budget
			a.info = &updated
		}
		a.mu.Unlock()
	}
	return result, nil
}

// Capabilities returns the agent's capability slugs.
func (a *Agent) Capabilities(ctx context.Context) ([]string, error) {
	info, err := a.Info(ctx, false)
	if err != nil {
		return nil, err
	}
	return info.Capabilities, nil
}

// HasCapability reports whether the agent holds a capability. Names match as
// on the server: "Web:Search" matches the held "web:search", and a
// held "web:*" covers it (see CapabilityCovers). It checks only the agent's
// registered capabilities; the Ask API (Agent.Ask) also applies your policies
// and the token's scope.
func (a *Agent) HasCapability(ctx context.Context, capability string) (bool, error) {
	capabilities, err := a.Capabilities(ctx)
	if err != nil {
		return false, err
	}
	return AnyCapabilityCovers(capabilities, capability), nil
}

// RequireCapability is the guard for a capability-gated method: it returns
// nil when the agent holds the capability, and an error matching
// ErrPermissionDenied when it does not.
//
//	func (s *Service) SearchWeb(ctx context.Context, query string) error {
//	    if err := s.agent.RequireCapability(ctx, "web:search"); err != nil {
//	        return err
//	    }
//	    …
//	}
func (a *Agent) RequireCapability(ctx context.Context, capability string) error {
	ok, err := a.HasCapability(ctx, capability)
	if err != nil {
		return err
	}
	if !ok {
		// Matches ErrPermissionDenied like a server-side 403 would, but is
		// deliberately not an *APIError: no request was made, so there is
		// no status code to report.
		return newError(ErrPermissionDenied, CodePermissionDenied,
			"agent lacks the required capability "+capability+
				" — update the agent registration to include it")
	}
	return nil
}

// Budget returns the agent's budget policy. It is never nil.
func (a *Agent) Budget(ctx context.Context) (*AgentBudget, error) {
	info, err := a.Info(ctx, false)
	if err != nil {
		return nil, err
	}
	if info.BudgetPolicy == nil {
		return &AgentBudget{}, nil
	}
	return info.BudgetPolicy, nil
}

// CheckBudget returns an error matching ErrBudgetExceeded when the agent's
// budget is spent (any limit, see AgentBudget.Exhausted), and nil otherwise.
// Budget state is cached with the rest of the agent info — call
// Info(ctx, true) first for a live reading.
func (a *Agent) CheckBudget(ctx context.Context) error {
	budget, err := a.Budget(ctx)
	if err != nil {
		return err
	}
	if budget.Exhausted() {
		return newBudgetExceeded(budget)
	}
	return nil
}

// Register creates or updates this agent's record in the organization
// directory, using its own client ID.
func (a *Agent) Register(ctx context.Context, params RegisterParams) (*AgentRegistration, error) {
	if params.ClientID == "" {
		params.ClientID = a.clientID
	}
	return a.Agents.Register(ctx, params)
}

// MCPToken exchanges the agent's token for one bound to a secured MCP
// server. serverID is the Resource URI that the server is registered with,
// e.g. "https://mcp.example.com/mcp". The token works only at that server;
// see McpResource.Token.
func (a *Agent) MCPToken(ctx context.Context, serverID string) (string, error) {
	return a.Mcp.Token(ctx, serverID, "")
}

// RequestWorkloadGrant asks LumoAuth for a Workload Authorization Grant
// that names this agent at another authorization server. The organization
// lists that server under Agents › Agent platforms and names the agents
// that get a grant for it. Present the grant at the server's token endpoint
// to get an access token there:
//
//	grant, err := agent.RequestWorkloadGrant(ctx, "https://auth.tickets.example")
//	if err != nil {
//	    return err
//	}
//	token, err := agent.RedeemWorkloadGrant(ctx, lumoauth.RedeemWorkloadGrantParams{
//	    Grant:         grant,
//	    Resource:      "https://tickets.example/mcp",
//	    TokenEndpoint: "https://auth.tickets.example/oauth/token",
//	})
//
// audience is the issuer identifier of the other authorization server,
// exactly as it is listed (a trailing slash counts). scopes asks for some of
// the scopes listed for that server; without any, the grant carries all of
// them.
//
// The agent signs in first when it holds no token, and sends a DPoP proof
// when its token is bound to its key. Leave AgentConfig.Scopes empty for an
// agent that requests grants: LumoAuth refuses a scope-narrowed agent token
// here. A grant is valid for a few minutes and works once, so request one
// each time a token is needed; the SDK does not keep it.
func (a *Agent) RequestWorkloadGrant(ctx context.Context, audience string, scopes ...string) (*WorkloadGrant, error) {
	if audience == "" {
		return nil, NewValidationError("audience is required: the issuer identifier of the authorization server")
	}
	token, err := a.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	// A DPoP-bound agent token is accepted only with a proof of its key; an
	// agent whose token came back as Bearer sends none.
	bound := a.TokenType() == DPoPTokenType
	return a.client.Auth.requestWorkloadGrant(ctx, RequestWorkloadGrantParams{
		SubjectToken: token,
		Audience:     audience,
		Scopes:       scopes,
	}, bound)
}

// RedeemWorkloadGrant presents a Workload Authorization Grant at a token
// endpoint and returns the access token for params.Resource: the token
// endpoint in params.TokenEndpoint, or the one of the agent's own
// organization when that is empty. See AuthResource.RedeemWorkloadGrant.
//
// The grant is the only credential of the call: the agent does not sign in
// for it and sends no client credentials. With AgentConfig.DPoP the request
// carries a proof and the issued token is bound to the agent's key. Check
// TokenType in the answer, and send a "DPoP" token with
// DPoPSigner.AuthorizeRequest.
func (a *Agent) RedeemWorkloadGrant(ctx context.Context, params RedeemWorkloadGrantParams) (*TokenResponse, error) {
	return a.client.Auth.RedeemWorkloadGrant(ctx, params)
}

// AuthorizeMcpTool asks whether this agent may run one tool on an MCP
// server. serverID is the registered MCP server ID, not its URL. A deny
// returns Allowed false and a nil error; see AgentsResource.AuthorizeMcpTool.
func (a *Agent) AuthorizeMcpTool(ctx context.Context, serverID, tool string) (*AgentMcpToolDecision, error) {
	return a.Agents.AuthorizeMcpTool(ctx, serverID, tool)
}

// ── Generic requests ──────────────────────────────────────────────────

// Do sends an authenticated request to any endpoint and decodes the JSON
// response into out (nil to discard). See Client.Do.
func (a *Agent) Do(ctx context.Context, method, path string, body, out any) error {
	return a.client.Do(ctx, method, path, body, out)
}

// DoRaw is Do without response handling: the caller owns the
// *http.Response and must close its body.
func (a *Agent) DoRaw(ctx context.Context, method, path string, body any) (*http.Response, error) {
	return a.client.DoRaw(ctx, method, path, body)
}

// tokenTypeOrBearer normalises a token_type for comparison: "DPoP" for a
// bound token, "Bearer" otherwise (the field is optional on the wire).
func tokenTypeOrBearer(tokenType string) string {
	if strings.EqualFold(tokenType, DPoPTokenType) {
		return DPoPTokenType
	}
	return "Bearer"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
