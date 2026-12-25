package lumoauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Agent enrollment by code: an agent gets its identity with no secret in an
// environment file. This machine creates a key pair and sends the public
// key. LumoAuth answers with a code, and a signed-in person approves the
// agent on the portal page. The private key never leaves the machine.
//
// EnrollAgent is the one call for a developer. Agents.StartEnrollment and
// Agents.PollEnrollment are the two requests alone, for a tool that shows
// the code in its own interface.

// Hosts of an enrolled agent (EnrollOptions.Host).
const (
	EnrollHostOther    = "other"
	EnrollHostOpenClaw = "openclaw"
	EnrollHostHermes   = "hermes"
)

// Risk levels of a capability on the approval page (EnrollCapability.Risk).
// LumoAuth grades each scope itself and can only raise the level.
const (
	RiskRead        = "read"
	RiskWrite       = "write"
	RiskExecute     = "execute"
	RiskExternal    = "external"
	RiskDestructive = "destructive"
	RiskAdmin       = "admin"
)

const (
	maxEnrollCapabilities    = 200
	maxEnrollNameLength      = 100
	defaultEnrollInterval    = 5 * time.Second
	defaultEnrollmentExpires = 15 * time.Minute
)

// EnrollCapability is one capability that the agent asks for.
type EnrollCapability struct {
	// Scope is the capability, written "<resource>:<action>", for example
	// "invoices:read". Required.
	Scope string
	// Risk is the risk level that the approval page shows: one of the Risk*
	// constants. The default is RiskRead.
	Risk string
	// Label is the text that the approval page shows. The default is the
	// scope.
	Label string
	// Unchecked leaves the capability without a tick when the approval page
	// opens. By default the SDK asks for a tick, and LumoAuth ticks a
	// capability in advance only when it reads the scope as a plain read.
	Unchecked bool
}

// EnrollScopes builds the capability list of an enrollment from plain
// scopes. Each gets the risk "read", its scope as the label, and a tick:
//
//	Capabilities: lumoauth.EnrollScopes("invoices:read", "customers:read"),
func EnrollScopes(scopes ...string) []EnrollCapability {
	capabilities := make([]EnrollCapability, 0, len(scopes))
	for _, scope := range scopes {
		capabilities = append(capabilities, EnrollCapability{Scope: scope})
	}
	return capabilities
}

// enrollCapabilityBody validates the capabilities and returns them as the
// request sends them.
func enrollCapabilityBody(capabilities []EnrollCapability) ([]map[string]any, error) {
	if len(capabilities) == 0 {
		return nil, NewValidationError("an enrollment needs at least one capability, for example lumoauth.EnrollScopes(\"invoices:read\")")
	}
	if len(capabilities) > maxEnrollCapabilities {
		return nil, validationErrorf("an enrollment takes at most %d capabilities, and %d were given", maxEnrollCapabilities, len(capabilities))
	}
	seen := make(map[string]bool, len(capabilities))
	body := make([]map[string]any, 0, len(capabilities))
	for _, capability := range capabilities {
		scope := capability.Scope
		if scope == "" {
			return nil, NewValidationError("a capability needs a scope, written <resource>:<action>")
		}
		if strings.Contains(scope, ".") && !strings.Contains(scope, ":") {
			return nil, validationErrorf("the capability %q uses the dot form. Write it <resource>:<action>, for example %q",
				scope, strings.Replace(scope, ".", ":", 1))
		}
		if seen[scope] {
			return nil, validationErrorf("the capability %q is listed twice", scope)
		}
		seen[scope] = true
		body = append(body, map[string]any{
			"scope":   scope,
			"risk":    firstNonEmpty(capability.Risk, RiskRead),
			"label":   firstNonEmpty(capability.Label, scope),
			"checked": !capability.Unchecked,
		})
	}
	return body, nil
}

// EnrollmentStartParams is the start request of an enrollment.
type EnrollmentStartParams struct {
	// Name is the agent's name on the approval page, at most 100
	// characters. Required.
	Name string
	// Host is EnrollHostOther (the default), EnrollHostOpenClaw or
	// EnrollHostHermes.
	Host string
	// HostLabel names the machine, at most 100 characters. Optional.
	HostLabel string
	// PublicKey is the public key of the key pair that the agent keeps.
	// Only its public members are sent. Required: a P-256 key, as
	// GenerateClientAssertionSigner("ES256", "") creates one.
	PublicKey JWK
	// Capabilities are the capabilities that the agent asks for. Required.
	Capabilities []EnrollCapability
	// Delegation asks that the agent may act on behalf of the person who
	// approves it.
	Delegation bool
}

// EnrollmentStart is the answer to the start request.
type EnrollmentStart struct {
	// EnrollmentCode is the secret of this enrollment. Send it to
	// PollEnrollment and to nothing else: do not show, log or store it.
	EnrollmentCode string `json:"enrollment_code"`
	// UserCode is the code that the person compares on the approval page.
	UserCode string `json:"user_code"`
	// VerificationURI is the approval page.
	VerificationURI string `json:"verification_uri"`
	// VerificationURIComplete is the approval page with the code filled in.
	VerificationURIComplete string `json:"verification_uri_complete"`
	// KeyFingerprint is the fingerprint of the key that LumoAuth registered.
	// Compare it with KeyFingerprintOf of your own key.
	KeyFingerprint string `json:"key_fingerprint"`
	// PreTicked is how many capabilities are ticked when the page opens.
	PreTicked int `json:"pre_ticked"`
	// ExpiresIn is the life of the enrollment in seconds.
	ExpiresIn int `json:"expires_in"`
	// Interval is the shortest time between two polls in seconds.
	Interval int `json:"interval"`
}

// String keeps the enrollment code out of printed output.
func (s EnrollmentStart) String() string {
	return fmt.Sprintf("EnrollmentStart{UserCode: %s, VerificationURI: %s, KeyFingerprint: %s, ExpiresIn: %d, EnrollmentCode: [redacted]}",
		s.UserCode, s.VerificationURI, s.KeyFingerprint, s.ExpiresIn)
}

// GoString keeps the enrollment code out of %#v.
func (s EnrollmentStart) GoString() string { return s.String() }

// LogValue keeps the enrollment code out of log/slog output.
func (s EnrollmentStart) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("user_code", s.UserCode),
		slog.String("verification_uri", s.VerificationURI),
		slog.String("key_fingerprint", s.KeyFingerprint),
		slog.Int("expires_in", s.ExpiresIn),
	)
}

// EnrollmentCode is what a person needs to approve an enrollment. It holds
// public values only: the enrollment code of the flow is not in it.
type EnrollmentCode struct {
	// UserCode is the code that the approval page shows.
	UserCode string
	// VerificationURI is the approval page.
	VerificationURI string
	// VerificationURIComplete is the approval page with the code filled in.
	VerificationURIComplete string
	// KeyFingerprint is the fingerprint of this machine's key. The person
	// should approve only when the page shows the same fingerprint.
	KeyFingerprint string
	// ExpiresIn is how long the person has, in seconds.
	ExpiresIn int
}

// States of one poll (EnrollmentPoll.Status).
const (
	EnrollmentComplete = "complete"
	EnrollmentPending  = "authorization_pending"
	EnrollmentSlowDown = "slow_down"
)

// EnrollmentPoll is the answer to one poll request.
type EnrollmentPoll struct {
	// Status is EnrollmentComplete, EnrollmentPending or EnrollmentSlowDown.
	Status string
	// Result is the enrolled agent. It is set only when Status is
	// EnrollmentComplete.
	Result *EnrollmentResult
}

// Complete reports whether the person approved and the result is here.
func (p *EnrollmentPoll) Complete() bool {
	return p != nil && p.Status == EnrollmentComplete && p.Result != nil
}

// EnrollmentResult is the enrolled agent, as LumoAuth returns it once.
type EnrollmentResult struct {
	// AgentID is the agent's id ("agt_..."). It is the client ID of the
	// agent's token requests.
	AgentID  string `json:"agent_id"`
	ClientID string `json:"client_id"`
	// Issuer is the organization's issuer: the audience of the agent's
	// client assertions.
	Issuer        string `json:"issuer"`
	TokenEndpoint string `json:"token_endpoint"`
	// KeyID is the kid of the registered key.
	KeyID string `json:"key_id"`
	// Capabilities are the capabilities that the approver granted.
	Capabilities []string `json:"capabilities"`
	// CanActOnBehalfOfUsers reports whether the approver granted delegation.
	CanActOnBehalfOfUsers bool `json:"can_act_on_behalf_of_users"`
	// OwnerUserID is the person who approved the agent.
	OwnerUserID string `json:"owner_user_id"`
	// AgentURL is the agent's page in the portal.
	AgentURL string `json:"agent_url"`
}

// KeyFingerprintOf returns the fingerprint of a public key as the approval
// page shows it: the first 16 characters of the key's RFC 7638 thumbprint in
// four groups of four, joined by hyphens.
func KeyFingerprintOf(key JWK) (string, error) {
	thumbprint, err := key.Thumbprint()
	if err != nil {
		return "", err
	}
	return fingerprintOfThumbprint(thumbprint), nil
}

func fingerprintOfThumbprint(thumbprint string) string {
	if len(thumbprint) < 16 {
		return thumbprint
	}
	return thumbprint[0:4] + "-" + thumbprint[4:8] + "-" + thumbprint[8:12] + "-" + thumbprint[12:16]
}

// publicEnrollmentKey returns the public members of a P-256 key as the start
// request sends them, with the thumbprint as kid.
func publicEnrollmentKey(key JWK) (map[string]any, string, error) {
	if key.Kty != "EC" || key.Crv != "P-256" || key.X == "" || key.Y == "" {
		return nil, "", NewValidationError("an enrollment needs a P-256 public key (kty EC, crv P-256)")
	}
	thumbprint, err := key.Thumbprint()
	if err != nil {
		return nil, "", err
	}
	// Built member by member: a private member can never be sent.
	return map[string]any{
		"kty": "EC", "crv": "P-256", "x": key.X, "y": key.Y,
		"kid": thumbprint, "use": "sig", "alg": "ES256",
	}, thumbprint, nil
}

func cutRunes(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit])
}

// StartEnrollment sends the start request of an enrollment and returns the
// code to show. The request carries no credential. Use it in a tool that
// shows the code in its own interface; EnrollAgent runs the whole flow.
//
// Compare KeyFingerprint of the answer with KeyFingerprintOf(params.PublicKey)
// before you show the code: when they differ, LumoAuth did not register the
// key that this machine holds.
func (r *AgentsResource) StartEnrollment(ctx context.Context, params EnrollmentStartParams) (*EnrollmentStart, error) {
	if strings.TrimSpace(params.Name) == "" {
		return nil, NewValidationError("Name is required to enroll an agent")
	}
	host := firstNonEmpty(params.Host, EnrollHostOther)
	if host != EnrollHostOther && host != EnrollHostOpenClaw && host != EnrollHostHermes {
		return nil, validationErrorf("Host must be %q, %q or %q", EnrollHostOther, EnrollHostOpenClaw, EnrollHostHermes)
	}
	capabilities, err := enrollCapabilityBody(params.Capabilities)
	if err != nil {
		return nil, err
	}
	publicKey, _, err := publicEnrollmentKey(params.PublicKey)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"name":         cutRunes(strings.TrimSpace(params.Name), maxEnrollNameLength),
		"host":         host,
		"jwks":         map[string]any{"keys": []any{publicKey}},
		"capabilities": capabilities,
		"delegation":   params.Delegation,
	}
	if label := strings.TrimSpace(params.HostLabel); label != "" {
		body["host_label"] = cutRunes(label, maxEnrollNameLength)
	}

	var start EnrollmentStart
	req := &request{JSON: body, NoAuth: true, NoCredentialHeaders: true}
	if err := r.http.call(ctx, RouteAgentsStartEnrollment, nil, req, &start); err != nil {
		return nil, err
	}
	if start.EnrollmentCode == "" || start.UserCode == "" || start.VerificationURI == "" {
		return nil, NewValidationError("the enrollment answer lacks enrollment_code, user_code or verification_uri")
	}
	return &start, nil
}

// PollEnrollment sends one poll request. The request carries no credential.
//
// It returns the result when the person approved (Complete), and the state
// as a value while the enrollment waits: EnrollmentPending, or
// EnrollmentSlowDown when you should add 5 seconds to the time between
// polls. It returns an error that matches ErrApprovalDenied when the person
// refused, and one that matches ErrApprovalTimeout when the enrollment
// expired. The result is delivered once: store it before you do anything
// else.
func (r *AgentsResource) PollEnrollment(ctx context.Context, enrollmentCode string) (*EnrollmentPoll, error) {
	if enrollmentCode == "" {
		return nil, NewValidationError("an enrollment code is required")
	}
	var result EnrollmentResult
	req := &request{
		JSON:   map[string]any{"enrollment_code": enrollmentCode},
		NoAuth: true, NoCredentialHeaders: true,
	}
	err := r.http.call(ctx, RouteAgentsPollEnrollment, nil, req, &result)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
			switch apiErr.Code {
			case EnrollmentPending:
				return &EnrollmentPoll{Status: EnrollmentPending}, nil
			case EnrollmentSlowDown:
				return &EnrollmentPoll{Status: EnrollmentSlowDown}, nil
			case "access_denied":
				denied := newApprovalDenied(nil)
				denied.Message = "the enrollment was denied"
				return nil, denied
			case "expired_token":
				expired := newApprovalTimeout(nil)
				expired.Message = "the enrollment expired before a person approved it"
				return nil, expired
			}
		}
		return nil, err
	}
	if result.AgentID == "" || result.Issuer == "" || result.TokenEndpoint == "" {
		return nil, NewValidationError("the enrollment result lacks agent_id, issuer or token_endpoint")
	}
	return &EnrollmentPoll{Status: EnrollmentComplete, Result: &result}, nil
}

// EnrollOptions configures EnrollAgent.
type EnrollOptions struct {
	// BaseURL is the LumoAuth instance. Defaults to $LUMOAUTH_URL, then
	// DefaultBaseURL.
	BaseURL string
	// OrgID is the organization slug. Defaults to $LUMOAUTH_ORG_ID. Not
	// needed with CustomDomain.
	OrgID string
	// CustomDomain addresses the organization on its own domain. Defaults
	// to $LUMOAUTH_CUSTOM_DOMAIN.
	CustomDomain string
	// Profile names the stored enrollment, for a machine that runs several
	// agents of one organization. Defaults to $LUMOAUTH_AGENT_PROFILE, then
	// "default".
	Profile string
	// Home is the directory of LumoAuth's files. Defaults to
	// $LUMOAUTH_HOME, then ".lumoauth" in the user's home directory.
	Home string

	// Name is the agent's name on the approval page. The default is
	// "<program name> on <machine name>".
	Name string
	// Host is EnrollHostOther (the default), EnrollHostOpenClaw or
	// EnrollHostHermes.
	Host string
	// HostLabel names the machine. The default is the machine name.
	HostLabel string
	// Capabilities are the capabilities that the agent asks for. Required
	// for a new enrollment; see EnrollScopes.
	Capabilities []EnrollCapability
	// Delegation asks that the agent may act on behalf of the person who
	// approves it.
	Delegation bool

	// Replace enrolls again and writes over a stored enrollment. Without
	// it, EnrollAgent loads a stored enrollment and never overwrites one.
	Replace bool
	// OnCode receives the code to show to the person. Without it,
	// EnrollAgent writes three lines to standard error: the link, the code
	// and the key fingerprint.
	OnCode func(EnrollmentCode)

	// Scopes, Timeout, HTTPClient, SkipCertValidation, TraceparentFunc and
	// ReportUsage are passed to the agent client; see AgentConfig.
	Scopes             []string
	Timeout            time.Duration
	HTTPClient         *http.Client
	SkipCertValidation bool
	TraceparentFunc    TraceparentFunc
	ReportUsage        bool

	// clock and stderr are replaced by tests.
	clock  pollClock
	stderr io.Writer
}

// agentConfig is the configuration of the agent client that EnrollAgent
// returns.
func (o EnrollOptions) agentConfig(baseURL, orgID, customDomain, profile, home string) AgentConfig {
	return AgentConfig{
		BaseURL: baseURL, OrgID: orgID, CustomDomain: customDomain, Profile: profile, Home: home,
		Scopes: o.Scopes, Timeout: o.Timeout, HTTPClient: o.HTTPClient,
		SkipCertValidation: o.SkipCertValidation, TraceparentFunc: o.TraceparentFunc, ReportUsage: o.ReportUsage,
	}
}

// defaultEnrollNames returns "<program name> on <machine name>" and the
// machine name.
func defaultEnrollNames() (name, machine string) {
	program := "agent"
	if len(os.Args) > 0 && os.Args[0] != "" {
		program = strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	}
	machine, _ = os.Hostname()
	if machine == "" {
		return program, ""
	}
	return program + " on " + machine, machine
}

// EnrollAgent returns a ready agent client for this machine, with no secret
// in the environment:
//
//	agent, err := lumoauth.EnrollAgent(ctx, lumoauth.EnrollOptions{
//	    OrgID:        "acme-corp",
//	    Capabilities: lumoauth.EnrollScopes("invoices:read"),
//	})
//
// When an enrollment is stored for the deployment, the organization and the
// profile, EnrollAgent loads it and makes no request. Otherwise it runs the
// flow once:
//
//  1. It creates a P-256 key pair and sends the public key with the name
//     and the capabilities (Agents.StartEnrollment).
//  2. It checks that LumoAuth registered this machine's key, and gives the
//     link, the code and the key fingerprint to OnCode, or writes them to
//     standard error.
//  3. It polls until a signed-in person approves or denies on the portal
//     page, or the code expires.
//  4. It stores the private key and the agent's public details below
//     $LUMOAUTH_HOME (default ~/.lumoauth), readable by this user only,
//     and returns the agent client.
//
// Later, NewAgent(AgentConfig{}) loads the stored enrollment by itself. The
// agent signs in with a client assertion signed by the stored key, and it
// sends a DPoP proof with every request.
//
// EnrollAgent waits for a person. Call it from a setup step or a terminal
// session, and give it a context with a deadline when nobody may be there.
// It returns an error that matches ErrApprovalDenied when the person denied
// the agent, ErrApprovalTimeout when the code expired, ErrValidation for
// input or an answer that it cannot use, and ErrConfig when the store cannot
// be written. The private key and the enrollment code are never in an error
// or a log line.
func EnrollAgent(ctx context.Context, opts EnrollOptions) (*Agent, error) {
	baseURL := strings.TrimRight(firstNonEmpty(opts.BaseURL, envValue(EnvBaseURL), DefaultBaseURL), "/")
	orgID := firstNonEmpty(opts.OrgID, envValue(EnvOrgID))
	customDomain, err := customDomainFrom(opts.CustomDomain)
	if err != nil {
		return nil, err
	}
	if customDomain == "" && orgID == "" {
		return nil, NewConfigError("EnrollAgent needs the organization: set EnrollOptions.OrgID or LUMOAUTH_ORG_ID, " +
			"or CustomDomain for an organization on its own domain")
	}
	if customDomain != "" {
		baseURL, orgID = customDomain, ""
	}
	profile, err := resolveAgentProfile(opts.Profile)
	if err != nil {
		return nil, err
	}
	home, err := resolveLumoAuthHome(opts.Home)
	if err != nil {
		return nil, err
	}
	location, err := enrollmentLocationFor(home, baseURL, orgID, customDomain, profile)
	if err != nil {
		return nil, err
	}
	agentConfig := opts.agentConfig(baseURL, orgID, customDomain, profile, home)

	if fileExists(location.jsonPath) && !opts.Replace {
		// Stored already: no request, and nothing is overwritten.
		return newAgent(agentConfig, true)
	}

	// Everything that can be wrong with the input is found before a key is
	// created or a request is sent.
	name, machine := defaultEnrollNames()
	params := EnrollmentStartParams{
		Name:         firstNonEmpty(strings.TrimSpace(opts.Name), name),
		Host:         opts.Host,
		HostLabel:    firstNonEmpty(strings.TrimSpace(opts.HostLabel), machine),
		Capabilities: opts.Capabilities,
		Delegation:   opts.Delegation,
	}
	if _, err := enrollCapabilityBody(params.Capabilities); err != nil {
		return nil, err
	}

	signer, err := GenerateClientAssertionSigner("ES256", "")
	if err != nil {
		return nil, err
	}
	publicKey, err := signer.PublicJWK()
	if err != nil {
		return nil, err
	}
	thumbprint, err := publicKey.Thumbprint()
	if err != nil {
		return nil, err
	}
	params.PublicKey = publicKey

	client := newClient(&clientConfig{
		baseURL: baseURL, customDomain: customDomain, orgID: orgID,
		timeout: opts.Timeout, httpClient: opts.HTTPClient, skipCertValidation: opts.SkipCertValidation,
		userAgent: userAgent(), traceparentFunc: opts.TraceparentFunc,
	})
	// One trace for the start request and every poll.
	ctx = client.http.traceContext(ctx)

	start, err := client.Agents.StartEnrollment(ctx, params)
	if err != nil {
		return nil, err
	}
	fingerprint := fingerprintOfThumbprint(thumbprint)
	if start.KeyFingerprint != fingerprint {
		return nil, validationErrorf("LumoAuth answered with the key fingerprint %q, and the key of this machine has %q. "+
			"The server did not register this machine's key, so the enrollment was stopped", start.KeyFingerprint, fingerprint)
	}

	code := EnrollmentCode{
		UserCode:                start.UserCode,
		VerificationURI:         start.VerificationURI,
		VerificationURIComplete: firstNonEmpty(start.VerificationURIComplete, start.VerificationURI),
		KeyFingerprint:          fingerprint,
		ExpiresIn:               start.ExpiresIn,
	}
	if opts.OnCode != nil {
		opts.OnCode(code)
	} else {
		out := opts.stderr
		if out == nil {
			out = os.Stderr
		}
		fmt.Fprintf(out, "Approve this agent in LumoAuth: %s\nCode: %s\nKey fingerprint: %s. Approve only when the page shows the same fingerprint.\n",
			code.VerificationURIComplete, code.UserCode, code.KeyFingerprint)
	}

	result, err := waitForEnrollment(ctx, client.Agents, start, opts.clock)
	if err != nil {
		return nil, err
	}
	if result.KeyID != "" && result.KeyID != thumbprint {
		return nil, NewValidationError("the enrollment result names another key than the key of this machine, so nothing was stored")
	}

	privateKeyPEM, err := signer.PrivateKeyPEM()
	if err != nil {
		return nil, err
	}
	stored := storedEnrollment{
		Version: storedEnrollmentVersion, BaseURL: baseURL, Profile: profile,
		AgentID: result.AgentID, ClientID: firstNonEmpty(result.ClientID, result.AgentID),
		Issuer: result.Issuer, TokenEndpoint: result.TokenEndpoint,
		KeyID: thumbprint, KeyAlg: "ES256", KeyFile: filepath.Base(location.keyPath),
		Capabilities: result.Capabilities, CanActOnBehalfOfUsers: result.CanActOnBehalfOfUsers,
		OwnerUserID: result.OwnerUserID, AgentURL: result.AgentURL,
		EnrolledAt: time.Now().UTC().Format(time.RFC3339),
	}
	if stored.Capabilities == nil {
		stored.Capabilities = []string{}
	}
	if customDomain != "" {
		stored.CustomDomain = &customDomain
	} else {
		stored.OrgID = &orgID
	}
	// A new enrollment may write over the files of an older one only with
	// Replace. A key file without its JSON file is no enrollment: it is the
	// rest of a write that did not finish, and it is replaced.
	replaceKey := opts.Replace || !fileExists(location.jsonPath)
	if err := writeStoredEnrollmentFiles(location, privateKeyPEM, stored, opts.Replace, replaceKey); err != nil {
		return nil, err
	}
	return newAgent(agentConfig, true)
}

// writeStoredEnrollmentFiles is writeStoredEnrollment with a separate
// replace switch for the key file.
func writeStoredEnrollmentFiles(location enrollmentLocation, privateKeyPEM string, stored storedEnrollment, replace, replaceKey bool) error {
	if replace == replaceKey {
		return writeStoredEnrollment(location, privateKeyPEM, stored, replace)
	}
	// replaceKey only: remove the unfinished key file, then write both
	// without replacing anything.
	if fileExists(location.keyPath) && !fileExists(location.jsonPath) {
		_ = os.Remove(location.keyPath)
	}
	return writeStoredEnrollment(location, privateKeyPEM, stored, false)
}

// waitForEnrollment polls until the enrollment has a result, a person
// denied it, or its time is over.
func waitForEnrollment(ctx context.Context, agents *AgentsResource, start *EnrollmentStart, clock pollClock) (*EnrollmentResult, error) {
	if clock == nil {
		clock = realClock{}
	}
	interval := seconds(start.Interval)
	if interval <= 0 {
		interval = defaultEnrollInterval
	}
	expires := seconds(start.ExpiresIn)
	if expires <= 0 {
		expires = defaultEnrollmentExpires
	}
	deadline := clock.Now().Add(expires)
	timedOut := func() error {
		err := newApprovalTimeout(nil)
		err.Message = "the enrollment expired before a person approved it"
		return err
	}

	for {
		remaining := deadline.Sub(clock.Now())
		if remaining <= 0 {
			return nil, timedOut()
		}
		wait := interval
		if remaining < wait {
			wait = remaining
		}
		if err := clock.Sleep(ctx, wait); err != nil {
			return nil, err
		}

		poll, err := agents.PollEnrollment(ctx, start.EnrollmentCode)
		if err != nil {
			// A failed connection is not an answer, and it changes nothing
			// on the server: poll again until the time is over.
			if errors.Is(err, ErrNetwork) && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		switch poll.Status {
		case EnrollmentComplete:
			return poll.Result, nil
		case EnrollmentSlowDown:
			interval += slowDownStep
		}
	}
}
