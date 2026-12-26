package lumoauth

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// An HTTP transport that authenticates an agent at an MCP server, for the
// official MCP Go SDK (github.com/modelcontextprotocol/go-sdk) or any other
// net/http-based MCP client:
//
//	transport, err := lumoauth.NewMCPTransport(agent, lumoauth.MCPTransportOptions{
//	    Resource: "https://mcp.example.com/mcp",
//	})
//	if err != nil {
//	    return err
//	}
//	session, err := mcp.NewClient(&mcp.Implementation{Name: "invoice-agent"}, nil).Connect(ctx,
//	    &mcp.StreamableClientTransport{
//	        Endpoint:   "https://mcp.example.com/mcp",
//	        HTTPClient: transport.Client(),
//	    }, nil)
//
// It is not a second MCP client: it only adds the agent's MCP token to the
// requests that the MCP client sends.

// MCPTransportOptions configures NewMCPTransport.
type MCPTransportOptions struct {
	// Resource is the resource URI that the MCP server is registered with in
	// LumoAuth, e.g. "https://mcp.example.com/mcp". The agent gets tokens for
	// it, and the transport adds them only to requests for that origin and
	// path (or a path below it). Empty means: learn it from the server's
	// first 401 answer, through the protected resource metadata that its
	// WWW-Authenticate header names (RFC 9728). The learned resource must be
	// the address that the client called. Set Resource when the server is
	// registered with a shorter one, such as its origin.
	Resource string
	// Base sends the requests. Defaults to http.DefaultTransport.
	Base http.RoundTripper
	// RenewBefore renews a token this long before it expires. Default 60s.
	RenewBefore time.Duration
}

// MCPTransport is an http.RoundTripper that adds the agent's MCP token to
// each request for one MCP server:
//
//   - the token comes from Agent.Mcp (a token exchange for the resource, RFC
//     8707), is kept, and is renewed before it expires;
//   - a DPoP-bound token (AgentConfig.DPoP) goes with the DPoP scheme and a
//     new proof for each request, and a 401 use_dpop_nonce answer is sent
//     again once with the server's nonce;
//   - a 401 whose WWW-Authenticate names resource_metadata makes the
//     transport read that document once: it learns the resource (when
//     Resource is empty), checks that the resource is the address that
//     the client called and that the server trusts the agent's organization, and sends
//     the request again once with a new token.
//
// A request whose body cannot be read again (no GetBody) is not sent
// again; its 401 is returned. The transport never logs a token. It is safe
// for concurrent use.
type MCPTransport struct {
	agent       *Agent
	base        http.RoundTripper
	renewBefore time.Duration
	configured  string
	now         func() time.Time

	mu              sync.Mutex
	resource        string
	token           *McpToken
	renewAt         time.Time
	metadataFetched bool
}

// NewMCPTransport builds the transport for one MCP server. The agent's
// credentials authenticate the token requests; the agent's DPoP signer
// (AgentConfig.DPoP), when set, binds the MCP tokens.
func NewMCPTransport(agent *Agent, opts MCPTransportOptions) (*MCPTransport, error) {
	if agent == nil {
		return nil, NewConfigError("an agent is required: the MCP tokens are the agent's")
	}
	if opts.Resource != "" {
		if err := validateMcpServerID(opts.Resource); err != nil {
			return nil, err
		}
	}
	if opts.RenewBefore < 0 {
		return nil, NewConfigError("RenewBefore must not be negative")
	}
	base := opts.Base
	if base == nil {
		base = http.DefaultTransport
	}
	renewBefore := opts.RenewBefore
	if renewBefore == 0 {
		renewBefore = tokenRefreshBuffer
	}
	return &MCPTransport{
		agent: agent, base: base, renewBefore: renewBefore,
		configured: opts.Resource, resource: opts.Resource, now: time.Now,
	}, nil
}

// Client returns an *http.Client that sends through this transport, for
// StreamableClientTransport.HTTPClient.
func (t *MCPTransport) Client() *http.Client { return &http.Client{Transport: t} }

// Resource returns the resource URI that the transport gets tokens for: the
// configured one, the one learned from the server, or "".
func (t *MCPTransport) Resource() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.resource
}

// RoundTrip implements http.RoundTripper.
func (t *MCPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, sentToken, err := t.send(req, false)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	// A request outside the resource is none of the transport's business.
	if resource := t.Resource(); resource != "" && !requestIsFor(req.URL, resource) {
		return resp, nil
	}

	retry := false
	signer := t.agent.DPoP()
	challenge := strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
	switch {
	case sentToken && signer != nil && resp.Header.Get(DPoPNonceHeader) != "" &&
		strings.Contains(challenge, "use_dpop_nonce"):
		// The proof needs the server's nonce, which send remembered.
		retry = true
	default:
		metadataURL := challengeParameter(challenge, "resource_metadata")
		learned, err := t.learnFromMetadata(req, metadataURL)
		if err != nil {
			drainAndClose(resp)
			return nil, err
		}
		if learned || sentToken {
			// A new resource, or a token that the server refused: get a
			// new token once.
			t.dropToken()
			retry = true
		}
	}
	if !retry || !canResend(req) {
		return resp, nil
	}
	drainAndClose(resp)
	again, _, err := t.send(req, true)
	return again, err
}

// send sends one attempt and reports whether it carried a token.
func (t *MCPTransport) send(req *http.Request, resend bool) (*http.Response, bool, error) {
	out := req.Clone(req.Context())
	if resend && req.Body != nil && req.Body != http.NoBody {
		body, err := req.GetBody()
		if err != nil {
			return nil, false, newNetworkError("could not read the request body again: "+err.Error(), err)
		}
		out.Body = body
	}
	sentToken := false
	if resource := t.Resource(); resource != "" && requestIsFor(out.URL, resource) {
		token, err := t.tokenFor(out.Context(), resource)
		if err != nil {
			return nil, false, err
		}
		if err := t.authorize(out, token); err != nil {
			return nil, false, err
		}
		sentToken = true
	}
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, sentToken, err
	}
	if signer := t.agent.DPoP(); signer != nil {
		signer.RememberNonce(resp)
	}
	return resp, sentToken, nil
}

// authorize sets the Authorization header (and the DPoP proof of a bound
// token), replacing any that the MCP client set.
func (t *MCPTransport) authorize(req *http.Request, token *McpToken) error {
	signer := t.agent.DPoP()
	if signer != nil && (DPoPBound(token.AccessToken) || strings.EqualFold(token.TokenType, DPoPTokenType)) {
		return signer.AuthorizeRequest(req, token.AccessToken)
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Del(DPoPHeader)
	return nil
}

// tokenFor returns the kept token for the resource, or gets a new one.
func (t *MCPTransport) tokenFor(ctx context.Context, resource string) (*McpToken, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != nil && t.now().Before(t.renewAt) {
		return t.token, nil
	}
	token, err := t.agent.Mcp.TokenDetailed(ctx, resource, "")
	if err != nil {
		return nil, err
	}
	lifetime := time.Duration(token.ExpiresIn) * time.Second
	if lifetime <= 0 {
		lifetime = 5 * time.Minute
	}
	renewIn := lifetime - t.renewBefore
	if renewIn < lifetime/2 {
		renewIn = lifetime / 2
	}
	t.token, t.renewAt = token, t.now().Add(renewIn)
	return token, nil
}

func (t *MCPTransport) dropToken() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = nil
}

// protectedResourceMetadata is the part of RFC 9728 metadata that the
// transport reads.
type protectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

// learnFromMetadata reads the protected resource metadata once per
// transport and checks it. It reports whether it set a new resource. An
// unusable document is an error, so that no token is sent where the
// metadata does not allow it.
func (t *MCPTransport) learnFromMetadata(req *http.Request, metadataURL string) (bool, error) {
	if metadataURL == "" {
		return false, nil
	}
	t.mu.Lock()
	if t.metadataFetched {
		t.mu.Unlock()
		return false, nil
	}
	t.metadataFetched = true
	t.mu.Unlock()

	if err := checkMetadataURL(metadataURL); err != nil {
		return false, err
	}
	// The server's own metadata is on its own origin (RFC 9728). Another
	// address would make this process read whatever the server names.
	if parsed, err := url.Parse(metadataURL); err != nil || !sameURLOrigin(parsed, req.URL) {
		return false, NewValidationError("the resource_metadata address is not on the origin of the MCP server")
	}
	metadata, err := t.fetchMetadata(req.Context(), metadataURL)
	if err != nil {
		return false, err
	}
	if metadata.Resource == "" || validateMcpServerID(metadata.Resource) != nil {
		return false, validationErrorf("the MCP server's metadata names no usable resource (%q)", metadata.Resource)
	}
	// A server may only ask for tokens of a resource on its own origin, or
	// it could collect tokens for other MCP servers.
	if !requestIsFor(req.URL, metadata.Resource) {
		return false, validationErrorf("the MCP server's metadata names the resource %q, which is not the address that the client called", metadata.Resource)
	}
	issuer, err := t.agent.client.Issuer()
	if err != nil {
		return false, err
	}
	trusted := false
	for _, server := range metadata.AuthorizationServers {
		if strings.TrimRight(server, "/") == issuer {
			trusted = true
		}
	}
	if !trusted {
		return false, validationErrorf("the MCP server does not name the agent's organization (%s) among its authorization servers", issuer)
	}

	if t.configured == "" && !sameResource(metadata.Resource, req.URL.String()) {
		// The metadata names a resource above the called address. Several
		// servers can share a host, so the server's word is not enough.
		return false, validationErrorf("the MCP server's metadata names the resource %q, which covers more than the address that the client called: "+
			"set MCPTransportOptions.Resource when this is the server's registered resource URI", metadata.Resource)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.configured != "" {
		if !sameResource(t.configured, metadata.Resource) {
			return false, configErrorf("the MCP server is the resource %q, and the transport was built for %q: set MCPTransportOptions.Resource to the server's resource URI", metadata.Resource, t.configured)
		}
		return false, nil
	}
	changed := t.resource != metadata.Resource
	t.resource = metadata.Resource
	return changed, nil
}

func (t *MCPTransport) fetchMetadata(ctx context.Context, metadataURL string) (*protectedResourceMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, validationErrorf("invalid resource_metadata address %q", metadataURL)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, newNetworkError("could not read the MCP server's metadata: "+err.Error(), err)
	}
	defer resp.Body.Close()
	body, err := readBody(resp.Body, maxMetadataBody)
	if err != nil {
		return nil, newNetworkError("could not read the MCP server's metadata: "+err.Error(), err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apiErrorFromResponse(resp, body)
	}
	var metadata protectedResourceMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, NewValidationError("the MCP server's metadata is not JSON: " + err.Error())
	}
	return &metadata, nil
}

// checkMetadataURL accepts https, and http only on a loopback host.
func checkMetadataURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return validationErrorf("invalid resource_metadata address %q", raw)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(parsed.Hostname()) {
			return nil
		}
	}
	return validationErrorf("the resource_metadata address %q must use https", raw)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// requestIsFor reports whether a request URL is on the resource's origin
// and at or below its path.
func requestIsFor(target *url.URL, resource string) bool {
	parsed, err := url.Parse(resource)
	if err != nil || target == nil {
		return false
	}
	if !strings.EqualFold(target.Scheme, parsed.Scheme) || canonicalHost(target) != canonicalHost(parsed) {
		return false
	}
	base := strings.TrimRight(parsed.EscapedPath(), "/")
	path := target.EscapedPath()
	return base == "" || path == base || path == base+"/" || strings.HasPrefix(path, base+"/")
}

// canonicalHost is host[:port] in lower case, without a default port.
func canonicalHost(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

func sameResource(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && canonicalHost(ua) == canonicalHost(ub) &&
		strings.TrimRight(ua.EscapedPath(), "/") == strings.TrimRight(ub.EscapedPath(), "/")
}

// challengeParameter reads one auth-param (name="value" or name=value) from
// WWW-Authenticate challenges.
func challengeParameter(challenge, name string) string {
	lower := strings.ToLower(challenge)
	key := strings.ToLower(name) + "="
	for start := 0; ; {
		index := strings.Index(lower[start:], key)
		if index < 0 {
			return ""
		}
		index += start
		// The name must start an auth-param, not end another one.
		if index > 0 && !strings.ContainsRune(" ,\t", rune(lower[index-1])) {
			start = index + len(key)
			continue
		}
		rest := challenge[index+len(key):]
		if strings.HasPrefix(rest, `"`) {
			if end := strings.IndexByte(rest[1:], '"'); end >= 0 {
				return rest[1 : end+1]
			}
			return ""
		}
		if end := strings.IndexAny(rest, ", "); end >= 0 {
			return rest[:end]
		}
		return rest
	}
}

func canResend(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
