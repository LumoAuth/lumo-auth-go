package lumoauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// httpClient is the transport shared by every resource namespace. It
//
//   - injects credentials: a tokenProvider yields a bearer token
//     (Authorization: Bearer …), an apiKey is sent as X-API-Key. The two are
//     never sent together — the server rejects ambiguous credentials. A
//     request with Basic set carries HTTP Basic instead of both.
//   - sends its own credential only to the origin of baseURL. A request to
//     another origin carries only a credential that the call itself names,
//     and a redirect never carries a credential or a body to another host.
//   - maps error statuses onto the typed errors in errors.go, reading
//     error / code / error_description / message out of JSON bodies.
//   - wraps transport failures in *NetworkError.
//   - decodes successful JSON responses into a caller-supplied value.
type httpClient struct {
	baseURL string
	// customDomain is the organization's custom domain as a normalized
	// origin, or "". When it is set, baseURL equals it and no path carries
	// the /orgs/{orgId} segment; see resolve.
	customDomain string
	// configErr, when set, is returned by every request and every address:
	// the client was built from a configuration that is not valid.
	configErr     error
	orgID         string
	apiKey        string
	tokenProvider TokenProvider
	// agentAPIKey is the key of an API-key agent (agk_). It is sent as
	// "Authorization: Bearer" on requests to the client's own origin, never
	// with a DPoP proof, and it is never given out as a token.
	agentAPIKey string
	doer        *http.Client
	timeout     time.Duration
	userAgent   string
	headers     map[string]string
	// dpop, when set, binds token requests to its key and presents bound
	// tokens with the DPoP scheme plus a proof (RFC 9449).
	dpop *DPoPSigner
	// traceparentFunc, when set, gives the traceparent of a request; see
	// trace.go for the order of the sources.
	traceparentFunc TraceparentFunc
}

// TokenProvider returns the bearer token to authenticate a request with. It
// is called once per request, so implementations can refresh transparently.
type TokenProvider func(ctx context.Context) (string, error)

const defaultTimeout = 30 * time.Second

func newHTTPClient(baseURL string) *httpClient {
	return &httpClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		doer:    &http.Client{Timeout: defaultTimeout},
		timeout: defaultTimeout,
	}
}

// insecureTLS makes the client skip certificate validation. Local development
// only. It works on a copy: the *http.Client may be the caller's own, and may
// serve other parts of the program.
func (c *httpClient) insecureTLS() {
	doer := *c.doer
	c.doer = &doer
	transport, ok := c.doer.Transport.(*http.Transport)
	if !ok || transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		transport = transport.Clone()
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	}
	transport.TLSClientConfig.InsecureSkipVerify = true
	c.doer.Transport = transport
}

// request describes one outbound call.
type request struct {
	// JSON is marshalled as the request body with Content-Type
	// application/json. Mutually exclusive with Form and Raw.
	JSON any
	// Raw is sent verbatim as the request body. AAuth uses it so the bytes
	// on the wire are exactly the bytes that were signed.
	Raw []byte
	// Form is sent as application/x-www-form-urlencoded (OAuth endpoints).
	Form url.Values
	// Query is appended to the URL.
	Query url.Values
	// Headers are merged in last and win over the SDK's own.
	Headers map[string]string
	// NoAuth suppresses credential injection (OAuth token endpoints
	// authenticate through the form body instead).
	NoAuth bool
	// Basic authenticates the call with HTTP Basic (RFC 7617) and with
	// nothing else: no bearer token and no API key is sent, even when the
	// client holds one. The Personal Agent Protocol calls use it.
	Basic *basicCredentials
	// Bearer is a token that the call itself names as its one credential (a
	// JIT token at jit.redeem). It is sent as `Authorization: Bearer` to the
	// client's own origin only, without a DPoP proof, and the client's own
	// token or API key is not sent with it.
	Bearer string
	// Timeout overrides the client default for this call.
	Timeout time.Duration
	// NoCredentialHeaders is for a call whose form holds its only credential
	// (a Workload Authorization Grant). With NoAuth it also removes an
	// Authorization or X-API-Key header that a WithHeader option put on
	// every request.
	NoCredentialHeaders bool
	// NoRedirect makes a redirect answer an error instead of a second
	// request: the body of this call must not be sent to another address.
	NoRedirect bool
	// Traceparent is the traceparent argument of the call (the first source
	// of the header). A value that is not valid is ignored.
	Traceparent string
	// StatusOut, when set, receives the HTTP status of the answer, for a
	// call whose meaning depends on it (201 or 202 of approvals.create).
	StatusOut *int
	// MaxBody is the largest answer that is read. 0 means maxResponseBody.
	MaxBody int64
}

// Largest answers that the SDK reads into memory, in bytes after
// decompression.
const (
	maxResponseBody = 32 << 20
	// maxMetadataBody is for discovery documents, key sets and metadata.
	maxMetadataBody = 1 << 20
)

// errBodyTooLarge is the error of readBody for an answer above the limit.
var errBodyTooLarge = errors.New("the answer is too large")

// readBody reads an answer of at most limit bytes.
func readBody(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errBodyTooLarge
	}
	return data, err
}

// basicCredentials are a client ID and a client secret for HTTP Basic.
type basicCredentials struct {
	id     string
	secret string
}

// header returns the Authorization value. The two values are sent as they
// are, without percent-encoding: the server does not decode them.
func (b *basicCredentials) header() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(b.id+":"+b.secret))
}

// call invokes a route from the registry, filling {orgId} from the client
// when the caller did not supply it, and decodes the response into out.
func (c *httpClient) call(ctx context.Context, routeName string, params map[string]string, req *request, out any) error {
	method, path, err := c.resolve(routeName, params)
	if err != nil {
		return err
	}
	return c.do(ctx, method, path, req, out)
}

// resolve turns a route name plus params into a concrete method and path.
//
// This is the one place that decides how a route is addressed. On the
// platform host the path carries /orgs/{orgId}, filled from the client. On
// a custom domain the segment is removed and the organization ID is not
// needed; one that is given is never put in the path. Everything else that
// needs an address of the organization goes through here: call, routeURL
// (the authorization URL, the DPoP htu, the AAuth request URLs) and issuer.
func (c *httpClient) resolve(routeName string, params map[string]string) (method, path string, err error) {
	if c.configErr != nil {
		return "", "", c.configErr
	}
	route, ok := Routes[routeName]
	if !ok {
		return "", "", configErrorf("unknown route %q", routeName)
	}
	template := route.Path
	if c.customDomain != "" {
		template = pathOnCustomDomain(template)
	}
	filled := make(map[string]string, len(params)+1)
	for k, v := range params {
		filled[k] = v
	}
	if strings.Contains(template, "{orgId}") && filled["orgId"] == "" {
		if c.orgID == "" {
			return "", "", configErrorf(
				"org ID is required for %q — pass WithOrgID to the client or set LUMOAUTH_ORG_ID",
				routeName)
		}
		filled["orgId"] = c.orgID
	}
	path, err = BuildPath(template, filled)
	if err != nil {
		return "", "", err
	}
	return route.Method, path, nil
}

// routeURL is the absolute URL of a route for this client: the base URL,
// or the custom domain, followed by the path that resolve gives.
func (c *httpClient) routeURL(routeName string, params map[string]string) (string, error) {
	_, path, err := c.resolve(routeName, params)
	if err != nil {
		return "", err
	}
	return c.baseURL + path, nil
}

// issuer is the issuer identifier of the organization: the bare custom
// domain, or {baseURL}/orgs/{orgID}/api/v1 on the platform host. It is the
// `iss` of the organization's tokens and the audience of a client
// assertion. On the platform host it needs the organization ID.
func (c *httpClient) issuer() (string, error) {
	if c.customDomain != "" {
		return c.customDomain, nil
	}
	return c.orgPrefixed("")
}

// orgPath prefixes a path with the organization's API base: /api/v1 on a
// custom domain, /orgs/{orgID}/api/v1 on the platform host.
func (c *httpClient) orgPath(path string) (string, error) {
	if c.configErr != nil {
		return "", c.configErr
	}
	if c.customDomain != "" {
		return "/api/v1" + path, nil
	}
	if c.orgID == "" {
		return "", NewConfigError(
			"org ID is required for this call — pass WithOrgID to the client or set LUMOAUTH_ORG_ID")
	}
	if err := checkPathParameter("orgId", c.orgID); err != nil {
		return "", err
	}
	return "/orgs/" + url.PathEscape(c.orgID) + "/api/v1" + path, nil
}

// orgPrefixed is baseURL + orgPath(path).
func (c *httpClient) orgPrefixed(path string) (string, error) {
	orgPath, err := c.orgPath(path)
	if err != nil {
		return "", err
	}
	return c.baseURL + orgPath, nil
}

// ownPath adapts a path that a caller wrote by hand (Client.Do, the
// generated API client) to a custom domain: it removes the /orgs/{orgID}
// segment of the client's own organization. It changes nothing on the
// platform host, when the organization ID is not known, or for a path of
// another organization: the SDK never guesses.
func (c *httpClient) ownPath(path string) string {
	if c.customDomain == "" || c.orgID == "" {
		return path
	}
	for _, prefix := range []string{"/orgs/" + url.PathEscape(c.orgID), "/orgs/" + c.orgID} {
		if rest, ok := strings.CutPrefix(path, prefix); ok && (strings.HasPrefix(rest, "/") || rest == "" || strings.HasPrefix(rest, "?")) {
			return rest
		}
	}
	return path
}

// do sends a request to a path (joined to baseURL) or an absolute URL, maps
// the status onto the error taxonomy, and decodes JSON into out. out may be
// nil to discard the body.
func (c *httpClient) do(ctx context.Context, method, pathOrURL string, req *request, out any) error {
	_, err := c.doHeaders(ctx, method, pathOrURL, req, out)
	return err
}

// doHeaders is do, also returning the response headers whenever a response
// was received — on success and on an *APIError alike. The token endpoint
// reads DPoP-Nonce out of them.
func (c *httpClient) doHeaders(ctx context.Context, method, pathOrURL string, req *request, out any) (http.Header, error) {
	resp, err := c.doRaw(ctx, method, pathOrURL, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if req != nil && req.StatusOut != nil {
		*req.StatusOut = resp.StatusCode
	}

	limit := int64(maxResponseBody)
	if req != nil && req.MaxBody > 0 {
		limit = req.MaxBody
	}
	body, readErr := readBody(resp.Body, limit)
	switch {
	case errors.Is(readErr, errBodyTooLarge):
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.Header, validationErrorf("the response from %s is larger than %d bytes", pathOrURL, limit)
		}
		body = nil // the status alone says what happened
	case readErr != nil:
		return resp.Header, newNetworkError(
			fmt.Sprintf("reading response from %s failed: %v", pathOrURL, readErr), readErr)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.Header, apiErrorFromResponse(resp, body)
	}

	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return resp.Header, nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return resp.Header, NewValidationError(fmt.Sprintf(
			"could not decode the response from %s: %v", pathOrURL, err))
	}
	return resp.Header, nil
}

// doRaw performs the request and returns the response untouched. Transport
// failures are still wrapped; HTTP statuses are not interpreted.
func (c *httpClient) doRaw(ctx context.Context, method, pathOrURL string, req *request) (*http.Response, error) {
	if req == nil {
		req = &request{}
	}
	if c.configErr != nil {
		return nil, c.configErr
	}

	target, own, err := c.requestTarget(pathOrURL)
	if err != nil {
		return nil, err
	}
	if len(req.Query) > 0 {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		target += sep + req.Query.Encode()
	}

	var body io.Reader
	contentType := ""
	switch {
	case req.Form != nil:
		body = strings.NewReader(req.Form.Encode())
		contentType = "application/x-www-form-urlencoded"
	case req.Raw != nil:
		body = bytes.NewReader(req.Raw)
		contentType = "application/json"
	case req.JSON != nil:
		encoded, err := json.Marshal(req.JSON)
		if err != nil {
			return nil, NewValidationError(fmt.Sprintf("could not encode the request body: %v", err))
		}
		body = bytes.NewReader(encoded)
		contentType = "application/json"
	}

	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	httpReq, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), target, body)
	if err != nil {
		return nil, validationErrorf("could not build the request for %s: %v", target, err)
	}

	httpReq.Header.Set("Accept", "application/json")
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	if c.userAgent != "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}
	for k, v := range c.headers {
		if !own && credentialHeader(k) {
			// A credential of a WithHeader option is for LumoAuth only.
			continue
		}
		httpReq.Header.Set(k, v)
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	// W3C Trace Context, for every request. The value is fixed before the
	// credentials are resolved, so that a token request that this call
	// causes carries the same trace ID. A header that the caller set is kept
	// as it is; when it is valid, it also is the trace of that token request.
	if own := httpReq.Header.Get(TraceparentHeader); own != "" {
		ctx = c.traceContextFor(ctx, own)
	} else {
		ctx = c.traceContextFor(ctx, req.Traceparent)
		if traceparent := c.resolveTraceparent(ctx, req.Traceparent); traceparent != "" {
			httpReq.Header.Set(TraceparentHeader, traceparent)
		}
	}

	if err := c.injectCredentials(ctx, httpReq, req, own); err != nil {
		return nil, err
	}
	if err := refuseAgentAPIKeyMisuse(httpReq, req, own); err != nil {
		return nil, err
	}
	for name, values := range httpReq.Header {
		if !credentialHeader(name) {
			continue
		}
		for _, value := range values {
			if err := checkCredential("the credential in the "+name+" header", value); err != nil {
				return nil, err
			}
		}
	}

	resp, err := c.redirectGuarded(req.NoRedirect).Do(httpReq)
	if err != nil {
		return nil, newNetworkError(fmt.Sprintf("request to %s failed: %v", target, err), err)
	}
	if c.dpop != nil {
		// A server that uses DPoP nonces hands out the next one on every
		// response; the following proof for that origin must carry it.
		c.dpop.RememberNonce(resp)
	}
	return resp, nil
}

// requestTarget turns the address of a request into a URL. The address is a
// path with a leading "/", which is joined to baseURL, or a full http(s)
// URL. Every other form is an error: joined to baseURL, an address such as
// "@other.example/x" would name another host. own reports whether the URL
// has the origin of baseURL, the only origin that gets the client's own
// credential.
func (c *httpClient) requestTarget(pathOrURL string) (target string, own bool, err error) {
	base, baseErr := url.Parse(c.baseURL)
	if strings.HasPrefix(pathOrURL, "http://") || strings.HasPrefix(pathOrURL, "https://") {
		parsed, err := url.Parse(pathOrURL)
		if err != nil || parsed.Host == "" {
			return "", false, NewValidationError("the address of the request is not a valid URL")
		}
		if parsed.User != nil {
			return "", false, NewValidationError("the address of the request must not hold a user name or a password")
		}
		return pathOrURL, baseErr == nil && sameURLOrigin(parsed, base), nil
	}
	if !strings.HasPrefix(pathOrURL, "/") {
		return "", false, NewValidationError(
			"the address of the request must be a path that starts with \"/\", or a full http(s) URL")
	}
	target = c.baseURL + c.ownPath(pathOrURL)
	parsed, err := url.Parse(target)
	if err != nil || baseErr != nil || parsed.User != nil || !sameURLOrigin(parsed, base) {
		return "", false, NewValidationError("the path of the request does not give an address of the configured base URL")
	}
	return target, true, nil
}

// sameURLOrigin reports whether two URLs have the same scheme, host and port.
func sameURLOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// credentialHeader reports whether a header carries a credential.
func credentialHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "X-Api-Key", "Dpop", "Cookie", "Proxy-Authorization":
		return true
	}
	return false
}

// redirectGuarded is the client's *http.Client with one more redirect rule,
// as a copy for one request. A request that carries a credential header or
// a body is not redirected to another origin: the answer with the 3xx
// status comes back instead. net/http by itself removes only Authorization
// and Cookie, and it sends the body of a 307 or 308 answer again. The same
// host over https instead of http is allowed. noRedirect follows nothing.
func (c *httpClient) redirectGuarded(noRedirect bool) *http.Client {
	single := *c.doer
	previous := c.doer.CheckRedirect
	single.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		first := via[0]
		if noRedirect {
			return http.ErrUseLastResponse
		}
		carries := first.Body != nil && first.Body != http.NoBody
		for name := range first.Header {
			carries = carries || credentialHeader(name)
		}
		upgrade := first.URL.Scheme == "http" && next.URL.Scheme == "https" &&
			strings.EqualFold(first.URL.Hostname(), next.URL.Hostname())
		if carries && !upgrade && !sameURLOrigin(next.URL, first.URL) {
			return http.ErrUseLastResponse
		}
		if previous != nil {
			return previous(next, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &single
}

// injectCredentials adds exactly one credential header, unless the caller
// already supplied one or asked for an unauthenticated request. own says
// that the request goes to the client's own origin: the client's own
// credential (its token, its API key) is never added to another request.
func (c *httpClient) injectCredentials(ctx context.Context, httpReq *http.Request, req *request, own bool) error {
	if req.Basic != nil {
		if !own {
			return NewValidationError("client credentials are sent only to the configured base URL")
		}
		// Basic replaces every other credential, including one that a
		// WithHeader option or the caller put on the request.
		httpReq.Header.Del("X-API-Key")
		httpReq.Header.Del("DPoP")
		httpReq.Header.Set("Authorization", req.Basic.header())
		return nil
	}
	if req.Bearer != "" {
		if !own {
			return NewValidationError("this token is sent only to the configured base URL")
		}
		// The token replaces every other credential, including one that a
		// WithHeader option put on every request.
		httpReq.Header.Del("X-API-Key")
		httpReq.Header.Del("DPoP")
		httpReq.Header.Set("Authorization", "Bearer "+req.Bearer)
		return nil
	}
	if req.NoAuth {
		if req.NoCredentialHeaders {
			httpReq.Header.Del("Authorization")
			httpReq.Header.Del("X-API-Key")
		}
		return nil
	}
	if authorization := httpReq.Header.Get("Authorization"); authorization != "" {
		// A caller-supplied bearer token that turns out to be DPoP-bound
		// still needs the proof, or the server refuses it as a replay.
		if token, ok := strings.CutPrefix(authorization, "Bearer "); ok {
			return c.presentToken(httpReq, token)
		}
		return nil
	}
	if httpReq.Header.Get("X-API-Key") != "" {
		return nil
	}
	if !own {
		if c.tokenProvider != nil || c.apiKey != "" || c.agentAPIKey != "" {
			return validationErrorf("this client sends its credential only to %s, and the address of the request has "+
				"another origin. Give a path, or build a client for that address", c.baseURL)
		}
		return nil
	}
	if c.agentAPIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.agentAPIKey)
		return nil
	}
	if c.tokenProvider != nil {
		token, err := c.bearerToken(ctx)
		if err != nil {
			return err
		}
		return c.presentToken(httpReq, token)
	}
	if c.apiKey != "" {
		// API keys travel in X-API-Key, leaving Authorization free for
		// bearer tokens. Sending both is a server-side error.
		httpReq.Header.Set("X-API-Key", c.apiKey)
	}
	return nil
}

// agentAPIKeyPrefix starts every agent API key.
const agentAPIKeyPrefix = "agk_"

// refuseAgentAPIKeyMisuse is the second check for an agent API key, after
// the rules of each call: whatever built the request, a key is never the
// subject token, the actor token or the assertion of a grant, and it never
// goes to another origin than the client's own. The key does not expire, so
// a request that would carry it elsewhere is not sent. The error does not
// show the key.
func refuseAgentAPIKeyMisuse(httpReq *http.Request, req *request, own bool) error {
	for _, name := range []string{"subject_token", "actor_token", "assertion"} {
		if strings.HasPrefix(req.Form.Get(name), agentAPIKeyPrefix) {
			return validationErrorf("an agent API key cannot be the %s of a token request: the key is the credential of "+
				"requests to LumoAuth and is not a token of the agent", name)
		}
	}
	if own {
		return nil
	}
	_, credentials, _ := strings.Cut(httpReq.Header.Get("Authorization"), " ")
	carries := strings.HasPrefix(strings.TrimSpace(credentials), agentAPIKeyPrefix) ||
		strings.HasPrefix(strings.TrimSpace(httpReq.Header.Get("X-API-Key")), agentAPIKeyPrefix)
	for _, values := range req.Form {
		for _, value := range values {
			carries = carries || strings.HasPrefix(value, agentAPIKeyPrefix)
		}
	}
	if carries {
		return NewValidationError("an agent API key is sent only to LumoAuth, and the address of this request has another origin")
	}
	return nil
}

// presentToken sets the Authorization header for an access token: the DPoP
// scheme plus a proof when a signer is configured and the token is bound to
// a key (cnf.jkt), the Bearer scheme otherwise.
func (c *httpClient) presentToken(httpReq *http.Request, token string) error {
	if c.dpop == nil || !DPoPBound(token) {
		httpReq.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	return c.dpop.AuthorizeRequest(httpReq, token)
}

// apiErrorFromResponse builds the typed error for a non-2xx response.
func apiErrorFromResponse(resp *http.Response, body []byte) *APIError {
	parsed := parseBody(resp, body)
	message, code := extractError(resp.StatusCode, parsed)
	apiErr := newAPIError(resp.StatusCode, code, message, parsed)
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	return withBodyCodeError(apiErr, code)
}

// parseBody decodes a response body: a map for JSON objects, the raw string
// otherwise, nil when empty.
func parseBody(resp *http.Response, body []byte) any {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	// Try JSON regardless of Content-Type — some endpoints omit it.
	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err == nil {
		return decoded
	}
	return string(trimmed)
}

// extractError pulls a message and code out of a decoded error body,
// checking the same key order as the JS and Python SDKs.
func extractError(status int, body any) (message, code string) {
	message = fmt.Sprintf("HTTP %d %s", status, strings.TrimSpace(http.StatusText(status)))

	switch typed := body.(type) {
	case map[string]any:
		for _, key := range []string{"error_description", "message", "detail", "error"} {
			if value, ok := typed[key].(string); ok && value != "" {
				message = value
				break
			}
		}
		for _, key := range []string{"code", "error"} {
			if value, ok := typed[key].(string); ok && value != "" {
				code = value
				break
			}
		}
	case string:
		if trimmed := strings.TrimSpace(typed); trimmed != "" {
			if len(trimmed) > 500 {
				trimmed = trimmed[:500]
			}
			message = fmt.Sprintf("HTTP %d — %s", status, trimmed)
		}
	}
	return message, code
}

// parseRetryAfter reads a Retry-After header in either supported form:
// delay-seconds, or an HTTP date.
func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseFloat(value, 64); err == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds * float64(time.Second))
	}
	if when, err := http.ParseTime(value); err == nil {
		if delay := time.Until(when); delay > 0 {
			return delay
		}
	}
	return 0
}

// bearerToken resolves the current bearer token, or "" when the client has
// no provider. A provider that returns no token is an error: the request
// must not go out with another credential of the client, such as an API key
// of the environment.
func (c *httpClient) bearerToken(ctx context.Context) (string, error) {
	if c.agentAPIKey != "" {
		return "", errNoAccessTokenWithAPIKey()
	}
	if c.tokenProvider == nil {
		return "", nil
	}
	token, err := c.tokenProvider(ctx)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(token) == "" {
		return "", NewValidationError("the access token of this request is empty, so nothing was sent")
	}
	return token, checkCredential("the access token", token)
}
