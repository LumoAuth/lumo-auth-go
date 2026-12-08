package lumoauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	doer          *http.Client
	timeout       time.Duration
	userAgent     string
	headers       map[string]string
	// dpop, when set, binds token requests to its key and presents bound
	// tokens with the DPoP scheme plus a proof (RFC 9449).
	dpop *DPoPSigner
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

// insecureTLS reconfigures the client to skip certificate validation. Local
// development only.
func (c *httpClient) insecureTLS() {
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

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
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

	target := pathOrURL
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = c.baseURL + c.ownPath(target)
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
		httpReq.Header.Set(k, v)
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	if err := c.injectCredentials(ctx, httpReq, req); err != nil {
		return nil, err
	}

	doer := c.doer
	if req.NoRedirect {
		// A copy for this one request: the client's own redirect rule stays.
		single := *c.doer
		single.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		doer = &single
	}
	resp, err := doer.Do(httpReq)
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

// injectCredentials adds exactly one credential header, unless the caller
// already supplied one or asked for an unauthenticated request.
func (c *httpClient) injectCredentials(ctx context.Context, httpReq *http.Request, req *request) error {
	if req.Basic != nil {
		// Basic replaces every other credential, including one that a
		// WithHeader option or the caller put on the request.
		httpReq.Header.Del("X-API-Key")
		httpReq.Header.Del("DPoP")
		httpReq.Header.Set("Authorization", req.Basic.header())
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
	if c.tokenProvider != nil {
		token, err := c.tokenProvider(ctx)
		if err != nil {
			return err
		}
		if token != "" {
			return c.presentToken(httpReq, token)
		}
	}
	if c.apiKey != "" {
		// API keys travel in X-API-Key, leaving Authorization free for
		// bearer tokens. Sending both is a server-side error.
		httpReq.Header.Set("X-API-Key", c.apiKey)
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
	if resp.StatusCode == http.StatusTooManyRequests {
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

// bearerToken resolves the current bearer token, if the client has a
// provider. Used by flows that must present the token in a request body.
func (c *httpClient) bearerToken(ctx context.Context) (string, error) {
	if c.tokenProvider == nil {
		return "", nil
	}
	return c.tokenProvider(ctx)
}
