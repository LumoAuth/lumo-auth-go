package lumoauth

import (
	"net/url"
	"strings"
)

// DelegatedRequestOption tunes one request of [DelegationChain.Do] or
// [DelegationChain.DoRaw].
type DelegatedRequestOption func(*delegatedRequest)

type delegatedRequest struct {
	allowedOrigins []string
}

// WithAllowedOrigins lists other origins that may get the delegated token,
// for example "https://api.example.com". Without it, the token goes to
// LumoAuth only. An entry is an exact origin without a path: https, or http
// on a loopback host. Write the list in your code, and never build it from
// the address of the call.
func WithAllowedOrigins(origins ...string) DelegatedRequestOption {
	return func(r *delegatedRequest) { r.allowedOrigins = append(r.allowedOrigins, origins...) }
}

// checkTokenDestination refuses an address that must not get a token that
// the SDK holds. The address often comes from a model or from the result of
// a tool, so an origin that is neither LumoAuth's nor listed is an error
// before anything is sent.
func (c *httpClient) checkTokenDestination(pathOrURL string, allowedOrigins []string) error {
	listed := make([]*url.URL, 0, len(allowedOrigins))
	for _, entry := range allowedOrigins {
		origin, ok := parseListedOrigin(entry)
		if !ok {
			return validationErrorf("AllowedOrigins: %q is not an origin such as \"https://api.example.com\" "+
				"(no path, and http only for a loopback host)", entry)
		}
		listed = append(listed, origin)
	}
	target, own, err := c.requestTarget(pathOrURL)
	if err != nil || own {
		return err
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return NewValidationError("the address of the request is not a valid URL")
	}
	for _, origin := range listed {
		if sameURLOrigin(parsed, origin) {
			return nil
		}
	}
	return NewValidationError("the request has an address outside LumoAuth, so it was not sent: it would carry an " +
		"access token. List the origin in AllowedOrigins when this API may get the token")
}

// parseListedOrigin reads an entry of AllowedOrigins: a scheme, a host and
// an optional port, and nothing else.
func parseListedOrigin(entry string) (*url.URL, bool) {
	_, authority, found := strings.Cut(entry, "://")
	if !found || strings.ContainsAny(authority, "/?#@\\* \t\r\n") {
		return nil, false
	}
	parsed, err := url.Parse(entry)
	if err != nil || parsed.Hostname() == "" {
		return nil, false
	}
	return parsed, parsed.Scheme == "https" || (parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()))
}
