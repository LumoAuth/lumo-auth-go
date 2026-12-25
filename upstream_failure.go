package lumoauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// What a net/http handler answers when it asked LumoAuth and got no
// decision. The request never passes, and the caller never gets LumoAuth's
// own status as if it were the caller's: an outage or a refused API key at
// LumoAuth is not the caller's 401 or 403.

// upstreamCredential says whose credential the failed call carried.
type upstreamCredential int

const (
	// upstreamApplication: the application's own credential (an API key, a
	// client secret, an agent credential). A 401 or 403 from LumoAuth is
	// then the application's fault.
	upstreamApplication upstreamCredential = iota
	// upstreamCaller: the caller's own access token. A 401 means that this
	// token is not usable, and a 403 is a denial.
	upstreamCaller
	// upstreamSignIn: a request of the sign-in routes. No status of
	// LumoAuth is a denial here.
	upstreamSignIn
)

// upstreamAnswer is the answer to the caller for one failed call.
type upstreamAnswer struct {
	status      int
	body        string
	retryAfter  string // whole seconds, or ""
	noDecision  bool   // false for a denial (401, 403), which is no failure
	challenge   bool   // a 401 carries a WWW-Authenticate header
	description string // why, for the log
}

// The fixed bodies. They never hold LumoAuth's message, body or status.
const (
	upstreamUnavailableBody = `{"error":"temporarily_unavailable","error_description":"The request cannot be checked right now. Try again later."}`
	upstreamRefusedBody     = `{"error":"server_error","error_description":"The request could not be checked."}`
	upstreamDeniedBody      = `{"error":"access_denied","error_description":"You do not have access to this resource."}`
	upstreamTokenBody       = `{"error":"invalid_token","error_description":"The access token is not usable. Sign in again."}`
)

// classifyUpstreamFailure maps the error of a LumoAuth call to the answer
// for the caller.
func classifyUpstreamFailure(err error, credential upstreamCredential) upstreamAnswer {
	unavailable := upstreamAnswer{
		status: http.StatusServiceUnavailable, body: upstreamUnavailableBody, noDecision: true,
		description: "LumoAuth could not answer",
	}
	refused := upstreamAnswer{
		status: http.StatusBadGateway, body: upstreamRefusedBody, noDecision: true,
		description: "LumoAuth refused the application's credential or request, or its answer could not be read",
	}
	if err == nil {
		// A caller that reports a failure without an error still gets no
		// pass.
		refused.status = http.StatusInternalServerError
		refused.description = "no error was given"
		return refused
	}
	if errors.Is(err, ErrConfig) {
		// The application's configuration: a server error, as any other.
		refused.status = http.StatusInternalServerError
		refused.description = "the SDK is not configured for this call"
		return refused
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) {
		status := apiErr.StatusCode
		switch {
		case status >= 500 || status == http.StatusTooManyRequests:
			if apiErr.RetryAfter > 0 && apiErr.RetryAfter%time.Second == 0 {
				unavailable.retryAfter = strconv.FormatInt(int64(apiErr.RetryAfter/time.Second), 10)
			}
			return unavailable
		case status == http.StatusNotFound && credential != upstreamSignIn:
			// A check about a subject that LumoAuth does not know.
			return upstreamAnswer{status: http.StatusForbidden, body: upstreamDeniedBody}
		case status == http.StatusUnauthorized && credential == upstreamCaller:
			return upstreamAnswer{status: http.StatusUnauthorized, body: upstreamTokenBody, challenge: true}
		case status == http.StatusForbidden && credential == upstreamCaller:
			return upstreamAnswer{status: http.StatusForbidden, body: upstreamDeniedBody}
		}
		return refused
	}

	if errors.Is(err, ErrNetwork) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return unavailable
	}
	// A 2xx answer that the SDK could not read, and every other error.
	return refused
}

// write sends the answer. It adds no header of LumoAuth except Retry-After.
func (a upstreamAnswer) write(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	if a.retryAfter != "" {
		header.Set("Retry-After", a.retryAfter)
	}
	if a.challenge {
		header.Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	w.WriteHeader(a.status)
	_, _ = io.WriteString(w, a.body)
}

// log writes the reason once. An SDK error holds no credential.
func (a upstreamAnswer) log(ctx context.Context, what string, err error) {
	if !a.noDecision {
		slog.DebugContext(ctx, "lumoauth: "+what+" was denied", "status", a.status, "error", err)
		return
	}
	slog.WarnContext(ctx, "lumoauth: "+what+" got no decision from LumoAuth",
		"answer", a.status, "reason", a.description, "error", err)
}

const (
	signInAgainBody     = `{"error":"invalid_grant","error_description":"The sign-in could not be completed. Start the sign-in again."}`
	signInResponseError = "the authorization response could not be verified"
)

// writeSignInFailure answers a sign-in route whose request to LumoAuth
// failed. The code of the callback came from the caller, so invalid_grant is
// 400. Every other failure is 503, 502 or, for a configuration error, 500.
func writeSignInFailure(w http.ResponseWriter, r *http.Request, what string, err error) {
	answer := classifyUpstreamFailure(err, upstreamSignIn)
	var apiErr *APIError
	if answer.status == http.StatusBadGateway && errors.As(err, &apiErr) && apiErr.Code == "invalid_grant" {
		answer.status, answer.body = http.StatusBadRequest, signInAgainBody
		answer.description = "LumoAuth refused the code of this sign-in"
	}
	answer.log(r.Context(), what, err)
	answer.write(w)
}

// writeAuthorizationResponseFailure answers a callback whose signed
// authorization response (JARM) did not verify: 400 for a response that is
// not valid, which came from the caller, and 503 when the keys that verify
// it could not be read.
func writeAuthorizationResponseFailure(w http.ResponseWriter, r *http.Request, err error) {
	if reason := RejectionReason(err); reason != "" {
		slog.WarnContext(r.Context(), "lumoauth: "+signInResponseError, "reason", reason, "error", err)
		text := signInResponseError
		if reason == TokenRejectedState {
			text = "CSRF state mismatch" // as for an unsigned answer
		}
		http.Error(w, text, http.StatusBadRequest)
		return
	}
	answer := classifyUpstreamFailure(err, upstreamSignIn)
	if answer.status == http.StatusBadGateway {
		answer.status, answer.body = http.StatusServiceUnavailable, upstreamUnavailableBody
		answer.description = "the organization's keys could not be read"
	}
	answer.log(r.Context(), "the check of the authorization response", err)
	answer.write(w)
}

// WriteCheckError answers a request when a LumoAuth call that decides it
// returned an error, and the call carried the application's own credential
// (an API key, client credentials, an agent credential):
//
//	ok, err := client.Permissions.Check(r.Context(), "document.edit",
//	    &lumoauth.CheckOptions{UserID: userID})
//	if err != nil {
//	    lumoauth.WriteCheckError(w, r, err) // 503 or 502, never 403
//	    return
//	}
//	if !ok {
//	    http.Error(w, "forbidden", http.StatusForbidden)
//	    return
//	}
//
// The request does not pass, and the answer does not blame the caller for a
// failure that the caller cannot repair:
//
//   - LumoAuth could not answer (no connection, a timeout, a status 5xx or
//     429): 503 with {"error":"temporarily_unavailable"}, and the Retry-After
//     value of LumoAuth's answer when it had one.
//   - LumoAuth refused the application's credential or request, or its
//     answer could not be read: 502 with {"error":"server_error"}.
//   - LumoAuth does not know the subject of the check (404): 403.
//   - The SDK is not configured for the call (a ConfigError): 500.
//
// The answer never holds LumoAuth's message, body or status. The reason
// goes to the default log/slog logger, once, at warning level.
func WriteCheckError(w http.ResponseWriter, r *http.Request, err error) {
	answer := classifyUpstreamFailure(err, upstreamApplication)
	answer.log(r.Context(), "a check", err)
	answer.write(w)
}

// WriteCallerCheckError is WriteCheckError for a call that carried the
// caller's own access token, for example a check with the client of
// WebAuth.ClientForRequest. Two answers differ: a 401 from LumoAuth means
// that the caller's token is not usable, and the caller gets 401; a 403 is a
// denial, and the caller gets 403. An outage is 503 as before.
func WriteCallerCheckError(w http.ResponseWriter, r *http.Request, err error) {
	answer := classifyUpstreamFailure(err, upstreamCaller)
	answer.log(r.Context(), "a check", err)
	answer.write(w)
}
