package lumoauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// W3C Trace Context on the SDK's requests.
//
// Every request that this SDK sends carries a traceparent header, so that
// LumoAuth's audit entries for the request carry the trace ID of the work
// that caused it. No code is needed for that. The value comes from the first
// of these sources that gives a valid one:
//
//  1. the traceparent of the one call: AskOptions.Traceparent,
//     ConnectionTokenParams.Traceparent, or ContextWithTraceparent on the
//     context of any call;
//  2. the function set on the client (WithTraceparentFunc,
//     AgentConfig.TraceparentFunc), called for each request;
//  3. the OpenTelemetry span in the context of the call, when it is valid;
//  4. a new trace that the SDK starts.
//
// An invalid value from a source is ignored and the next source is asked; it
// is never sent. One call of the SDK uses one trace ID for every request that
// it makes: Approvals.Require for the create call and its polls, EnrollAgent
// for the start call and its polls, a token request that a call caused.
//
// The SDK reads the span through the OpenTelemetry API module
// (go.opentelemetry.io/otel/trace). It does not depend on an OpenTelemetry
// SDK package, and it builds the header itself, so a configured propagator
// with another header format changes nothing.

// TraceparentHeader is the name of the W3C Trace Context header.
const TraceparentHeader = "traceparent"

// TraceparentFunc returns the W3C traceparent value of the work that ctx
// belongs to ("00-<32 hex>-<16 hex>-<2 hex>"), or "" when there is none. The
// SDK calls it for each request. A value that is not valid is ignored.
type TraceparentFunc func(ctx context.Context) string

// traceparentShape is the form of a traceparent value after trimming and
// lower-casing: version, trace ID, parent ID and flags.
var traceparentShape = regexp.MustCompile(`^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

const (
	zeroTraceID  = "00000000000000000000000000000000"
	zeroParentID = "0000000000000000"
)

// parseTraceparent validates a traceparent value. It returns the value as it
// is sent (trimmed, lower case) and its trace ID.
func parseTraceparent(value string) (normalized, traceID string, ok bool) {
	normalized = strings.ToLower(strings.TrimSpace(value))
	if !traceparentShape.MatchString(normalized) {
		return "", "", false
	}
	version, traceID, parentID := normalized[0:2], normalized[3:35], normalized[36:52]
	if version == "ff" || traceID == zeroTraceID || parentID == zeroParentID {
		return "", "", false
	}
	return normalized, traceID, true
}

// TraceIDOf returns the trace ID of a W3C traceparent value (32 lower-case
// hex characters) and whether the value is valid. A value is valid when it
// has the form "<2 hex>-<32 hex>-<16 hex>-<2 hex>" after trimming and
// lower-casing, its version is not "ff", and neither its trace ID nor its
// parent ID is all zeros.
func TraceIDOf(traceparent string) (string, bool) {
	_, traceID, ok := parseTraceparent(traceparent)
	return traceID, ok
}

// NewTraceparent starts a trace: it returns a traceparent value with a
// random trace ID, a random parent ID and the flags 00 (not sampled, because
// nothing records the span). Use it to give several SDK calls one trace:
//
//	ctx = lumoauth.ContextWithTraceparent(ctx, lumoauth.NewTraceparent())
//	decision, err := agent.Ask(ctx, "invoices:refund", nil)
//	approval, err := agent.Approvals.Require(ctx, params, nil)
func NewTraceparent() string {
	for attempt := 0; attempt < 3; attempt++ {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return ""
		}
		traceID, parentID := hex.EncodeToString(raw[:16]), hex.EncodeToString(raw[16:])
		if traceID != zeroTraceID && parentID != zeroParentID {
			return "00-" + traceID + "-" + parentID + "-00"
		}
	}
	return ""
}

type (
	traceCallKey struct{} // the caller's ContextWithTraceparent
	tracePinKey  struct{} // the value that one SDK call resolved
)

// ContextWithTraceparent returns a context whose SDK calls send the given
// W3C traceparent value. It is the per-call argument for every call of the
// SDK, and it wins over the client's TraceparentFunc and over an
// OpenTelemetry span in the context. A value that is not valid is ignored:
// the context is returned unchanged.
func ContextWithTraceparent(ctx context.Context, traceparent string) context.Context {
	normalized, _, ok := parseTraceparent(traceparent)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, traceCallKey{}, normalized)
}

// traceparentFromSpan builds the header from the OpenTelemetry span context
// in ctx, or returns "" when there is no valid one.
func traceparentFromSpan(ctx context.Context) string {
	span := trace.SpanContextFromContext(ctx)
	if !span.IsValid() {
		return ""
	}
	flags := "00"
	if span.IsSampled() {
		flags = "01"
	}
	return "00-" + span.TraceID().String() + "-" + span.SpanID().String() + "-" + flags
}

// resolveTraceparent returns the traceparent value of one request: the
// argument of the call, else the value that the running SDK call already
// resolved, else the sources in their order. It returns "" only when the
// system's random source fails.
func (c *httpClient) resolveTraceparent(ctx context.Context, callArgument string) string {
	if value, _, ok := parseTraceparent(callArgument); ok {
		return value
	}
	if value, ok := ctx.Value(tracePinKey{}).(string); ok && value != "" {
		return value
	}
	if value, ok := ctx.Value(traceCallKey{}).(string); ok && value != "" {
		return value
	}
	if c.traceparentFunc != nil {
		if value, _, ok := parseTraceparent(c.traceparentFunc(ctx)); ok {
			return value
		}
	}
	if value := traceparentFromSpan(ctx); value != "" {
		return value
	}
	return NewTraceparent()
}

// traceContext fixes the trace of one SDK call that makes several requests:
// it resolves the traceparent once and keeps it in the returned context, so
// that every request of the call sends the same trace ID. A context that
// already holds one is returned unchanged.
func (c *httpClient) traceContext(ctx context.Context) context.Context {
	return c.traceContextFor(ctx, "")
}

// traceContextFor is traceContext with the traceparent argument of the call.
func (c *httpClient) traceContextFor(ctx context.Context, callArgument string) context.Context {
	if _, _, ok := parseTraceparent(callArgument); !ok {
		if value, pinned := ctx.Value(tracePinKey{}).(string); pinned && value != "" {
			return ctx
		}
	}
	value := c.resolveTraceparent(ctx, callArgument)
	if value == "" {
		return ctx
	}
	return context.WithValue(ctx, tracePinKey{}, value)
}
