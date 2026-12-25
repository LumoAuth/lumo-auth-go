package lumoauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// The decisions of a tool-call receipt.
const (
	// ToolDecisionAllowed: the policy allowed the call without a person.
	ToolDecisionAllowed = "allowed"
	// ToolDecisionApproved: a person approved the call.
	ToolDecisionApproved = "approved"
	// ToolDecisionDenied: a person or the policy denied the call.
	ToolDecisionDenied = "denied"
	// ToolDecisionRefused: the agent's own rules refused the call.
	ToolDecisionRefused = "refused"
	// ToolDecisionExpired: nobody answered the approval in time.
	ToolDecisionExpired = "expired"
	// ToolDecisionBlocked: a local rule blocked the call.
	ToolDecisionBlocked = "blocked"
)

// The outcomes of a tool-call receipt.
const (
	ToolOutcomeSucceeded = "succeeded"
	ToolOutcomeFailed    = "failed"
	// ToolOutcomeNotRun is the outcome of a call that was not allowed.
	ToolOutcomeNotRun = "not_run"
)

// MaxToolCallsPerReport is the number of receipts that one request holds.
// ReportToolCalls splits a longer list.
const MaxToolCallsPerReport = 50

const (
	maxToolNameChars  = 200
	maxToolDurationMS = 86_400_000
)

var (
	sha256HexPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	toolErrorCodePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	toolAuditIDPattern   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	toolActionIDPattern  = regexp.MustCompile(`^act_[0-9a-f]{24}$`)
	toolTaskIDPattern    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)
)

// ToolCallReceipt tells LumoAuth about one tool call that the agent made and
// how the call was decided. It never holds the arguments or the result of
// the call: ArgumentsSHA256 holds a digest of the arguments, which
// ArgumentsSHA256 (the function) computes.
type ToolCallReceipt struct {
	// Tool is the tool's name, at most 200 characters. Required.
	Tool string
	// ServerID is the MCP server or tool group that the tool belongs to.
	ServerID string
	// Decision is one of the ToolDecision constants. Required.
	Decision string
	// Outcome is one of the ToolOutcome constants. A receipt with a decision
	// of denied, refused, expired or blocked gets ToolOutcomeNotRun when
	// Outcome is empty.
	Outcome string
	// Duration is how long the call ran, sent in whole milliseconds. Zero
	// sends no duration, unless DurationMeasured is set.
	Duration time.Duration
	// DurationMeasured sends the duration also when it is zero, for a call
	// that took less than a millisecond.
	DurationMeasured bool
	// ArgumentsSHA256 is the result of ArgumentsSHA256(arguments): 64
	// lower-case hexadecimal characters.
	ArgumentsSHA256 string
	// AuditID is the AuditID of the Ask answer for this call: 16 lower-case
	// hexadecimal characters.
	AuditID string
	// ActionID is the action ID of the LumoAuth decision that the call ran
	// under: "act_" and 24 lower-case hexadecimal characters. LumoAuth
	// refuses an ID that it did not record for this agent.
	ActionID string
	// TaskID is the task that the call belongs to: at most 100 letters,
	// digits, "_", ".", ":" or "-".
	TaskID string
	// Traceparent is the W3C traceparent of this one call, for a report
	// that is sent later or in a batch. See NewTraceparent.
	Traceparent string
	// OccurredAt is when the call was decided. NewToolCallReceipt sets it to
	// the current time; a zero value is sent as the time of the report.
	OccurredAt time.Time
	// ErrorCode is a short code for a failed call, for example "timeout":
	// at most 64 letters, digits, "_", ".", ":" or "-". Never put an error
	// message here, because a message can hold data of the call.
	ErrorCode string
}

// NewToolCallReceipt returns a receipt for a tool call that was decided now.
// Set the other fields on the result.
func NewToolCallReceipt(tool, decision string) ToolCallReceipt {
	return ToolCallReceipt{Tool: tool, Decision: decision, OccurredAt: time.Now().UTC()}
}

// toolCallNotRun reports whether a decision means that the call did not run.
func toolCallNotRun(decision string) bool {
	switch decision {
	case ToolDecisionDenied, ToolDecisionRefused, ToolDecisionExpired, ToolDecisionBlocked:
		return true
	}
	return false
}

// body validates the receipt and returns its JSON object. A member that has
// no value is left out.
func (r ToolCallReceipt) body(index int, now time.Time) (map[string]any, error) {
	at := fmt.Sprintf("receipt %d", index)
	if strings.TrimSpace(r.Tool) == "" {
		return nil, validationErrorf("%s: Tool is required", at)
	}
	if utf8.RuneCountInString(r.Tool) > maxToolNameChars {
		return nil, validationErrorf("%s: Tool is longer than %d characters", at, maxToolNameChars)
	}
	switch r.Decision {
	case ToolDecisionAllowed, ToolDecisionApproved, ToolDecisionDenied, ToolDecisionRefused, ToolDecisionExpired, ToolDecisionBlocked:
	default:
		return nil, validationErrorf("%s: Decision must be allowed, approved, denied, refused, expired or blocked", at)
	}
	outcome := r.Outcome
	switch outcome {
	case "", ToolOutcomeSucceeded, ToolOutcomeFailed, ToolOutcomeNotRun:
	default:
		return nil, validationErrorf("%s: Outcome must be succeeded, failed or not_run", at)
	}
	if toolCallNotRun(r.Decision) {
		if outcome == ToolOutcomeSucceeded || outcome == ToolOutcomeFailed {
			return nil, validationErrorf("%s: a call with the decision %q did not run, so its Outcome cannot be %q", at, r.Decision, outcome)
		}
		outcome = ToolOutcomeNotRun
	}
	if r.Duration < 0 {
		return nil, validationErrorf("%s: Duration must not be negative", at)
	}
	durationMS := r.Duration.Milliseconds()
	if durationMS > maxToolDurationMS {
		return nil, validationErrorf("%s: Duration must not be longer than 24 hours", at)
	}
	if r.ArgumentsSHA256 != "" && !sha256HexPattern.MatchString(r.ArgumentsSHA256) {
		return nil, validationErrorf("%s: ArgumentsSHA256 must be 64 lower-case hexadecimal characters; use lumoauth.ArgumentsSHA256", at)
	}
	if r.ErrorCode != "" && !toolErrorCodePattern.MatchString(r.ErrorCode) {
		return nil, validationErrorf("%s: ErrorCode must be a short code of at most 64 letters, digits, \"_\", \".\", \":\" or \"-\", not an error message", at)
	}
	if r.AuditID != "" && !toolAuditIDPattern.MatchString(r.AuditID) {
		return nil, validationErrorf("%s: AuditID must be 16 lower-case hexadecimal characters: the AuditID of an Ask answer", at)
	}
	if r.ActionID != "" && !toolActionIDPattern.MatchString(r.ActionID) {
		return nil, validationErrorf("%s: ActionID must be \"act_\" and 24 lower-case hexadecimal characters", at)
	}
	if r.TaskID != "" && !toolTaskIDPattern.MatchString(r.TaskID) {
		return nil, validationErrorf("%s: TaskID must be at most 100 letters, digits, \"_\", \".\", \":\" or \"-\"", at)
	}
	traceparent := ""
	if r.Traceparent != "" {
		normalized, _, ok := parseTraceparent(r.Traceparent)
		if !ok {
			return nil, validationErrorf("%s: Traceparent is not a valid W3C traceparent value", at)
		}
		traceparent = normalized
	}

	body := map[string]any{"tool": r.Tool, "decision": r.Decision}
	if r.ServerID != "" {
		body["server_id"] = r.ServerID
	}
	if outcome != "" {
		body["outcome"] = outcome
	}
	if r.Duration > 0 || r.DurationMeasured {
		body["duration_ms"] = durationMS
	}
	if r.ArgumentsSHA256 != "" {
		body["arguments_sha256"] = r.ArgumentsSHA256
	}
	if r.AuditID != "" {
		body["audit_id"] = r.AuditID
	}
	occurredAt := r.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = now
	}
	body["occurred_at"] = occurredAt.UTC().Format("2006-01-02T15:04:05.999Z07:00")
	if r.ErrorCode != "" {
		body["error_code"] = r.ErrorCode
	}
	if r.ActionID != "" {
		body["action_id"] = r.ActionID
	}
	if r.TaskID != "" {
		body["task_id"] = r.TaskID
	}
	if traceparent != "" {
		body["traceparent"] = traceparent
	}
	return body, nil
}

// ReportToolCalls sends receipts of tool calls that the agent made, so that
// the audit trail of LumoAuth holds one entry for each call. It returns the
// number of receipts that LumoAuth recorded.
//
// The SDK sends receipts only when you call this method. An empty list makes
// no request. A list of more than MaxToolCallsPerReport receipts is sent in
// several requests, in order. Every receipt is checked before the first
// request, and one that is not valid is a ValidationError.
//
// The call does not retry and keeps nothing: when a request fails, the
// result is the number recorded by the requests before it, together with the
// error. A failed report must not change the outcome of the tool call that
// it describes, so handle the error apart from the call.
//
// It needs an agent credential.
func (r *AgentsResource) ReportToolCalls(ctx context.Context, receipts []ToolCallReceipt) (int, error) {
	if len(receipts) == 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	calls := make([]map[string]any, 0, len(receipts))
	for index, receipt := range receipts {
		body, err := receipt.body(index, now)
		if err != nil {
			return 0, err
		}
		calls = append(calls, body)
	}

	// One trace for every request of the report.
	ctx = r.http.traceContext(ctx)
	recorded := 0
	for start := 0; start < len(calls); start += MaxToolCallsPerReport {
		end := start + MaxToolCallsPerReport
		if end > len(calls) {
			end = len(calls)
		}
		var answer struct {
			Recorded json.RawMessage `json:"recorded"`
		}
		req := &request{JSON: map[string]any{"calls": calls[start:end]}}
		if err := r.http.call(ctx, RouteAgentsReportToolCalls, nil, req, &answer); err != nil {
			return recorded, err
		}
		count, ok := recordedCount(answer.Recorded)
		if !ok {
			return recorded, NewValidationError("the server's answer has no whole number in `recorded`")
		}
		recorded += count
	}
	return recorded, nil
}

// recordedCount reads `recorded`: a JSON whole number that is not negative.
// A text, a fraction or a missing member is not a count.
func recordedCount(value json.RawMessage) (int, bool) {
	text := strings.TrimSpace(string(value))
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return 0, false
	}
	count, err := strconv.Atoi(text)
	if err != nil {
		return 0, false
	}
	return count, true
}

// ReportToolCalls sends receipts of tool calls that this agent made. See
// AgentsResource.ReportToolCalls.
//
//	receipt := lumoauth.NewToolCallReceipt("github__create_issue", lumoauth.ToolDecisionApproved)
//	receipt.ArgumentsSHA256 = lumoauth.ArgumentsSHA256(arguments)
//	receipt.Outcome = lumoauth.ToolOutcomeSucceeded
//	recorded, err := agent.ReportToolCalls(ctx, []lumoauth.ToolCallReceipt{receipt})
func (a *Agent) ReportToolCalls(ctx context.Context, receipts []ToolCallReceipt) (int, error) {
	return a.Agents.ReportToolCalls(ctx, receipts)
}

// unserializableArguments is the canonical text of arguments that have no
// JSON form.
const unserializableArguments = `"[unserializable]"`

// ArgumentsSHA256 returns the digest of a tool call's arguments for
// ToolCallReceipt.ArgumentsSHA256: the lower-case hexadecimal SHA-256 of the
// canonical JSON of the value. The digest lets you match a receipt with a
// call without sending the arguments to LumoAuth.
//
// Pass the arguments as your tool received them: a map, a struct, a slice or
// a json.RawMessage. Nil counts as the empty object. A value that has no
// JSON form (a channel, a function, a number that is not finite, a value
// that contains itself) gets the digest of a fixed text, so that a receipt
// can still be sent.
func ArgumentsSHA256(arguments any) string {
	sum := sha256.Sum256([]byte(canonicalArguments(arguments)))
	return hex.EncodeToString(sum[:])
}

// canonicalArguments is the canonical JSON text of a value: the keys of
// every object sorted by UTF-16 code unit, no white space, and strings and
// numbers written as ECMAScript's JSON.stringify writes them.
func canonicalArguments(arguments any) string {
	if text, ok := canonicalJSON(arguments); ok {
		return text
	}
	return unserializableArguments
}

// canonicalJSON is the one canonical JSON routine of this SDK (RFC 8785):
// ArgumentsSHA256 and CallDigest both use it. Absent arguments (nil, a nil
// map or pointer, the JSON text null) are the empty object. ok is false for
// a value that has no JSON form.
func canonicalJSON(arguments any) (text string, ok bool) {
	if arguments == nil {
		return "{}", true
	}
	// encoding/json returns an error for most values without a JSON form,
	// and it can panic in a MarshalJSON method of the caller's type.
	defer func() {
		if recover() != nil {
			text, ok = "", false
		}
	}()
	encoded, err := json.Marshal(arguments)
	if err != nil {
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", false
	}
	if value == nil {
		// A nil map, pointer or RawMessage "null": absent arguments.
		return "{}", true
	}
	var out strings.Builder
	if !writeCanonicalJSON(&out, value) {
		return "", false
	}
	return out.String(), true
}

func writeCanonicalJSON(out *strings.Builder, value any) bool {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		writeCanonicalString(out, v)
	case json.Number:
		number, err := strconv.ParseFloat(v.String(), 64)
		if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
			return false
		}
		out.WriteString(ecmaScriptNumber(number))
	case []any:
		out.WriteByte('[')
		for index, item := range v {
			if index > 0 {
				out.WriteByte(',')
			}
			if !writeCanonicalJSON(out, item) {
				return false
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		out.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				out.WriteByte(',')
			}
			writeCanonicalString(out, key)
			out.WriteByte(':')
			if !writeCanonicalJSON(out, v[key]) {
				return false
			}
		}
		out.WriteByte('}')
	default:
		return false
	}
	return true
}

// lessUTF16 orders two strings by their UTF-16 code units, as ECMAScript
// orders the keys of an object. The order differs from the order of the
// UTF-8 bytes for characters outside the Basic Multilingual Plane.
func lessUTF16(a, b string) bool {
	left, right := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for index := 0; index < len(left) && index < len(right); index++ {
		if left[index] != right[index] {
			return left[index] < right[index]
		}
	}
	return len(left) < len(right)
}

// writeCanonicalString writes a JSON string as JSON.stringify writes it: the
// short escapes, other control characters as \u00xx, every other character
// as itself.
func writeCanonicalString(out *strings.Builder, value string) {
	out.WriteByte('"')
	for _, char := range value {
		switch char {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if char < 0x20 {
				fmt.Fprintf(out, `\u%04x`, char)
			} else {
				out.WriteRune(char)
			}
		}
	}
	out.WriteByte('"')
}

// ecmaScriptNumber writes a finite number as ECMAScript's Number::toString
// does: an integer value without fraction or exponent, and an exponent only
// below 1e-6 and from 1e21.
func ecmaScriptNumber(number float64) string {
	if number == 0 {
		return "0" // also for -0
	}
	magnitude := math.Abs(number)
	if magnitude >= 1e21 || magnitude < 1e-6 {
		text := strconv.FormatFloat(number, 'e', -1, 64)
		// Go writes "1e-07" and "1e+21"; ECMAScript writes "1e-7" and "1e+21".
		mantissa, exponent, _ := strings.Cut(text, "e")
		sign := exponent[:1]
		digits := strings.TrimLeft(exponent[1:], "0")
		return mantissa + "e" + sign + digits
	}
	return strconv.FormatFloat(number, 'f', -1, 64)
}
