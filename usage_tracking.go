package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
)

// Usage tracking of the agent client.
//
// LumoAuth does not see an agent's model calls, so token and cost budgets
// count only the usage that the agent reports. With tracking switched on
// (AgentConfig.ReportUsage, or LUMOAUTH_REPORT_USAGE set to "1" or "true"),
// the agent's code hands each token count to Agent.TrackUsage, and the agent
// adds the counts up and reports the total during a later TrackUsage call.
// Tracking is off by default: the SDK then reports nothing about model
// usage by itself. Agent.ReportUsage, the explicit report, works either way.

const (
	// usageReportAfter is how long usage may stay pending before it is
	// reported, and how long the agent waits after a failed report.
	usageReportAfter = 60 * time.Second
	// usageReportAtTokens is the pending token count that causes a report.
	usageReportAtTokens = 100_000
)

// usageSwitchOn reads LUMOAUTH_REPORT_USAGE: only "1", "true", "TRUE" and
// "True" switch tracking on.
func usageSwitchOn(value string) bool {
	switch value {
	case "1", "true", "TRUE", "True":
		return true
	default:
		return false
	}
}

// usageTracker holds the pending usage of one agent.
type usageTracker struct {
	on  bool
	now func() time.Time

	// reportMu serialises reports: usage that one report sends is never
	// sent by another.
	reportMu sync.Mutex

	mu             sync.Mutex
	tokens         int
	costUSD        float64
	firstPendingAt time.Time
	lastFailureAt  time.Time
}

func newUsageTracker(on bool) *usageTracker {
	return &usageTracker{on: on, now: time.Now}
}

// add puts usage on the pending total and reports whether a report is due.
func (t *usageTracker) add(tokens int, costUSD float64) (due bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if tokens > 0 || costUSD > 0 {
		if t.tokens == 0 && t.costUSD == 0 {
			t.firstPendingAt = now
		}
		t.tokens += tokens
		t.costUSD += costUSD
	}
	if t.tokens == 0 && t.costUSD == 0 {
		return false
	}
	if !t.lastFailureAt.IsZero() && now.Sub(t.lastFailureAt) < usageReportAfter {
		return false
	}
	return t.tokens >= usageReportAtTokens || now.Sub(t.firstPendingAt) >= usageReportAfter
}

// take removes the pending total and returns it.
func (t *usageTracker) take() (tokens int, costUSD float64, since time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tokens, costUSD, since = t.tokens, t.costUSD, t.firstPendingAt
	t.tokens, t.costUSD, t.firstPendingAt = 0, 0, time.Time{}
	return tokens, costUSD, since
}

// putBack returns usage of a failed report to the pending total.
func (t *usageTracker) putBack(tokens int, costUSD float64, since time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tokens += tokens
	t.costUSD += costUSD
	if t.firstPendingAt.IsZero() || since.Before(t.firstPendingAt) {
		t.firstPendingAt = since
	}
	t.lastFailureAt = t.now()
}

func (t *usageTracker) reported() {
	t.mu.Lock()
	t.lastFailureAt = time.Time{}
	t.mu.Unlock()
}

// pending returns the pending total.
func (t *usageTracker) pending() (int, float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tokens, t.costUSD
}

// TrackUsage adds model usage to the agent's pending total:
//
//	answer, err := model.Chat(ctx, request)
//	// ...
//	if err := agent.TrackUsage(ctx, lumoauth.TokensFromUsage(answer), 0); err != nil {
//	    return err // only for a negative count or cost
//	}
//
// With tracking switched off (the default) TrackUsage does nothing: it keeps
// no total and makes no request. With tracking on (AgentConfig.ReportUsage or
// LUMOAUTH_REPORT_USAGE), the agent reports the pending total to LumoAuth
// during a TrackUsage call when 60 seconds have passed since the first usage
// that is still pending, or when 100,000 tokens are pending. Call FlushUsage
// before the process ends.
//
// A failed report never returns an error here and never stops the agent's
// work: the total is kept and sent with a later report, and the next
// automatic report comes 60 seconds later at the earliest. TrackUsage takes
// at most the time of one report request. It returns an error that matches ErrValidation for a
// negative count or cost, also with tracking off.
//
// The counts are numbers only. The SDK never reads or sends the text of a
// prompt or of an answer.
func (a *Agent) TrackUsage(ctx context.Context, tokens int, costUSD float64) error {
	if tokens < 0 {
		return NewValidationError("tokens must not be negative")
	}
	if costUSD < 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return NewValidationError("cost_usd must be a non-negative number")
	}
	tracker := a.usage
	if tracker == nil || !tracker.on {
		return nil
	}
	if !tracker.add(tokens, costUSD) {
		return nil
	}
	// Another report is running: it or a later call sends this usage.
	if !tracker.reportMu.TryLock() {
		return nil
	}
	defer tracker.reportMu.Unlock()
	if _, err := a.reportPendingUsage(ctx); err != nil {
		slog.DebugContext(ctx, "lumoauth: the usage report failed and is kept for a later report", "error", err)
	}
	return nil
}

// FlushUsage reports the pending usage now and returns LumoAuth's answer. It
// returns nil and no error when nothing is pending or tracking is off. It
// returns the usual errors when the report fails; the total is then kept for
// the next report, except after a 400 answer, which would be refused again.
func (a *Agent) FlushUsage(ctx context.Context) (*UsageReportResult, error) {
	tracker := a.usage
	if tracker == nil || !tracker.on {
		return nil, nil
	}
	tracker.reportMu.Lock()
	defer tracker.reportMu.Unlock()
	return a.reportPendingUsage(ctx)
}

// PendingUsage returns the usage that TrackUsage holds and has not reported
// yet. Both values are zero with tracking off.
func (a *Agent) PendingUsage() (tokens int, costUSD float64) {
	if a.usage == nil {
		return 0, 0
	}
	return a.usage.pending()
}

// reportPendingUsage sends the pending total. The caller holds reportMu.
func (a *Agent) reportPendingUsage(ctx context.Context) (*UsageReportResult, error) {
	tracker := a.usage
	tokens, costUSD, since := tracker.take()
	if tokens == 0 && costUSD == 0 {
		return nil, nil
	}
	result, err := a.ReportUsage(ctx, tokens, costUSD)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
			// The same body would be refused again: the total is dropped.
			return nil, err
		}
		tracker.putBack(tokens, costUSD, since)
		return nil, err
	}
	tracker.reported()
	return result, nil
}

// TokensFromUsage reads the total token count from a model answer of a
// common shape, and returns 0 when it finds none. It reads these members in
// this order and takes the first form whose members are whole numbers that
// are not negative:
//
//  1. usage.total_tokens
//  2. usage.input_tokens + usage.output_tokens
//  3. usage.prompt_tokens + usage.completion_tokens
//  4. usageMetadata.totalTokenCount
//  5. usage_metadata.total_tokens
//  6. usage_metadata.input_tokens + usage_metadata.output_tokens
//
// The answer may be a map (decoded JSON) or a struct of a model SDK: a
// struct field matches by its json tag, or by its name without regard to
// case and underscores (TotalTokens matches total_tokens). TokensFromUsage
// reads the numbers only and keeps no reference to the answer.
func TokensFromUsage(answer any) int {
	forms := []struct {
		container string
		members   []string
	}{
		{"usage", []string{"total_tokens"}},
		{"usage", []string{"input_tokens", "output_tokens"}},
		{"usage", []string{"prompt_tokens", "completion_tokens"}},
		{"usageMetadata", []string{"totalTokenCount"}},
		{"usage_metadata", []string{"total_tokens"}},
		{"usage_metadata", []string{"input_tokens", "output_tokens"}},
	}
	root := reflect.ValueOf(answer)
	for _, form := range forms {
		container, ok := memberOf(root, form.container)
		if !ok {
			continue
		}
		total, complete := 0, true
		for _, name := range form.members {
			value, found := memberOf(container, name)
			count, whole := usageCount(value)
			if !found || !whole || total > math.MaxInt-count {
				complete = false
				break
			}
			total += count
		}
		if complete {
			return total
		}
	}
	return 0
}

// memberOf reads a member of a map with string keys, or a field of a
// struct, through pointers and interfaces.
func memberOf(value reflect.Value, name string) (reflect.Value, bool) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return reflect.Value{}, false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return reflect.Value{}, false
	}
	switch value.Kind() {
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return reflect.Value{}, false
		}
		member := value.MapIndex(reflect.ValueOf(name).Convert(value.Type().Key()))
		return member, member.IsValid()
	case reflect.Struct:
		plain := plainMemberName(name)
		typ := value.Type()
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if !field.IsExported() {
				continue
			}
			tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if tag == name || plainMemberName(field.Name) == plain {
				return value.Field(i), true
			}
		}
	}
	return reflect.Value{}, false
}

// plainMemberName is a member name in lower case without underscores.
func plainMemberName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

// usageCount reads a whole number that is not negative.
func usageCount(value reflect.Value) (int, bool) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return 0, false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return 0, false
	}
	if number, ok := value.Interface().(json.Number); ok {
		parsed, err := number.Int64()
		if err != nil || parsed < 0 || parsed > math.MaxInt {
			return 0, false
		}
		return int(parsed), true
	}
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n := value.Int(); n >= 0 && n <= math.MaxInt {
			return int(n), true
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if n := value.Uint(); n <= math.MaxInt {
			return int(n), true
		}
	case reflect.Float32, reflect.Float64:
		if f := value.Float(); f >= 0 && f == math.Trunc(f) && f <= 1<<53 {
			return int(f), true
		}
	}
	return 0, false
}
