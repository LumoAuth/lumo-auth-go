package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// capture records what a resource actually sent, so the tests assert on
// the wire format rather than on the SDK's own bookkeeping.
type capture struct {
	Method string
	Path   string
	Query  url.Values
	Body   map[string]any
	Form   url.Values
}

// recordingHandler captures each request and replies with the queued
// response for that call index (the last one repeats).
func recordingHandler(t *testing.T, calls *[]capture, responses ...any) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		record := capture{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query()}

		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(r.Header.Get("Content-Type"), "form-urlencoded") {
			record.Form, _ = url.ParseQuery(string(raw))
		} else if len(raw) > 0 {
			_ = json.Unmarshal(raw, &record.Body)
		}
		*calls = append(*calls, record)

		index := len(*calls) - 1
		if index >= len(responses) {
			index = len(responses) - 1
		}
		if index < 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, 200, responses[index])
	}
}

// ── Permissions ───────────────────────────────────────────────────────

func TestPermissionsResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Check", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"allowed": true, "permission": "document.edit", "user_id": 42}))

		allowed, err := client.Permissions.Check(ctx, "document.edit", &CheckOptions{
			Context: map[string]any{"department": "eng"},
			UserID:  "user-7",
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !allowed {
			t.Error("Check should report the server's decision")
		}
		if calls[0].Path != "/api/v1/authz/check" || calls[0].Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", calls[0].Method, calls[0].Path)
		}
		if calls[0].Body["permission"] != "document.edit" {
			t.Errorf("body = %v", calls[0].Body)
		}
		subject, _ := calls[0].Body["subject"].(map[string]any)
		if subject["type"] != "user" || subject["id"] != "user-7" {
			t.Errorf("UserID should go on the wire as subject {type: user, id}: %v", calls[0].Body)
		}
		if _, sent := calls[0].Body["user_id"]; sent {
			t.Errorf("user_id must not be sent; the server ignores it: %v", calls[0].Body)
		}
		if ctx, _ := calls[0].Body["context"].(map[string]any); ctx["department"] != "eng" {
			t.Errorf("context should be forwarded: %v", calls[0].Body)
		}
	})

	t.Run("CheckDetailed decodes a numeric user_id", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"allowed": false, "permission": "document.edit", "user_id": 42}))

		result, err := client.Permissions.CheckDetailed(ctx, "document.edit", nil)
		if err != nil {
			t.Fatalf("CheckDetailed: %v", err)
		}
		if result.UserID != "42" {
			t.Errorf("UserID = %q, want 42 — the API sends it as a string or a number", result.UserID)
		}
	})

	t.Run("CheckBulk", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"results": map[string]bool{"document.edit": true, "document.delete": false},
			"user_id": "user_1",
		}))

		result, err := client.Permissions.CheckBulk(ctx, []string{"document.edit", "document.delete"}, nil)
		if err != nil {
			t.Fatalf("CheckBulk: %v", err)
		}
		if !result.Results["document.edit"] || result.Results["document.delete"] {
			t.Errorf("results = %v", result.Results)
		}
		if calls[0].Path != "/api/v1/authz/check-bulk" {
			t.Errorf("path = %q", calls[0].Path)
		}
	})

	t.Run("CheckAny and CheckAll hit their own endpoints", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"allowed": true}))

		if _, err := client.Permissions.CheckAny(ctx, []string{"a", "b"}, nil); err != nil {
			t.Fatalf("CheckAny: %v", err)
		}
		if _, err := client.Permissions.CheckAll(ctx, []string{"a", "b"}, nil); err != nil {
			t.Fatalf("CheckAll: %v", err)
		}
		if calls[0].Path != "/api/v1/authz/check-any" {
			t.Errorf("CheckAny path = %q", calls[0].Path)
		}
		if calls[1].Path != "/api/v1/authz/check-all" {
			t.Errorf("CheckAll path = %q", calls[1].Path)
		}
	})

	t.Run("bulk, any and all send the subject object", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"allowed": true, "results": map[string]bool{}}))
		opts := &CheckOptions{UserID: "01a176cb-4095-7bb1-b3fe-7a9b8943e0cf"}

		if _, err := client.Permissions.CheckBulk(ctx, []string{"a"}, opts); err != nil {
			t.Fatalf("CheckBulk: %v", err)
		}
		if _, err := client.Permissions.CheckAny(ctx, []string{"a"}, opts); err != nil {
			t.Fatalf("CheckAny: %v", err)
		}
		if _, err := client.Permissions.CheckAll(ctx, []string{"a"}, &CheckOptions{AgentID: "agt_1"}); err != nil {
			t.Fatalf("CheckAll: %v", err)
		}
		want := []map[string]any{
			{"type": "user", "id": "01a176cb-4095-7bb1-b3fe-7a9b8943e0cf"},
			{"type": "user", "id": "01a176cb-4095-7bb1-b3fe-7a9b8943e0cf"},
			{"type": "agent", "id": "agt_1"},
		}
		for i, call := range calls {
			subject, _ := call.Body["subject"].(map[string]any)
			if subject["type"] != want[i]["type"] || subject["id"] != want[i]["id"] {
				t.Errorf("%s: subject = %v, want %v", call.Path, call.Body["subject"], want[i])
			}
			if _, sent := call.Body["user_id"]; sent {
				t.Errorf("%s: user_id must not be sent: %v", call.Path, call.Body)
			}
		}
	})

	t.Run("no subject is sent when checking the caller", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"allowed": true}))
		if _, err := client.Permissions.Check(ctx, "a", &CheckOptions{Context: map[string]any{"k": "v"}}); err != nil {
			t.Fatalf("Check: %v", err)
		}
		if _, sent := calls[0].Body["subject"]; sent {
			t.Errorf("subject should be omitted for the caller: %v", calls[0].Body)
		}
	})

	t.Run("UserID and AgentID together are rejected before calling out", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})
		_, err := client.Permissions.Check(ctx, "a", &CheckOptions{UserID: "u", AgentID: "agt_1"})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("expected a validation error, got %v", err)
		}
	})

	t.Run("List and ListSlugs", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"user_id": "user_1",
			"count":   2,
			"permissions": []map[string]any{
				{"slug": "document.edit", "source": "role:editor"},
				{"slug": "document.view", "source": "role:viewer"},
			},
		}))

		slugs, err := client.Permissions.ListSlugs(ctx)
		if err != nil {
			t.Fatalf("ListSlugs: %v", err)
		}
		if len(slugs) != 2 || slugs[0] != "document.edit" {
			t.Errorf("slugs = %v", slugs)
		}
	})

	t.Run("rejects empty input before calling out", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})

		if _, err := client.Permissions.Check(ctx, "", nil); !errors.Is(err, ErrValidation) {
			t.Errorf("an empty permission should be a validation error, got %v", err)
		}
		if _, err := client.Permissions.CheckBulk(ctx, nil, nil); !errors.Is(err, ErrValidation) {
			t.Errorf("an empty permission list should be a validation error, got %v", err)
		}
	})
}

// ── Zanzibar ──────────────────────────────────────────────────────────

func TestZanzibarResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Check", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"allowed": true, "object": "document:readme", "relation": "viewer"}))

		allowed, err := client.Zanzibar.Check(ctx, "document:readme", "viewer", "user:bob")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !allowed {
			t.Error("Check should report the server's decision")
		}
		if calls[0].Path != "/api/v1/authz/zanzibar/check" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if calls[0].Body["subject"] != "user:bob" {
			t.Errorf("body = %v", calls[0].Body)
		}
	})

	t.Run("relation helpers", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"allowed": true}))

		helpers := []struct {
			call func() (bool, error)
			want string
		}{
			{func() (bool, error) { return client.Zanzibar.IsViewer(ctx, "doc:1", "user:a") }, "viewer"},
			{func() (bool, error) { return client.Zanzibar.IsEditor(ctx, "doc:1", "user:a") }, "editor"},
			{func() (bool, error) { return client.Zanzibar.IsOwner(ctx, "doc:1", "user:a") }, "owner"},
			{func() (bool, error) { return client.Zanzibar.IsMember(ctx, "doc:1", "user:a") }, "member"},
			{func() (bool, error) { return client.Zanzibar.IsAdmin(ctx, "doc:1", "user:a") }, "admin"},
		}
		for i, helper := range helpers {
			if _, err := helper.call(); err != nil {
				t.Fatalf("helper %d: %v", i, err)
			}
			if calls[i].Body["relation"] != helper.want {
				t.Errorf("helper %d sent relation %v, want %q", i, calls[i].Body["relation"], helper.want)
			}
		}
	})

	t.Run("Expand", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"tree": map[string]any{
				"type":     "union",
				"object":   "document:readme",
				"relation": "viewer",
				"children": []any{
					map[string]any{
						"type":     "leaf",
						"object":   "document:readme",
						"relation": "viewer",
						"subjects": []any{"user:alice", "team:eng#member"},
					},
				},
			},
		}))

		tree, err := client.Zanzibar.Expand(ctx, "document:readme", "viewer")
		if err != nil {
			t.Fatalf("Expand: %v", err)
		}
		if calls[0].Path != "/api/v1/authz/zanzibar/expand" {
			t.Errorf("path = %q", calls[0].Path)
		}
		// Expand takes no subject; sending one would be a different call.
		if _, ok := calls[0].Body["subject"]; ok {
			t.Errorf("Expand must not send a subject, body = %v", calls[0].Body)
		}
		if tree.Type != "union" || len(tree.Children) != 1 {
			t.Fatalf("tree = %+v", tree)
		}
		if got := tree.Children[0].Subjects; len(got) != 2 || got[0] != "user:alice" {
			t.Errorf("leaf subjects = %v", got)
		}
	})

	t.Run("Expand rejects a response without a tree", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"allowed":true}`))
		})

		if _, err := client.Zanzibar.Expand(ctx, "document:readme", "viewer"); !errors.Is(err, ErrValidation) {
			t.Errorf("a tree-less response should be a validation error, got %v", err)
		}
	})

	t.Run("validates tuple format", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})

		// Expand validates the same object/relation halves, minus the subject.
		for _, pair := range [][2]string{{"readme", "viewer"}, {"document:readme", ""}, {"", "viewer"}} {
			if _, err := client.Zanzibar.Expand(ctx, pair[0], pair[1]); !errors.Is(err, ErrValidation) {
				t.Errorf("pair %v should be rejected client-side, got %v", pair, err)
			}
		}

		cases := [][3]string{
			{"readme", "viewer", "user:bob"},     // object missing a namespace
			{"document:readme", "", "user:bob"},  // no relation
			{"document:readme", "viewer", "bob"}, // subject missing a namespace
			{"", "viewer", "user:bob"},           // empty object
		}
		for _, tuple := range cases {
			if _, err := client.Zanzibar.Check(ctx, tuple[0], tuple[1], tuple[2]); !errors.Is(err, ErrValidation) {
				t.Errorf("tuple %v should be rejected client-side, got %v", tuple, err)
			}
		}
	})
}

// ── ABAC ──────────────────────────────────────────────────────────────

func TestAbacResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Check translates to camelCase and keeps the raw decision", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"allowed": true,
			"reason":  "policy matched",
			"matchedPolicies": []map[string]any{
				{"id": "p1", "name": "Business hours", "effect": "allow", "priority": 10},
			},
			"evaluationContext": map[string]any{"environment": map[string]any{"hour": 14}},
		}))

		decision, err := client.Abac.Check(ctx, AbacCheckParams{
			ResourceType: "document",
			Action:       "read",
			ResourceID:   "doc-123",
			Context:      map[string]any{"pep": map[string]any{"ip": "10.0.0.1"}},
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}

		if !decision.Allowed || decision.Reason != "policy matched" {
			t.Errorf("decision = %+v", decision)
		}
		if len(decision.MatchedPolicies) != 1 || decision.MatchedPolicies[0].Effect != "allow" {
			t.Errorf("matched policies = %+v", decision.MatchedPolicies)
		}
		// Fields the SDK does not model stay reachable through Raw.
		if _, ok := decision.Raw["evaluationContext"]; !ok {
			t.Error("Raw should carry the whole decision, including evaluationContext")
		}

		if calls[0].Path != "/orgs/acme-corp/api/v1/abac/check" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if calls[0].Body["resourceType"] != "document" || calls[0].Body["resourceId"] != "doc-123" {
			t.Errorf("the wire format is camelCase: %v", calls[0].Body)
		}
		environment, _ := calls[0].Body["environment"].(map[string]any)
		if pep, _ := environment["pep"].(map[string]any); pep["ip"] != "10.0.0.1" {
			t.Errorf("Context should go on the wire as environment: %v", calls[0].Body)
		}
		if _, sent := calls[0].Body["context"]; sent {
			t.Errorf("context must not be sent; the server ignores it: %v", calls[0].Body)
		}
	})

	t.Run("Check accepts a policy ID sent as a number or a string", func(t *testing.T) {
		// The server sends the ID as a JSON number ({"id": 81}); a caller
		// without policies.view gets only the ID and the name, which may be
		// null.
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"allowed": true,
			"reason":  "Access allowed by policy: Business hours",
			"matchedPolicies": []map[string]any{
				{"id": 81, "name": "Business hours"},
				{"id": "p2", "name": nil},
				{"id": nil, "name": "Unsaved"},
			},
		}))

		decision, err := client.Abac.Check(ctx, AbacCheckParams{ResourceType: "document", Action: "read"})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if len(decision.MatchedPolicies) != 3 {
			t.Fatalf("matched policies = %+v", decision.MatchedPolicies)
		}
		if got := decision.MatchedPolicies[0]; got.ID != "81" || got.Name != "Business hours" {
			t.Errorf("first policy = %+v, want ID \"81\"", got)
		}
		if got := decision.MatchedPolicies[1].ID; got != "p2" {
			t.Errorf("second policy ID = %q, want \"p2\"", got)
		}
		if got := decision.MatchedPolicies[2].ID; got != "" {
			t.Errorf("a null ID should decode as \"\", got %q", got)
		}
	})

	t.Run("CheckBulk", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"results": []map[string]any{
				{"index": 0, "resourceType": "document", "action": "read", "resourceId": "1", "allowed": true, "reason": "ok"},
				{"index": 1, "allowed": false, "error": "Missing required fields"},
			},
			"user_id": "u1",
		}))

		env := map[string]any{"pep": map[string]any{"ip": "10.0.0.1"}}
		decisions, err := client.Abac.CheckBulk(ctx, []AbacCheckParams{
			{ResourceType: "document", Action: "read", ResourceID: "1", Context: env},
			{ResourceType: "document", Action: "delete", ResourceID: "2", Context: map[string]any{"pep": map[string]any{"ip": "10.0.0.1"}}},
		})
		if err != nil {
			t.Fatalf("CheckBulk: %v", err)
		}
		if len(decisions) != 2 || !decisions[0].Allowed || decisions[1].Allowed {
			t.Errorf("decisions = %+v", decisions)
		}
		if decisions[0].ResourceID != "1" || decisions[1].Index != 1 || decisions[1].Error == "" {
			t.Errorf("result fields not decoded: %+v", decisions)
		}

		checks, _ := calls[0].Body["checks"].([]any)
		if len(checks) != 2 {
			t.Fatalf("sent %d checks, want 2 (body %v)", len(checks), calls[0].Body)
		}
		if _, sent := calls[0].Body["requests"]; sent {
			t.Errorf("requests must not be sent; the server reads checks: %v", calls[0].Body)
		}
		for i, c := range checks {
			entry, _ := c.(map[string]any)
			if _, has := entry["environment"]; has {
				t.Errorf("check %d carries its own environment; the server ignores it", i)
			}
		}
		environment, _ := calls[0].Body["environment"].(map[string]any)
		if pep, _ := environment["pep"].(map[string]any); pep["ip"] != "10.0.0.1" {
			t.Errorf("the shared Context should be the top-level environment: %v", calls[0].Body)
		}
	})

	t.Run("CheckBulk without Context sends no environment", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"results": []map[string]any{{"allowed": true}}}))
		if _, err := client.Abac.CheckBulk(ctx, []AbacCheckParams{{ResourceType: "document", Action: "read"}}); err != nil {
			t.Fatalf("CheckBulk: %v", err)
		}
		if _, sent := calls[0].Body["environment"]; sent {
			t.Errorf("environment should be omitted: %v", calls[0].Body)
		}
	})

	t.Run("CheckBulk rejects different contexts before calling out", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})
		_, err := client.Abac.CheckBulk(ctx, []AbacCheckParams{
			{ResourceType: "document", Action: "read", Context: map[string]any{"a": 1}},
			{ResourceType: "document", Action: "read"},
		})
		if !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "one environment") {
			t.Errorf("expected a validation error about one environment, got %v", err)
		}
	})

	t.Run("CheckBulk enforces the server cap client-side", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})

		tooMany := make([]AbacCheckParams, AbacMaxBulkRequests+1)
		for i := range tooMany {
			tooMany[i] = AbacCheckParams{ResourceType: "document", Action: "read"}
		}
		if _, err := client.Abac.CheckBulk(ctx, tooMany); !errors.Is(err, ErrValidation) {
			t.Errorf("expected a validation error over the cap, got %v", err)
		}
	})

	t.Run("attribute management", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"clearance": "secret"}))

		if err := client.Abac.SetUserAttribute(ctx, "user-1", "clearance", "secret"); err != nil {
			t.Fatalf("SetUserAttribute: %v", err)
		}
		if calls[0].Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", calls[0].Method)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/abac/users/user-1/attributes/clearance" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if calls[0].Body["value"] != "secret" {
			t.Errorf("body = %v", calls[0].Body)
		}

		if err := client.Abac.SetResourceAttribute(ctx, "document", "doc-1", "sensitivity", "high"); err != nil {
			t.Fatalf("SetResourceAttribute: %v", err)
		}
		want := "/orgs/acme-corp/api/v1/abac/resources/document/doc-1/attributes/sensitivity"
		if calls[1].Path != want {
			t.Errorf("path = %q, want %q", calls[1].Path, want)
		}
	})

	t.Run("AttributeDefinitions accepts both response shapes", func(t *testing.T) {
		definitions := []map[string]any{
			{"id": "1", "name": "Clearance", "slug": "clearance", "attributeType": "user"},
		}

		// Bare array.
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, definitions))
		got, err := client.Abac.AttributeDefinitions(ctx, "")
		if err != nil {
			t.Fatalf("AttributeDefinitions (array): %v", err)
		}
		if len(got) != 1 || got[0].Slug != "clearance" {
			t.Errorf("definitions = %+v", got)
		}

		// Envelope with `data`.
		var envelopeCalls []capture
		envelopeClient, _ := newTestClient(t, recordingHandler(t, &envelopeCalls,
			map[string]any{"data": definitions}))
		got, err = envelopeClient.Abac.AttributeDefinitions(ctx, "")
		if err != nil {
			t.Fatalf("AttributeDefinitions (envelope): %v", err)
		}
		if len(got) != 1 || got[0].Slug != "clearance" {
			t.Errorf("definitions = %+v", got)
		}
	})

	t.Run("AttributeDefinitions accepts numeric IDs", func(t *testing.T) {
		// The server's shape: a numeric ID, and the isRequired / isSystem /
		// builtIn flags.
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"data": []map[string]any{{
				"id": 7, "name": "Department", "slug": "department", "attributeType": "user",
				"dataType": "string", "validationRules": nil, "defaultValue": nil,
				"isRequired": true, "isSystem": false, "builtIn": true,
				"createdAt": "2026-11-27T10:00:00+00:00", "updatedAt": nil,
			}},
			"pagination": map[string]any{"total": 1, "page": 1, "limit": 1, "totalPages": 1},
		}))
		got, err := client.Abac.AttributeDefinitions(ctx, "user")
		if err != nil {
			t.Fatalf("AttributeDefinitions: %v", err)
		}
		if len(got) != 1 || got[0].ID != "7" || got[0].Slug != "department" {
			t.Fatalf("definitions = %+v", got)
		}
		if !got[0].IsRequired || got[0].IsSystem || !got[0].BuiltIn {
			t.Errorf("flags not decoded: %+v", got[0])
		}
	})

	t.Run("validates required arguments", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})

		if _, err := client.Abac.Check(ctx, AbacCheckParams{Action: "read"}); !errors.Is(err, ErrValidation) {
			t.Errorf("a missing resource type should be rejected, got %v", err)
		}
		if _, err := client.Abac.Check(ctx, AbacCheckParams{ResourceType: "document"}); !errors.Is(err, ErrValidation) {
			t.Errorf("a missing action should be rejected, got %v", err)
		}
	})
}

// ── Agents ────────────────────────────────────────────────────────────

func TestAgentsResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Ask", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"allowed":  false,
			"action":   "document:delete",
			"reason":   "requires human approval",
			"audit_id": "audit_99",
		}))

		result, err := client.Agents.Ask(ctx, "document:delete", map[string]any{"id": "doc_99"})
		if err != nil {
			t.Fatalf("Ask: %v", err)
		}
		if result.Allowed || result.Reason != "requires human approval" || result.AuditID != "audit_99" {
			t.Errorf("result = %+v", result)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/agents/ask" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if ctx, _ := calls[0].Body["context"].(map[string]any); ctx["id"] != "doc_99" {
			t.Errorf("context should be forwarded: %v", calls[0].Body)
		}
	})

	t.Run("Me", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"identity":     map[string]any{"id": "agent_1", "name": "Analyser"},
			"capabilities": []string{"documents:read"},
			"workspace":    map[string]any{"id": "ws_1"},
		}))

		identity, err := client.Agents.Me(ctx)
		if err != nil {
			t.Fatalf("Me: %v", err)
		}
		if identity.ID() != "agent_1" {
			t.Errorf("ID() = %q", identity.ID())
		}
		if len(identity.Capabilities) != 1 {
			t.Errorf("capabilities = %v", identity.Capabilities)
		}
	})

	t.Run("Register", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"agent_id": "agent_1", "status": "active"}))

		registration, err := client.Agents.Register(ctx, RegisterParams{
			Name:         "Document Analyser",
			ClientID:     "client_1",
			Description:  "Reads quarterly reports",
			Capabilities: []string{"documents:read"},
			JWKSURI:      "https://agent.example.com/.well-known/jwks.json",
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		if registration.AgentID != "agent_1" {
			t.Errorf("registration = %+v", registration)
		}
		if calls[0].Body["jwks_uri"] != "https://agent.example.com/.well-known/jwks.json" {
			t.Errorf("body = %v", calls[0].Body)
		}
	})

	t.Run("Capabilities and Budget read UserInfo", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"sub":          "agent_1",
			"capabilities": []string{"documents:read", "web:search"},
			"budget_policy": map[string]any{
				"max_tokens_per_day": 100000,
				"tokens_used_today":  100000,
			},
		}))

		capabilities, err := client.Agents.Capabilities(ctx)
		if err != nil {
			t.Fatalf("Capabilities: %v", err)
		}
		if len(capabilities) != 2 {
			t.Errorf("capabilities = %v", capabilities)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/oauth/userinfo" {
			t.Errorf("path = %q", calls[0].Path)
		}

		budget, err := client.Agents.Budget(ctx)
		if err != nil {
			t.Fatalf("Budget: %v", err)
		}
		if !budget.Exhausted() {
			t.Error("a budget at its daily cap should report exhausted")
		}
	})

	t.Run("Ask types decided_by", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"allowed": false, "action": "invoices:refund", "reason": "denied by policy",
			"decided_by": "deny_override", "audit_id": "audit_1",
		}))
		result, err := client.Agents.Ask(ctx, "invoices:refund", nil)
		if err != nil {
			t.Fatalf("Ask: %v", err)
		}
		if result.DecidedBy != DecidedByDenyOverride {
			t.Errorf("DecidedBy = %q, want %q", result.DecidedBy, DecidedByDenyOverride)
		}
	})

	t.Run("Budget types every limit and counter of budget_policy", func(t *testing.T) {
		// The shape of AgentUsageService::describeBudget().
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"sub": "agent_1",
			"budget_policy": map[string]any{
				"max_api_calls_per_hour": 500, "max_api_calls_per_day": 5000,
				"max_tokens_per_hour": 20000, "max_tokens_per_day": 100000,
				"max_cost_per_day_usd": 5, "max_cost_per_month_usd": 50.5, "hard_limit": 4.25,
				"max_steps": 12, "timeout_seconds": "300",
				"api_calls_this_hour": 47, "api_calls_today": 310,
				"tokens_used_this_hour": 1200, "tokens_used_today": 8000,
				"cost_today_usd": 0.0042, "cost_this_month_usd": 1.5,
				"exhausted": false,
			},
		}))
		budget, err := client.Agents.Budget(ctx)
		if err != nil {
			t.Fatalf("Budget: %v", err)
		}
		want := AgentBudget{
			MaxAPICallsPerHour: 500, MaxAPICallsPerDay: 5000,
			MaxTokensPerHour: 20000, MaxTokensPerDay: 100000,
			MaxCostPerDayUSD: 5, MaxCostPerMonthUSD: 50.5, HardLimitUSD: 4.25,
			MaxSteps: 12, TimeoutSeconds: 300,
			APICallsThisHour: 47, APICallsToday: 310,
			TokensUsedThisHour: 1200, TokensUsedToday: 8000,
			CostTodayUSD: 0.0042, CostThisMonthUSD: 1.5,
		}
		got := *budget
		got.Raw, got.ReportedExhausted = nil, nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("budget =\n %+v\nwant\n %+v", got, want)
		}
		if budget.Exhausted() {
			t.Error("the server's verdict (exhausted: false) wins")
		}
	})

	t.Run("Budget accepts a stored runtime setting of another type", func(t *testing.T) {
		// max_steps and timeout_seconds come back as stored; a value that is
		// not a number must not break the decoding of UserInfo.
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"sub":           "agent_1",
			"budget_policy": map[string]any{"max_steps": "many", "timeout_seconds": 30.0},
		}))
		budget, err := client.Agents.Budget(ctx)
		if err != nil {
			t.Fatalf("Budget: %v", err)
		}
		if budget.MaxSteps != 0 || budget.TimeoutSeconds != 30 || budget.Raw["max_steps"] != "many" {
			t.Errorf("budget = %+v", budget)
		}
	})

	t.Run("Exhausted without the server's verdict checks every limit", func(t *testing.T) {
		cases := map[string]AgentBudget{
			"calls this hour":  {MaxAPICallsPerHour: 10, APICallsThisHour: 10},
			"calls today":      {MaxAPICallsPerDay: 10, APICallsToday: 11},
			"tokens this hour": {MaxTokensPerHour: 100, TokensUsedThisHour: 100},
			"tokens today":     {MaxTokensPerDay: 100, TokensUsedToday: 100},
			"cost today":       {MaxCostPerDayUSD: 1, CostTodayUSD: 1},
			"daily hard limit": {HardLimitUSD: 2, CostTodayUSD: 2.5},
			"cost this month":  {MaxCostPerMonthUSD: 10, CostThisMonthUSD: 10},
		}
		for name, budget := range cases {
			if !budget.Exhausted() {
				t.Errorf("%s: a reached limit should report exhausted: %+v", name, budget)
			}
		}
		within := AgentBudget{MaxAPICallsPerHour: 10, APICallsThisHour: 9, MaxCostPerMonthUSD: 10, CostThisMonthUSD: 9.99}
		if within.Exhausted() {
			t.Errorf("a budget below every limit is not exhausted: %+v", within)
		}
	})

	t.Run("Budget is never nil", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"sub": "agent_1"}))

		budget, err := client.Agents.Budget(ctx)
		if err != nil {
			t.Fatalf("Budget: %v", err)
		}
		if budget == nil {
			t.Fatal("Budget returned nil for an agent with no policy")
		}
		if budget.Exhausted() {
			t.Error("an agent with no budget policy is never exhausted")
		}
	})
}

// ── JIT ───────────────────────────────────────────────────────────────

func TestJitResource(t *testing.T) {
	ctx := context.Background()

	t.Run("CreateTask", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"task_id":         "task_1",
			"caep_session_id": "caep_1",
			"expires_at":      "2026-08-14T12:00:00Z",
		}))

		task, err := client.Jit.CreateTask(ctx, CreateTaskParams{
			Name: "Analyse Q4", Type: "analysis", OnBehalfOf: "ada@acme.com",
		})
		if err != nil {
			t.Fatalf("CreateTask: %v", err)
		}
		if task.TaskID != "task_1" || task.CaepSessionID != "caep_1" {
			t.Errorf("task = %+v", task)
		}
		if calls[0].Body["on_behalf_of"] != "ada@acme.com" || calls[0].Body["type"] != "analysis" {
			t.Errorf("body = %v", calls[0].Body)
		}
	})

	t.Run("Request caps the TTL at the server maximum", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"request_id": "req_1", "status": "approved"}))

		if _, err := client.Jit.Request(ctx, RequestPermissionParams{
			TaskID:               "task_1",
			AuthorizationDetails: map[string]any{"type": "file_access"},
			TTL:                  99999,
		}); err != nil {
			t.Fatalf("Request: %v", err)
		}
		if ttl, _ := calls[0].Body["requested_ttl"].(float64); int(ttl) != JitMaxTTL {
			t.Errorf("requested_ttl = %v, want it capped at %d", calls[0].Body["requested_ttl"], JitMaxTTL)
		}
	})

	t.Run("Request applies the default TTL", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"request_id": "req_1", "status": "approved"}))

		if _, err := client.Jit.Request(ctx, RequestPermissionParams{
			TaskID:               "task_1",
			AuthorizationDetails: map[string]any{"type": "file_access"},
		}); err != nil {
			t.Fatalf("Request: %v", err)
		}
		if ttl, _ := calls[0].Body["requested_ttl"].(float64); int(ttl) != JitDefaultTTL {
			t.Errorf("requested_ttl = %v, want %d", calls[0].Body["requested_ttl"], JitDefaultTTL)
		}
	})

	t.Run("Token", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"access_token": "jit_token", "expires_in": 300}))

		token, err := client.Jit.Token(ctx, "req_1")
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		if token.AccessToken != "jit_token" {
			t.Errorf("token = %+v", token)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/jit/request/req_1/token" {
			t.Errorf("path = %q", calls[0].Path)
		}
	})

	t.Run("Pending reads data from the server envelope", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"data":       []map[string]any{{"request_id": "req_data"}},
			"count":      1,
			"pagination": map[string]any{"has_more": false},
			// An older alias the server still sends; data wins.
			"pending_requests": []map[string]any{{"request_id": "req_alias"}},
		}))
		got, err := client.Jit.Pending(ctx)
		if err != nil {
			t.Fatalf("Pending: %v", err)
		}
		if len(got) != 1 || got[0].RequestID != "req_data" {
			t.Errorf("pending = %+v, want the data entry", got)
		}

		var aliasCalls []capture
		aliasClient, _ := newTestClient(t, recordingHandler(t, &aliasCalls, map[string]any{
			"pending_requests": []map[string]any{{"request_id": "req_alias"}},
		}))
		got, err = aliasClient.Jit.Pending(ctx)
		if err != nil {
			t.Fatalf("Pending (alias): %v", err)
		}
		if len(got) != 1 || got[0].RequestID != "req_alias" {
			t.Errorf("pending = %+v, want the pending_requests entry", got)
		}
	})

	t.Run("Pending accepts both response shapes", func(t *testing.T) {
		requests := []map[string]any{{"request_id": "req_1", "status": "pending"}}

		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, requests))
		got, err := client.Jit.Pending(ctx)
		if err != nil {
			t.Fatalf("Pending (array): %v", err)
		}
		if len(got) != 1 {
			t.Errorf("got %d pending requests", len(got))
		}

		var envelopeCalls []capture
		envelopeClient, _ := newTestClient(t, recordingHandler(t, &envelopeCalls,
			map[string]any{"requests": requests}))
		got, err = envelopeClient.Jit.Pending(ctx)
		if err != nil {
			t.Fatalf("Pending (envelope): %v", err)
		}
		if len(got) != 1 {
			t.Errorf("got %d pending requests", len(got))
		}
	})

	t.Run("EvaluateTask defaults to completed", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"ok": true}))

		if _, err := client.Jit.EvaluateTask(ctx, "task_1", EvaluateTaskParams{Notes: "all good"}); err != nil {
			t.Fatalf("EvaluateTask: %v", err)
		}
		if calls[0].Body["result"] != TaskResultCompleted {
			t.Errorf("result = %v, want %q", calls[0].Body["result"], TaskResultCompleted)
		}
	})
}

// ── Approvals ─────────────────────────────────────────────────────────

func TestApprovalsResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Create", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"approval_token": "appr_1",
			"status":         "pending",
			"task_id":        "wire-001",
			"impact":         "high",
		}))

		result, err := client.Approvals.Create(ctx, ApprovalParams{
			TaskID:     "wire-001",
			Reason:     "Wire $4,500 to INV-7741",
			Impact:     ImpactHigh,
			OnBehalfOf: "ada@acme.com",
			Meta:       map[string]any{"amount": 4500},
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if result.Token != "appr_1" || result.Status != ApprovalPending {
			t.Errorf("result = %+v", result)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/agents/me/approvals" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if calls[0].Body["on_behalf_of"] != "ada@acme.com" || calls[0].Body["impact"] != "high" {
			t.Errorf("body = %v", calls[0].Body)
		}
	})

	t.Run("Create defaults impact to medium and validates it", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"approval_token": "appr_1", "status": "pending"}))

		if _, err := client.Approvals.Create(ctx, ApprovalParams{
			TaskID: "t", Reason: "r", OnBehalfOf: "ada@acme.com",
		}); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if calls[0].Body["impact"] != string(ImpactMedium) {
			t.Errorf("impact = %v, want medium", calls[0].Body["impact"])
		}

		if _, err := client.Approvals.Create(ctx, ApprovalParams{
			TaskID: "t", Reason: "r", OnBehalfOf: "ada@acme.com", Impact: "catastrophic",
		}); !errors.Is(err, ErrValidation) {
			t.Errorf("an invalid impact should be rejected client-side, got %v", err)
		}
	})

	t.Run("Create returns the email fallback status without a token", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 202, map[string]any{
				"status":  "email_fallback_sent",
				"message": "The user has no push device; an email notice was sent.",
				"task_id": "wire-001",
				"impact":  "high",
			})
		})

		result, err := client.Approvals.Create(ctx, ApprovalParams{
			TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if result.Status != ApprovalEmailFallbackSent || result.Token != "" {
			t.Errorf("result = %+v, want email_fallback_sent and no token", result)
		}
		if result.Approved() {
			t.Error("an email fallback must never count as approval")
		}
	})

	t.Run("Require raises not delivered on the email fallback and does not poll", func(t *testing.T) {
		var requests int
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			if strings.HasSuffix(r.URL.Path, "/status") {
				t.Error("Require must not poll when no approval token was issued")
			}
			writeJSON(w, 202, map[string]any{
				"status":  "email_fallback_sent",
				"message": "an email notice was sent",
				"task_id": "wire-001",
			})
		})

		result, err := client.Approvals.Require(ctx, ApprovalParams{
			TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
		}, &WaitOptions{PollInterval: time.Millisecond, Timeout: time.Second})
		if !errors.Is(err, ErrApprovalNotDelivered) {
			t.Fatalf("expected ErrApprovalNotDelivered, got %v", err)
		}
		var approvalErr *ApprovalError
		if !errors.As(err, &approvalErr) {
			t.Fatalf("expected *ApprovalError, got %T", err)
		}
		if approvalErr.Code != CodeApprovalNotDelivered || approvalErr.Reason != ApprovalReasonEmailFallbackSent {
			t.Errorf("code = %q, reason = %q", approvalErr.Code, approvalErr.Reason)
		}
		if approvalErr.TaskID != "wire-001" {
			t.Errorf("task id = %q", approvalErr.TaskID)
		}
		if result != nil && result.Approved() {
			t.Error("an email fallback must never count as approval")
		}
		if requests != 1 {
			t.Errorf("requests = %d, want only the create call", requests)
		}
	})

	t.Run("428 no_enrolled_device raises not delivered", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 428, map[string]any{
				"error":   "no_enrolled_device",
				"message": "The user has no enrolled device and the email could not be sent.",
			})
		})

		for name, call := range map[string]func() error{
			"Create": func() error {
				_, err := client.Approvals.Create(ctx, ApprovalParams{
					TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
				})
				return err
			},
			"Require": func() error {
				_, err := client.Approvals.Require(ctx, ApprovalParams{
					TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
				}, nil)
				return err
			},
		} {
			err := call()
			var approvalErr *ApprovalError
			if !errors.As(err, &approvalErr) {
				t.Fatalf("%s: expected *ApprovalError, got %T %v", name, err, err)
			}
			if approvalErr.Code != CodeApprovalNotDelivered || approvalErr.Reason != ApprovalReasonNoEnrolledDevice {
				t.Errorf("%s: code = %q, reason = %q", name, approvalErr.Code, approvalErr.Reason)
			}
			if approvalErr.TaskID != "wire-001" {
				t.Errorf("%s: task id = %q", name, approvalErr.TaskID)
			}
			if errors.Is(err, ErrAPI) || !errors.Is(err, ErrLumoAuth) {
				t.Errorf("%s: should match ErrLumoAuth and ErrApprovalNotDelivered only", name)
			}
		}
	})

	t.Run("other API errors pass through", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 403, map[string]any{"error": "delegation_not_permitted"})
		})
		_, err := client.Approvals.Create(ctx, ApprovalParams{
			TaskID: "t", Reason: "r", OnBehalfOf: "ada@acme.com",
		})
		if !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("expected ErrPermissionDenied, got %v", err)
		}
	})

	t.Run("Require returns on approval", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"approval_token": "appr_1", "status": "pending"},
			map[string]any{
				"approval_token": "appr_1",
				"status":         "approved",
				"task_id":        "wire-001",
				"approved_by":    map[string]any{"user_id": 7},
			},
			// Require redeems one use before it returns.
			map[string]any{"redeemed": true, "use": 1, "max_uses": 1, "uses_remaining": 0},
		))

		result, err := client.Approvals.Require(ctx, ApprovalParams{
			TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
		}, &WaitOptions{PollInterval: time.Millisecond, Timeout: time.Second})
		if err != nil {
			t.Fatalf("Require: %v", err)
		}
		if !result.Approved() || result.Redemption == nil || result.Redemption.Use != 1 {
			t.Errorf("result = %+v", result)
		}
		if last := calls[len(calls)-1]; len(calls) != 3 || last.Method != "POST" || !strings.HasSuffix(last.Path, "/approvals/appr_1/redeem") {
			t.Errorf("calls = %+v", calls)
		}
		if result.ApprovedBy == nil || result.ApprovedBy.UserID != "7" {
			t.Errorf("approver = %+v", result.ApprovedBy)
		}
	})

	t.Run("Require reports a denial as an error carrying the payload", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"approval_token": "appr_1", "status": "pending"},
			map[string]any{"approval_token": "appr_1", "status": "denied", "reason": "too large"},
		))

		result, err := client.Approvals.Require(ctx, ApprovalParams{
			TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
		}, &WaitOptions{PollInterval: time.Millisecond, Timeout: time.Second})

		if !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("expected ErrApprovalDenied, got %v", err)
		}
		if result != nil {
			t.Errorf("Require returns no result with a denial: %+v", result)
		}

		var approvalErr *ApprovalError
		if !errors.As(err, &approvalErr) || approvalErr.Approval == nil || approvalErr.Approval.Status != ApprovalDenied {
			t.Error("the error should carry the approval payload for audit")
		}
	})

	t.Run("Require times out while still pending", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"approval_token": "appr_1", "status": "pending"}))

		_, err := client.Approvals.Require(ctx, ApprovalParams{
			TaskID: "wire-001", Reason: "Wire funds", OnBehalfOf: "ada@acme.com",
		}, &WaitOptions{PollInterval: time.Millisecond, Timeout: 20 * time.Millisecond})

		if !errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("expected ErrApprovalTimeout, got %v", err)
		}
	})
}

// ── MCP ───────────────────────────────────────────────────────────────

func TestMcpResource(t *testing.T) {
	ctx := context.Background()

	t.Run("Token binds the token to the server URL via resource", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"access_token": "mcp_token", "expires_in": 600, "token_type": "Bearer"}),
			WithAccessToken("agent-token"))

		token, err := client.Mcp.Token(ctx, "https://mcp.example.com/mcp", "")
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		if token != "mcp_token" {
			t.Errorf("token = %q", token)
		}

		form := calls[0].Form
		if form.Get("grant_type") != GrantTypeTokenExchange {
			t.Errorf("grant_type = %q", form.Get("grant_type"))
		}
		if form.Get("resource") != "https://mcp.example.com/mcp" {
			t.Errorf("resource = %q, want the MCP server URL", form.Get("resource"))
		}
		if form.Get("audience") != "https://mcp.example.com/mcp" {
			t.Errorf("audience = %q", form.Get("audience"))
		}
		if form.Get("subject_token") != "agent-token" {
			t.Errorf("subject_token = %q, want the client's own token", form.Get("subject_token"))
		}
	})

	t.Run("Token accepts an explicit subject token", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"access_token": "mcp_token"}), WithAccessToken("agent-token"))

		if _, err := client.Mcp.Token(ctx, "https://mcp.example.com/data", "explicit-subject"); err != nil {
			t.Fatalf("Token: %v", err)
		}
		if calls[0].Form.Get("subject_token") != "explicit-subject" {
			t.Errorf("subject_token = %q", calls[0].Form.Get("subject_token"))
		}
	})

	t.Run("Token requires a subject", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		})

		// An API-key client has no bearer token to exchange.
		if _, err := client.Mcp.Token(ctx, "https://mcp.example.com/data", ""); !errors.Is(err, ErrConfig) {
			t.Errorf("expected a config error, got %v", err)
		}
		if _, err := client.Mcp.Token(ctx, "", "subject"); !errors.Is(err, ErrValidation) {
			t.Errorf("a missing server ID should be a validation error, got %v", err)
		}
	})

	t.Run("Token rejects a server ID that is not an http(s) URL", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		}, WithAccessToken("agent-token"))

		for _, id := range []string{"urn:mcp:financial-data", "mcp.example.com", "ftp://mcp.example.com", "https://mcp.example.com/mcp#frag", "https:///mcp"} {
			_, err := client.Mcp.Token(ctx, id, "")
			if !errors.Is(err, ErrValidation) {
				t.Errorf("%q: expected a validation error, got %v", id, err)
				continue
			}
			if !strings.Contains(err.Error(), "https://mcp.example.com/mcp") {
				t.Errorf("%q: the message should show an https example, got %q", id, err.Error())
			}
		}
	})
}

// mcpDecisionServer answers every request with one status and body, and
// records the request it got.
func mcpDecisionServer(t *testing.T, got *capture, header *http.Header, status int, body any) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		*got = capture{Method: r.Method, Path: r.URL.EscapedPath()}
		*header = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got.Body)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
		}
		writeJSON(w, status, body)
	}
}

func TestMcpAuthorizeTool(t *testing.T) {
	ctx := context.Background()
	params := McpToolAuthorizeParams{
		ServerID: "mcp_0123456789abcdef01234567", SubjectType: "agent",
		SubjectID: "agent_agt_42", Tool: "send_invoice",
	}
	decisionBody := func(allowed bool) map[string]any {
		return map[string]any{
			"allowed":  allowed,
			"subject":  map[string]any{"type": "agent", "id": "agt_42"},
			"resource": map[string]any{"type": "mcp_tool", "id": "mcp_0123456789abcdef01234567/send_invoice"},
		}
	}

	t.Run("allow sends the server's own bearer token, path and body", func(t *testing.T) {
		var got capture
		var header http.Header
		client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, 200, decisionBody(true)),
			WithAccessToken("mcp-server-cc-token"))

		decision, err := client.Mcp.AuthorizeTool(ctx, params)
		if err != nil {
			t.Fatalf("AuthorizeTool: %v", err)
		}
		if !decision.Allowed || decision.Subject.ID != "agt_42" || decision.Subject.Type != "agent" ||
			decision.Resource.Type != "mcp_tool" ||
			decision.Resource.ID != "mcp_0123456789abcdef01234567/send_invoice" {
			t.Errorf("decision = %+v", decision)
		}
		if got.Method != http.MethodPost ||
			got.Path != "/orgs/acme-corp/api/v1/mcp/servers/mcp_0123456789abcdef01234567/tools/authorize" {
			t.Errorf("request = %s %s", got.Method, got.Path)
		}
		if header.Get("Authorization") != "Bearer mcp-server-cc-token" || header.Get("X-API-Key") != "" {
			t.Errorf("credential headers: Authorization=%q X-API-Key=%q",
				header.Get("Authorization"), header.Get("X-API-Key"))
		}
		want := map[string]any{
			"subject": map[string]any{"type": "agent", "id": "agent_agt_42"},
			"tool":    "send_invoice",
		}
		if !equalJSON(got.Body, want) {
			t.Errorf("body = %v, want %v", got.Body, want)
		}
	})

	t.Run("the server ID is URL-encoded in the path", func(t *testing.T) {
		var got capture
		var header http.Header
		client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, 200, decisionBody(true)),
			WithAccessToken("tok"))
		p := params
		p.ServerID = "mcp a?b"
		if _, err := client.Mcp.AuthorizeTool(ctx, p); err != nil {
			t.Fatalf("AuthorizeTool: %v", err)
		}
		if got.Path != "/orgs/acme-corp/api/v1/mcp/servers/mcp%20a%3Fb/tools/authorize" {
			t.Errorf("path = %q", got.Path)
		}
	})

	t.Run("a 403 with allowed=false is a deny decision, not an error", func(t *testing.T) {
		var got capture
		var header http.Header
		client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, 403, decisionBody(false)),
			WithAccessToken("tok"))
		decision, err := client.Mcp.AuthorizeTool(ctx, params)
		if err != nil {
			t.Fatalf("a deny must not be an error: %v", err)
		}
		if decision.Allowed || decision.Resource.ID != "mcp_0123456789abcdef01234567/send_invoice" {
			t.Errorf("decision = %+v", decision)
		}
	})

	errorCases := []struct {
		name   string
		status int
		body   any
		kind   error
		code   string
	}{
		{"403 insufficient_scope", 403, map[string]any{"error": "insufficient_scope", "message": "needs mcp:authorize"}, ErrPermissionDenied, "insufficient_scope"},
		{"403 forbidden", 403, map[string]any{"error": "forbidden"}, ErrPermissionDenied, "forbidden"},
		{"403 allowed=true is still an error", 403, map[string]any{"allowed": true, "error": "forbidden"}, ErrPermissionDenied, "forbidden"},
		{"401 invalid_token", 401, map[string]any{"error": "invalid_token"}, ErrAuthentication, "invalid_token"},
		{"404 not_found", 404, map[string]any{"error": "not_found"}, ErrNotFound, "not_found"},
		{"400 invalid_request", 400, map[string]any{"error": "invalid_request"}, ErrAPI, "invalid_request"},
		{"429 too_many_requests", 429, map[string]any{"error": "too_many_requests"}, ErrRateLimited, "too_many_requests"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			var header http.Header
			client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, tc.status, tc.body),
				WithAccessToken("tok"))
			decision, err := client.Mcp.AuthorizeTool(ctx, params)
			if decision != nil || !errors.Is(err, tc.kind) {
				t.Fatalf("got decision %+v, err %v; want %v", decision, err, tc.kind)
			}
			if ErrorCode(err) != tc.code {
				t.Errorf("code = %q, want %q", ErrorCode(err), tc.code)
			}
			if tc.status == 429 {
				apiErr, _ := AsAPIError(err)
				if apiErr.RetryAfter != 7*time.Second {
					t.Errorf("RetryAfter = %v", apiErr.RetryAfter)
				}
			}
		})
	}

	t.Run("client-side validation", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		}, WithAccessToken("tok"))
		bad := []func(p *McpToolAuthorizeParams){
			func(p *McpToolAuthorizeParams) { p.SubjectType = "service" },
			func(p *McpToolAuthorizeParams) { p.SubjectType = "" },
			func(p *McpToolAuthorizeParams) { p.SubjectID = "" },
			func(p *McpToolAuthorizeParams) { p.ServerID = "" },
			func(p *McpToolAuthorizeParams) { p.Tool = "" },
			func(p *McpToolAuthorizeParams) { p.ServerID = "https://mcp.example.com/mcp" },
			func(p *McpToolAuthorizeParams) { p.ServerID = "mcp#1" },
			func(p *McpToolAuthorizeParams) { p.Tool = "a/b" },
			func(p *McpToolAuthorizeParams) { p.Tool = "ns:tool" },
			func(p *McpToolAuthorizeParams) { p.Tool = "tool#1" },
			func(p *McpToolAuthorizeParams) { p.Tool = "*" },
			func(p *McpToolAuthorizeParams) { p.Tool = strings.Repeat("t", 81) },
		}
		for i, mutate := range bad {
			p := params
			mutate(&p)
			if _, err := client.Mcp.AuthorizeTool(ctx, p); !errors.Is(err, ErrValidation) {
				t.Errorf("case %d (%+v): expected a validation error, got %v", i, p, err)
			}
		}
		p := params
		p.Tool = strings.Repeat("t", 80)
		p.SubjectType = "user"
		ok, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, decisionBody(true))
		}, WithAccessToken("tok"))
		if _, err := ok.Mcp.AuthorizeTool(ctx, p); err != nil {
			t.Errorf("an 80-character tool name should be accepted: %v", err)
		}
	})
}

func TestAgentsAuthorizeMcpTool(t *testing.T) {
	ctx := context.Background()
	body := func(allowed bool) map[string]any {
		return map[string]any{
			"allowed":  allowed,
			"agent_id": "agt_42",
			"resource": map[string]any{"type": "mcp_tool", "id": "mcp_0123456789abcdef01234567/send_invoice"},
		}
	}

	t.Run("allow", func(t *testing.T) {
		var got capture
		var header http.Header
		client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, 200, body(true)),
			WithAccessToken("agk_agent_key"))
		decision, err := client.Agents.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
		if err != nil {
			t.Fatalf("AuthorizeMcpTool: %v", err)
		}
		if !decision.Allowed || decision.AgentID != "agt_42" || decision.Resource.Type != "mcp_tool" ||
			decision.Resource.ID != "mcp_0123456789abcdef01234567/send_invoice" {
			t.Errorf("decision = %+v", decision)
		}
		if got.Method != http.MethodPost || got.Path != "/orgs/acme-corp/api/v1/agents/me/mcp/authorize" {
			t.Errorf("request = %s %s", got.Method, got.Path)
		}
		if header.Get("Authorization") != "Bearer agk_agent_key" {
			t.Errorf("Authorization = %q", header.Get("Authorization"))
		}
		want := map[string]any{"server_id": "mcp_0123456789abcdef01234567", "tool": "send_invoice"}
		if !equalJSON(got.Body, want) {
			t.Errorf("body = %v, want %v", got.Body, want)
		}
	})

	t.Run("a 403 with allowed=false is a deny decision", func(t *testing.T) {
		var got capture
		var header http.Header
		client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, 403, body(false)),
			WithAccessToken("tok"))
		decision, err := client.Agents.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
		if err != nil {
			t.Fatalf("a deny must not be an error: %v", err)
		}
		if decision.Allowed || decision.AgentID != "agt_42" {
			t.Errorf("decision = %+v", decision)
		}
	})

	errorCases := []struct {
		name   string
		status int
		body   any
		kind   error
		code   string
	}{
		{"403 agent_required", 403, map[string]any{"error": "agent_required"}, ErrPermissionDenied, "agent_required"},
		{"404 unknown_server", 404, map[string]any{"error": "unknown_server"}, ErrNotFound, "unknown_server"},
		{"400 invalid_request", 400, map[string]any{"error": "invalid_request"}, ErrAPI, "invalid_request"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			var header http.Header
			client, _ := newTestClient(t, mcpDecisionServer(t, &got, &header, tc.status, tc.body),
				WithAccessToken("tok"))
			decision, err := client.Agents.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
			if decision != nil || !errors.Is(err, tc.kind) || ErrorCode(err) != tc.code {
				t.Fatalf("got decision %+v, err %v (code %q); want %v / %q",
					decision, err, ErrorCode(err), tc.kind, tc.code)
			}
		})
	}

	t.Run("client-side validation", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("no request should have been sent")
		}, WithAccessToken("tok"))
		cases := [][2]string{
			{"", "send_invoice"},
			{"mcp_1", ""},
			{"https://mcp.example.com/mcp", "send_invoice"},
			{"mcp_1", "a/b"},
			{"mcp_1", "a:b"},
			{"mcp_1", "a*"},
			{"mcp_1", strings.Repeat("x", 81)},
		}
		for _, c := range cases {
			if _, err := client.Agents.AuthorizeMcpTool(ctx, c[0], c[1]); !errors.Is(err, ErrValidation) {
				t.Errorf("%q/%q: expected a validation error, got %v", c[0], c[1], err)
			}
		}
	})

	t.Run("Agent.AuthorizeMcpTool uses the agent's own token", func(t *testing.T) {
		var calls []capture
		agent, _ := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, capture{Method: r.Method, Path: r.URL.Path})
			if strings.HasSuffix(r.URL.Path, "/oauth/token") {
				writeJSON(w, 200, map[string]any{"access_token": "agent-at", "expires_in": 3600})
				return
			}
			if r.Header.Get("Authorization") != "Bearer agent-at" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			writeJSON(w, 403, body(false))
		})
		decision, err := agent.AuthorizeMcpTool(ctx, "mcp_0123456789abcdef01234567", "send_invoice")
		if err != nil || decision.Allowed {
			t.Fatalf("decision %+v, err %v", decision, err)
		}
		if len(calls) != 2 || calls[1].Path != "/orgs/acme-corp/api/v1/agents/me/mcp/authorize" {
			t.Errorf("calls = %+v", calls)
		}
	})
}

// equalJSON compares two values after a JSON round trip.
func equalJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// ── Auth ──────────────────────────────────────────────────────────────

func TestAuthResource(t *testing.T) {
	ctx := context.Background()

	t.Run("AuthorizationURL", func(t *testing.T) {
		client, server := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})

		got, err := client.Auth.AuthorizationURL(AuthorizationURLParams{
			ClientID:      "client_1",
			RedirectURI:   "https://app.example.com/callback",
			State:         "state-123",
			CodeChallenge: "challenge-value",
			Extra:         map[string]string{"login_hint": "ada@acme.com"},
		})
		if err != nil {
			t.Fatalf("AuthorizationURL: %v", err)
		}

		parsed, err := url.Parse(got)
		if err != nil {
			t.Fatalf("parsing the URL: %v", err)
		}
		if parsed.Path != "/orgs/acme-corp/api/v1/oauth/authorize" {
			t.Errorf("path = %q", parsed.Path)
		}
		if !strings.HasPrefix(got, server.URL) {
			t.Errorf("the URL should point at the configured instance: %q", got)
		}

		query := parsed.Query()
		for key, want := range map[string]string{
			"response_type":         "code",
			"client_id":             "client_1",
			"redirect_uri":          "https://app.example.com/callback",
			"scope":                 "openid profile email",
			"state":                 "state-123",
			"code_challenge":        "challenge-value",
			"code_challenge_method": "S256",
			"login_hint":            "ada@acme.com",
		} {
			if query.Get(key) != want {
				t.Errorf("%s = %q, want %q", key, query.Get(key), want)
			}
		}
	})

	t.Run("AuthorizationURL validates its inputs", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})

		if _, err := client.Auth.AuthorizationURL(AuthorizationURLParams{
			RedirectURI: "https://app.example.com/callback",
		}); !errors.Is(err, ErrValidation) {
			t.Errorf("a missing client ID should be rejected, got %v", err)
		}
	})

	t.Run("ExchangeCode", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{
			"access_token":  "at",
			"refresh_token": "rt",
			"expires_in":    3600,
			"scope":         "openid profile",
		}))

		token, err := client.Auth.ExchangeCode(ctx, ExchangeCodeParams{
			Code:         "auth-code",
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     "client_1",
			ClientSecret: "secret",
			CodeVerifier: "verifier",
		})
		if err != nil {
			t.Fatalf("ExchangeCode: %v", err)
		}
		if token.AccessToken != "at" || token.RefreshToken != "rt" {
			t.Errorf("token = %+v", token)
		}
		if got := token.Scopes(); len(got) != 2 || got[0] != "openid" {
			t.Errorf("Scopes() = %v", got)
		}

		form := calls[0].Form
		if form.Get("grant_type") != "authorization_code" || form.Get("code_verifier") != "verifier" {
			t.Errorf("form = %v", form)
		}
	})

	t.Run("TokenExchange", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls,
			map[string]any{"access_token": "delegated"}))

		if _, err := client.Auth.TokenExchange(ctx, TokenExchangeParams{
			SubjectToken: "user-token",
			ActorToken:   "agent-token",
			Scopes:       []string{"documents:read"},
		}); err != nil {
			t.Fatalf("TokenExchange: %v", err)
		}

		form := calls[0].Form
		if form.Get("grant_type") != GrantTypeTokenExchange {
			t.Errorf("grant_type = %q", form.Get("grant_type"))
		}
		if form.Get("subject_token_type") != TokenTypeAccessToken ||
			form.Get("actor_token_type") != TokenTypeAccessToken {
			t.Errorf("both token types should be declared: %v", form)
		}

		// An ID token (or workload JWT) is declared as such; the default stays access_token.
		if _, err := client.Auth.TokenExchange(ctx, TokenExchangeParams{
			SubjectToken:     "id-token",
			SubjectTokenType: TokenTypeIDToken,
			ActorToken:       "agent-token",
		}); err != nil {
			t.Fatalf("TokenExchange(id_token): %v", err)
		}
		typed := calls[1].Form
		if typed.Get("subject_token_type") != TokenTypeIDToken {
			t.Errorf("subject_token_type = %q, want the declared id_token type", typed.Get("subject_token_type"))
		}
		if typed.Get("actor_token_type") != TokenTypeAccessToken {
			t.Errorf("actor_token_type = %q, want the access_token default", typed.Get("actor_token_type"))
		}
		if form.Get("scope") != "documents:read" {
			t.Errorf("scope = %q", form.Get("scope"))
		}
		if form.Has("resource") {
			t.Errorf("resource sent without being asked: %v", form["resource"])
		}

		// The RFC 8707 resource indicator binds the delegated token's aud.
		if _, err := client.Delegation.ExchangeForResource(ctx, "user-token", "agent-token",
			"https://api.example.com", "documents:read"); err != nil {
			t.Fatalf("ExchangeForResource: %v", err)
		}
		bound := calls[2].Form
		if bound.Get("resource") != "https://api.example.com" || bound.Get("scope") != "documents:read" {
			t.Errorf("form = %v, want the resource indicator and scope", bound)
		}
	})

	t.Run("Revoke", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{}))

		if err := client.Auth.Revoke(ctx, RevokeParams{
			Token:         "rt",
			TokenTypeHint: "refresh_token",
			ClientID:      "client_1",
			ClientSecret:  "secret",
		}); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if calls[0].Path != "/orgs/acme-corp/api/v1/oauth/revoke" {
			t.Errorf("path = %q", calls[0].Path)
		}
		if calls[0].Form.Get("token_type_hint") != "refresh_token" {
			t.Errorf("form = %v", calls[0].Form)
		}
	})

	t.Run("a token response with no access_token is an error", func(t *testing.T) {
		var calls []capture
		client, _ := newTestClient(t, recordingHandler(t, &calls, map[string]any{"expires_in": 3600}))

		if _, err := client.Auth.ClientCredentials(ctx, "cid", "secret"); !errors.Is(err, ErrValidation) {
			t.Errorf("expected a validation error, got %v", err)
		}
	})
}

// ── Delegation primitives ─────────────────────────────────────────────

func TestParseActorChain(t *testing.T) {
	// user → orchestrator → search-tool, as nested `act` claims.
	claims := map[string]any{
		"sub": "user:ada",
		"act": map[string]any{
			"sub": "agent:orchestrator",
			"act": map[string]any{"sub": "agent:search-tool"},
		},
	}
	payload, _ := json.Marshal(claims)
	token := "header." + b64url(payload) + ".signature"

	chain, err := ParseActorChain(token)
	if err != nil {
		t.Fatalf("ParseActorChain: %v", err)
	}
	want := []string{"agent:orchestrator", "agent:search-tool"}
	if len(chain) != len(want) {
		t.Fatalf("chain = %v, want %v", chain, want)
	}
	for i := range want {
		if chain[i] != want[i] {
			t.Errorf("chain[%d] = %q, want %q", i, chain[i], want[i])
		}
	}

	subject, err := TokenSubject(token)
	if err != nil {
		t.Fatalf("TokenSubject: %v", err)
	}
	if subject != "user:ada" {
		t.Errorf("subject = %q", subject)
	}
}

func TestParseActorChainRejectsMalformedTokens(t *testing.T) {
	if _, err := ParseActorChain("not-a-jwt"); !errors.Is(err, ErrValidation) {
		t.Errorf("expected a validation error, got %v", err)
	}
	if _, err := TokenSubject("header.!!!not-base64!!!.sig"); !errors.Is(err, ErrValidation) {
		t.Errorf("expected a validation error, got %v", err)
	}
}
