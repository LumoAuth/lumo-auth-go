package lumoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAgentTokenVault(t *testing.T) {
	ctx := context.Background()
	type seen struct {
		method, path string
		headers      http.Header
		body         map[string]any
	}

	serve := func(t *testing.T, status int, answer any) (*Client, *[]seen) {
		var calls []seen
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			calls = append(calls, seen{r.Method, r.URL.Path, r.Header.Clone(), body})
			writeJSON(w, status, answer)
		}, WithAPIKey(""), WithAccessToken("agent-token"))
		return client, &calls
	}

	t.Run("ListConnections", func(t *testing.T) {
		linked := 3
		client, calls := serve(t, 200, map[string]any{
			"agent": map[string]any{"agent_id": "agt_1"},
			"connections": []map[string]any{
				{"connection_id": "conn_1", "name": "GitHub", "provider": "github", "provider_label": "GitHub",
					"grant_mode": "user", "scopes": []string{"repo"}, "user_delegated": true, "machine_grant_status": nil, "linked_users": linked},
				{"connection_id": "conn_2", "name": "Reports", "provider": "custom", "provider_label": "Custom",
					"grant_mode": "machine", "scopes": []string{}, "user_delegated": false, "machine_grant_status": "active", "linked_users": nil},
			},
		})
		connections, err := client.Agents.ListConnections(ctx)
		if err != nil {
			t.Fatalf("ListConnections: %v", err)
		}
		if len(connections) != 2 || connections[0].ConnectionID != "conn_1" || !connections[0].UserDelegated ||
			connections[0].LinkedUsers == nil || *connections[0].LinkedUsers != 3 || connections[1].MachineGrantStatus != "active" ||
			connections[1].LinkedUsers != nil {
			t.Errorf("connections = %+v", connections)
		}
		call := (*calls)[0]
		if call.method != http.MethodGet || call.path != "/orgs/acme-corp/api/v1/agents/me/connections" ||
			call.headers.Get("Authorization") != "Bearer agent-token" {
			t.Errorf("request = %s %s %v", call.method, call.path, call.headers)
		}
	})

	t.Run("GetConnectionToken for a person, with a traceparent", func(t *testing.T) {
		client, calls := serve(t, 200, map[string]any{
			"access_token": "gho_secret", "token_type": "Bearer", "expires_at": "2026-11-28T10:00:00+00:00", "scopes": []string{"repo"},
		})
		tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
		token, err := client.Agents.GetConnectionToken(ctx, "conn_1", ConnectionTokenParams{UserID: "ada@acme.com", Traceparent: tp})
		if err != nil {
			t.Fatalf("GetConnectionToken: %v", err)
		}
		if token.AccessToken != "gho_secret" || token.Header() != "Bearer gho_secret" || len(token.Scopes) != 1 ||
			!token.ExpiresAt.Equal(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)) {
			t.Errorf("token = %+v", *token)
		}
		call := (*calls)[0]
		if call.method != http.MethodPost || call.path != "/orgs/acme-corp/api/v1/agents/me/connections/conn_1/token" ||
			call.body["user_id"] != "ada@acme.com" || call.headers.Get("traceparent") != tp {
			t.Errorf("request = %s %s %v %v", call.method, call.path, call.body, call.headers)
		}
	})

	t.Run("a machine token without expiry; the body is empty", func(t *testing.T) {
		client, calls := serve(t, 200, map[string]any{"access_token": "m", "token_type": "Bearer", "expires_at": nil, "scopes": []string{}})
		token, err := client.Agents.GetConnectionToken(ctx, "conn_2", ConnectionTokenParams{})
		if err != nil || !token.ExpiresAt.IsZero() {
			t.Fatalf("token %+v err %v", token, err)
		}
		// Without an argument the SDK starts a trace (flags 00).
		sent := (*calls)[0].headers.Get("traceparent")
		if _, valid := TraceIDOf(sent); len((*calls)[0].body) != 0 || !valid || !strings.HasSuffix(sent, "-00") {
			t.Errorf("request = %v %v", (*calls)[0].body, (*calls)[0].headers)
		}
	})

	t.Run("the token is never printed", func(t *testing.T) {
		token := &ConnectionToken{AccessToken: "gho_secret", TokenType: "Bearer"}
		var logged bytes.Buffer
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("vault", "token", *token)
		for _, text := range []string{fmt.Sprint(token), fmt.Sprintf("%v", *token), fmt.Sprintf("%+v", *token), fmt.Sprintf("%#v", *token), logged.String()} {
			if strings.Contains(text, "gho_secret") {
				t.Errorf("printed the token: %s", text)
			}
		}
	})

	t.Run("the vault's refusals keep their codes", func(t *testing.T) {
		cases := []struct {
			status   int
			code     string
			sentinel error
		}{
			{404, VaultGrantNotFound, ErrNotFound},
			{403, VaultAgentNotAllowed, ErrPermissionDenied},
			{403, VaultDelegationNotAllowed, ErrPermissionDenied},
			{429, "budget_exceeded", ErrBudgetExceeded},
		}
		for _, tc := range cases {
			client, _ := serve(t, tc.status, map[string]any{"error": tc.code})
			_, err := client.Agents.GetConnectionToken(ctx, "conn_1", ConnectionTokenParams{UserID: "u"})
			if apiErr, ok := AsAPIError(err); !ok || apiErr.Code != tc.code || !errors.Is(err, tc.sentinel) {
				t.Errorf("%d %s: err = %v", tc.status, tc.code, err)
			}
		}
	})

	t.Run("argument checks", func(t *testing.T) {
		client, calls := serve(t, 200, map[string]any{"access_token": "x"})
		if _, err := client.Agents.GetConnectionToken(ctx, "", ConnectionTokenParams{}); !errors.Is(err, ErrValidation) {
			t.Errorf("no connection: %v", err)
		}
		if len(*calls) != 0 {
			t.Error("nothing may be sent")
		}
		// A traceparent that is not valid is ignored and never sent.
		if _, err := client.Agents.GetConnectionToken(ctx, "conn_1", ConnectionTokenParams{Traceparent: "00-xyz\r\nX: y"}); err != nil {
			t.Errorf("a bad traceparent: %v", err)
		}
		if sent := (*calls)[0].headers.Get("traceparent"); strings.Contains(sent, "xyz") || (*calls)[0].headers.Get("X") != "" {
			t.Errorf("the bad traceparent was sent: %q", sent)
		} else if _, valid := TraceIDOf(sent); !valid {
			t.Errorf("no valid traceparent was sent in its place: %q", sent)
		}
		client, _ = serve(t, 200, map[string]any{"token_type": "Bearer"})
		if _, err := client.Agents.GetConnectionToken(ctx, "conn_1", ConnectionTokenParams{}); !errors.Is(err, ErrValidation) {
			t.Errorf("no access_token: %v", err)
		}
	})
}

func TestAskWithATraceparent(t *testing.T) {
	ctx := context.Background()
	var headers []http.Header
	var bodies []map[string]any
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		headers, bodies = append(headers, r.Header.Clone()), append(bodies, body)
		writeJSON(w, 200, map[string]any{"allowed": true, "action": "invoices:refund", "decided_by": "capability"})
	}, WithAPIKey(""), WithAccessToken("agent-token"))
	tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	result, err := client.Agents.AskWithOptions(ctx, "invoices:refund", map[string]any{"amount": 40}, AskOptions{Traceparent: tp})
	if err != nil || !result.Allowed {
		t.Fatalf("AskWithOptions: %v %+v", err, result)
	}
	if headers[0].Get("traceparent") != tp || bodies[0]["action"] != "invoices:refund" {
		t.Errorf("request = %v %v", headers[0], bodies[0])
	}
	if ctxBody, _ := bodies[0]["context"].(map[string]any); ctxBody["amount"] != float64(40) {
		t.Errorf("context = %v", bodies[0])
	}
	if allowed, err := client.Agents.IsAllowedWithOptions(ctx, "invoices:refund", nil, AskOptions{Traceparent: tp}); err != nil || !allowed {
		t.Errorf("IsAllowedWithOptions: %v %v", allowed, err)
	}
	// Ask without an argument sends the trace that the SDK starts.
	if _, err := client.Agents.Ask(ctx, "invoices:refund", nil); err != nil {
		t.Fatal(err)
	}
	started := headers[2].Get("traceparent")
	if id, valid := TraceIDOf(started); !valid || id == "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Errorf("Ask sent %q, want a new trace", started)
	}
	// A value that is not valid is ignored: the call is made, and the value
	// is never sent. An upper-case value is sent in lower case.
	for _, bad := range []string{"not-a-trace", tp + "\r\nX-Evil: 1"} {
		if _, err := client.Agents.AskWithOptions(ctx, "invoices:refund", nil, AskOptions{Traceparent: bad}); err != nil {
			t.Errorf("%q: err = %v", bad, err)
		}
		last := headers[len(headers)-1]
		if id, valid := TraceIDOf(last.Get("traceparent")); !valid || id == "4bf92f3577b34da6a3ce929d0e0e4736" || last.Get("X-Evil") != "" {
			t.Errorf("%q: sent %q", bad, last.Get("traceparent"))
		}
	}
	if _, err := client.Agents.AskWithOptions(ctx, "invoices:refund", nil, AskOptions{Traceparent: strings.ToUpper(tp)}); err != nil {
		t.Fatal(err)
	}
	if got := headers[len(headers)-1].Get("traceparent"); got != tp {
		t.Errorf("upper case: sent %q, want %q", got, tp)
	}
}
