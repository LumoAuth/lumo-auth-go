package lumoauth

// Conformance with sdk-contract/vectors/agent-enrollment.json: the two
// requests, the polling, the files on disk, and how NewAgent finds a stored
// enrollment.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain keeps every test away from the stored enrollments and the agent
// settings of the machine that runs the tests.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "lumoauth-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv(EnvHome, home)
	for _, name := range []string{
		EnvAgentProfile, EnvReportUsage, EnvAudience, EnvAgentClientID, EnvAgentClientSecret, EnvAgentPrivateKey,
		EnvAgentKeyID, "AGENT_CLIENT_ID", "AGENT_CLIENT_SECRET", "AGENT_PRIVATE_KEY", "AGENT_KEY_ID", "LUMO_ORG_ID",
		EnvClientID, EnvClientSecret, EnvAgentID, EnvAgentAPIKey, "LUMO_CLIENT_ID", "LUMO_CLIENT_SECRET", "LUMOAUTH_SECRET_KEY",
	} {
		os.Unsetenv(name)
	}
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

type enrollmentVector struct {
	StartRequest struct {
		Input struct {
			Name         string `json:"name"`
			HostLabel    string `json:"host_label"`
			Capabilities []any  `json:"capabilities"`
			Delegation   bool   `json:"delegation"`
		} `json:"input"`
		PublicJWK       JWK            `json:"public_jwk"`
		ThumbprintInput string         `json:"thumbprint_input"`
		Thumbprint      string         `json:"thumbprint"`
		Fingerprint     string         `json:"fingerprint"`
		Body            map[string]any `json:"body"`
		Answer          map[string]any `json:"answer"`
		Shown           map[string]any `json:"shown"`
	} `json:"start_request"`
	PollCases []struct {
		vectorAnswer
		Action string `json:"action"`
	} `json:"poll_cases"`
	FingerprintMismatch struct {
		Answer string `json:"answer_key_fingerprint"`
	} `json:"fingerprint_mismatch"`
	StorePaths []struct {
		BaseURL      string  `json:"base_url"`
		CustomDomain string  `json:"custom_domain"`
		OrgID        *string `json:"org_id"`
		Profile      string  `json:"profile"`
		Home         string  `json:"home"`
		JSON         string  `json:"json"`
		Key          string  `json:"key"`
	} `json:"store_paths"`
	InvalidProfiles  []string       `json:"invalid_profiles"`
	StoredEnrollment map[string]any `json:"stored_enrollment"`
}

// vectorCapabilities turns the capabilities of the vector's input (a plain
// string, or an object) into the Go form.
func vectorCapabilities(t *testing.T, input []any) []EnrollCapability {
	t.Helper()
	var capabilities []EnrollCapability
	for _, item := range input {
		switch typed := item.(type) {
		case string:
			capabilities = append(capabilities, EnrollScopes(typed)...)
		case map[string]any:
			capability := EnrollCapability{}
			capability.Scope, _ = typed["scope"].(string)
			capability.Risk, _ = typed["risk"].(string)
			capability.Label, _ = typed["label"].(string)
			if checked, ok := typed["checked"].(bool); ok {
				capability.Unchecked = !checked
			}
			capabilities = append(capabilities, capability)
		default:
			t.Fatalf("unknown capability form %v", item)
		}
	}
	return capabilities
}

func TestContractEnrollmentStartRequest(t *testing.T) {
	var vector enrollmentVector
	loadVector(t, "agent-enrollment.json", &vector)
	start := vector.StartRequest

	thumbprint, err := start.PublicJWK.Thumbprint()
	if err != nil || thumbprint != start.Thumbprint {
		t.Fatalf("thumbprint = %q, %v; want %q", thumbprint, err, start.Thumbprint)
	}
	if fingerprint, _ := KeyFingerprintOf(start.PublicJWK); fingerprint != start.Fingerprint {
		t.Errorf("fingerprint = %q, want %q", fingerprint, start.Fingerprint)
	}

	var body map[string]any
	var headers http.Header
	var path string
	// The client holds an API key and a default header: neither is sent.
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		headers, path = r.Header.Clone(), r.Method+" "+r.URL.Path
		writeJSON(w, 201, start.Answer)
	}, WithHeader("Authorization", "Bearer user-token"))

	answer, err := client.Agents.StartEnrollment(context.Background(), EnrollmentStartParams{
		Name: start.Input.Name, HostLabel: start.Input.HostLabel, PublicKey: start.PublicJWK,
		Capabilities: vectorCapabilities(t, start.Input.Capabilities), Delegation: start.Input.Delegation,
	})
	if err != nil {
		t.Fatalf("StartEnrollment: %v", err)
	}
	if path != "POST /orgs/acme-corp/api/v1/agents/enrollments" {
		t.Errorf("request = %s", path)
	}
	if !reflect.DeepEqual(body, start.Body) {
		got, _ := json.MarshalIndent(body, "", " ")
		want, _ := json.MarshalIndent(start.Body, "", " ")
		t.Errorf("body =\n%s\nwant\n%s", got, want)
	}
	if headers.Get("Authorization") != "" || headers.Get("X-API-Key") != "" {
		t.Errorf("the start request carries a credential: %v", headers)
	}
	if answer.UserCode != start.Shown["user_code"] || answer.VerificationURI != start.Shown["verification_uri"] ||
		answer.VerificationURIComplete != start.Shown["verification_uri_complete"] ||
		answer.KeyFingerprint != start.Shown["key_fingerprint"] || answer.ExpiresIn != 900 || answer.Interval != 5 || answer.PreTicked != 1 {
		t.Errorf("answer = %+v", *answer)
	}

	// The enrollment code is in no printed form of the answer.
	secret := start.Answer["enrollment_code"].(string)
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("enrollment", "start", *answer, "pointer", answer)
	for _, text := range []string{fmt.Sprint(answer), fmt.Sprint(*answer), fmt.Sprintf("%v", *answer), fmt.Sprintf("%+v", *answer),
		fmt.Sprintf("%#v", *answer), fmt.Sprintf("%+v", answer), fmt.Sprintf("%s", answer), logged.String()} {
		if strings.Contains(text, secret) {
			t.Errorf("printed the enrollment code: %s", text)
		}
	}

	// A private member of a key can never be sent: the request names the
	// public members one by one, and the JWK type has no private member.
	if _, hasPrivate := reflect.TypeOf(JWK{}).FieldByName("D"); hasPrivate {
		t.Error("JWK has a private member: check that StartEnrollment cannot send it")
	}
	key := body["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)
	if len(key) != 7 || key["d"] != nil {
		t.Errorf("the key in the request = %v", key)
	}
}

func TestEnrollmentCapabilityValidation(t *testing.T) {
	requests := 0
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		writeJSON(w, 500, map[string]any{"error": "unexpected"})
	})
	signer, _ := GenerateClientAssertionSigner("ES256", "")
	key, _ := signer.PublicJWK()
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("res%d:read", i)
	}
	home := t.TempDir()
	for name, capabilities := range map[string][]EnrollCapability{
		"an empty list":             nil,
		"more than 200 entries":     EnrollScopes(many...),
		"a repeated scope":          EnrollScopes("invoices:read", "invoices:read"),
		"a dot and no colon":        EnrollScopes("invoices.read"),
		"an empty scope":            EnrollScopes(""),
		"a repeated scope as items": {{Scope: "a:b"}, {Scope: "a:b", Risk: RiskWrite}},
	} {
		_, err := client.Agents.StartEnrollment(context.Background(), EnrollmentStartParams{Name: "x", PublicKey: key, Capabilities: capabilities})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("StartEnrollment, %s: %v", name, err)
		}
		_, err = EnrollAgent(context.Background(), EnrollOptions{BaseURL: client.http.baseURL, OrgID: "acme", Home: home, Capabilities: capabilities})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("EnrollAgent, %s: %v", name, err)
		}
	}
	// Exactly 200 entries and a scope with a dot and a colon pass the check.
	if _, err := enrollCapabilityBody(EnrollScopes(many[:200]...)); err != nil {
		t.Errorf("200 entries: %v", err)
	}
	if _, err := enrollCapabilityBody(EnrollScopes("files.v2:read")); err != nil {
		t.Errorf("a dot with a colon: %v", err)
	}
	if requests != 0 {
		t.Errorf("%d requests were sent for invalid input", requests)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("invalid input wrote to the store: %v", entries)
	}
}

func TestContractEnrollmentPollCases(t *testing.T) {
	var vector enrollmentVector
	loadVector(t, "agent-enrollment.json", &vector)
	if len(vector.PollCases) == 0 {
		t.Fatal("no poll cases")
	}
	const code = "ENROLLMENT_CODE_SECRET"
	for index, tc := range vector.PollCases {
		var body map[string]any
		var headers http.Header
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			headers = r.Header.Clone()
			if r.URL.Path != "/orgs/acme-corp/api/v1/agents/enrollments/token" || r.Method != "POST" {
				t.Errorf("request = %s %s", r.Method, r.URL.Path)
			}
			tc.vectorAnswer.write(t, w)
		})
		poll, err := client.Agents.PollEnrollment(context.Background(), code)
		label := fmt.Sprintf("case %d (%s)", index, tc.Action)

		if !tc.TransportError {
			if !reflect.DeepEqual(body, map[string]any{"enrollment_code": code}) {
				t.Errorf("%s: body = %v", label, body)
			}
			if headers.Get("Authorization") != "" || headers.Get("X-API-Key") != "" {
				t.Errorf("%s: the poll carries a credential", label)
			}
		}
		if err != nil && strings.Contains(err.Error(), code) {
			t.Errorf("%s: the error holds the enrollment code: %v", label, err)
		}
		switch {
		case tc.TransportError:
			if !errors.Is(err, ErrNetwork) {
				t.Errorf("%s: err = %v, want a network error", label, err)
			}
		case strings.HasPrefix(tc.Action, "wait"):
			if err != nil || poll.Status != EnrollmentPending || poll.Complete() {
				t.Errorf("%s: poll = %+v, err = %v", label, poll, err)
			}
		case strings.HasPrefix(tc.Action, "interval += 5"):
			if err != nil || poll.Status != EnrollmentSlowDown || poll.Complete() {
				t.Errorf("%s: poll = %+v, err = %v", label, poll, err)
			}
		case strings.HasPrefix(tc.Action, "store"):
			if err != nil || !poll.Complete() || poll.Result.AgentID != "agt_0123456789abcdef" ||
				poll.Result.Issuer != "https://app.lumoauth.dev/orgs/acme/api/v1" || len(poll.Result.Capabilities) != 1 {
				t.Errorf("%s: poll = %+v, err = %v", label, poll, err)
			}
		case strings.HasPrefix(tc.Action, "raise "):
			name := strings.Fields(strings.TrimPrefix(tc.Action, "raise "))[0]
			name = strings.TrimSuffix(name, ",")
			if !errors.Is(err, contractSentinels[name]) || poll != nil {
				t.Errorf("%s: poll = %+v, err = %v", label, poll, err)
			}
		default:
			t.Fatalf("unknown action %q", tc.Action)
		}
	}
}

func TestContractEnrollmentStorePaths(t *testing.T) {
	var vector enrollmentVector
	loadVector(t, "agent-enrollment.json", &vector)
	if runtime.GOOS == "windows" {
		t.Skip("the vector's paths are POSIX paths")
	}
	for _, tc := range vector.StorePaths {
		baseURL := strings.TrimRight(tc.BaseURL, "/")
		customDomain, orgID := "", ""
		if tc.CustomDomain != "" {
			normalized, err := normalizeCustomDomain(tc.CustomDomain)
			if err != nil {
				t.Fatal(err)
			}
			customDomain, baseURL = normalized, normalized
		}
		if tc.OrgID != nil {
			orgID = *tc.OrgID
		}
		location, err := enrollmentLocationFor(tc.Home, baseURL, orgID, customDomain, tc.Profile)
		if err != nil {
			t.Errorf("%s: %v", tc.JSON, err)
			continue
		}
		if location.jsonPath != tc.JSON || location.keyPath != tc.Key {
			t.Errorf("paths = %s, %s; want %s, %s", location.jsonPath, location.keyPath, tc.JSON, tc.Key)
		}
	}

	for _, profile := range vector.InvalidProfiles {
		if profile == "" {
			continue // empty means "not set": the default applies
		}
		if _, err := resolveAgentProfile(profile); !errors.Is(err, ErrConfig) {
			t.Errorf("profile %q: %v", profile, err)
		}
		if _, err := NewAgent(AgentConfig{OrgID: "acme", Profile: profile}); !errors.Is(err, ErrConfig) {
			t.Errorf("NewAgent with profile %q: %v", profile, err)
		}
		if _, err := EnrollAgent(context.Background(), EnrollOptions{OrgID: "acme", Profile: profile, Capabilities: EnrollScopes("a:b")}); !errors.Is(err, ErrConfig) {
			t.Errorf("EnrollAgent with profile %q: %v", profile, err)
		}
	}
	// The profile comes from the option, then the environment, then "default".
	t.Setenv(EnvAgentProfile, "billing")
	if profile, _ := resolveAgentProfile(""); profile != "billing" {
		t.Errorf("profile from the environment = %q", profile)
	}
	if profile, _ := resolveAgentProfile("ops"); profile != "ops" {
		t.Errorf("profile from the option = %q", profile)
	}
	t.Setenv(EnvAgentProfile, "")
	if profile, _ := resolveAgentProfile(""); profile != DefaultAgentProfile {
		t.Errorf("default profile = %q", profile)
	}
	// The home directory comes from the option, then LUMOAUTH_HOME.
	t.Setenv(EnvHome, "/srv/agent/state")
	if home, _ := resolveLumoAuthHome(""); home != "/srv/agent/state" {
		t.Errorf("home = %q", home)
	}
	t.Setenv(EnvHome, "")
	if home, err := resolveLumoAuthHome(""); err != nil || !strings.HasSuffix(home, string(filepath.Separator)+".lumoauth") {
		t.Errorf("default home = %q, %v", home, err)
	}
}

// enrollmentServer is a mock of the two enrollment routes and the token
// endpoint.
type enrollmentServer struct {
	t      *testing.T
	server *httptest.Server
	orgID  string

	mu           sync.Mutex
	polls        []vectorAnswer // answers to the polls, in order; the last repeats
	pollCount    int
	startCount   int
	startBody    map[string]any
	fingerprint  string // overrides the fingerprint of the start answer
	result       map[string]any
	traceparents []string
	tokenForms   []map[string]string
	tokenHeaders []http.Header
	credentials  int // requests to the enrollment routes that carried a credential
}

const testEnrollmentCode = "ENROLLMENT_CODE_SECRET_0123456789abcdefghijk"

func newEnrollmentServer(t *testing.T, orgID string) *enrollmentServer {
	t.Helper()
	s := &enrollmentServer{t: t, orgID: orgID}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	return s
}

// polled is the number of polls so far. A handler can still run after the
// client saw a broken connection, so the count is read with the lock.
func (s *enrollmentServer) polled() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pollCount
}

func (s *enrollmentServer) issuer() string {
	return s.server.URL + "/orgs/" + s.orgID + "/api/v1"
}

func (s *enrollmentServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	base := "/orgs/" + s.orgID + "/api/v1"
	switch r.URL.Path {
	case base + "/agents/enrollments":
		s.startCount++
		s.traceparents = append(s.traceparents, r.Header.Get("traceparent"))
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
			s.credentials++
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &s.startBody)
		keys := s.startBody["jwks"].(map[string]any)["keys"].([]any)
		kid := keys[0].(map[string]any)["kid"].(string)
		fingerprint := fingerprintOfThumbprint(kid)
		if s.fingerprint != "" {
			fingerprint = s.fingerprint
		}
		if s.result != nil && s.result["key_id"] == "<kid>" {
			s.result["key_id"] = kid
		}
		writeJSON(w, 201, map[string]any{
			"enrollment_code": testEnrollmentCode, "user_code": "BCDF-GHJK",
			"verification_uri":          s.server.URL + "/orgs/" + s.orgID + "/portal/agents/enroll",
			"verification_uri_complete": s.server.URL + "/orgs/" + s.orgID + "/portal/agents/enroll?code=BCDF-GHJK",
			"key_fingerprint":           fingerprint, "pre_ticked": 1, "expires_in": 900, "interval": 5,
		})
	case base + "/agents/enrollments/token":
		s.traceparents = append(s.traceparents, r.Header.Get("traceparent"))
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
			s.credentials++
		}
		index := s.pollCount
		s.pollCount++
		if len(s.polls) > 0 {
			if index >= len(s.polls) {
				index = len(s.polls) - 1
			}
			if answer := s.polls[index]; answer.TransportError || answer.Status != 200 {
				answer.write(s.t, w)
				return
			}
		}
		writeJSON(w, 200, s.result)
	case base + "/oauth/token":
		_ = r.ParseForm()
		form := map[string]string{}
		for key := range r.Form {
			form[key] = r.Form.Get(key)
		}
		s.tokenForms = append(s.tokenForms, form)
		s.tokenHeaders = append(s.tokenHeaders, r.Header.Clone())
		writeJSON(w, 200, map[string]any{"access_token": "agent-access-token", "token_type": "DPoP", "expires_in": 3600})
	default:
		writeJSON(w, 200, map[string]any{"allowed": true})
	}
}

// approved makes the server approve with the result of the vector's shape.
func (s *enrollmentServer) approved() {
	s.result = map[string]any{
		"agent_id": "agt_0123456789abcdef", "client_id": "agt_0123456789abcdef",
		"issuer": s.issuer(), "token_endpoint": s.issuer() + "/oauth/token", "key_id": "<kid>",
		"capabilities": []string{"invoices:read"}, "can_act_on_behalf_of_users": false,
		"owner_user_id": "0195f3c2-0000-7000-8000-000000000001",
		"agent_url":     s.server.URL + "/orgs/" + s.orgID + "/portal/agents/42",
	}
}

func pending() vectorAnswer {
	return vectorAnswer{Status: 400, Body: json.RawMessage(`{"error":"authorization_pending"}`)}
}

// captureLogs sends the default logger's output, debug level included, to a
// buffer for the length of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logged
}

func TestEnrollAgentStoresAndLoads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are POSIX")
	}
	var vector enrollmentVector
	loadVector(t, "agent-enrollment.json", &vector)

	server := newEnrollmentServer(t, "acme")
	server.approved()
	server.polls = []vectorAnswer{
		pending(),
		{Status: 400, Body: json.RawMessage(`{"error":"slow_down"}`)},
		{TransportError: true},
		{Status: 200},
	}
	home := filepath.Join(t.TempDir(), "state")
	clock := newFakeClock()
	logged := captureLogs(t)
	var shown []EnrollmentCode
	var stderr bytes.Buffer

	opts := EnrollOptions{
		BaseURL: server.server.URL + "/", OrgID: "acme", Home: home,
		Name: "invoice-bot on build-7", HostLabel: "build-7",
		Capabilities: []EnrollCapability{{Scope: "invoices:read"}, {Scope: "invoices:send", Risk: RiskExternal, Label: "Send invoices by email", Unchecked: true}},
		OnCode:       func(code EnrollmentCode) { shown = append(shown, code) },
		clock:        clock, stderr: &stderr,
	}
	agent, err := EnrollAgent(context.Background(), opts)
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}

	// The requests: one start, four polls, no credential on any.
	if server.startCount != 1 || server.pollCount != 4 || server.credentials != 0 {
		t.Errorf("start = %d, polls = %d, with a credential = %d", server.startCount, server.pollCount, server.credentials)
	}
	if server.startBody["host"] != "other" || server.startBody["delegation"] != false || server.startBody["name"] != "invoice-bot on build-7" {
		t.Errorf("start body = %v", server.startBody)
	}
	// The waits: the interval, the interval again, then 5 seconds more
	// after slow_down, and the same after the failed connection.
	wantSleeps := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}
	if !reflect.DeepEqual(clock.sleeps, wantSleeps) {
		t.Errorf("sleeps = %v, want %v", clock.sleeps, wantSleeps)
	}

	// What the person saw: public values, through the callback only.
	if len(shown) != 1 || stderr.Len() != 0 {
		t.Fatalf("shown = %+v, stderr = %q", shown, stderr.String())
	}
	kid := server.startBody["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)["kid"].(string)
	if shown[0].UserCode != "BCDF-GHJK" || shown[0].KeyFingerprint != fingerprintOfThumbprint(kid) || shown[0].ExpiresIn != 900 ||
		!strings.HasSuffix(shown[0].VerificationURIComplete, "?code=BCDF-GHJK") || !strings.HasSuffix(shown[0].VerificationURI, "/portal/agents/enroll") {
		t.Errorf("shown = %+v", shown[0])
	}
	if strings.Contains(fmt.Sprintf("%+v", shown[0]), testEnrollmentCode) {
		t.Error("the callback got the enrollment code")
	}

	// The files: private directory, two private files, no temporary file.
	host := strings.TrimPrefix(server.server.URL, "http://")
	dir := filepath.Join(home, "agents", strings.Replace(host, ":", "_", 1), "acme")
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("store directory: %v, mode %v", err, info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !reflect.DeepEqual(names, []string{"default.json", "default.key.pem"}) {
		t.Errorf("files = %v", names)
	}
	for _, name := range names {
		if info, _ := os.Stat(filepath.Join(dir, name)); info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", name, info.Mode().Perm())
		}
	}
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "default.key.pem"))
	if !strings.HasPrefix(string(keyPEM), "-----BEGIN PRIVATE KEY-----\n") {
		t.Errorf("the key file is not PKCS#8 PEM")
	}

	// The JSON file: the members of the vector, and no secret.
	rawJSON, _ := os.ReadFile(filepath.Join(dir, "default.json"))
	var stored map[string]any
	if err := json.Unmarshal(rawJSON, &stored); err != nil {
		t.Fatalf("stored JSON: %v", err)
	}
	for member := range vector.StoredEnrollment {
		if _, ok := stored[member]; !ok {
			t.Errorf("the stored enrollment lacks %q", member)
		}
	}
	for member := range stored {
		if _, ok := vector.StoredEnrollment[member]; !ok {
			t.Errorf("the stored enrollment has the extra member %q", member)
		}
	}
	want := map[string]any{
		"version": float64(1), "base_url": server.server.URL, "org_id": "acme", "custom_domain": nil, "profile": "default",
		"agent_id": "agt_0123456789abcdef", "client_id": "agt_0123456789abcdef", "issuer": server.issuer(),
		"token_endpoint": server.issuer() + "/oauth/token", "key_id": kid, "key_alg": "ES256", "key_file": "default.key.pem",
		"capabilities": []any{"invoices:read"}, "can_act_on_behalf_of_users": false,
		"owner_user_id": "0195f3c2-0000-7000-8000-000000000001",
	}
	for member, value := range want {
		if !reflect.DeepEqual(stored[member], value) {
			t.Errorf("stored %s = %v, want %v", member, stored[member], value)
		}
	}
	if _, err := time.Parse(time.RFC3339, stored["enrolled_at"].(string)); err != nil {
		t.Errorf("enrolled_at = %v", stored["enrolled_at"])
	}
	keyBody := strings.Join(strings.Split(strings.TrimSpace(string(keyPEM)), "\n")[1:3], "")
	if strings.Contains(string(rawJSON), testEnrollmentCode) || strings.Contains(string(rawJSON), keyBody[:40]) || strings.Contains(string(rawJSON), `"d"`) {
		t.Error("the stored JSON holds a secret")
	}

	// The agent: its identity comes from the store, and it signs in with an
	// assertion and a DPoP proof.
	enrollment := agent.Enrollment()
	if agent.ClientID() != "agt_0123456789abcdef" || agent.ClientSecret() != "" || agent.DPoP() == nil || enrollment == nil ||
		enrollment.Path != filepath.Join(dir, "default.json") || enrollment.KeyID != kid || enrollment.Profile != "default" {
		t.Fatalf("agent = %q, enrollment = %+v", agent.ClientID(), enrollment)
	}
	if allowed, err := agent.IsAllowed(context.Background(), "invoices:read", nil); err != nil || !allowed {
		t.Fatalf("IsAllowed: %v %v", allowed, err)
	}
	if len(server.tokenForms) != 1 {
		t.Fatalf("%d token requests", len(server.tokenForms))
	}
	form := server.tokenForms[0]
	if form["grant_type"] != "client_credentials" || form["client_id"] != "agt_0123456789abcdef" ||
		form["client_assertion_type"] != ClientAssertionType || form["client_secret"] != "" {
		t.Errorf("token form = %v", form)
	}
	assertionParts := strings.Split(form["client_assertion"], ".")
	header, _ := decodeJWTSegment(assertionParts[0])
	claims, _ := decodeJWTSegment(assertionParts[1])
	if header["kid"] != kid || header["alg"] != "ES256" || header["typ"] != ClientAssertionTyp ||
		claims["aud"] != server.issuer() || claims["iss"] != "agt_0123456789abcdef" || claims["sub"] != "agt_0123456789abcdef" {
		t.Errorf("assertion header = %v, claims = %v", header, claims)
	}
	if server.tokenHeaders[0].Get(DPoPHeader) == "" {
		t.Error("the token request carries no DPoP proof")
	}

	// A second call loads the store: no request, the same agent.
	again, err := EnrollAgent(context.Background(), opts)
	if err != nil || again.ClientID() != agent.ClientID() || server.startCount != 1 || len(shown) != 1 {
		t.Errorf("second EnrollAgent: %v, start requests = %d", err, server.startCount)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "default.key.pem"))
	if !bytes.Equal(after, keyPEM) {
		t.Error("the second call wrote over the key")
	}

	// NewAgent with no credential loads the same enrollment, also when a
	// client secret of another agent is not in the way.
	loaded, err := NewAgent(AgentConfig{BaseURL: server.server.URL, OrgID: "acme", Home: home})
	if err != nil || loaded.ClientID() != "agt_0123456789abcdef" || loaded.DPoP() == nil {
		t.Fatalf("NewAgent: %v", err)
	}
	// Each process has its own DPoP key.
	if loaded.DPoP().Thumbprint() == agent.DPoP().Thumbprint() {
		t.Error("two agents share one DPoP key")
	}
	// With no organization configured, the one stored enrollment names it.
	t.Setenv(EnvHome, home)
	t.Setenv(EnvOrgID, "")
	t.Setenv(EnvBaseURL, "")
	found, err := NewAgent(AgentConfig{})
	if err != nil || found.OrgID() != "acme" || found.BaseURL() != server.server.URL || found.ClientID() != "agt_0123456789abcdef" {
		t.Fatalf("NewAgent without an organization: %v", err)
	}
	// A base URL of another deployment does not use this enrollment.
	if _, err := NewAgent(AgentConfig{BaseURL: "https://other.example"}); !errors.Is(err, ErrConfig) {
		t.Errorf("another deployment: %v", err)
	}
	// A configured client ID must be the stored agent.
	if _, err := NewAgent(AgentConfig{BaseURL: server.server.URL, OrgID: "acme", ClientID: "agt_other"}); !errors.Is(err, ErrConfig) ||
		!strings.Contains(err.Error(), "agt_other") {
		t.Errorf("another client ID: %v", err)
	}
	if same, err := NewAgent(AgentConfig{BaseURL: server.server.URL, OrgID: "acme", ClientID: "agt_0123456789abcdef"}); err != nil || same.Enrollment() == nil {
		t.Errorf("the same client ID: %v", err)
	}

	// Replace enrolls again and writes over both files.
	server.pollCount, server.polls = 0, nil
	server.approved()
	opts.Replace = true
	replaced, err := EnrollAgent(context.Background(), opts)
	if err != nil || server.startCount != 2 {
		t.Fatalf("EnrollAgent with Replace: %v, start requests = %d", err, server.startCount)
	}
	newKey, _ := os.ReadFile(filepath.Join(dir, "default.key.pem"))
	if bytes.Equal(newKey, keyPEM) || replaced.Enrollment().KeyID == kid {
		t.Error("Replace kept the old key")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("after Replace the directory holds %d files", len(entries))
	}

	// Nothing secret reached the log.
	if text := logged.String(); strings.Contains(text, testEnrollmentCode) || strings.Contains(text, keyBody[:40]) || strings.Contains(text, "PRIVATE KEY") {
		t.Errorf("the log holds a secret: %s", text)
	}
}

// Without a callback the code goes to standard error in three lines.
func TestEnrollAgentWritesTheCodeToStandardError(t *testing.T) {
	server := newEnrollmentServer(t, "acme")
	server.approved()
	var stderr bytes.Buffer
	_, err := EnrollAgent(context.Background(), EnrollOptions{
		BaseURL: server.server.URL, OrgID: "acme", Home: t.TempDir(), Capabilities: EnrollScopes("invoices:read"),
		clock: newFakeClock(), stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "/portal/agents/enroll?code=BCDF-GHJK") || !strings.Contains(lines[1], "BCDF-GHJK") ||
		!strings.Contains(lines[2], "Approve only when the page shows the same fingerprint") {
		t.Errorf("standard error = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), testEnrollmentCode) {
		t.Error("standard error holds the enrollment code")
	}
	// The default name is "<program name> on <machine name>".
	name, _ := server.startBody["name"].(string)
	if machine, _ := os.Hostname(); machine != "" && !strings.HasSuffix(name, " on "+machine) && len([]rune(name)) != 100 {
		t.Errorf("default name = %q", name)
	}
}

func TestEnrollAgentFailures(t *testing.T) {
	var vector enrollmentVector
	loadVector(t, "agent-enrollment.json", &vector)

	run := func(t *testing.T, prepare func(*enrollmentServer), clock *fakeClock) (*enrollmentServer, string, error) {
		server := newEnrollmentServer(t, "acme")
		server.approved()
		prepare(server)
		home := t.TempDir()
		if clock == nil {
			clock = newFakeClock()
		}
		logged := captureLogs(t)
		agent, err := EnrollAgent(context.Background(), EnrollOptions{
			BaseURL: server.server.URL, OrgID: "acme", Home: home, Capabilities: EnrollScopes("invoices:read"),
			OnCode: func(EnrollmentCode) {}, clock: clock,
		})
		if agent != nil {
			t.Error("an agent came back with the error")
		}
		if err != nil && strings.Contains(err.Error(), testEnrollmentCode) {
			t.Errorf("the error holds the enrollment code: %v", err)
		}
		if strings.Contains(logged.String(), testEnrollmentCode) {
			t.Errorf("the log holds the enrollment code: %s", logged.String())
		}
		var files []string
		_ = filepath.Walk(home, func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				files = append(files, path)
			}
			return nil
		})
		if len(files) != 0 {
			t.Errorf("a failed enrollment stored %v", files)
		}
		return server, home, err
	}

	t.Run("the server registered another key", func(t *testing.T) {
		server, _, err := run(t, func(s *enrollmentServer) { s.fingerprint = vector.FingerprintMismatch.Answer }, nil)
		if !errors.Is(err, ErrValidation) || server.pollCount != 0 {
			t.Errorf("err = %v, polls = %d", err, server.pollCount)
		}
	})
	t.Run("the person denied", func(t *testing.T) {
		_, _, err := run(t, func(s *enrollmentServer) {
			s.polls = []vectorAnswer{pending(), {Status: 400, Body: json.RawMessage(`{"error":"access_denied"}`)}}
		}, nil)
		if !errors.Is(err, ErrApprovalDenied) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("the code expired on the server", func(t *testing.T) {
		_, _, err := run(t, func(s *enrollmentServer) {
			s.polls = []vectorAnswer{{Status: 400, Body: json.RawMessage(`{"error":"expired_token"}`)}}
		}, nil)
		if !errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("expires_in passed", func(t *testing.T) {
		clock := newFakeClock()
		server, _, err := run(t, func(s *enrollmentServer) { s.polls = []vectorAnswer{pending()} }, clock)
		if !errors.Is(err, ErrApprovalTimeout) {
			t.Errorf("err = %v", err)
		}
		// 900 seconds at 5 seconds a poll.
		if server.pollCount != 180 {
			t.Errorf("%d polls", server.pollCount)
		}
	})
	t.Run("the connection fails until the time is over", func(t *testing.T) {
		server, _, err := run(t, func(s *enrollmentServer) { s.polls = []vectorAnswer{{TransportError: true}} }, nil)
		if polls := server.polled(); !errors.Is(err, ErrApprovalTimeout) || polls < 2 {
			t.Errorf("err = %v, polls = %d", err, polls)
		}
	})
	t.Run("another error answer", func(t *testing.T) {
		server, _, err := run(t, func(s *enrollmentServer) {
			s.polls = []vectorAnswer{{Status: 429, Body: json.RawMessage(`{"error":"too_many_requests"}`)}}
		}, nil)
		if !errors.Is(err, ErrRateLimited) || server.pollCount != 1 {
			t.Errorf("err = %v, polls = %d", err, server.pollCount)
		}
	})
	t.Run("a result without agent_id", func(t *testing.T) {
		_, _, err := run(t, func(s *enrollmentServer) {
			s.result = map[string]any{"agent_id": "", "issuer": "https://app.lumoauth.dev/orgs/acme/api/v1"}
		}, nil)
		if !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a result that names another key", func(t *testing.T) {
		_, _, err := run(t, func(s *enrollmentServer) { s.result["key_id"] = "another-key" }, nil)
		if !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("the start request is refused", func(t *testing.T) {
		server := newEnrollmentServer(t, "other-org")
		_, err := EnrollAgent(context.Background(), EnrollOptions{
			BaseURL: server.server.URL, OrgID: "acme", Home: t.TempDir(), Capabilities: EnrollScopes("invoices:read"), clock: newFakeClock(),
		})
		if err == nil {
			t.Error("no error")
		}
	})
	t.Run("a cancelled context", func(t *testing.T) {
		server := newEnrollmentServer(t, "acme")
		server.approved()
		server.polls = []vectorAnswer{pending()}
		ctx, cancel := context.WithCancel(context.Background())
		_, err := EnrollAgent(ctx, EnrollOptions{
			BaseURL: server.server.URL, OrgID: "acme", Home: t.TempDir(), Capabilities: EnrollScopes("invoices:read"),
			OnCode: func(EnrollmentCode) { cancel() },
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("no organization", func(t *testing.T) {
		t.Setenv(EnvOrgID, "")
		t.Setenv(EnvCustomDomain, "")
		if _, err := EnrollAgent(context.Background(), EnrollOptions{Capabilities: EnrollScopes("a:b")}); !errors.Is(err, ErrConfig) ||
			!strings.Contains(err.Error(), "LUMOAUTH_ORG_ID") {
			t.Errorf("err = %v", err)
		}
	})
}

// writeTestEnrollment stores a valid enrollment below home and returns its
// directory.
func writeTestEnrollment(t *testing.T, home, baseURL, orgID, profile string) string {
	t.Helper()
	signer, err := GenerateClientAssertionSigner("ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	jwk, _ := signer.PublicJWK()
	thumbprint, _ := jwk.Thumbprint()
	pemKey, _ := signer.PrivateKeyPEM()
	location, err := enrollmentLocationFor(home, baseURL, orgID, "", profile)
	if err != nil {
		t.Fatal(err)
	}
	stored := storedEnrollment{
		Version: 1, BaseURL: baseURL, OrgID: &orgID, Profile: profile, AgentID: "agt_" + orgID, ClientID: "agt_" + orgID,
		Issuer: IssuerFor(baseURL, orgID), TokenEndpoint: IssuerFor(baseURL, orgID) + "/oauth/token",
		KeyID: thumbprint, KeyAlg: "ES256", KeyFile: profile + ".key.pem", Capabilities: []string{"invoices:read"},
		EnrolledAt: "2026-12-24T10:00:00Z",
	}
	if err := writeStoredEnrollment(location, pemKey, stored, false); err != nil {
		t.Fatalf("writeStoredEnrollment: %v", err)
	}
	return location.dir
}

func TestStoredEnrollmentLoadingRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are POSIX")
	}
	const baseURL = "https://app.lumoauth.dev"
	config := func(home string) AgentConfig { return AgentConfig{BaseURL: baseURL, OrgID: "acme", Home: home} }
	rewrite := func(t *testing.T, dir string, change func(map[string]any)) {
		t.Helper()
		path := filepath.Join(dir, "default.json")
		raw, _ := os.ReadFile(path)
		var document map[string]any
		_ = json.Unmarshal(raw, &document)
		change(document)
		updated, _ := json.Marshal(document)
		if err := os.WriteFile(path, updated, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyText := func(dir string) string {
		raw, _ := os.ReadFile(filepath.Join(dir, "default.key.pem"))
		return strings.Split(string(raw), "\n")[1]
	}

	t.Run("a valid enrollment loads", func(t *testing.T) {
		home := t.TempDir()
		writeTestEnrollment(t, home, baseURL, "acme", "default")
		agent, err := NewAgent(config(home))
		if err != nil || agent.ClientID() != "agt_acme" {
			t.Fatalf("NewAgent: %v", err)
		}
		// The assertion is addressed to the stored issuer.
		assertion, err := agent.ClientAssertion()
		if err != nil {
			t.Fatal(err)
		}
		claims, _ := decodeJWTSegment(strings.Split(assertion, ".")[1])
		if claims["aud"] != IssuerFor(baseURL, "acme") {
			t.Errorf("aud = %v", claims["aud"])
		}
	})

	t.Run("no credential and no stored enrollment", func(t *testing.T) {
		home := t.TempDir()
		_, err := NewAgent(config(home))
		if !errors.Is(err, ErrConfig) {
			t.Fatalf("err = %v", err)
		}
		for _, needed := range []string{"LUMOAUTH_AGENT_CLIENT_SECRET", "LUMOAUTH_AGENT_PRIVATE_KEY", "LUMOAUTH_AGENT_CLIENT_ID",
			filepath.Join(home, "agents", "app.lumoauth.dev", "acme", "default.json"), "lumoauth.EnrollAgent"} {
			if !strings.Contains(err.Error(), needed) {
				t.Errorf("the message does not name %q: %v", needed, err)
			}
		}
		for _, legacy := range []string{" AGENT_CLIENT_ID", " AGENT_CLIENT_SECRET", "(AGENT_", " AGENT_PRIVATE_KEY"} {
			if strings.Contains(err.Error(), legacy) {
				t.Errorf("the message shows a legacy name: %v", err)
			}
		}
	})

	t.Run("a key file that others can read", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o620} {
			home := t.TempDir()
			dir := writeTestEnrollment(t, home, baseURL, "acme", "default")
			keyPath := filepath.Join(dir, "default.key.pem")
			if err := os.Chmod(keyPath, mode); err != nil {
				t.Fatal(err)
			}
			_, err := NewAgent(config(home))
			if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), keyPath) || !strings.Contains(err.Error(), "chmod 600") {
				t.Errorf("mode %04o: %v", mode, err)
			}
			if err != nil && strings.Contains(err.Error(), keyText(dir)) {
				t.Error("the error holds key material")
			}
		}
	})

	failures := map[string]func(t *testing.T, dir string){
		"JSON that cannot be read": func(t *testing.T, dir string) {
			_ = os.WriteFile(filepath.Join(dir, "default.json"), []byte("{not json"), 0o600)
		},
		"another version": func(t *testing.T, dir string) {
			rewrite(t, dir, func(d map[string]any) { d["version"] = 2 })
		},
		"a key that does not match key_id": func(t *testing.T, dir string) {
			rewrite(t, dir, func(d map[string]any) { d["key_id"] = "0wrSNmDSVqtN9lFDMDvVmA8l2fSVb9j1Tk8_1QVgiIE" })
		},
		"a key file of another enrollment": func(t *testing.T, dir string) {
			other, _ := GenerateClientAssertionSigner("ES256", "")
			pemKey, _ := other.PrivateKeyPEM()
			_ = os.WriteFile(filepath.Join(dir, "default.key.pem"), []byte(pemKey), 0o600)
		},
		"key_file with a path separator": func(t *testing.T, dir string) {
			rewrite(t, dir, func(d map[string]any) { d["key_file"] = "../acme/default.key.pem" })
		},
		"key_file with an absolute path": func(t *testing.T, dir string) {
			rewrite(t, dir, func(d map[string]any) { d["key_file"] = filepath.Join(dir, "default.key.pem") })
		},
		"no key file": func(t *testing.T, dir string) {
			_ = os.Remove(filepath.Join(dir, "default.key.pem"))
		},
		"a key file that is not a key": func(t *testing.T, dir string) {
			_ = os.WriteFile(filepath.Join(dir, "default.key.pem"), []byte("SECRET-NOT-A-KEY"), 0o600)
		},
		"no agent_id": func(t *testing.T, dir string) {
			rewrite(t, dir, func(d map[string]any) { d["agent_id"] = "" })
		},
	}
	for name, breakIt := range failures {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := writeTestEnrollment(t, home, baseURL, "acme", "default")
			secret := keyText(dir)
			breakIt(t, dir)
			// A secret in the environment is not a fallback.
			_, err := NewAgent(config(home))
			if !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(err.Error(), dir) {
				t.Errorf("the error does not name the file: %v", err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "SECRET-NOT-A-KEY") {
				t.Errorf("the error holds key material: %v", err)
			}
		})
	}

	t.Run("several enrollments and no organization", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv(EnvOrgID, "")
		t.Setenv(EnvBaseURL, "")
		first := writeTestEnrollment(t, home, baseURL, "acme", "default")
		second := writeTestEnrollment(t, home, "https://localhost:8000", "northwind-labs", "default")
		writeTestEnrollment(t, home, baseURL, "acme", "billing") // another profile does not count

		_, err := NewAgent(AgentConfig{Home: home})
		if !errors.Is(err, ErrConfig) {
			t.Fatalf("err = %v", err)
		}
		for _, needed := range []string{filepath.Join(first, "default.json"), filepath.Join(second, "default.json"), "LUMOAUTH_ORG_ID"} {
			if !strings.Contains(err.Error(), needed) {
				t.Errorf("the message does not name %q: %v", needed, err)
			}
		}
		// The organization, or the profile, makes the choice.
		t.Setenv(EnvOrgID, "acme")
		if agent, err := NewAgent(AgentConfig{Home: home}); err != nil || agent.ClientID() != "agt_acme" {
			t.Errorf("with the organization: %v", err)
		}
		t.Setenv(EnvOrgID, "")
		if agent, err := NewAgent(AgentConfig{Home: home, Profile: "billing"}); err != nil || agent.Enrollment().Profile != "billing" {
			t.Errorf("with the profile: %v", err)
		}
		// A configured base URL limits the search to its deployment.
		if agent, err := NewAgent(AgentConfig{Home: home, BaseURL: "https://localhost:8000"}); err != nil || agent.OrgID() != "northwind-labs" {
			t.Errorf("with the base URL: %v", err)
		}
	})

	t.Run("a credential in the environment wins over the store", func(t *testing.T) {
		home := t.TempDir()
		writeTestEnrollment(t, home, baseURL, "acme", "default")
		t.Setenv(EnvAgentClientID, "agent-client")
		t.Setenv(EnvAgentClientSecret, "agent-secret")
		agent, err := NewAgent(config(home))
		if err != nil || agent.ClientID() != "agent-client" || agent.Enrollment() != nil || agent.DPoP() != nil {
			t.Errorf("NewAgent: %v", err)
		}
	})
}

// A file is created with its final mode and moved into place, and a file
// that exists is not overwritten.
func TestEnrollmentFilesAreWrittenAtomically(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are POSIX")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "default.key.pem")
	if err := writeFileAtomically(path, []byte("first"), false); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o", info.Mode().Perm())
	}
	// Without replace the existing file stays, and no temporary file is left.
	err := writeFileAtomically(path, []byte("second"), false)
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "EnrollOptions.Replace") {
		t.Errorf("err = %v", err)
	}
	if content, _ := os.ReadFile(path); string(content) != "first" {
		t.Errorf("content = %q", content)
	}
	// With replace the content changes in one step.
	if err := writeFileAtomically(path, []byte("third"), true); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(path); string(content) != "third" {
		t.Errorf("content = %q", content)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the directory holds %d entries", len(entries))
	}

	// A wide umask does not widen the files.
	location, _ := enrollmentLocationFor(filepath.Join(dir, "home"), "https://app.lumoauth.dev", "acme", "", "default")
	orgID := "acme"
	if err := writeStoredEnrollment(location, "KEY", storedEnrollment{Version: 1, OrgID: &orgID}, false); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{location.jsonPath, location.keyPath} {
		if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %04o", file, info.Mode().Perm())
		}
	}
	if info, _ := os.Stat(location.dir); info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %04o", info.Mode().Perm())
	}
	// When the JSON file cannot be written, the new key does not stay.
	blocked, _ := enrollmentLocationFor(filepath.Join(dir, "home"), "https://app.lumoauth.dev", "blocked", "", "default")
	if err := os.MkdirAll(blocked.jsonPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeStoredEnrollment(blocked, "KEY", storedEnrollment{Version: 1, OrgID: &orgID}, false); !errors.Is(err, ErrConfig) {
		t.Errorf("err = %v", err)
	}
	if fileExists(blocked.keyPath) {
		t.Error("the key file stayed without its JSON file")
	}
}

// An enrolled agent signs a new assertion for the retry after a DPoP nonce
// answer: an assertion works once.
func TestEnrolledAgentSignsANewAssertionForTheNonceRetry(t *testing.T) {
	home := t.TempDir()
	var assertions []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/oauth/token") {
			writeJSON(w, 200, map[string]any{"allowed": true})
			return
		}
		_ = r.ParseForm()
		assertions = append(assertions, r.Form.Get("client_assertion"))
		if len(assertions) == 1 {
			w.Header().Set(DPoPNonceHeader, "nonce-1")
			writeJSON(w, 400, map[string]any{"error": "use_dpop_nonce"})
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": "t", "token_type": "DPoP", "expires_in": 3600})
	}))
	defer server.Close()
	writeTestEnrollment(t, home, server.URL, "acme", "default")
	agent, err := NewAgent(AgentConfig{BaseURL: server.URL, OrgID: "acme", Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Authenticate(context.Background()); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(assertions) != 2 || assertions[0] == assertions[1] || assertions[0] == "" {
		t.Errorf("assertions = %d, equal = %v", len(assertions), len(assertions) == 2 && assertions[0] == assertions[1])
	}
}
