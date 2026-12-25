package lumoauth

// Conformance with sdk-contract/env.json: the standard name of each
// environment value, and the names that earlier releases read.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestTwoDifferentEnvironmentValuesGiveOneWarningWithoutTheValues(t *testing.T) {
	const pair = EnvAgentClientSecret + " AGENT_CLIENT_SECRET"
	envConflictsLogged.Delete(pair)
	var out strings.Builder
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })

	t.Setenv(EnvAgentClientSecret, "same-value")
	t.Setenv("AGENT_CLIENT_SECRET", "same-value")
	envValue(EnvAgentClientSecret)
	if out.Len() != 0 {
		t.Fatalf("equal values gave a warning: %s", out.String())
	}
	t.Setenv(EnvAgentClientSecret, "new-value")
	for i := 0; i < 2; i++ {
		if got := envValue(EnvAgentClientSecret); got != "new-value" {
			t.Fatalf("the value is %q", got)
		}
	}
	line := out.String()
	if strings.Count(line, "\n") != 1 || !strings.Contains(line, "level=WARN") ||
		!strings.Contains(line, "used="+EnvAgentClientSecret) || !strings.Contains(line, "remove=AGENT_CLIENT_SECRET") {
		t.Errorf("want one warning with both names, got %q", line)
	}
	if strings.Contains(line, "new-value") || strings.Contains(line, "same-value") {
		t.Errorf("the warning holds a value: %q", line)
	}
}

type envContract struct {
	Names []struct {
		Name   string   `json:"name"`
		Legacy []string `json:"legacy"`
		Secret bool     `json:"secret"`
		ReadBy []string `json:"read_by"`
	} `json:"names"`
	Retired []struct {
		Name string `json:"name"`
	} `json:"retired"`
}

func loadEnvContract(t *testing.T) envContract {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contractDir(t), "env.json"))
	if err != nil {
		t.Fatalf("read env.json: %v", err)
	}
	var contract envContract
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatalf("parse env.json: %v", err)
	}
	return contract
}

// namesRead are the standard names that this SDK reads.
var namesRead = []string{
	EnvBaseURL, EnvOrgID, EnvCustomDomain, EnvAPIKey, EnvClientID, EnvClientSecret, EnvAgentID,
	EnvAgentClientID, EnvAgentClientSecret, EnvAgentPrivateKey, EnvAgentKeyID, EnvAgentAPIKey, EnvAgentProfile,
	EnvHome, EnvAudience, EnvReportUsage,
}

// namesNotRead are names that env.json lists for Go and that this SDK does
// not read, because it does not have their feature. There is none.
var namesNotRead = map[string]string{}

// clearEnv unsets every name of the contract for one test.
func clearEnv(t *testing.T, contract envContract) {
	t.Helper()
	for _, entry := range contract.Names {
		for _, name := range append([]string{entry.Name}, entry.Legacy...) {
			t.Setenv(name, "")
		}
	}
}

func TestContractEnvNames(t *testing.T) {
	contract := loadEnvContract(t)
	read := map[string]bool{}
	for _, name := range namesRead {
		read[name] = true
	}
	listed := map[string]bool{}
	for _, entry := range contract.Names {
		listed[entry.Name] = true
		forGo := false
		for _, sdk := range entry.ReadBy {
			forGo = forGo || sdk == "go"
		}
		if !strings.HasPrefix(entry.Name, "LUMOAUTH_") {
			t.Errorf("%s does not start with LUMOAUTH_", entry.Name)
		}
		switch {
		case forGo && namesNotRead[entry.Name] != "":
			if read[entry.Name] {
				t.Errorf("%s is read, and the test lists it as not read", entry.Name)
			}
		case forGo && !read[entry.Name]:
			t.Errorf("env.json lists %s for Go, and the SDK does not read it", entry.Name)
		case !forGo && read[entry.Name]:
			t.Errorf("the SDK reads %s, and env.json does not list it for Go", entry.Name)
		}
		if !read[entry.Name] {
			if len(legacyEnvNames[entry.Name]) != 0 {
				t.Errorf("%s is not read, and it has legacy names", entry.Name)
			}
			continue
		}
		want := entry.Legacy
		if len(want) == 0 {
			want = nil
		}
		if got := legacyEnvNames[entry.Name]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: legacy names = %v, want %v", entry.Name, got, want)
		}
	}
	for _, name := range namesRead {
		if !listed[name] {
			t.Errorf("the SDK reads %s, and env.json has no entry for it", name)
		}
	}
	for name := range legacyEnvNames {
		if !read[name] {
			t.Errorf("legacy names for %s, which is not a name that the SDK reads", name)
		}
	}
	// A retired name is no legacy name of anything.
	for _, retired := range contract.Retired {
		for name, legacy := range legacyEnvNames {
			for _, old := range legacy {
				if old == retired.Name {
					t.Errorf("%s reads the retired name %s", name, old)
				}
			}
		}
	}
}

func TestContractEnvValueOrder(t *testing.T) {
	contract := loadEnvContract(t)
	clearEnv(t, contract)
	for _, entry := range contract.Names {
		if len(legacyEnvNames[entry.Name]) == 0 {
			if entry.Name == EnvBaseURL {
				// A name without a legacy name: unset, empty, set.
				if envValue(entry.Name) != "" {
					t.Errorf("%s unset: %q", entry.Name, envValue(entry.Name))
				}
				t.Setenv(entry.Name, "https://lumo.example")
				if envValue(entry.Name) != "https://lumo.example" {
					t.Errorf("%s set: %q", entry.Name, envValue(entry.Name))
				}
				t.Setenv(entry.Name, "")
			}
			continue
		}
		legacy := legacyEnvNames[entry.Name]

		// A legacy name alone works.
		for index, name := range legacy {
			t.Setenv(name, "legacy-"+name)
			if got := envValue(entry.Name); got != "legacy-"+legacy[0] && index > 0 {
				t.Errorf("%s: with %v set, the value is %q, want that of the first legacy name", entry.Name, legacy[:index+1], got)
			}
			if index == 0 {
				if got := envValue(entry.Name); got != "legacy-"+name {
					t.Errorf("%s: the legacy name %s alone gives %q", entry.Name, name, got)
				}
			}
		}
		// The second legacy name alone works too.
		if len(legacy) > 1 {
			t.Setenv(legacy[0], "")
			if got := envValue(entry.Name); got != "legacy-"+legacy[1] {
				t.Errorf("%s: the legacy name %s alone gives %q", entry.Name, legacy[1], got)
			}
			t.Setenv(legacy[0], "legacy-"+legacy[0])
		}
		// An empty standard name falls back to the legacy name.
		t.Setenv(entry.Name, "")
		if got := envValue(entry.Name); got != "legacy-"+legacy[0] {
			t.Errorf("%s empty: %q, want the legacy value", entry.Name, got)
		}
		// The standard name wins when both are set.
		t.Setenv(entry.Name, "standard")
		if got := envValue(entry.Name); got != "standard" {
			t.Errorf("%s: with both set, the value is %q, want the standard one", entry.Name, got)
		}
		for _, name := range append([]string{entry.Name}, legacy...) {
			t.Setenv(name, "")
		}
	}
}

// The constructors read the names through envValue: a legacy name alone
// works, the standard name wins, and an argument wins over both.
func TestEnvNamesInConstructors(t *testing.T) {
	contract := loadEnvContract(t)

	t.Run("New: organization and API key", func(t *testing.T) {
		clearEnv(t, contract)
		t.Setenv("LUMO_ORG_ID", "legacy-org")
		t.Setenv(EnvAPIKey, "lmk_env")
		client, err := New()
		if err != nil || client.OrgID() != "legacy-org" {
			t.Fatalf("legacy alone: %v, %v", client, err)
		}
		t.Setenv(EnvOrgID, "standard-org")
		if client, _ := New(); client.OrgID() != "standard-org" {
			t.Errorf("standard and legacy: org = %q", client.OrgID())
		}
		if client, _ := New(WithOrgID("option-org")); client.OrgID() != "option-org" {
			t.Errorf("an option: org = %q", client.OrgID())
		}
		t.Setenv(EnvOrgID, "")
		if client, _ := New(); client.OrgID() != "legacy-org" {
			t.Errorf("empty standard: org = %q", client.OrgID())
		}
	})

	t.Run("New: client credentials as a pair", func(t *testing.T) {
		clearEnv(t, contract)
		t.Setenv(EnvOrgID, "acme-corp")
		// One half alone is not a credential.
		t.Setenv(EnvClientID, "env-app")
		var cerr *ConfigError
		if _, err := New(); !errors.As(err, &cerr) {
			t.Fatalf("a client ID alone: %v", err)
		}
		// A retired name is not a credential.
		t.Setenv("LUMOAUTH_SECRET_KEY", "retired-name")
		if _, err := New(); !errors.As(err, &cerr) {
			t.Fatalf("LUMOAUTH_SECRET_KEY was read as the client secret: %v", err)
		}
		t.Setenv("LUMO_CLIENT_SECRET", "legacy-secret")
		client, err := New()
		if err != nil || client.Auth.clientID != "env-app" || client.Auth.clientSecret != "legacy-secret" {
			t.Fatalf("the pair: %v", err)
		}
		t.Setenv(EnvClientSecret, "standard-secret")
		if client, _ := New(); client.Auth.clientSecret != "standard-secret" {
			t.Errorf("standard wins: %q", client.Auth.clientSecret)
		}
		// The option wins, with both of its values.
		client, _ = New(WithClientCredentials("option-app", "option-secret"))
		if client.Auth.clientID != "option-app" || client.Auth.clientSecret != "option-secret" {
			t.Errorf("option: %q %q", client.Auth.clientID, client.Auth.clientSecret)
		}
	})

	t.Run("NewAgent: client ID and secret", func(t *testing.T) {
		clearEnv(t, contract)
		t.Setenv(EnvOrgID, "acme-corp")
		t.Setenv("AGENT_CLIENT_ID", "legacy-agent")
		t.Setenv("AGENT_CLIENT_SECRET", "legacy-secret")
		agent, err := NewAgent(AgentConfig{})
		if err != nil || agent.ClientID() != "legacy-agent" || agent.clientSecret != "legacy-secret" {
			t.Fatalf("legacy alone: %v", err)
		}
		t.Setenv(EnvAgentClientID, "standard-agent")
		t.Setenv(EnvAgentClientSecret, "standard-secret")
		agent, _ = NewAgent(AgentConfig{})
		if agent.ClientID() != "standard-agent" || agent.clientSecret != "standard-secret" {
			t.Errorf("standard wins: %q", agent.ClientID())
		}
		agent, _ = NewAgent(AgentConfig{ClientID: "config-agent", ClientSecret: "config-secret"})
		if agent.ClientID() != "config-agent" || agent.clientSecret != "config-secret" {
			t.Errorf("config wins: %q", agent.ClientID())
		}
	})

	t.Run("NewAgent: private key and key ID", func(t *testing.T) {
		clearEnv(t, contract)
		signer, err := GenerateClientAssertionSigner("ES256", "ignored")
		if err != nil {
			t.Fatal(err)
		}
		pem, err := signer.PrivateKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvOrgID, "acme-corp")
		t.Setenv(EnvAgentClientID, "agt_1")
		t.Setenv("AGENT_PRIVATE_KEY", pem)
		t.Setenv("AGENT_KEY_ID", "legacy-kid")
		agent, err := NewAgent(AgentConfig{})
		if err != nil || agent.assertion == nil || agent.assertion.KeyID() != "legacy-kid" {
			t.Fatalf("legacy alone: %v", err)
		}
		t.Setenv(EnvAgentKeyID, "standard-kid")
		if agent, _ := NewAgent(AgentConfig{}); agent.assertion.KeyID() != "standard-kid" {
			t.Errorf("standard wins: %q", agent.assertion.KeyID())
		}
	})

	t.Run("NewWebAuth: the application of the environment", func(t *testing.T) {
		clearEnv(t, contract)
		base := WebConfig{Organization: "acme-corp", SessionSecret: strings.Repeat("s", 32)}
		var cerr *ConfigError
		if _, err := NewWebAuth(base); !errors.As(err, &cerr) || !strings.Contains(err.Error(), EnvClientID) {
			t.Fatalf("no client ID: %v", err)
		}
		t.Setenv("LUMO_CLIENT_ID", "legacy-app")
		t.Setenv("LUMO_CLIENT_SECRET", "legacy-secret")
		auth, err := NewWebAuth(base)
		if err != nil || auth.cfg.ClientID != "legacy-app" || auth.cfg.ClientSecret != "legacy-secret" {
			t.Fatalf("legacy alone: %v", err)
		}
		t.Setenv(EnvClientID, "standard-app")
		t.Setenv(EnvClientSecret, "standard-secret")
		auth, _ = NewWebAuth(base)
		if auth.cfg.ClientID != "standard-app" || auth.cfg.ClientSecret != "standard-secret" {
			t.Errorf("standard wins: %q", auth.cfg.ClientID)
		}
		// A client ID in code never gets the secret of the environment.
		explicit := base
		explicit.ClientID = "public-app"
		auth, _ = NewWebAuth(explicit)
		if auth.cfg.ClientID != "public-app" || auth.cfg.ClientSecret != "" {
			t.Errorf("a client ID in code: %q with the secret %q", auth.cfg.ClientID, auth.cfg.ClientSecret)
		}
	})

	t.Run("NewDelegationChainForApplication: the application of the environment", func(t *testing.T) {
		clearEnv(t, contract)
		agent, err := NewAgent(AgentConfig{BaseURL: "https://lumo.test", OrgID: "acme-corp", ClientID: "agt_1", ClientSecret: "s"})
		if err != nil {
			t.Fatal(err)
		}
		app := DelegationApplication{RedirectURI: "https://app.example.com/callback"}
		var cerr *ConfigError
		if _, err := NewDelegationChainForApplication(agent, app); !errors.As(err, &cerr) {
			t.Fatalf("no client ID: %v", err)
		}
		t.Setenv(EnvClientID, "env-app")
		t.Setenv(EnvClientSecret, "env-secret")
		chain, err := NewDelegationChainForApplication(agent, app)
		if err != nil || chain.app.ClientID != "env-app" || chain.app.ClientSecret != "env-secret" {
			t.Fatalf("from the environment: %v", err)
		}
		app.ClientID = "public-app"
		chain, _ = NewDelegationChainForApplication(agent, app)
		if chain.app.ClientID != "public-app" || chain.app.ClientSecret != "" {
			t.Errorf("a client ID in code: %q with the secret %q", chain.app.ClientID, chain.app.ClientSecret)
		}
	})

	t.Run("AttestWorkload: the agent ID", func(t *testing.T) {
		clearEnv(t, contract)
		var paths []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			writeJSON(w, 200, map[string]any{"access_token": "tok", "token_type": "Bearer", "expires_in": 60})
		}))
		defer server.Close()
		t.Setenv(EnvAgentID, "agt_env")
		opts := AttestWorkloadOptions{BaseURL: server.URL, OrgID: "acme-corp", AttestationToken: "a.b.c"}
		if _, err := AttestWorkload(context.Background(), opts); err != nil {
			t.Fatalf("AttestWorkload: %v", err)
		}
		opts.AgentID = "agt_option"
		if _, err := AttestWorkload(context.Background(), opts); err != nil {
			t.Fatalf("AttestWorkload: %v", err)
		}
		if len(paths) != 2 || !strings.Contains(paths[0], "agt_env") || !strings.Contains(paths[1], "agt_option") {
			t.Errorf("paths = %v", paths)
		}
	})
}

// The environment is read in one place, and the documentation shows the
// standard names only.
func TestEnvIsReadInOnePlaceAndDocumentedByStandardNames(t *testing.T) {
	contract := loadEnvContract(t)
	var oldNames []string
	for _, entry := range contract.Names {
		oldNames = append(oldNames, entry.Legacy...)
	}
	for _, entry := range contract.Retired {
		oldNames = append(oldNames, entry.Name)
	}
	if len(oldNames) < 8 {
		t.Fatalf("%d legacy names in env.json", len(oldNames))
	}
	// A legacy name as a whole word: AGENT_CLIENT_ID is not a match inside
	// LUMOAUTH_AGENT_CLIENT_ID.
	patterns := map[string]*regexp.Regexp{}
	for _, name := range oldNames {
		patterns[name] = regexp.MustCompile(`(^|[^A-Z0-9_])` + regexp.QuoteMeta(name) + `($|[^A-Z0-9_])`)
	}
	reads := regexp.MustCompile(`\bos\.(Getenv|LookupEnv|Environ|ExpandEnv)\(`)

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "README.md")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		isTest := strings.HasSuffix(file, "_test.go") && file != "example_test.go"
		for number, line := range strings.Split(string(raw), "\n") {
			code := line
			if index := strings.Index(code, "//"); index >= 0 {
				code = code[:index]
			}
			// doc.go holds one block comment and the package clause.
			if strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") && file != "env.go" && file != "doc.go" && reads.MatchString(code) {
				t.Errorf("%s:%d reads the environment outside env.go: %s", file, number+1, strings.TrimSpace(line))
			}
			if isTest || file == "env.go" {
				continue
			}
			for name, pattern := range patterns {
				if pattern.MatchString(line) {
					t.Errorf("%s:%d shows the legacy name %s: %s", file, number+1, name, strings.TrimSpace(line))
				}
			}
		}
	}
}
