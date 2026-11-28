package lumoauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mcpFixture is a fake LumoAuth (token endpoint) and a fake MCP server.
type mcpFixture struct {
	lumo, mcp *httptest.Server
	agent     *Agent

	mu            sync.Mutex
	exchanges     []string // the resource of each token exchange
	issued        int
	mcpRequests   []*http.Request
	mcpBodies     []string
	metadataHits  int
	refuseTokens  map[string]bool
	metadata      map[string]any
	requireDPoP   bool
	nonceRequired bool
	boundTokens   bool
}

func newMCPFixture(t *testing.T, dpop *DPoPSigner) *mcpFixture {
	t.Helper()
	f := &mcpFixture{refuseTokens: map[string]bool{}}
	f.lumo = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.PostForm.Get("grant_type") {
		case "client_credentials":
			writeJSON(w, 200, map[string]any{"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600})
		case GrantTypeTokenExchange:
			f.exchanges = append(f.exchanges, r.PostForm.Get("resource"))
			f.issued++
			token := fmt.Sprintf("mcp-token-%d", f.issued)
			tokenType := "Bearer"
			if f.boundTokens {
				// A JWT-shaped token with cnf.jkt: DPoPBound reads only its claims.
				claims, _ := json.Marshal(map[string]any{"cnf": map[string]any{"jkt": dpop.Thumbprint()}, "n": f.issued})
				token = b64url([]byte(`{"alg":"RS256"}`)) + "." + b64url(claims) + ".sig"
				tokenType = "DPoP"
			}
			writeJSON(w, 200, map[string]any{"access_token": token, "token_type": tokenType, "expires_in": 300})
		default:
			writeJSON(w, 400, map[string]any{"error": "unsupported_grant_type"})
		}
	}))
	t.Cleanup(f.lumo.Close)
	issuer := f.lumo.URL + "/orgs/acme-corp/api/v1"

	f.mcp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path == "/.well-known/oauth-protected-resource/mcp" {
			f.metadataHits++
			metadata := f.metadata
			if metadata == nil {
				metadata = map[string]any{"resource": f.mcp.URL + "/mcp", "authorization_servers": []string{issuer}}
			}
			writeJSON(w, 200, metadata)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mcpRequests = append(f.mcpRequests, r.Clone(r.Context()))
		f.mcpBodies = append(f.mcpBodies, string(body))
		challenge := `Bearer resource_metadata="` + f.mcp.URL + `/.well-known/oauth-protected-resource/mcp", scope="invoices:read"`
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		switch {
		case token == "" || f.refuseTokens[token]:
			w.Header().Set("WWW-Authenticate", challenge)
			writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		case f.requireDPoP && (scheme != DPoPTokenType || r.Header.Get(DPoPHeader) == ""):
			writeJSON(w, 401, map[string]any{"error": "invalid_token", "error_description": "DPoP needed"})
		case f.nonceRequired:
			proof, _ := decodeJWTPayload(r.Header.Get(DPoPHeader))
			if proof["nonce"] != "mcp-nonce-1" {
				w.Header().Set(DPoPNonceHeader, "mcp-nonce-1")
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256"`)
				writeJSON(w, 401, map[string]any{"error": "use_dpop_nonce"})
				return
			}
			fallthrough
		default:
			writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"ok": true}})
		}
	}))
	t.Cleanup(f.mcp.Close)

	agent, err := NewAgent(AgentConfig{BaseURL: f.lumo.URL, OrgID: "acme-corp", ClientID: "agt_1", ClientSecret: "s", DPoP: dpop})
	if err != nil {
		t.Fatal(err)
	}
	f.agent = agent
	return f
}

func (f *mcpFixture) post(t *testing.T, transport *MCPTransport, path, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.mcp.URL+path, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := transport.Client().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = resp.Body.Close()
	return resp
}

func (f *mcpFixture) authorizations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.mcpRequests {
		out = append(out, r.Header.Get("Authorization"))
	}
	return out
}

func TestMCPTransportWithAConfiguredResource(t *testing.T) {
	f := newMCPFixture(t, nil)
	transport, err := NewMCPTransport(f.agent, MCPTransportOptions{Resource: f.mcp.URL + "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	transport.now = func() time.Time { return clock }

	if resp := f.post(t, transport, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	f.post(t, transport, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if got := f.authorizations(); len(got) != 2 || got[0] != "Bearer mcp-token-1" || got[1] != "Bearer mcp-token-1" {
		t.Errorf("Authorization headers = %v (the token is kept)", got)
	}
	if len(f.exchanges) != 1 || f.exchanges[0] != f.mcp.URL+"/mcp" {
		t.Errorf("token exchanges for %v", f.exchanges)
	}

	// 300 s tokens are renewed 60 s before they expire.
	clock = clock.Add(241 * time.Second)
	f.post(t, transport, "/mcp", `{}`)
	if got := f.authorizations(); got[2] != "Bearer mcp-token-2" {
		t.Errorf("after 241 s: %v", got)
	}

	// Another address of the same origin and an address elsewhere get no token.
	f.post(t, transport, "/other", `{}`)
	if got := f.authorizations(); got[3] != "" {
		t.Errorf("a path outside the resource got %q", got[3])
	}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("another server got the MCP token")
		}
		w.WriteHeader(204)
	}))
	defer elsewhere.Close()
	req, _ := http.NewRequest(http.MethodGet, elsewhere.URL+"/mcp", nil)
	resp, err := transport.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestMCPTransportLearnsTheResource(t *testing.T) {
	f := newMCPFixture(t, nil)
	transport, err := NewMCPTransport(f.agent, MCPTransportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	if resp := f.post(t, transport, "/mcp", body); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := f.authorizations(); len(got) != 2 || got[0] != "" || got[1] != "Bearer mcp-token-1" {
		t.Errorf("Authorization headers = %v", got)
	}
	if f.mcpBodies[1] != body {
		t.Errorf("the retry sent %q, want the same body", f.mcpBodies[1])
	}
	if transport.Resource() != f.mcp.URL+"/mcp" || f.exchanges[0] != f.mcp.URL+"/mcp" {
		t.Errorf("resource %q, exchanges %v", transport.Resource(), f.exchanges)
	}
	f.post(t, transport, "/mcp", body)
	if f.metadataHits != 1 || len(f.authorizations()) != 3 {
		t.Errorf("metadata read %d times, %d MCP requests", f.metadataHits, len(f.authorizations()))
	}
}

func TestMCPTransportRetriesOnceWithANewToken(t *testing.T) {
	f := newMCPFixture(t, nil)
	transport, _ := NewMCPTransport(f.agent, MCPTransportOptions{Resource: f.mcp.URL + "/mcp"})
	f.post(t, transport, "/mcp", `{}`)

	// The server refuses the kept token: one new token, one retry.
	f.refuseTokens["mcp-token-1"] = true
	if resp := f.post(t, transport, "/mcp", `{"id":2}`); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := f.authorizations(); got[2] != "Bearer mcp-token-2" || f.mcpBodies[2] != `{"id":2}` {
		t.Errorf("retry = %v %q", got, f.mcpBodies[2])
	}

	// A server that refuses every token: one retry, then its 401.
	f.refuseTokens["mcp-token-2"], f.refuseTokens["mcp-token-3"] = true, true
	before := len(f.authorizations())
	if resp := f.post(t, transport, "/mcp", `{}`); resp.StatusCode != 401 {
		t.Fatalf("status %d, want the server's 401", resp.StatusCode)
	}
	if n := len(f.authorizations()) - before; n != 2 {
		t.Errorf("%d attempts, want 2", n)
	}
}

func TestMCPTransportRefusesUntrustedMetadata(t *testing.T) {
	cases := map[string]func(f *mcpFixture) map[string]any{
		"a resource on another origin": func(f *mcpFixture) map[string]any {
			return map[string]any{"resource": "https://bank.example/mcp", "authorization_servers": []string{f.lumo.URL + "/orgs/acme-corp/api/v1"}}
		},
		"another organization": func(f *mcpFixture) map[string]any {
			return map[string]any{"resource": f.mcp.URL + "/mcp", "authorization_servers": []string{f.lumo.URL + "/orgs/globex/api/v1"}}
		},
		"no resource": func(f *mcpFixture) map[string]any {
			return map[string]any{"authorization_servers": []string{f.lumo.URL + "/orgs/acme-corp/api/v1"}}
		},
	}
	for name, metadata := range cases {
		t.Run(name, func(t *testing.T) {
			f := newMCPFixture(t, nil)
			f.metadata = metadata(f)
			transport, _ := NewMCPTransport(f.agent, MCPTransportOptions{})
			req, _ := http.NewRequest(http.MethodPost, f.mcp.URL+"/mcp", strings.NewReader(`{}`))
			_, err := transport.Client().Do(req)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("err = %v, want a validation error", err)
			}
			if len(f.exchanges) != 0 || len(f.authorizations()) != 1 {
				t.Errorf("no token may be fetched or sent: exchanges %v, requests %v", f.exchanges, f.authorizations())
			}
		})
	}

	t.Run("a configured resource that the server does not have", func(t *testing.T) {
		f := newMCPFixture(t, nil)
		transport, _ := NewMCPTransport(f.agent, MCPTransportOptions{Resource: f.mcp.URL + "/mcp/v2"})
		// Outside /mcp/v2: sent without a token, the 401 comes back as it is.
		if resp := f.post(t, transport, "/mcp", `{}`); resp.StatusCode != 401 || f.metadataHits != 0 {
			t.Fatalf("status %d, metadata read %d times", resp.StatusCode, f.metadataHits)
		}
		// The token for /mcp/v2 is refused; the metadata names /mcp.
		f.refuseTokens["mcp-token-1"] = true
		if _, err := transport.Client().Post(f.mcp.URL+"/mcp/v2", "application/json", strings.NewReader(`{}`)); err != nil {
			// The server answers 401 with metadata for /mcp: a configuration error.
			if !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want ErrConfig", err)
			}
			return
		}
		t.Fatal("expected an error")
	})

	t.Run("an http metadata address outside loopback", func(t *testing.T) {
		if err := checkMetadataURL("http://mcp.example.com/.well-known/oauth-protected-resource"); !errors.Is(err, ErrValidation) {
			t.Errorf("err = %v", err)
		}
		if err := checkMetadataURL("http://127.0.0.1:3000/.well-known/oauth-protected-resource/mcp"); err != nil {
			t.Errorf("loopback: %v", err)
		}
	})
}

func TestMCPTransportWithDPoP(t *testing.T) {
	signer, err := NewDPoPSigner()
	if err != nil {
		t.Fatal(err)
	}
	f := newMCPFixture(t, signer)
	f.boundTokens, f.requireDPoP, f.nonceRequired = true, true, true
	transport, _ := NewMCPTransport(f.agent, MCPTransportOptions{Resource: f.mcp.URL + "/mcp"})

	if resp := f.post(t, transport, "/mcp", `{"id":1}`); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(f.mcpRequests) != 2 {
		t.Fatalf("%d MCP requests, want 2 (one nonce retry)", len(f.mcpRequests))
	}
	for i, r := range f.mcpRequests {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		proof, _ := decodeJWTPayload(r.Header.Get(DPoPHeader))
		if scheme != DPoPTokenType || proof["htu"] != f.mcp.URL+"/mcp" || proof["htm"] != "POST" || proof["ath"] != DPoPAccessTokenHash(token) {
			t.Errorf("request %d: scheme %q proof %v", i, scheme, proof)
		}
		if i == 1 && proof["nonce"] != "mcp-nonce-1" {
			t.Errorf("the retry's proof has nonce %v", proof["nonce"])
		}
	}
	if f.issued != 1 {
		t.Errorf("%d tokens issued; a nonce retry keeps the token", f.issued)
	}
}

func TestMCPTransportConfiguration(t *testing.T) {
	if _, err := NewMCPTransport(nil, MCPTransportOptions{}); !errors.Is(err, ErrConfig) {
		t.Errorf("no agent: %v", err)
	}
	f := newMCPFixture(t, nil)
	if _, err := NewMCPTransport(f.agent, MCPTransportOptions{Resource: "mcp_123"}); !errors.Is(err, ErrValidation) {
		t.Errorf("a server ID instead of a URI: %v", err)
	}
	if got := challengeParameter(`Bearer error="invalid_token", resource_metadata="https://m/.well-known/x", scope="a b"`, "resource_metadata"); got != "https://m/.well-known/x" {
		t.Errorf("challengeParameter = %q", got)
	}
	if got := challengeParameter(`Bearer xresource_metadata="https://evil"`, "resource_metadata"); got != "" {
		t.Errorf("challengeParameter matched inside another name: %q", got)
	}
}
