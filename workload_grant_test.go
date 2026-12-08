package lumoauth

// Workload Authorization Grant (draft-carleton-workload-authz-grant-02).
//
// Two calls: an agent asks LumoAuth for a grant that names it at another
// authorization server (RequestWorkloadGrant), and a grant is presented at a
// token endpoint for an access token (RedeemWorkloadGrant).
//
// The vector tests run sdk-contract/vectors/workload-grant.json through the
// SDK. They are skipped when the contract is not checked out next to sdk-go
// (LUMO_SDK_CONTRACT overrides). The behaviour tests below them need no
// contract.
//
// Every test sends its requests through grantTransport, a mocked transport
// with a queue of answers, so a call to another authorization server
// (https://auth.tickets.example) is seen as it would leave the process.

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
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	grantBase      = "https://app.lumoauth.dev"
	grantOrg       = "acme-corp"
	grantTokenURL  = grantBase + "/orgs/" + grantOrg + "/api/v1/oauth/token"
	grantAudience  = "https://auth.tickets.example"
	grantResource  = "https://tickets.example/mcp"
	grantElsewhere = "https://auth.tickets.example/oauth/token"
	grantValue     = "GRANT.JWT.VALUE"
)

func grantAnswerBody() map[string]any {
	return map[string]any{
		"access_token":      grantValue,
		"issued_token_type": "urn:ietf:params:oauth:token-type:wag",
		"token_type":        "N_A",
		"expires_in":        300,
		"scope":             "tickets:read tickets:write",
	}
}

func grantTokenBody() map[string]any {
	return map[string]any{"access_token": "at-resource", "token_type": "Bearer", "expires_in": 900, "scope": "tickets:read"}
}

// ── The mocked transport ──────────────────────────────────────────────

// grantCall is one request as it left the client.
type grantCall struct {
	Method string
	URL    string
	Header http.Header
	Form   url.Values
}

// grantAnswer is one queued answer.
type grantAnswer struct {
	Status int
	Body   any
	Header map[string]string
}

// grantTransport records every request and answers from a queue. A request
// that finds the queue empty fails the test.
type grantTransport struct {
	t     *testing.T
	mu    sync.Mutex
	calls []grantCall
	queue []grantAnswer
}

func (g *grantTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		raw, _ = io.ReadAll(req.Body)
	}
	form, _ := url.ParseQuery(string(raw))

	g.mu.Lock()
	g.calls = append(g.calls, grantCall{Method: req.Method, URL: req.URL.String(), Header: req.Header.Clone(), Form: form})
	var answer grantAnswer
	if len(g.queue) == 0 {
		g.t.Errorf("unexpected request %s %s: no answer is queued", req.Method, req.URL)
		answer = grantAnswer{Status: http.StatusInternalServerError, Body: map[string]any{"error": "server_error"}}
	} else {
		answer, g.queue = g.queue[0], g.queue[1:]
	}
	g.mu.Unlock()

	recorder := httptest.NewRecorder()
	for name, value := range answer.Header {
		recorder.Header().Set(name, value)
	}
	if answer.Body == nil {
		recorder.WriteHeader(answer.Status)
	} else {
		writeJSON(recorder, answer.Status, answer.Body)
	}
	resp := recorder.Result()
	resp.Request = req
	return resp, nil
}

// add queues answers; ok and refusal build the usual ones.
func (g *grantTransport) add(answers ...grantAnswer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.queue = append(g.queue, answers...)
}

func grantOK(body any) grantAnswer { return grantAnswer{Status: 200, Body: body} }

func grantNonceChallenge(nonce string) grantAnswer {
	return grantAnswer{Status: 400, Body: map[string]any{"error": "use_dpop_nonce"}, Header: map[string]string{DPoPNonceHeader: nonce}}
}

func (g *grantTransport) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}

func (g *grantTransport) call(t *testing.T, index int) grantCall {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if index < 0 {
		index += len(g.calls)
	}
	if index < 0 || index >= len(g.calls) {
		t.Fatalf("call %d was not made (%d calls)", index, len(g.calls))
	}
	return g.calls[index]
}

func (g *grantTransport) last(t *testing.T) grantCall {
	t.Helper()
	return g.call(t, -1)
}

// grantClient is a client on the platform host. An API key is configured,
// and neither call may send it.
func grantClient(t *testing.T, opts ...Option) (*Client, *grantTransport) {
	t.Helper()
	t.Setenv(EnvCustomDomain, "")
	transport := &grantTransport{t: t}
	base := []Option{
		WithBaseURL(grantBase), WithOrgID(grantOrg), WithAPIKey("lmk_secret"),
		WithHTTPClient(&http.Client{Transport: transport}),
	}
	client, err := New(append(base, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client, transport
}

// grantAgent is a credentialed agent client on the platform host.
func grantAgent(t *testing.T, dpop *DPoPSigner) (*Agent, *grantTransport) {
	t.Helper()
	for _, name := range []string{EnvBaseURL, EnvOrgID, EnvCustomDomain, EnvAgentClientID, EnvAgentClientSecret, EnvAgentPrivateKey} {
		t.Setenv(name, "")
	}
	transport := &grantTransport{t: t}
	agent, err := NewAgent(AgentConfig{
		BaseURL: grantBase, OrgID: grantOrg, ClientID: "agt_client", ClientSecret: "agt_secret",
		HTTPClient: &http.Client{Transport: transport}, DPoP: dpop,
	})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	return agent, transport
}

// grantForm is a form as a flat map; a field that was sent twice fails.
func grantForm(t *testing.T, form url.Values) map[string]string {
	t.Helper()
	flat := map[string]string{}
	for name, values := range form {
		if len(values) != 1 {
			t.Errorf("form field %s was sent %d times", name, len(values))
		}
		flat[name] = values[0]
	}
	return flat
}

func assertGrantForm(t *testing.T, call grantCall, want map[string]string) {
	t.Helper()
	if got := grantForm(t, call.Form); !reflect.DeepEqual(got, want) {
		t.Errorf("form = %v, want %v", got, want)
	}
}

func assertGrantCallAt(t *testing.T, call grantCall, wantURL string) {
	t.Helper()
	if call.Method != http.MethodPost || call.URL != wantURL {
		t.Errorf("request = %s %s, want POST %s", call.Method, call.URL, wantURL)
	}
}

// assertNoCredentials: the subject token or the grant is the only
// credential of the call.
func assertNoCredentials(t *testing.T, call grantCall) {
	t.Helper()
	for _, name := range []string{"Authorization", "X-API-Key"} {
		if call.Header.Get(name) != "" {
			t.Errorf("the request carries a %s header", name)
		}
	}
	for _, field := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if _, sent := call.Form[field]; sent {
			t.Errorf("the request carries the form field %s", field)
		}
	}
}

func assertTokenAnswer(t *testing.T, token *TokenResponse, want map[string]any) {
	t.Helper()
	got := map[string]any{"access_token": token.AccessToken, "token_type": token.TokenType, "expires_in": token.ExpiresIn, "scope": token.Scope}
	if !equalJSON(got, want) {
		t.Errorf("token = %v, want %v", got, want)
	}
	if token.RefreshToken != "" {
		t.Error("a redeemed grant never gives a refresh token")
	}
}

// ── The contract ──────────────────────────────────────────────────────

type workloadGrantVector struct {
	Constants map[string]struct {
		Value string            `json:"value"`
		Names map[string]string `json:"names"`
	} `json:"constants"`
	Methods map[string]struct {
		Auth  map[string]string `json:"auth"`
		Agent map[string]string `json:"agent"`
	} `json:"methods"`
	Cases map[string]struct {
		Input struct {
			SubjectToken  string   `json:"subject_token"`
			Audience      string   `json:"audience"`
			Scopes        []string `json:"scopes"`
			Assertion     string   `json:"assertion"`
			Resource      string   `json:"resource"`
			TokenEndpoint string   `json:"token_endpoint"`
		} `json:"input"`
		URL    string            `json:"url"`
		Form   map[string]string `json:"form"`
		Answer map[string]any    `json:"answer"`
		Result struct {
			Grant     string  `json:"grant"`
			ExpiresIn *int    `json:"expires_in"`
			Scope     *string `json:"scope"`
			Audience  string  `json:"audience"`
		} `json:"result"`
	} `json:"cases"`
	RefusedAnswers []struct {
		Why    string         `json:"why"`
		Answer map[string]any `json:"answer"`
	} `json:"refused_answers_of_request"`
	TokenEndpoints struct {
		Accepted []string `json:"accepted"`
		Refused  []string `json:"refused"`
	} `json:"token_endpoints"`
}

func loadWorkloadGrantVector(t *testing.T) *workloadGrantVector {
	t.Helper()
	var vector workloadGrantVector
	loadContract(t, contractDir(t), "vectors/workload-grant.json", &vector)
	if len(vector.Constants) == 0 || len(vector.Methods) == 0 || len(vector.Cases) == 0 ||
		len(vector.RefusedAnswers) == 0 || len(vector.TokenEndpoints.Accepted) == 0 || len(vector.TokenEndpoints.Refused) == 0 {
		t.Fatal("the workload grant vector has an empty list")
	}
	return &vector
}

func TestWorkloadGrantConstantsMatchTheContract(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	constants := map[string]string{
		"WorkloadGrantTokenType":     WorkloadGrantTokenType,
		"WorkloadGrantAssertionType": WorkloadGrantAssertionType,
		"GrantTypeJWTBearer":         GrantTypeJWTBearer,
		"WorkloadGrantProfile":       WorkloadGrantProfile,
	}
	for key, spec := range vector.Constants {
		got, ok := constants[spec.Names["go"]]
		if !ok {
			t.Errorf("%s: constant %s is not defined in workload_grant.go", key, spec.Names["go"])
			continue
		}
		if got != spec.Value {
			t.Errorf("%s: %s = %q, contract %q", key, spec.Names["go"], got, spec.Value)
		}
	}
	if len(constants) != len(vector.Constants) {
		t.Errorf("workload_grant.go defines %d constants, the contract %d", len(constants), len(vector.Constants))
	}
}

// The contract names the methods as Auth.X (the auth namespace of a Client)
// and Agent.X (the credentialed agent client).
func TestWorkloadGrantMethodsOfTheContract(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	owners := map[string]reflect.Type{
		"Auth":  reflect.TypeOf((&Client{}).Auth),
		"Agent": reflect.TypeOf(&Agent{}),
	}
	for call, spec := range vector.Methods {
		for _, name := range []string{spec.Auth["go"], spec.Agent["go"]} {
			owner, method, found := strings.Cut(name, ".")
			if !found || owners[owner] == nil {
				t.Errorf("%s: the contract names %q, which this test cannot place", call, name)
				continue
			}
			if _, ok := owners[owner].MethodByName(method); !ok {
				t.Errorf("%s: %s has no method %s", call, owners[owner], method)
			}
		}
	}
}

func TestWorkloadGrantCapabilityIsClaimed(t *testing.T) {
	var features struct {
		SDKs map[string]struct {
			Capabilities []string `json:"capabilities"`
		} `json:"sdks"`
	}
	loadContract(t, contractDir(t), "features.json", &features)
	for _, capability := range features.SDKs["go"].Capabilities {
		if capability == "workload_authorization_grant" {
			return
		}
	}
	t.Error("features.json does not list workload_authorization_grant for go")
}

func TestRequestWorkloadGrantSendsTheFormOfTheContract(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	for _, name := range []string{"request", "request_with_scopes"} {
		t.Run(name, func(t *testing.T) {
			spec, ok := vector.Cases[name]
			if !ok {
				t.Fatalf("the vector has no case %s", name)
			}
			client, transport := grantClient(t)
			transport.add(grantOK(spec.Answer))

			grant, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
				SubjectToken: spec.Input.SubjectToken,
				Audience:     spec.Input.Audience,
				Scopes:       spec.Input.Scopes,
			})
			if err != nil {
				t.Fatalf("RequestWorkloadGrant: %v", err)
			}

			call := transport.last(t)
			assertGrantCallAt(t, call, grantTokenURL)
			assertGrantForm(t, call, spec.Form)
			assertNoCredentials(t, call)
			// "Nothing" in the contract is the zero value here.
			want := WorkloadGrant{Grant: spec.Result.Grant, Audience: spec.Result.Audience}
			if spec.Result.ExpiresIn != nil {
				want.ExpiresIn = *spec.Result.ExpiresIn
			}
			if spec.Result.Scope != nil {
				want.Scope = *spec.Result.Scope
			}
			if *grant != want {
				t.Errorf("grant = %+v / %q, want %+v / %q", *grant, grant.Grant, want, want.Grant)
			}
		})
	}
}

func TestAnAnswerThatIsNotAGrantIsNeverReturnedAsOne(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	for _, entry := range vector.RefusedAnswers {
		t.Run(entry.Why, func(t *testing.T) {
			client, transport := grantClient(t)
			transport.add(grantOK(entry.Answer))

			grant, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
				SubjectToken: "AGENT_ACCESS_TOKEN", Audience: grantAudience,
			})
			if !errors.Is(err, ErrValidation) {
				t.Errorf("err = %v, want a validation error", err)
			}
			if grant != nil {
				t.Error("an answer that is not a grant was returned as one")
			}
			if value, _ := entry.Answer["access_token"].(string); value != "" && err != nil && strings.Contains(err.Error(), value) {
				t.Error("the error message shows the token of the answer")
			}
			if transport.count() != 1 {
				t.Errorf("%d requests, want 1", transport.count())
			}
		})
	}
}

func TestRedeemWorkloadGrantSendsTheFormOfTheContract(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	spec := vector.Cases["redeem"]
	client, transport := grantClient(t)
	transport.add(grantOK(spec.Answer))

	token, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: spec.Input.Assertion, Resource: spec.Input.Resource,
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}

	call := transport.last(t)
	assertGrantCallAt(t, call, grantTokenURL)
	assertGrantForm(t, call, spec.Form)
	assertNoCredentials(t, call)
	assertTokenAnswer(t, token, spec.Answer)
}

func TestRedeemWorkloadGrantAtAnotherAuthorizationServer(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	spec := vector.Cases["redeem_elsewhere"]
	client, transport := grantClient(t)
	transport.add(grantOK(spec.Answer))

	token, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion:     spec.Input.Assertion,
		Resource:      spec.Input.Resource,
		Scopes:        spec.Input.Scopes,
		TokenEndpoint: spec.Input.TokenEndpoint,
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}

	call := transport.last(t)
	assertGrantCallAt(t, call, spec.URL)
	assertGrantForm(t, call, spec.Form)
	assertNoCredentials(t, call)
	assertTokenAnswer(t, token, spec.Answer)
	if transport.count() != 1 {
		t.Errorf("%d requests, want 1", transport.count())
	}
}

func TestWorkloadGrantTokenEndpointsOfTheContract(t *testing.T) {
	vector := loadWorkloadGrantVector(t)
	ctx := context.Background()
	client, transport := grantClient(t)

	for _, endpoint := range vector.TokenEndpoints.Accepted {
		transport.add(grantOK(grantTokenBody()))
		_, err := client.Auth.RedeemWorkloadGrant(ctx, RedeemWorkloadGrantParams{
			Assertion: grantValue, Resource: grantResource, TokenEndpoint: endpoint,
		})
		if err != nil {
			t.Errorf("%q: %v", endpoint, err)
			continue
		}
		if got := transport.last(t).URL; got != endpoint {
			t.Errorf("%q: posted to %q", endpoint, got)
		}
	}

	sent := transport.count()
	for _, endpoint := range vector.TokenEndpoints.Refused {
		// The check itself refuses every URL of the list.
		if _, err := externalTokenEndpoint(endpoint); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: the check gives %v, want a validation error", endpoint, err)
		}
		if endpoint == "" {
			// In RedeemWorkloadGrantParams an empty TokenEndpoint is the
			// field left out: the organization's own token endpoint. See
			// TestRedeemWithoutATokenEndpointStaysAtTheOrganization.
			continue
		}
		_, err := client.Auth.RedeemWorkloadGrant(ctx, RedeemWorkloadGrantParams{
			Assertion: grantValue, Resource: grantResource, TokenEndpoint: endpoint,
		})
		if !errors.Is(err, ErrValidation) {
			t.Errorf("%q: err = %v, want a validation error", endpoint, err)
		}
	}
	if transport.count() != sent {
		t.Error("a refused URL was requested")
	}
}

// ── Request ───────────────────────────────────────────────────────────

func TestRequestWorkloadGrantReturnsTheGrant(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantOK(grantAnswerBody()))

	grant, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "agent-token", Audience: grantAudience,
	})
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}

	want := WorkloadGrant{Grant: grantValue, ExpiresIn: 300, Scope: "tickets:read tickets:write", Audience: grantAudience}
	if *grant != want {
		t.Errorf("grant = %+v", *grant)
	}
	assertGrantForm(t, transport.last(t), map[string]string{
		"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
		"requested_token_type": "urn:ietf:params:oauth:token-type:wag",
		"audience":             grantAudience,
		"subject_token":        "agent-token",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:access_token",
	})
}

// A grant is a credential: it is not in a log line.
func TestAWorkloadGrantNeverPrintsItsGrant(t *testing.T) {
	grant := &WorkloadGrant{Grant: grantValue, ExpiresIn: 300, Scope: "tickets:read", Audience: grantAudience}

	var logged bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logged, nil))
	logger.Info("grant", "by_pointer", grant, "by_value", *grant)

	printed := []string{
		fmt.Sprintf("%v", grant), fmt.Sprintf("%+v", grant), fmt.Sprintf("%#v", grant), fmt.Sprintf("%s", grant),
		fmt.Sprintf("%v", *grant), fmt.Sprintf("%+v", *grant), fmt.Sprintf("%#v", *grant), fmt.Sprint(*grant),
		fmt.Sprintf("%v", []*WorkloadGrant{grant}), fmt.Sprintf("%+v", struct{ G WorkloadGrant }{*grant}),
		logged.String(),
	}
	for _, text := range printed {
		if strings.Contains(text, grantValue) {
			t.Errorf("the grant is printed: %s", text)
		}
	}
	if !strings.Contains(printed[0], grantAudience) || !strings.Contains(logged.String(), grantAudience) {
		t.Errorf("the audience should be printed: %s / %s", printed[0], logged.String())
	}
}

func TestRequestWorkloadGrantScopes(t *testing.T) {
	client, transport := grantClient(t)
	ctx := context.Background()
	cases := []struct {
		scopes []string
		want   string
	}{
		{[]string{"b", "a"}, "b a"}, // the caller's order
		{[]string{"a b"}, "a b"},    // one value that is already joined
		{[]string{}, ""},
		{nil, ""},
		{[]string{"", "a", ""}, "a"},
	}
	for _, tc := range cases {
		transport.add(grantOK(grantAnswerBody()))
		_, err := client.Auth.RequestWorkloadGrant(ctx, RequestWorkloadGrantParams{
			SubjectToken: "agent-token", Audience: grantAudience, Scopes: tc.scopes,
		})
		if err != nil {
			t.Fatalf("%q: %v", tc.scopes, err)
		}
		scope, sent := transport.last(t).Form["scope"]
		switch {
		case tc.want == "" && sent:
			t.Errorf("%q: scope was sent as %q, want none", tc.scopes, scope)
		case tc.want != "" && (len(scope) != 1 || scope[0] != tc.want):
			t.Errorf("%q: scope = %q, want %q", tc.scopes, scope, tc.want)
		}
	}
}

func TestTheAudienceIsSentAsGiven(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantOK(grantAnswerBody()))
	const audience = " https://Auth.Tickets.example/ "

	grant, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "agent-token", Audience: audience,
	})
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}
	if got := transport.last(t).Form.Get("audience"); got != audience {
		t.Errorf("audience on the wire = %q", got)
	}
	if grant.Audience != audience {
		t.Errorf("grant.Audience = %q", grant.Audience)
	}
}

func TestRequestWorkloadGrantNeedsATokenAndAnAudience(t *testing.T) {
	client, transport := grantClient(t)
	for _, params := range []RequestWorkloadGrantParams{
		{SubjectToken: "", Audience: grantAudience},
		{SubjectToken: "agent-token", Audience: ""},
		{},
	} {
		if _, err := client.Auth.RequestWorkloadGrant(context.Background(), params); !errors.Is(err, ErrValidation) {
			t.Errorf("%+v: err = %v, want a validation error", params, err)
		}
	}
	if transport.count() != 0 {
		t.Errorf("%d requests, want none", transport.count())
	}
}

func TestRequestWorkloadGrantSubjectTokenType(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantOK(grantAnswerBody()))

	_, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "platform.jwt", Audience: grantAudience, SubjectTokenType: TokenTypeJWT,
	})
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}
	if got := transport.last(t).Form.Get("subject_token_type"); got != TokenTypeJWT {
		t.Errorf("subject_token_type = %q", got)
	}
}

func TestAGrantRefusalReachesTheCallerUnchanged(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantAnswer{Status: 400, Body: map[string]any{
		"error":             "invalid_target",
		"error_description": "This agent gets no Workload Authorization Grant for this authorization server.",
	}})

	_, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "agent-token", Audience: grantAudience,
	})

	apiErr, ok := AsAPIError(err)
	if !ok {
		t.Fatalf("err = %v, want an *APIError", err)
	}
	if apiErr.Code != "invalid_target" || apiErr.StatusCode != 400 {
		t.Errorf("code = %q, status = %d", apiErr.Code, apiErr.StatusCode)
	}
	if !strings.Contains(err.Error(), "this authorization server") {
		t.Errorf("message = %q", err.Error())
	}
	if transport.count() != 1 {
		t.Errorf("%d requests, want 1", transport.count())
	}
}

func TestABudgetRefusalOfAGrantRequestIsABudgetError(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantAnswer{Status: 429, Body: map[string]any{"error": "budget_exceeded"}})

	_, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "agent-token", Audience: grantAudience,
	})
	if !errors.Is(err, ErrBudgetExceeded) || StatusCode(err) != 429 {
		t.Errorf("err = %v, want a budget error with status 429", err)
	}
	if transport.count() != 1 {
		t.Errorf("%d requests, want 1 (no retry)", transport.count())
	}
}

func TestRequestWorkloadGrantWithDPoPSendsAProofWithoutAthAndRetriesOnANonce(t *testing.T) {
	signer, _ := NewDPoPSigner()
	client, transport := grantClient(t, WithDPoP(signer))
	transport.add(grantNonceChallenge("n-1"), grantOK(grantAnswerBody()))

	grant, err := client.Auth.RequestWorkloadGrant(context.Background(), RequestWorkloadGrantParams{
		SubjectToken: "agent-token", Audience: grantAudience,
	})
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}
	if grant.Grant != grantValue {
		t.Errorf("grant = %q", grant.Grant)
	}
	if transport.count() != 2 {
		t.Fatalf("%d requests, want 2", transport.count())
	}
	_, first, _ := decodeProof(t, transport.call(t, 0).Header.Get(DPoPHeader))
	_, second, _ := decodeProof(t, transport.call(t, 1).Header.Get(DPoPHeader))
	if first["htu"] != grantTokenURL || first["htm"] != "POST" {
		t.Errorf("proof htm/htu = %v/%v", first["htm"], first["htu"])
	}
	if _, present := first["ath"]; present {
		t.Error("a token endpoint proof carries no ath")
	}
	if _, present := first["nonce"]; present {
		t.Error("the first proof has a nonce")
	}
	if second["nonce"] != "n-1" {
		t.Errorf("the retry's nonce = %v", second["nonce"])
	}
	assertNoCredentials(t, transport.call(t, 0))
	assertNoCredentials(t, transport.call(t, 1))
}

// ── Redeem ────────────────────────────────────────────────────────────

func TestRedeemWorkloadGrantTakesTheGrantObject(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantOK(grantTokenBody()))

	token, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Grant:    &WorkloadGrant{Grant: grantValue, ExpiresIn: 300, Audience: grantAudience},
		Resource: grantResource,
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}
	if token.AccessToken != "at-resource" {
		t.Errorf("access token = %q", token.AccessToken)
	}
	assertGrantForm(t, transport.last(t), map[string]string{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  grantValue,
		"resource":   grantResource,
	})
}

func TestRedeemWorkloadGrantNeedsAGrantAndOneResource(t *testing.T) {
	client, transport := grantClient(t)
	for name, params := range map[string]RedeemWorkloadGrantParams{
		"no grant":            {Resource: grantResource},
		"no resource":         {Assertion: grantValue},
		"an empty grant":      {Grant: &WorkloadGrant{}, Resource: grantResource},
		"nothing":             {},
		"two different ones":  {Assertion: "OTHER.JWT.VALUE", Grant: &WorkloadGrant{Grant: grantValue}, Resource: grantResource},
		"no resource, object": {Grant: &WorkloadGrant{Grant: grantValue}},
	} {
		_, err := client.Auth.RedeemWorkloadGrant(context.Background(), params)
		if !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v, want a validation error", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), grantValue) || strings.Contains(err.Error(), "OTHER.JWT.VALUE")) {
			t.Errorf("%s: the error message shows the grant", name)
		}
	}
	if transport.count() != 0 {
		t.Errorf("%d requests, want none", transport.count())
	}
}

func TestRedeemWorkloadGrantIsNotRetriedAfterARefusal(t *testing.T) {
	signer, _ := NewDPoPSigner()
	client, transport := grantClient(t, WithDPoP(signer))
	transport.add(grantAnswer{Status: 400, Body: map[string]any{
		"error": "invalid_grant", "error_description": "The assertion was already used.",
	}, Header: map[string]string{DPoPNonceHeader: "n-1"}})

	_, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource,
	})

	if ErrorCode(err) != "invalid_grant" || StatusCode(err) != 400 {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(err.Error(), grantValue) {
		t.Error("the error message shows the grant")
	}
	if transport.count() != 1 {
		t.Errorf("%d requests, want 1", transport.count())
	}
}

func TestRedeemWorkloadGrantWithDPoPSignsForTheEndpointItPostsTo(t *testing.T) {
	signer, _ := NewDPoPSigner()
	client, transport := grantClient(t, WithDPoP(signer))
	bound := grantTokenBody()
	bound["token_type"] = "DPoP"
	transport.add(grantNonceChallenge("n-1"), grantOK(bound))

	token, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource, TokenEndpoint: grantElsewhere + "?tenant=7",
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}
	if token.TokenType != "DPoP" {
		t.Errorf("token_type = %q", token.TokenType)
	}
	if transport.count() != 2 {
		t.Fatalf("%d requests, want 2", transport.count())
	}
	_, first, _ := decodeProof(t, transport.call(t, 0).Header.Get(DPoPHeader))
	_, second, _ := decodeProof(t, transport.call(t, 1).Header.Get(DPoPHeader))
	// htu is the URL without its query (RFC 9449 §4.2).
	if first["htu"] != grantElsewhere || first["htm"] != "POST" {
		t.Errorf("proof htm/htu = %v/%v", first["htm"], first["htu"])
	}
	if _, present := first["ath"]; present {
		t.Error("a token endpoint proof carries no ath")
	}
	if second["nonce"] != "n-1" {
		t.Errorf("the retry's nonce = %v", second["nonce"])
	}
	// The same grant on the retry: the server does not spend it on a nonce challenge.
	for index := 0; index < 2; index++ {
		call := transport.call(t, index)
		assertGrantCallAt(t, call, grantElsewhere+"?tenant=7")
		assertNoCredentials(t, call)
		if call.Form.Get("assertion") != grantValue {
			t.Errorf("call %d: assertion = %q", index, call.Form.Get("assertion"))
		}
	}
}

func TestRedeemWorkloadGrantOnACustomDomainUsesItsTokenEndpoint(t *testing.T) {
	transport := &grantTransport{t: t}
	transport.add(grantOK(grantTokenBody()))
	// No credential at all: the grant is the only one that the call needs.
	client, err := New(WithCustomDomain("auth.acme.com"), WithoutCredential(), WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource,
	}); err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}
	assertGrantCallAt(t, transport.last(t), "https://auth.acme.com/api/v1/oauth/token")
}

// An empty TokenEndpoint is the field left out. The grant then goes to the
// token endpoint of the organization, never to an address made from "".
func TestRedeemWithoutATokenEndpointStaysAtTheOrganization(t *testing.T) {
	client, transport := grantClient(t)
	transport.add(grantOK(grantTokenBody()))

	if _, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource, TokenEndpoint: "",
	}); err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}
	assertGrantCallAt(t, transport.last(t), grantTokenURL)
}

// The grant must not be sent to another address: a redirect answer of the
// named token endpoint is an error, and no second request is made.
func TestRedeemAtANamedTokenEndpointFollowsNoRedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		client, transport := grantClient(t)
		transport.add(grantAnswer{Status: status, Header: map[string]string{"Location": "https://elsewhere.example/token"}})

		token, err := client.Auth.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
			Assertion: grantValue, Resource: grantResource, TokenEndpoint: grantElsewhere,
		})
		if token != nil || StatusCode(err) != status {
			t.Errorf("%d: token = %v, err = %v, want an error with the redirect status", status, token, err)
		}
		if err != nil && strings.Contains(err.Error(), grantValue) {
			t.Errorf("%d: the error message shows the grant", status)
		}
		if transport.count() != 1 {
			t.Errorf("%d: %d requests, want 1", status, transport.count())
		}
	}
}

// The no-redirect rule is for that one request. The client's other calls,
// and the caller's own *http.Client, keep their redirect behaviour.
func TestRedeemLeavesTheRedirectRuleOfOtherCallsAlone(t *testing.T) {
	transport := &grantTransport{t: t}
	own := &http.Client{Transport: transport}
	client, err := New(WithBaseURL(grantBase), WithOrgID(grantOrg), WithoutCredential(), WithHTTPClient(own))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	transport.add(grantOK(grantTokenBody()))
	if _, err := client.Auth.RedeemWorkloadGrant(ctx, RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource, TokenEndpoint: grantElsewhere,
	}); err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}
	if own.CheckRedirect != nil {
		t.Error("the caller's *http.Client was changed")
	}

	moved := grantBase + "/moved/token"
	transport.add(
		grantAnswer{Status: 307, Header: map[string]string{"Location": moved}},
		grantOK(map[string]any{"access_token": "at-1", "token_type": "Bearer"}),
	)
	if _, err := client.Auth.ClientCredentials(ctx, "id", "secret"); err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	if transport.count() != 3 || transport.last(t).URL != moved {
		t.Errorf("%d requests, the last to %q: another call should still follow a redirect", transport.count(), transport.last(t).URL)
	}
}

// Whatever the client is configured with, the grant is the only credential.
func TestRedeemSendsNoCredentialOfTheClient(t *testing.T) {
	clients := map[string][]Option{
		"an API key":           {WithAPIKey("lmk_secret")},
		"an access token":      {WithAccessToken("at-own")},
		"a header on requests": {WithHeader("Authorization", "Bearer at-header"), WithHeader("X-API-Key", "lmk_header"), WithHeader("X-Trace", "t-1")},
	}
	for name, opts := range clients {
		for _, endpoint := range []string{"", grantElsewhere} {
			client, transport := grantClient(t, opts...)
			transport.add(grantOK(grantTokenBody()), grantOK(grantAnswerBody()))
			ctx := context.Background()

			if _, err := client.Auth.RedeemWorkloadGrant(ctx, RedeemWorkloadGrantParams{
				Assertion: grantValue, Resource: grantResource, TokenEndpoint: endpoint,
			}); err != nil {
				t.Fatalf("%s: RedeemWorkloadGrant: %v", name, err)
			}
			assertNoCredentials(t, transport.last(t))
			assertGrantForm(t, transport.last(t), map[string]string{
				"grant_type": GrantTypeJWTBearer, "assertion": grantValue, "resource": grantResource,
			})

			if _, err := client.Auth.RequestWorkloadGrant(ctx, RequestWorkloadGrantParams{
				SubjectToken: "agent-token", Audience: grantAudience,
			}); err != nil {
				t.Fatalf("%s: RequestWorkloadGrant: %v", name, err)
			}
			assertNoCredentials(t, transport.last(t))
			if name == "a header on requests" && transport.last(t).Header.Get("X-Trace") != "t-1" {
				t.Error("a header that is no credential should still be sent")
			}
		}
	}
}

func TestExternalTokenEndpoint(t *testing.T) {
	accepted := map[string]string{
		"https://auth.tickets.example/oauth/token":        "https://auth.tickets.example/oauth/token",
		"https://Auth.Tickets.example/oauth/token?a=B":    "https://Auth.Tickets.example/oauth/token?a=B",
		"http://LOCALHOST:8000/token":                     "http://LOCALHOST:8000/token",
		"http://[::1]/token":                              "http://[::1]/token",
		"https://[2001:db8::1]:8443/token":                "https://[2001:db8::1]:8443/token",
		"https://auth.tickets.example":                    "https://auth.tickets.example",
		"https://auth.tickets.example/oauth/token?x=%23y": "https://auth.tickets.example/oauth/token?x=%23y",
	}
	for input, want := range accepted {
		got, err := externalTokenEndpoint(input)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", input, got, err, want)
		}
	}
	refused := []string{
		"", " ", " https://auth.tickets.example/oauth/token", "https://auth.tickets.example/oauth/token ",
		"//auth.tickets.example/oauth/token", "https:auth.tickets.example/oauth/token",
		"http://127.0.0.2/token", "http://localhost.example/token", "http://[::2]/token", "http://10.0.0.1/token",
		"https://auth.tickets.example/oauth/token#", "https://auth.tickets.example/#/oauth/token",
		"https://user:secret@auth.tickets.example/oauth/token", "https://user@auth.tickets.example/oauth/token",
		"wss://auth.tickets.example/oauth/token", "file:///etc/passwd", "https://:8443/token",
		"https://auth.tickets.example\\@other.example/token", "https://auth.tickets.example/\ntoken",
		"\thttps://auth.tickets.example/oauth/token", "https://auth.tickets.example/oauth/token\r\n",
		"https://auth.tickets.example/oauth/token\x00", "https://auth.tickets.example/oauth\x7f/token",
		"https://auth.tickets.example/oauth token", "https://:secret@auth.tickets.example/oauth/token",
		"HTTPS://auth.tickets.example/oauth/token", "Https://auth.tickets.example/oauth/token", "HTTP://localhost:8000/token",
		"https:/auth.tickets.example/oauth/token", "https:\\\\auth.tickets.example/oauth/token",
	}
	for _, input := range refused {
		if got, err := externalTokenEndpoint(input); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: accepted as %q (%v)", input, got, err)
		}
	}
}

// ── The agent client ──────────────────────────────────────────────────

func grantSignIn(tokenType string) grantAnswer {
	return grantOK(map[string]any{"access_token": "at-1", "token_type": tokenType, "expires_in": 3600})
}

func TestTheAgentSignsInAndRequestsAGrantWithItsOwnToken(t *testing.T) {
	agent, transport := grantAgent(t, nil)
	transport.add(grantSignIn("Bearer"), grantOK(grantAnswerBody()))

	grant, err := agent.RequestWorkloadGrant(context.Background(), grantAudience, "tickets:read")
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}

	if grant.Grant != grantValue || grant.Audience != grantAudience {
		t.Errorf("grant = %q for %q", grant.Grant, grant.Audience)
	}
	if transport.count() != 2 {
		t.Fatalf("%d requests, want 2 (the sign-in, the request)", transport.count())
	}
	call := transport.last(t)
	assertGrantCallAt(t, call, grantTokenURL)
	assertGrantForm(t, call, map[string]string{
		"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
		"requested_token_type": "urn:ietf:params:oauth:token-type:wag",
		"audience":             grantAudience,
		"subject_token":        "at-1",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:access_token",
		"scope":                "tickets:read",
	})
	assertNoCredentials(t, call)
	if call.Header.Get(DPoPHeader) != "" {
		t.Error("an agent without a key sends no DPoP proof")
	}
}

func TestTheAgentReusesTheTokenItHolds(t *testing.T) {
	agent, transport := grantAgent(t, nil)
	transport.add(grantSignIn("Bearer"), grantOK(grantAnswerBody()), grantOK(grantAnswerBody()))
	ctx := context.Background()

	for range 2 {
		if _, err := agent.RequestWorkloadGrant(ctx, grantAudience); err != nil {
			t.Fatalf("RequestWorkloadGrant: %v", err)
		}
	}
	// One sign-in, then one request per grant: a grant is never cached.
	if transport.count() != 3 {
		t.Errorf("%d requests, want 3", transport.count())
	}
	for index := 1; index <= 2; index++ {
		if got := transport.call(t, index).Form.Get("requested_token_type"); got != WorkloadGrantTokenType {
			t.Errorf("call %d: requested_token_type = %q", index, got)
		}
	}
}

func TestTheAgentCannotRequestAGrantWhenItCannotSignIn(t *testing.T) {
	agent, transport := grantAgent(t, nil)
	transport.add(grantAnswer{Status: 401, Body: map[string]any{"error": "invalid_client"}})

	grant, err := agent.RequestWorkloadGrant(context.Background(), grantAudience)

	// The sign-in error reaches the caller as it is, as on every agent call.
	if grant != nil || !errors.Is(err, ErrAuthentication) || ErrorCode(err) != "invalid_client" {
		t.Errorf("grant = %v, err = %v, want the authentication error of the sign-in", grant, err)
	}
	if transport.count() != 1 {
		t.Errorf("%d requests, want 1", transport.count())
	}
}

func TestTheAgentNeedsAnAudience(t *testing.T) {
	agent, transport := grantAgent(t, nil)

	if _, err := agent.RequestWorkloadGrant(context.Background(), ""); !errors.Is(err, ErrValidation) {
		t.Errorf("err = %v, want a validation error", err)
	}
	if transport.count() != 0 {
		t.Errorf("%d requests, want none (not even a sign-in)", transport.count())
	}
}

func TestADPoPAgentProvesItsKeyOnBothCalls(t *testing.T) {
	signer, _ := NewDPoPSigner()
	agent, transport := grantAgent(t, signer)
	bound := grantTokenBody()
	bound["token_type"] = "DPoP"
	transport.add(grantSignIn("DPoP"), grantOK(grantAnswerBody()), grantOK(bound))
	ctx := context.Background()

	grant, err := agent.RequestWorkloadGrant(ctx, grantAudience)
	if err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}
	token, err := agent.RedeemWorkloadGrant(ctx, RedeemWorkloadGrantParams{
		Grant: grant, Resource: grantResource, TokenEndpoint: grantElsewhere,
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}

	if transport.count() != 3 {
		t.Fatalf("%d requests, want 3", transport.count())
	}
	requestCall, redeemCall := transport.call(t, 1), transport.call(t, 2)
	requestHeader, requestProof, _ := decodeProof(t, requestCall.Header.Get(DPoPHeader))
	redeemHeader, redeemProof, _ := decodeProof(t, redeemCall.Header.Get(DPoPHeader))
	if requestProof["htu"] != grantTokenURL {
		t.Errorf("request proof htu = %v", requestProof["htu"])
	}
	if redeemProof["htu"] != grantElsewhere {
		t.Errorf("redeem proof htu = %v", redeemProof["htu"])
	}
	for name, proof := range map[string]map[string]any{"request": requestProof, "redeem": redeemProof} {
		if _, present := proof["ath"]; present {
			t.Errorf("the %s proof carries ath", name)
		}
	}
	var agentKey map[string]any
	encodedKey, _ := json.Marshal(signer.PublicJWK())
	if err := json.Unmarshal(encodedKey, &agentKey); err != nil {
		t.Fatalf("the agent's public key: %v", err)
	}
	if !reflect.DeepEqual(requestHeader["jwk"], agentKey) || !reflect.DeepEqual(redeemHeader["jwk"], agentKey) {
		t.Error("both proofs must carry the agent's key")
	}
	assertNoCredentials(t, requestCall)
	assertNoCredentials(t, redeemCall)
	assertGrantCallAt(t, redeemCall, grantElsewhere)
	if redeemCall.Form.Get("assertion") != grantValue {
		t.Errorf("assertion = %q", redeemCall.Form.Get("assertion"))
	}
	if token.TokenType != "DPoP" {
		t.Errorf("token_type = %q", token.TokenType)
	}
}

// The agent has a key, but the server answered Bearer: the token is not
// bound, and the request for a grant carries no proof.
func TestAnAgentWithABearerTokenSendsNoProofWithTheRequest(t *testing.T) {
	signer, _ := NewDPoPSigner()
	agent, transport := grantAgent(t, signer)
	transport.add(grantSignIn("Bearer"), grantOK(grantAnswerBody()))

	if _, err := agent.RequestWorkloadGrant(context.Background(), grantAudience); err != nil {
		t.Fatalf("RequestWorkloadGrant: %v", err)
	}
	if transport.call(t, 0).Header.Get(DPoPHeader) == "" {
		t.Error("the sign-in of an agent with a key carries a proof")
	}
	if transport.last(t).Header.Get(DPoPHeader) != "" {
		t.Error("an agent whose token is not bound sends no proof with the request")
	}
}

func TestTheAgentRedeemsAtItsOwnOrganizationByDefault(t *testing.T) {
	agent, transport := grantAgent(t, nil)
	transport.add(grantOK(grantTokenBody()))

	token, err := agent.RedeemWorkloadGrant(context.Background(), RedeemWorkloadGrantParams{
		Assertion: grantValue, Resource: grantResource, Scopes: []string{"tickets:read"},
	})
	if err != nil {
		t.Fatalf("RedeemWorkloadGrant: %v", err)
	}

	// One request: the agent does not sign in to present a grant.
	if transport.count() != 1 {
		t.Fatalf("%d requests, want 1", transport.count())
	}
	call := transport.last(t)
	assertGrantCallAt(t, call, grantTokenURL)
	if call.Form.Get("scope") != "tickets:read" {
		t.Errorf("scope = %q", call.Form.Get("scope"))
	}
	assertNoCredentials(t, call)
	assertTokenAnswer(t, token, grantTokenBody())
}
