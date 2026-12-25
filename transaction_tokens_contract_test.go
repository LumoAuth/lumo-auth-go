package lumoauth

// Conformance with sdk-contract/vectors/transaction-tokens.json.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type txnRequestInput struct {
	SubjectToken string   `json:"subject_token"`
	Purpose      string   `json:"purpose"`
	Scope        []string `json:"scope"`
}

func (in txnRequestInput) params() TransactionTokenParams {
	return TransactionTokenParams{SubjectToken: in.SubjectToken, Purpose: in.Purpose, Scopes: in.Scope}
}

type txnVector struct {
	Constants struct {
		TokenType struct {
			Value string `json:"value"`
		} `json:"token_type"`
		Typ struct {
			Value string `json:"value"`
		} `json:"typ"`
		AudienceSuffix struct {
			Value string `json:"value"`
		} `json:"audience_suffix"`
	} `json:"constants"`
	Cases struct {
		Request struct {
			Input  txnRequestInput   `json:"input"`
			Form   map[string]string `json:"form"`
			Answer map[string]any    `json:"answer"`
			Result struct {
				Token           string `json:"token"`
				ExpiresIn       int    `json:"expires_in"`
				IssuedTokenType string `json:"issued_token_type"`
			} `json:"result"`
		} `json:"request"`
		RequestMinimal struct {
			Input txnRequestInput   `json:"input"`
			Form  map[string]string `json:"form"`
		} `json:"request_minimal"`
		RequestTwoScopes struct {
			Input txnRequestInput   `json:"input"`
			Azd   map[string]string `json:"azd"`
		} `json:"request_two_scopes"`
		WrongIssuedType struct {
			Answer map[string]any `json:"answer"`
		} `json:"wrong_issued_type"`
	} `json:"cases"`
	VerifyCases struct {
		Issuer     string         `json:"issuer"`
		Audience   string         `json:"audience"`
		GoodHeader map[string]any `json:"good_header"`
		GoodClaims map[string]any `json:"good_claims"`
		Refused    []struct {
			Change map[string]any `json:"change"`
			Why    string         `json:"why"`
		} `json:"refused"`
	} `json:"verify_cases"`
}

// tokenEndpoint is a mock token endpoint that records each form and its
// headers and answers from a list (the last answer repeats).
type tokenEndpoint struct {
	mu      sync.Mutex
	server  *httptest.Server
	forms   []url.Values
	headers []http.Header
	answers []receiptAnswer
}

func newTokenEndpoint(t *testing.T, answers ...receiptAnswer) *tokenEndpoint {
	t.Helper()
	e := &tokenEndpoint{answers: answers}
	e.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/orgs/acme-corp/api/v1/oauth/token" {
			writeJSON(w, 404, map[string]any{"error": "not_found"})
			return
		}
		_ = r.ParseForm()
		index := len(e.forms)
		e.forms = append(e.forms, r.PostForm)
		e.headers = append(e.headers, r.Header.Clone())
		if index >= len(e.answers) {
			index = len(e.answers) - 1
		}
		if nonce, ok := e.answers[index].Body.(map[string]any)["dpop_nonce"].(string); ok {
			w.Header().Set(DPoPNonceHeader, nonce)
		}
		writeJSON(w, e.answers[index].Status, e.answers[index].Body)
	}))
	t.Cleanup(e.server.Close)
	return e
}

func (e *tokenEndpoint) client(t *testing.T, opts ...Option) *Client {
	t.Helper()
	client, err := New(append([]Option{WithBaseURL(e.server.URL), WithOrgID("acme-corp")}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// withoutMembers returns the form as a map without the named members.
func formWithout(form url.Values, drop ...string) map[string]string {
	result := map[string]string{}
	for name := range form {
		result[name] = form.Get(name)
	}
	for _, name := range drop {
		delete(result, name)
	}
	return result
}

func TestContractTransactionTokenRequest(t *testing.T) {
	var vector txnVector
	loadVector(t, "transaction-tokens.json", &vector)
	if TransactionTokenType != vector.Constants.TokenType.Value || TransactionTokenTyp != vector.Constants.Typ.Value ||
		transactionAudienceSuffix != vector.Constants.AudienceSuffix.Value {
		t.Fatal("the constants differ from the vector")
	}
	ctx := context.Background()
	request := vector.Cases.Request

	endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: request.Answer})
	client := endpoint.client(t, WithClientCredentials("gateway-client", "GATEWAY_SECRET"))

	// With the credentials of WithClientCredentials.
	result, err := client.Auth.RequestTransactionToken(ctx, request.Input.params())
	if err != nil {
		t.Fatalf("RequestTransactionToken: %v", err)
	}
	if result.Token != request.Result.Token || result.ExpiresIn != request.Result.ExpiresIn || result.IssuedTokenType != request.Result.IssuedTokenType {
		t.Errorf("result = %#v", result)
	}
	form := endpoint.forms[0]
	if form.Get("client_id") != "gateway-client" || form.Get("client_secret") != "GATEWAY_SECRET" {
		t.Errorf("client authentication = %v", form)
	}
	if got := formWithout(form, "client_id", "client_secret"); !reflect.DeepEqual(got, request.Form) {
		t.Errorf("form = %v, want %v", got, request.Form)
	}
	// The token is never sent in an Authorization header by the SDK, and
	// the call carries no API key.
	if endpoint.headers[0].Get("Authorization") != "" || endpoint.headers[0].Get("X-API-Key") != "" {
		t.Errorf("credential headers: %v", endpoint.headers[0])
	}

	// With ClientAuth of the call, sent as HTTP Basic here.
	params := vector.Cases.RequestMinimal.Input.params()
	params.ClientAuth = ClientAuth{ClientID: "other-client", ClientSecret: "OTHER_SECRET", ClientAuthMethod: ClientSecretBasic}
	if _, err := client.Auth.RequestTransactionToken(ctx, params); err != nil {
		t.Fatalf("minimal: %v", err)
	}
	if got := formWithout(endpoint.forms[1]); !reflect.DeepEqual(got, vector.Cases.RequestMinimal.Form) {
		t.Errorf("minimal form = %v, want %v", got, vector.Cases.RequestMinimal.Form)
	}
	if !strings.HasPrefix(endpoint.headers[1].Get("Authorization"), "Basic ") {
		t.Errorf("Authorization = %q", endpoint.headers[1].Get("Authorization"))
	}

	// Two scopes: one string with one space, as the only member of azd.
	if _, err := client.Auth.RequestTransactionToken(ctx, vector.Cases.RequestTwoScopes.Input.params()); err != nil {
		t.Fatal(err)
	}
	var azd map[string]string
	if err := json.Unmarshal([]byte(endpoint.forms[2].Get("azd")), &azd); err != nil || !reflect.DeepEqual(azd, vector.Cases.RequestTwoScopes.Azd) {
		t.Errorf("azd = %q, want %v", endpoint.forms[2].Get("azd"), vector.Cases.RequestTwoScopes.Azd)
	}
	// Members that the call never sends.
	for index, form := range endpoint.forms {
		for _, name := range []string{"resource", "audience", "actor_token", "scope", "requested_token_lifetime"} {
			if form.Has(name) {
				t.Errorf("request %d holds %s", index, name)
			}
		}
	}

	// The named subject token types.
	for _, subjectType := range []string{TokenTypeIDToken, TokenTypeJWT} {
		before := len(endpoint.forms)
		if _, err := client.Auth.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "T", SubjectTokenType: subjectType}); err != nil {
			t.Fatal(err)
		}
		if got := endpoint.forms[before].Get("subject_token_type"); got != subjectType {
			t.Errorf("subject_token_type = %q", got)
		}
	}

	// The token is in no debug representation.
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("txn", "token", *result, "pointer", result)
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", result, *result, *result, result), logged.String()} {
		if strings.Contains(text, request.Result.Token) {
			t.Errorf("the token is printed: %s", text)
		}
	}
}

func TestContractTransactionTokenAnswers(t *testing.T) {
	var vector txnVector
	loadVector(t, "transaction-tokens.json", &vector)
	ctx := context.Background()
	for name, answer := range map[string]map[string]any{
		"the wrong issued type":   vector.Cases.WrongIssuedType.Answer,
		"no issued type":          {"access_token": "TXN.TOKEN.VALUE", "expires_in": 300},
		"no token":                {"issued_token_type": TransactionTokenType},
		"a token that is no text": {"access_token": 5, "issued_token_type": TransactionTokenType},
	} {
		endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: answer})
		client := endpoint.client(t, WithClientCredentials("gateway-client", "GATEWAY_SECRET"))
		result, err := client.Auth.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "USER_ACCESS_TOKEN"})
		var verr *ValidationError
		if !errors.As(err, &verr) || result != nil {
			t.Errorf("%s: %v, %v; want a ValidationError", name, result, err)
		}
		// The answer may hold a token: the error does not show it.
		if err != nil && strings.Contains(err.Error(), "SOME.ACCESS.TOKEN") {
			t.Errorf("%s: the error shows the answer: %v", name, err)
		}
	}

	// The server's refusals are the usual errors.
	for _, code := range []string{"invalid_request", "unauthorized_client", "invalid_scope"} {
		endpoint := newTokenEndpoint(t, receiptAnswer{Status: 400, Body: map[string]any{"error": code, "error_description": "refused"}})
		client := endpoint.client(t, WithClientCredentials("gateway-client", "GATEWAY_SECRET"))
		_, err := client.Auth.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "USER_ACCESS_TOKEN"})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != code {
			t.Errorf("%s: %v", code, err)
		}
	}
}

func TestTransactionTokenRequestValidation(t *testing.T) {
	endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: map[string]any{}})
	client := endpoint.client(t, WithClientCredentials("gateway-client", "GATEWAY_SECRET"))
	agent, err := NewAgent(AgentConfig{BaseURL: endpoint.server.URL, OrgID: "acme-corp", ClientID: "agt", ClientSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, params := range map[string]TransactionTokenParams{
		"an empty subject token":             {},
		"a refresh token":                    {SubjectToken: "T", SubjectTokenType: TokenTypeRefreshToken},
		"an unknown token type":              {SubjectToken: "T", SubjectTokenType: "urn:example:other"},
		"a purpose with a space":             {SubjectToken: "T", Purpose: "schedule meeting"},
		"a purpose of 65 characters":         {SubjectToken: "T", Purpose: strings.Repeat("a", 65)},
		"a purpose that is not ASCII":        {SubjectToken: "T", Purpose: "réunion"},
		"a purpose with a control character": {SubjectToken: "T", Purpose: "a\tb"},
		"a purpose of spaces":                {SubjectToken: "T", Purpose: "  "},
		"a scope with a space":               {SubjectToken: "T", Scopes: []string{"calendar:read mail:send"}},
		"an empty scope":                     {SubjectToken: "T", Scopes: []string{""}},
	} {
		for who, call := range map[string]func() error{
			"application": func() error { _, err := client.Auth.RequestTransactionToken(ctx, params); return err },
			"agent":       func() error { _, err := agent.RequestTransactionToken(ctx, params); return err },
		} {
			var verr *ValidationError
			if err := call(); !errors.As(err, &verr) {
				t.Errorf("%s (%s): %v, want a ValidationError", name, who, err)
			}
		}
	}
	// A purpose of 64 characters is valid; it fails only at the answer.
	if _, err := client.Auth.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "T", Purpose: strings.Repeat("a", 64)}); err == nil || len(endpoint.forms) != 1 {
		t.Errorf("64 characters: %v, %d requests", err, len(endpoint.forms))
	}

	// No client credential: a ConfigError before any request.
	bare := endpoint.client(t, WithoutCredential())
	for name, auth := range map[string]ClientAuth{
		"nothing":           {},
		"a client ID alone": {ClientID: "public-client"},
		"a secret alone":    {ClientSecret: "s"},
	} {
		_, err := bare.Auth.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "T", ClientAuth: auth})
		var cerr *ConfigError
		if !errors.As(err, &cerr) || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v, want a ConfigError", name, err)
		}
	}
	// The agent authenticates as itself.
	var verr *ValidationError
	if _, err := agent.RequestTransactionToken(ctx, TransactionTokenParams{SubjectToken: "T", ClientAuth: ClientAuth{ClientID: "x", ClientSecret: "y"}}); !errors.As(err, &verr) {
		t.Errorf("an agent call with ClientAuth: %v", err)
	}
	if len(endpoint.forms) != 1 {
		t.Errorf("%d requests, want only the one valid request", len(endpoint.forms))
	}
}

func TestAgentTransactionToken(t *testing.T) {
	var vector txnVector
	loadVector(t, "transaction-tokens.json", &vector)
	request := vector.Cases.Request
	ctx := context.Background()

	t.Run("with a client secret", func(t *testing.T) {
		endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: request.Answer})
		agent, err := NewAgent(AgentConfig{BaseURL: endpoint.server.URL, OrgID: "acme-corp", ClientID: "agt_report_bot", ClientSecret: "AGENT_SECRET"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := agent.RequestTransactionToken(ctx, request.Input.params())
		if err != nil || result.Token != request.Result.Token {
			t.Fatalf("RequestTransactionToken = %v, %v", result, err)
		}
		// One request: the agent does not sign in first.
		if len(endpoint.forms) != 1 {
			t.Fatalf("%d requests", len(endpoint.forms))
		}
		form := endpoint.forms[0]
		if form.Get("client_id") != "agt_report_bot" || form.Get("client_secret") != "AGENT_SECRET" {
			t.Errorf("client authentication = %v", form)
		}
		if got := formWithout(form, "client_id", "client_secret"); !reflect.DeepEqual(got, request.Form) {
			t.Errorf("form = %v, want %v", got, request.Form)
		}
	})

	t.Run("with a private key, DPoP and a nonce answer", func(t *testing.T) {
		signer, err := GenerateClientAssertionSigner("ES256", "key-1")
		if err != nil {
			t.Fatal(err)
		}
		dpop, _ := NewDPoPSigner()
		endpoint := newTokenEndpoint(t,
			receiptAnswer{Status: 400, Body: map[string]any{"error": "use_dpop_nonce", "dpop_nonce": "nonce-1"}},
			receiptAnswer{Status: 200, Body: request.Answer})
		agent, err := NewAgent(AgentConfig{BaseURL: endpoint.server.URL, OrgID: "acme-corp", ClientID: "agt_report_bot", PrivateKey: signer, DPoP: dpop})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := agent.RequestTransactionToken(ctx, request.Input.params()); err != nil {
			t.Fatalf("RequestTransactionToken: %v", err)
		}
		if len(endpoint.forms) != 2 {
			t.Fatalf("%d requests, want 2", len(endpoint.forms))
		}
		first, second := endpoint.forms[0], endpoint.forms[1]
		if first.Get("client_assertion_type") != ClientAssertionType || first.Has("client_secret") {
			t.Errorf("form = %v", first)
		}
		// A new assertion for the retry: an assertion works once.
		if first.Get("client_assertion") == second.Get("client_assertion") || second.Get("client_assertion") == "" {
			t.Error("the retry sent the same client assertion")
		}
		if endpoint.headers[1].Get(DPoPHeader) == "" {
			t.Error("no DPoP proof")
		}
		if got := formWithout(second, "client_id", "client_assertion", "client_assertion_type"); !reflect.DeepEqual(got, request.Form) {
			t.Errorf("form = %v, want %v", got, request.Form)
		}
	})
}

// txnToken builds a transaction token from the vector's good header and
// claims with one change applied.
func txnToken(t *testing.T, signer *es256Signer, vector *txnVector, change map[string]any) string {
	t.Helper()
	header := map[string]any{}
	for key, value := range vector.VerifyCases.GoodHeader {
		header[key] = value
	}
	header["kid"] = signer.kid
	claims := map[string]any{}
	now := time.Now().Unix()
	for key, value := range vector.VerifyCases.GoodClaims {
		claims[key] = txnTime(t, value, now)
	}
	for path, value := range change {
		switch {
		case strings.HasPrefix(path, "header."):
			header[strings.TrimPrefix(path, "header.")] = value
		case strings.HasPrefix(path, "claims."):
			claims[strings.TrimPrefix(path, "claims.")] = txnTime(t, value, now)
		case path == "signature":
		default:
			t.Fatalf("unknown change %q", path)
		}
	}
	return signer.sign(t, header, claims)
}

// txnTime turns "<now>", "<now + 300>" and "<now - 120>" into a time.
func txnTime(t *testing.T, value any, now int64) any {
	text, ok := value.(string)
	if !ok || !strings.HasPrefix(text, "<now") {
		return value
	}
	var sign string
	var offset int64
	inner := strings.Trim(text, "<>")
	if inner == "now" {
		return now
	}
	if _, err := fmt.Sscanf(inner, "now %s %d", &sign, &offset); err != nil {
		t.Fatalf("time %q: %v", text, err)
	}
	if sign == "-" {
		offset = -offset
	}
	return now + offset
}

func TestContractVerifyTransactionToken(t *testing.T) {
	var vector txnVector
	loadVector(t, "transaction-tokens.json", &vector)
	cases := vector.VerifyCases
	signer := newES256Signer(t, "key-1")
	opts := TransactionTokenVerifyOptions{Issuer: cases.Issuer, JWKS: signer.jwks(t)}
	ctx := context.Background()

	good := txnToken(t, signer, &vector, nil)
	claims, err := VerifyTransactionToken(ctx, good, opts)
	if err != nil {
		t.Fatalf("the good token: %v", err)
	}
	want := cases.GoodClaims
	if claims.Transaction != want["txn"] || claims.Subject != want["sub"] || claims.Purpose != want["purp"] ||
		claims.Scope != "calendar:read" || !claims.HasScope("calendar:read") || claims.HasScope("calendar") ||
		claims.RequestingWorkload != "gateway-client" || claims.RequestingIP != "" ||
		claims.Issuer != cases.Issuer || claims.Audience != cases.Audience ||
		claims.Expires-claims.IssuedAt != 300 || claims.Raw["txn"] != want["txn"] {
		t.Errorf("claims = %+v", claims)
	}
	// OrgID and the base URL name the same issuer.
	if _, err := VerifyTransactionToken(ctx, good, TransactionTokenVerifyOptions{OrgID: "acme", BaseURL: "https://app.lumoauth.dev", JWKS: signer.jwks(t)}); err != nil {
		t.Errorf("with OrgID: %v", err)
	}
	// req_ip is read when the token has it.
	withIP := txnToken(t, signer, &vector, map[string]any{"claims.req_ctx": map[string]any{"req_wl": "gateway-client", "req_ip": "203.0.113.7"}})
	if claims, err := VerifyTransactionToken(ctx, withIP, opts); err != nil || claims.RequestingIP != "203.0.113.7" {
		t.Errorf("req_ip: %+v, %v", claims, err)
	}

	if len(cases.Refused) < 9 {
		t.Fatalf("%d refused cases", len(cases.Refused))
	}
	for _, tc := range cases.Refused {
		var token string
		switch {
		case tc.Change["signature"] != nil:
			// Signed with a key that the organization does not publish,
			// under the published kid.
			token = txnToken(t, newES256Signer(t, "key-1"), &vector, nil)
		case tc.Change["header.alg"] == "none":
			parts := strings.Split(txnToken(t, signer, &vector, tc.Change), ".")
			token = parts[0] + "." + parts[1] + "."
		case tc.Change["header.alg"] == "HS256":
			// Signed with the public key as an HMAC secret.
			parts := strings.Split(txnToken(t, signer, &vector, tc.Change), ".")
			keyJSON, _ := json.Marshal(signer.jwks(t).Keys[0])
			mac := hmac.New(sha256.New, keyJSON)
			mac.Write([]byte(parts[0] + "." + parts[1]))
			token = parts[0] + "." + parts[1] + "." + b64url(mac.Sum(nil))
		default:
			token = txnToken(t, signer, &vector, tc.Change)
		}
		claims, err := VerifyTransactionToken(ctx, token, opts)
		var verr *ValidationError
		if !errors.As(err, &verr) || RejectionReason(err) == "" || claims != nil {
			t.Errorf("%s: claims %v, error %v; want a refusal with a reason", tc.Why, claims, err)
		}
	}

	// More refusals: none returns partial claims.
	for name, token := range map[string]string{
		"not a JWT":               "abc",
		"two parts":               "a.b",
		"an empty token":          "",
		"no kid":                  signer.sign(t, map[string]any{"alg": "ES256", "typ": TransactionTokenTyp}, map[string]any{}),
		"upper-case typ":          txnToken(t, signer, &vector, map[string]any{"header.typ": "TXN_TOKEN+JWT"}),
		"an unknown kid":          txnToken(t, newES256Signer(t, "key-2"), &vector, nil),
		"a trailing slash on iss": txnToken(t, signer, &vector, map[string]any{"claims.iss": cases.Issuer + "/"}),
		"aud as a list of one":    txnToken(t, signer, &vector, map[string]any{"claims.aud": []any{cases.Audience}}),
		"no exp":                  txnToken(t, signer, &vector, map[string]any{"claims.exp": nil}),
		"exp as a text":           txnToken(t, signer, &vector, map[string]any{"claims.exp": "tomorrow"}),
		"iat in the future":       txnToken(t, signer, &vector, map[string]any{"claims.iat": "<now + 120>"}),
		"nbf in the future":       txnToken(t, signer, &vector, map[string]any{"claims.nbf": "<now + 120>"}),
		"no txn":                  txnToken(t, signer, &vector, map[string]any{"claims.txn": ""}),
		"no sub":                  txnToken(t, signer, &vector, map[string]any{"claims.sub": nil}),
	} {
		claims, err := VerifyTransactionToken(ctx, token, opts)
		var verr *ValidationError
		if !errors.As(err, &verr) || claims != nil {
			t.Errorf("%s: claims %v, error %v", name, claims, err)
		}
	}
	// Within the leeway of 60 seconds.
	for name, change := range map[string]map[string]any{
		"expired 30 seconds ago":         {"claims.exp": "<now - 30>"},
		"issued 30 seconds from now":     {"claims.iat": "<now + 30>"},
		"valid from 30 seconds from now": {"claims.nbf": "<now + 30>"},
	} {
		if _, err := VerifyTransactionToken(ctx, txnToken(t, signer, &vector, change), opts); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// No organization: a ConfigError.
	var cerr *ConfigError
	if _, err := VerifyTransactionToken(ctx, good, TransactionTokenVerifyOptions{JWKS: signer.jwks(t)}); !errors.As(err, &cerr) {
		t.Errorf("no organization: %v", err)
	}
	// The organization from the environment.
	t.Setenv(EnvOrgID, "acme")
	t.Setenv(EnvBaseURL, "https://app.lumoauth.dev")
	if _, err := VerifyTransactionToken(ctx, good, TransactionTokenVerifyOptions{JWKS: signer.jwks(t)}); err != nil {
		t.Errorf("organization from the environment: %v", err)
	}
	// An organization in the options with the deployment of the environment.
	t.Setenv(EnvOrgID, "another-org")
	if _, err := VerifyTransactionToken(ctx, good, TransactionTokenVerifyOptions{OrgID: "acme", JWKS: signer.jwks(t)}); err != nil {
		t.Errorf("OrgID with the base URL of the environment: %v", err)
	}
	t.Setenv(EnvBaseURL, "https://eu.app.lumoauth.dev")
	if _, err := VerifyTransactionToken(ctx, good, TransactionTokenVerifyOptions{OrgID: "acme", JWKS: signer.jwks(t)}); RejectionReason(err) != TokenRejectedIssuer {
		t.Errorf("a token of another deployment: %v", err)
	}
}

// An access token is not a transaction token, and a transaction token is
// not an access token.
func TestTransactionTokenIsNotAnAccessToken(t *testing.T) {
	var vector txnVector
	loadVector(t, "transaction-tokens.json", &vector)
	signer := newES256Signer(t, "key-1")
	ctx := context.Background()
	issuer := vector.VerifyCases.Issuer

	txn := txnToken(t, signer, &vector, nil)
	// The audience check would pass: only the type refuses the token.
	_, err := VerifyAccessToken(ctx, txn, AccessTokenVerifyOptions{Issuer: issuer, Resource: vector.VerifyCases.Audience, JWKS: signer.jwks(t)})
	if RejectionReason(err) != TokenRejectedType {
		t.Errorf("VerifyAccessToken accepted or misjudged a transaction token: %v", err)
	}

	now := time.Now().Unix()
	accessToken := signer.sign(t, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "key-1"}, map[string]any{
		"iss": issuer, "aud": vector.VerifyCases.Audience, "sub": "user-1", "txn": "x", "iat": now, "exp": now + 300,
	})
	if _, err := VerifyAccessToken(ctx, accessToken, AccessTokenVerifyOptions{Issuer: issuer, Resource: vector.VerifyCases.Audience, JWKS: signer.jwks(t)}); err != nil {
		t.Fatalf("the access token itself is valid: %v", err)
	}
	_, err = VerifyTransactionToken(ctx, accessToken, TransactionTokenVerifyOptions{Issuer: issuer, JWKS: signer.jwks(t)})
	if RejectionReason(err) != TokenRejectedType {
		t.Errorf("VerifyTransactionToken accepted or misjudged an access token: %v", err)
	}
}
