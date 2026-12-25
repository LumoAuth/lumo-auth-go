package lumoauth

// Conformance with sdk-contract/vectors/identity-assertion.json.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

type idJagInput struct {
	IDToken   string   `json:"id_token"`
	Audience  string   `json:"audience"`
	Scope     []string `json:"scope"`
	Resource  string   `json:"resource"`
	Assertion string   `json:"assertion"`
}

type idJagVector struct {
	Constants map[string]struct {
		Value string `json:"value"`
	} `json:"constants"`
	Cases struct {
		Request struct {
			Input  idJagInput        `json:"input"`
			Form   map[string]string `json:"form"`
			Answer map[string]any    `json:"answer"`
			Result struct {
				Assertion string `json:"assertion"`
				ExpiresIn int    `json:"expires_in"`
				Scope     string `json:"scope"`
				Audience  string `json:"audience"`
			} `json:"result"`
		} `json:"request"`
		RequestWithResource struct {
			Input idJagInput        `json:"input"`
			Form  map[string]string `json:"form"`
		} `json:"request_with_resource"`
		RequestWrongIssuedType struct {
			Answer map[string]any `json:"answer"`
		} `json:"request_wrong_issued_type"`
		Redeem struct {
			Input  idJagInput        `json:"input"`
			Form   map[string]string `json:"form"`
			Answer map[string]any    `json:"answer"`
			Result struct {
				AccessToken string `json:"access_token"`
				TokenType   string `json:"token_type"`
				ExpiresIn   int    `json:"expires_in"`
				Scope       string `json:"scope"`
			} `json:"result"`
		} `json:"redeem"`
		RedeemNarrowed struct {
			Input idJagInput        `json:"input"`
			Form  map[string]string `json:"form"`
		} `json:"redeem_narrowed"`
	} `json:"cases"`
	InvalidInputs []struct {
		Call  string     `json:"call"`
		Input idJagInput `json:"input"`
		Why   string     `json:"why"`
	} `json:"invalid_inputs"`
}

func (in idJagInput) request() RequestIdentityAssertionParams {
	return RequestIdentityAssertionParams{IDToken: in.IDToken, Audience: in.Audience, Scopes: in.Scope, Resource: in.Resource}
}

func (in idJagInput) redeem() RedeemIdentityAssertionParams {
	return RedeemIdentityAssertionParams{Assertion: in.Assertion, Scopes: in.Scope}
}

func TestContractIdentityAssertionRequest(t *testing.T) {
	var vector idJagVector
	loadVector(t, "identity-assertion.json", &vector)
	if IdentityAssertionTokenType != vector.Constants["token_type"].Value || IdentityAssertionTyp != vector.Constants["assertion_type"].Value ||
		GrantTypeJWTBearer != vector.Constants["grant_type"].Value || IdentityAssertionGrantProfile != vector.Constants["grant_profile"].Value {
		t.Fatal("the constants differ from the vector")
	}
	ctx := context.Background()
	request := vector.Cases.Request

	endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: request.Answer})
	client := endpoint.client(t, WithClientCredentials("chat-app", "CHAT_SECRET"))
	assertion, err := client.Auth.RequestIdentityAssertion(ctx, request.Input.request())
	if err != nil {
		t.Fatalf("RequestIdentityAssertion: %v", err)
	}
	if assertion.Assertion != request.Result.Assertion || assertion.ExpiresIn != request.Result.ExpiresIn ||
		assertion.Scope != request.Result.Scope || assertion.Audience != request.Result.Audience {
		t.Errorf("result = %#v", assertion)
	}
	form := endpoint.forms[0]
	if form.Get("client_id") != "chat-app" || form.Get("client_secret") != "CHAT_SECRET" {
		t.Errorf("client authentication = %v", form)
	}
	if got := formWithout(form, "client_id", "client_secret"); !reflect.DeepEqual(got, request.Form) {
		t.Errorf("form = %v, want %v", got, request.Form)
	}
	// The assertion is a grant: the SDK sends no bearer credential.
	if endpoint.headers[0].Get("Authorization") != "" || endpoint.headers[0].Get("X-API-Key") != "" {
		t.Errorf("credential headers: %v", endpoint.headers[0])
	}

	// With a resource, and with ClientAuth of the call. The trailing slash
	// of the audience is kept.
	params := vector.Cases.RequestWithResource.Input.request()
	signer, err := GenerateClientAssertionSigner("ES256", "key-1")
	if err != nil {
		t.Fatal(err)
	}
	params.ClientAuth = ClientAuth{ClientID: "other-app", AssertionSigner: signer}
	result, err := client.Auth.RequestIdentityAssertion(ctx, params)
	if err != nil {
		t.Fatalf("with a resource: %v", err)
	}
	if result.Audience != "https://auth.wiki-app.example.com/" {
		t.Errorf("audience = %q", result.Audience)
	}
	second := endpoint.forms[1]
	if second.Get("client_id") != "other-app" || second.Get("client_assertion") == "" || second.Has("client_secret") {
		t.Errorf("client authentication = %v", second)
	}
	if got := formWithout(second, "client_id", "client_assertion", "client_assertion_type"); !reflect.DeepEqual(got, vector.Cases.RequestWithResource.Form) {
		t.Errorf("form = %v, want %v", got, vector.Cases.RequestWithResource.Form)
	}

	// The audience is sent as given: no trimming and no change of case.
	odd := " HTTPS://Auth.Wiki-App.example.com// "
	if _, err := client.Auth.RequestIdentityAssertion(ctx, RequestIdentityAssertionParams{IDToken: "USER.ID.TOKEN", Audience: odd}); err != nil {
		t.Fatal(err)
	}
	if got := endpoint.forms[2].Get("audience"); got != odd {
		t.Errorf("audience = %q, want %q", got, odd)
	}
	if endpoint.forms[2].Has("scope") || endpoint.forms[2].Has("resource") {
		t.Errorf("optional members were sent: %v", endpoint.forms[2])
	}

	// The assertion is in no debug representation.
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "assertion", *assertion, "pointer", assertion)
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", assertion, *assertion, *assertion, assertion), logged.String()} {
		if strings.Contains(text, request.Result.Assertion) {
			t.Errorf("the assertion is printed: %s", text)
		}
	}

	// An answer that is not an assertion.
	for name, answer := range map[string]map[string]any{
		"the wrong issued type": vector.Cases.RequestWrongIssuedType.Answer,
		"no issued type":        {"access_token": "ID.JAG.VALUE"},
		"no assertion":          {"issued_token_type": IdentityAssertionTokenType},
	} {
		endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: answer})
		client := endpoint.client(t, WithClientCredentials("chat-app", "CHAT_SECRET"))
		result, err := client.Auth.RequestIdentityAssertion(ctx, request.Input.request())
		var verr *ValidationError
		if !errors.As(err, &verr) || result != nil {
			t.Errorf("%s: %v, %v; want a ValidationError", name, result, err)
		}
		if err != nil && strings.Contains(err.Error(), "SOME.ACCESS.TOKEN") {
			t.Errorf("%s: the error shows the answer: %v", name, err)
		}
	}
}

func TestContractIdentityAssertionRedeem(t *testing.T) {
	var vector idJagVector
	loadVector(t, "identity-assertion.json", &vector)
	ctx := context.Background()
	redeem := vector.Cases.Redeem

	endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: redeem.Answer})
	client := endpoint.client(t, WithClientCredentials("chat-app-at-wiki", "WIKI_SECRET"))
	tokens, err := client.Auth.RedeemIdentityAssertion(ctx, redeem.Input.redeem())
	if err != nil {
		t.Fatalf("RedeemIdentityAssertion: %v", err)
	}
	if tokens.AccessToken != redeem.Result.AccessToken || tokens.TokenType != redeem.Result.TokenType ||
		tokens.ExpiresIn != redeem.Result.ExpiresIn || tokens.Scope != redeem.Result.Scope || tokens.RefreshToken != "" {
		t.Errorf("tokens = %+v", tokens)
	}
	if got := formWithout(endpoint.forms[0], "client_id", "client_secret"); !reflect.DeepEqual(got, redeem.Form) {
		t.Errorf("form = %v, want %v", got, redeem.Form)
	}
	if endpoint.forms[0].Get("client_id") != "chat-app-at-wiki" || endpoint.forms[0].Get("client_secret") != "WIKI_SECRET" {
		t.Errorf("client authentication = %v", endpoint.forms[0])
	}

	if _, err := client.Auth.RedeemIdentityAssertion(ctx, vector.Cases.RedeemNarrowed.Input.redeem()); err != nil {
		t.Fatal(err)
	}
	if got := formWithout(endpoint.forms[1], "client_id", "client_secret"); !reflect.DeepEqual(got, vector.Cases.RedeemNarrowed.Form) {
		t.Errorf("narrowed form = %v, want %v", got, vector.Cases.RedeemNarrowed.Form)
	}
	// The assertion carries the audience and the resource.
	for index, form := range endpoint.forms {
		if form.Has("resource") || form.Has("audience") {
			t.Errorf("redeem request %d holds resource or audience", index)
		}
	}

	t.Run("with DPoP: one retry with the same assertion", func(t *testing.T) {
		dpop, _ := NewDPoPSigner()
		endpoint := newTokenEndpoint(t,
			receiptAnswer{Status: 400, Body: map[string]any{"error": "use_dpop_nonce", "dpop_nonce": "nonce-1"}},
			receiptAnswer{Status: 200, Body: map[string]any{"access_token": "ACCESS.TOKEN.VALUE", "token_type": "DPoP", "expires_in": 3600}})
		client := endpoint.client(t, WithClientCredentials("chat-app-at-wiki", "WIKI_SECRET"), WithDPoP(dpop))
		tokens, err := client.Auth.RedeemIdentityAssertion(ctx, redeem.Input.redeem())
		if err != nil || tokens.TokenType != "DPoP" {
			t.Fatalf("RedeemIdentityAssertion = %+v, %v", tokens, err)
		}
		if len(endpoint.forms) != 2 || endpoint.forms[0].Get("assertion") != endpoint.forms[1].Get("assertion") {
			t.Errorf("requests = %v", endpoint.forms)
		}
		for index, header := range endpoint.headers {
			if header.Get(DPoPHeader) == "" {
				t.Errorf("request %d carries no DPoP proof", index)
			}
		}
	})

	t.Run("no retry after another answer", func(t *testing.T) {
		for _, answer := range []receiptAnswer{
			{Status: 400, Body: map[string]any{"error": "invalid_grant", "error_description": "The assertion was used before."}},
			{Status: 503, Body: map[string]any{"error": "temporarily_unavailable"}},
			{Status: 200, Body: map[string]any{"token_type": "Bearer"}},
		} {
			endpoint := newTokenEndpoint(t, answer)
			client := endpoint.client(t, WithClientCredentials("chat-app-at-wiki", "WIKI_SECRET"))
			tokens, err := client.Auth.RedeemIdentityAssertion(ctx, redeem.Input.redeem())
			if err == nil || tokens != nil {
				t.Errorf("status %d: %v, %v", answer.Status, tokens, err)
			}
			if len(endpoint.forms) != 1 {
				t.Errorf("status %d: the assertion was sent %d times", answer.Status, len(endpoint.forms))
			}
		}
	})
}

func TestContractIdentityAssertionInvalidInputs(t *testing.T) {
	var vector idJagVector
	loadVector(t, "identity-assertion.json", &vector)
	ctx := context.Background()
	endpoint := newTokenEndpoint(t, receiptAnswer{Status: 200, Body: map[string]any{}})
	client := endpoint.client(t, WithClientCredentials("chat-app", "CHAT_SECRET"))

	if len(vector.InvalidInputs) < 3 {
		t.Fatalf("%d invalid inputs", len(vector.InvalidInputs))
	}
	for _, tc := range vector.InvalidInputs {
		var err error
		switch tc.Call {
		case "request":
			_, err = client.Auth.RequestIdentityAssertion(ctx, tc.Input.request())
		case "redeem":
			_, err = client.Auth.RedeemIdentityAssertion(ctx, tc.Input.redeem())
		default:
			t.Fatalf("unknown call %q", tc.Call)
		}
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Errorf("%s: %v, want a ValidationError", tc.Why, err)
		}
	}
	for name, call := range map[string]func() error{
		"a scope with a space (request)": func() error {
			_, err := client.Auth.RequestIdentityAssertion(ctx, RequestIdentityAssertionParams{IDToken: "T", Audience: "https://a.example", Scopes: []string{"a b"}})
			return err
		},
		"a resource that is no URL": func() error {
			_, err := client.Auth.RequestIdentityAssertion(ctx, RequestIdentityAssertionParams{IDToken: "T", Audience: "https://a.example", Resource: "wiki"})
			return err
		},
		"a scope with a space (redeem)": func() error {
			_, err := client.Auth.RedeemIdentityAssertion(ctx, RedeemIdentityAssertionParams{Assertion: "A", Scopes: []string{"a b"}})
			return err
		},
	} {
		var verr *ValidationError
		if err := call(); !errors.As(err, &verr) {
			t.Errorf("%s: %v, want a ValidationError", name, err)
		}
	}

	// Both calls need a client credential: a ConfigError before any request.
	bare := endpoint.client(t, WithoutCredential())
	withKey := endpoint.client(t, WithAPIKey("lmk_test_key"))
	for name, call := range map[string]func() error{
		"request without a credential": func() error {
			_, err := bare.Auth.RequestIdentityAssertion(ctx, RequestIdentityAssertionParams{IDToken: "T", Audience: "https://a.example"})
			return err
		},
		"redeem without a credential": func() error {
			_, err := bare.Auth.RedeemIdentityAssertion(ctx, RedeemIdentityAssertionParams{Assertion: "A"})
			return err
		},
		"request with an API key only": func() error {
			_, err := withKey.Auth.RequestIdentityAssertion(ctx, RequestIdentityAssertionParams{IDToken: "T", Audience: "https://a.example"})
			return err
		},
		"redeem as a public client": func() error {
			_, err := bare.Auth.RedeemIdentityAssertion(ctx, RedeemIdentityAssertionParams{Assertion: "A", ClientAuth: ClientAuth{ClientID: "public-app"}})
			return err
		},
	} {
		var cerr *ConfigError
		if err := call(); !errors.As(err, &cerr) || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v, want a ConfigError", name, err)
		}
	}
	if len(endpoint.forms) != 0 {
		t.Errorf("%d requests were made for calls that are not valid", len(endpoint.forms))
	}
}
