package lumoauth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// jitClaims is the shape of a JIT token as JwtService::generateJitToken
// issues it; overrides replace claims (nil removes one).
func jitClaims(overrides map[string]any) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss": testIssuer, "sub": "user-7", "aud": "acme-corp", "jit": true,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(), "jti": "jit-jti-1",
		"permissions": map[string]any{
			"agent_id":       "agt_1",
			"task_id":        "task_9",
			"jit_request_id": "jit_42",
			"act":            map[string]any{"sub": "agent_agt_1"},
			"authorization_details": []any{
				map[string]any{"type": "invoice", "actions": []any{"refund"}, "identifier": "INV-1001"},
				"not an object",
				map[string]any{"type": "report", "actions": []any{"*"}, "locations": []any{"https://api.example.com"}},
			},
		},
		// Access-token members of the test signer that a JIT token lacks.
		"scope": nil, "is_agent": nil, "capabilities": nil, "client_id": nil,
	}
	for k, v := range overrides {
		claims[k] = v
	}
	return claims
}

func TestVerifyJitToken(t *testing.T) {
	ctx := context.Background()
	signer := newTestTokenSigner(t)
	mint := func(claims map[string]any, header map[string]any) string {
		head := map[string]any{"typ": "JWT"}
		for k, v := range header {
			head[k] = v
		}
		return signer.mint(t, jitClaims(claims), head)
	}
	delegatedCaller := &AccessTokenClaims{Subject: "user-7", Act: &ActorClaim{Subject: "agent_agt_1"}}
	opts := func(caller *AccessTokenClaims) JitTokenVerifyOptions {
		return JitTokenVerifyOptions{Issuer: testIssuer, JWKS: signer.jwks, Caller: caller}
	}

	t.Run("a delegated approval for its caller", func(t *testing.T) {
		got, err := VerifyJitToken(ctx, mint(nil, nil), opts(delegatedCaller))
		if err != nil {
			t.Fatalf("VerifyJitToken: %v", err)
		}
		if got.Subject != "user-7" || got.AgentID != "agt_1" || got.TaskID != "task_9" || got.RequestID != "jit_42" ||
			got.JTI != "jit-jti-1" || len(got.AuthorizationDetails) != 2 || got.Raw["jit"] != true {
			t.Errorf("claims = %+v", got)
		}
		if !got.Covers(map[string]any{"type": "invoice", "actions": []string{"refund"}, "identifier": "INV-1001"}) {
			t.Error("the approval should cover the refund of INV-1001")
		}
	})

	t.Run("an agent's own approval in its own call", func(t *testing.T) {
		token := mint(map[string]any{"sub": "agent_agt_1", "permissions": map[string]any{
			"agent_id": "agt_1", "authorization_details": []any{map[string]any{"type": "invoice"}},
		}}, nil)
		if _, err := VerifyJitToken(ctx, token, opts(&AccessTokenClaims{Subject: "agent_agt_1"})); err != nil {
			t.Fatalf("VerifyJitToken: %v", err)
		}
	})

	t.Run("accepted forms", func(t *testing.T) {
		for name, token := range map[string]string{
			"typ in lower case": mint(nil, map[string]any{"typ": "jwt"}),
			"aud as a list":     mint(map[string]any{"aud": []any{"other", "acme-corp"}}, nil),
			"no nbf and no iat": mint(map[string]any{"nbf": nil, "iat": nil}, nil),
		} {
			if _, err := VerifyJitToken(ctx, token, opts(delegatedCaller)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		// The issuer may end in a slash; the organization comes from it.
		o := opts(delegatedCaller)
		o.Issuer = testIssuer + "/"
		if _, err := VerifyJitToken(ctx, mint(nil, nil), o); err != nil {
			t.Errorf("issuer with a slash: %v", err)
		}
	})

	t.Run("refusals, with their reasons", func(t *testing.T) {
		other := newTestTokenSigner(t)
		forged := other.mint(t, jitClaims(nil), map[string]any{"typ": "JWT"})
		past := time.Now().Add(-5 * time.Minute).Unix()
		future := time.Now().Add(10 * time.Minute).Unix()
		noDetails := map[string]any{"agent_id": "agt_1", "authorization_details": []any{"x", map[string]any{"actions": []any{"a"}}}}
		cases := map[string]struct {
			token  string
			caller *AccessTokenClaims
			reason string
		}{
			"an access token":                  {mint(nil, map[string]any{"typ": "at+jwt"}), delegatedCaller, TokenRejectedType},
			"no typ":                           {mint(nil, map[string]any{"typ": nil}), delegatedCaller, TokenRejectedType},
			"HS256":                            {mint(nil, map[string]any{"alg": "HS256"}), delegatedCaller, TokenRejectedAlgorithm},
			"no kid":                           {mint(nil, map[string]any{"kid": nil}), delegatedCaller, TokenRejectedMalformed},
			"another issuer":                   {mint(map[string]any{"iss": "https://evil.example/orgs/acme-corp/api/v1"}, nil), delegatedCaller, TokenRejectedIssuer},
			"another key":                      {forged, delegatedCaller, TokenRejectedSignature},
			"another organization":             {mint(map[string]any{"aud": "globex"}, nil), delegatedCaller, TokenRejectedAudience},
			"jit as text":                      {mint(map[string]any{"jit": "true"}, nil), delegatedCaller, TokenRejectedNotJIT},
			"no jit":                           {mint(map[string]any{"jit": nil}, nil), delegatedCaller, TokenRejectedNotJIT},
			"expired":                          {mint(map[string]any{"exp": past}, nil), delegatedCaller, TokenRejectedExpired},
			"exp as text":                      {mint(map[string]any{"exp": "2099"}, nil), delegatedCaller, TokenRejectedExpired},
			"nbf ahead":                        {mint(map[string]any{"nbf": future}, nil), delegatedCaller, TokenRejectedNotYetValid},
			"iat as text":                      {mint(map[string]any{"iat": "now"}, nil), delegatedCaller, TokenRejectedNotYetValid},
			"no sub":                           {mint(map[string]any{"sub": nil}, nil), delegatedCaller, TokenRejectedMalformed},
			"no permissions":                   {mint(map[string]any{"permissions": nil}, nil), delegatedCaller, TokenRejectedNotJIT},
			"no agent":                         {mint(map[string]any{"permissions": map[string]any{"authorization_details": []any{map[string]any{"type": "x"}}}}, nil), delegatedCaller, TokenRejectedNotJIT},
			"no usable details":                {mint(map[string]any{"permissions": noDetails}, nil), delegatedCaller, TokenRejectedNotJIT},
			"own approval, delegated call":     {mint(map[string]any{"sub": "agent_agt_1", "permissions": map[string]any{"agent_id": "agt_1", "authorization_details": []any{map[string]any{"type": "x"}}}}, nil), delegatedCaller, TokenRejectedJITNotForCaller},
			"delegated approval, own call":     {mint(nil, nil), &AccessTokenClaims{Subject: "agent_agt_1"}, TokenRejectedJITNotForCaller},
			"a user without an agent":          {mint(nil, nil), &AccessTokenClaims{Subject: "user-7"}, TokenRejectedJITNotForCaller},
			"another acting agent":             {mint(nil, nil), &AccessTokenClaims{Subject: "user-7", Act: &ActorClaim{Subject: "agent_agt_2"}}, TokenRejectedJITNotForCaller},
			"another person":                   {mint(nil, nil), &AccessTokenClaims{Subject: "user-8", Act: &ActorClaim{Subject: "agent_agt_1"}}, TokenRejectedJITNotForCaller},
			"permissions.act of another agent": {mint(map[string]any{"permissions": map[string]any{"agent_id": "agt_1", "act": map[string]any{"sub": "agent_agt_2"}, "authorization_details": []any{map[string]any{"type": "x"}}}}, nil), delegatedCaller, TokenRejectedJITNotForCaller},
			"not a JWT":                        {"a.b", delegatedCaller, TokenRejectedMalformed},
		}
		for name, tc := range cases {
			_, err := VerifyJitToken(ctx, tc.token, opts(tc.caller))
			if RejectionReason(err) != tc.reason {
				t.Errorf("%s: err = %v (reason %q), want %q", name, err, RejectionReason(err), tc.reason)
			}
		}
	})

	t.Run("expected subject and agent instead of a caller", func(t *testing.T) {
		token := mint(nil, nil)
		base := JitTokenVerifyOptions{Issuer: testIssuer, JWKS: signer.jwks}
		for name, o := range map[string]JitTokenVerifyOptions{
			"agt_ form":   {ExpectedSubject: "user-7", ExpectedAgent: "agt_1"},
			"agent_ form": {ExpectedSubject: "user-7", ExpectedAgent: "agent_agt_1"},
			"agent alone": {ExpectedAgent: "agt_1"},
		} {
			o.Issuer, o.JWKS = base.Issuer, base.JWKS
			if _, err := VerifyJitToken(ctx, token, o); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		for name, o := range map[string]JitTokenVerifyOptions{
			"another subject": {ExpectedSubject: "user-8"},
			"another agent":   {ExpectedAgent: "agt_2"},
		} {
			o.Issuer, o.JWKS = base.Issuer, base.JWKS
			if _, err := VerifyJitToken(ctx, token, o); RejectionReason(err) != TokenRejectedJITNotForCaller {
				t.Errorf("%s: err = %v", name, err)
			}
		}
	})

	t.Run("required details", func(t *testing.T) {
		o := opts(delegatedCaller)
		o.RequiredDetails = []map[string]any{{"type": "invoice", "actions": []any{"refund"}, "identifier": "INV-1002"}}
		if _, err := VerifyJitToken(ctx, mint(nil, nil), o); RejectionReason(err) != TokenRejectedJITInsufficient {
			t.Errorf("another invoice: err = %v", err)
		}
		o.RequiredDetails = []map[string]any{{"type": "invoice", "actions": []string{"refund"}, "identifier": "INV-1001"}, {"type": "report", "actions": []string{"export"}}}
		if _, err := VerifyJitToken(ctx, mint(nil, nil), o); err != nil {
			t.Errorf("covered: %v", err)
		}
	})

	t.Run("configuration", func(t *testing.T) {
		if _, err := VerifyJitToken(ctx, mint(nil, nil), JitTokenVerifyOptions{}); !errors.Is(err, ErrConfig) {
			t.Errorf("no issuer: %v", err)
		}
		if _, err := VerifyJitToken(ctx, mint(nil, nil), JitTokenVerifyOptions{CustomDomain: "auth.acme.com", JWKS: signer.jwks}); !errors.Is(err, ErrConfig) {
			t.Errorf("a custom domain without OrgID: %v", err)
		}
		// On a custom domain the issuer is the bare domain.
		token := mint(map[string]any{"iss": "https://auth.acme.com"}, nil)
		if _, err := VerifyJitToken(ctx, token, JitTokenVerifyOptions{CustomDomain: "auth.acme.com", OrgID: "acme-corp", JWKS: signer.jwks, Caller: delegatedCaller}); err != nil {
			t.Errorf("custom domain: %v", err)
		}
	})
}

func TestJitDetailCoverage(t *testing.T) {
	approval := &JitTokenClaims{AuthorizationDetails: []map[string]any{
		{"type": "invoice", "actions": []any{"read", "refund"}, "locations": []any{"https://api.example.com"}, "identifier": "INV-1"},
		{"type": "*", "actions": []any{"list"}},
		{"type": "file", "actions": []any{"*"}, "identifier": "*"},
	}}
	cases := []struct {
		name     string
		required map[string]any
		want     bool
	}{
		{"same type, no actions", map[string]any{"type": "invoice"}, true},
		{"actions held", map[string]any{"type": "invoice", "actions": []string{"read", "refund"}}, true},
		{"an action missing", map[string]any{"type": "invoice", "actions": []string{"delete"}}, false},
		{"location held", map[string]any{"type": "invoice", "locations": []string{"https://api.example.com"}}, true},
		{"another location", map[string]any{"type": "invoice", "locations": []string{"https://other"}}, false},
		{"another identifier", map[string]any{"type": "invoice", "identifier": "INV-2"}, false},
		{"wildcard type", map[string]any{"type": "anything", "actions": []string{"list"}}, true},
		{"wildcard actions and identifier", map[string]any{"type": "file", "actions": []string{"delete"}, "identifier": "f-9"}, true},
		{"no approved locations", map[string]any{"type": "file", "locations": []string{"x"}}, false},
		{"a required entry without a type", map[string]any{"actions": []string{"list"}}, false},
	}
	for _, tc := range cases {
		if got := approval.Covers(tc.required); got != tc.want {
			t.Errorf("%s: Covers = %v, want %v", tc.name, got, tc.want)
		}
	}
	if !approval.Covers() {
		t.Error("nothing required is always covered")
	}
	if got := OrgIDFromIssuer("https://app.lumoauth.dev/orgs/acme%2Dcorp/api/v1/"); got != "acme-corp" {
		t.Errorf("OrgIDFromIssuer = %q", got)
	}
	if got := OrgIDFromIssuer("https://auth.acme.com"); got != "" {
		t.Errorf("OrgIDFromIssuer of a custom domain = %q", got)
	}
}
