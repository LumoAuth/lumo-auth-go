package lumoauth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// attesterFixture signs Client Attestation JWTs for an instance key, as the
// attester backend of an application does.
type attesterFixture struct {
	attester *ClientAssertionSigner
	instance *ClientAssertionSigner
}

func newAttesterFixture(t *testing.T, instanceAlg string) *attesterFixture {
	t.Helper()
	attester, err := GenerateClientAssertionSigner("RS256", "attester-1")
	if err != nil {
		t.Fatal(err)
	}
	instance, err := GenerateClientAssertionSigner(instanceAlg, "")
	if err != nil {
		t.Fatal(err)
	}
	return &attesterFixture{attester: attester, instance: instance}
}

// attestation signs an attestation; claims and header override the defaults
// (nil removes one).
func (f *attesterFixture) attestation(t *testing.T, claims, header map[string]any) string {
	t.Helper()
	jwk, _ := f.instance.PublicJWK()
	jwk.Kid, jwk.Alg, jwk.Use = "", "", ""
	now := time.Now().Unix()
	full := map[string]any{
		"iss": "https://attester.example.com", "sub": "field-app", "iat": now, "exp": now + 3600,
		"cnf": map[string]any{"jwk": jwk},
	}
	for k, v := range claims {
		if v == nil {
			delete(full, k)
		} else {
			full[k] = v
		}
	}
	head := map[string]any{"typ": ClientAttestationTyp, "kid": "attester-1"}
	for k, v := range header {
		if v == nil {
			delete(head, k)
		} else {
			head[k] = v
		}
	}
	signed, err := f.attester.signCompact(head, full)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestClientAttestationHeaders(t *testing.T) {
	client, server := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
	issuer := server.URL + "/orgs/acme-corp/api/v1"
	f := newAttesterFixture(t, "ES256")
	attestation := f.attestation(t, nil, nil)

	headers, err := client.Auth.ClientAttestationHeaders(ClientAttestation{Attestation: attestation, InstanceKey: f.instance, Challenge: "ch-1"})
	if err != nil {
		t.Fatalf("ClientAttestationHeaders: %v", err)
	}
	if headers[ClientAttestationHeader] != attestation {
		t.Error("the attestation must be sent as given")
	}
	pop, err := parseCompactJWT(headers[ClientAttestationPoPHeader])
	if err != nil {
		t.Fatal(err)
	}
	if pop.header["typ"] != ClientAttestationPoPTyp || pop.header["alg"] != "ES256" {
		t.Errorf("PoP header = %v", pop.header)
	}
	iat, _ := jsonInt64(pop.claims["iat"])
	exp, _ := jsonInt64(pop.claims["exp"])
	if pop.claims["iss"] != "field-app" || pop.claims["aud"] != issuer || pop.claims["challenge"] != "ch-1" ||
		exp-iat != 60 || pop.claims["jti"] == "" {
		t.Errorf("PoP claims = %v", pop.claims)
	}
	jwk, _ := f.instance.PublicJWK()
	key, _ := jwk.PublicKey()
	signature, _ := b64urlDecode(pop.parts[2])
	if !verifyJWS("ES256", []byte(pop.parts[0]+"."+pop.parts[1]), signature, key) {
		t.Error("the PoP does not verify with the instance key")
	}
	again, _ := client.Auth.ClientAttestationHeaders(ClientAttestation{Attestation: attestation, InstanceKey: f.instance})
	second, _ := parseCompactJWT(again[ClientAttestationPoPHeader])
	if second.claims["jti"] == pop.claims["jti"] || second.claims["challenge"] != nil {
		t.Errorf("each proof needs a new jti and no challenge unless given: %v", second.claims)
	}

	other := newAttesterFixture(t, "ES256")
	ed, _ := GenerateClientAssertionSigner("EdDSA", "")
	for name, a := range map[string]ClientAttestation{
		"no attestation":        {InstanceKey: f.instance},
		"no instance key":       {Attestation: attestation},
		"an EdDSA instance key": {Attestation: attestation, InstanceKey: ed},
		"another instance key":  {Attestation: attestation, InstanceKey: other.instance},
		"no sub":                {Attestation: f.attestation(t, map[string]any{"sub": nil}, nil), InstanceKey: f.instance},
		"no cnf":                {Attestation: f.attestation(t, map[string]any{"cnf": nil}, nil), InstanceKey: f.instance},
		"another typ":           {Attestation: f.attestation(t, nil, map[string]any{"typ": "JWT"}), InstanceKey: f.instance},
		"not a JWT":             {Attestation: "abc", InstanceKey: f.instance},
	} {
		if _, err := client.Auth.ClientAttestationHeaders(a); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestClientAttestationAsClientAuthentication(t *testing.T) {
	ctx := context.Background()
	f := newAttesterFixture(t, "PS256")
	auth := ClientAuth{ClientID: "field-app", Attestation: &ClientAttestation{Attestation: f.attestation(t, nil, nil), InstanceKey: f.instance}}

	client, stub, _ := newOAuthStub(t, stubAnswer{200, map[string]any{"active": true}})
	if _, err := client.Auth.Introspect(ctx, "tok", IntrospectOptions{ClientAuth: auth}); err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if _, err := client.Auth.Introspect(ctx, "tok", IntrospectOptions{ClientAuth: auth}); err != nil {
		t.Fatal(err)
	}
	calls := stub.recorded()
	first, second := calls[0], calls[1]
	if first.Form.Get("client_id") != "field-app" || first.Form.Has("client_secret") || first.Form.Has("client_assertion") {
		t.Errorf("form = %v (client_id goes in the body too)", first.Form)
	}
	if first.Headers.Get(ClientAttestationHeader) == "" || first.Headers.Get(ClientAttestationPoPHeader) == "" ||
		first.Headers.Get("X-API-Key") != "" || first.Headers.Get("Authorization") != "" {
		t.Errorf("headers = %v", first.Headers)
	}
	if first.Headers.Get(ClientAttestationPoPHeader) == second.Headers.Get(ClientAttestationPoPHeader) {
		t.Error("each request needs a new proof")
	}

	// The attestation must name the client of ClientAuth.
	wrong := auth
	wrong.ClientID = "other-app"
	if _, err := client.Auth.Introspect(ctx, "tok", IntrospectOptions{ClientAuth: wrong}); !errors.Is(err, ErrValidation) {
		t.Errorf("another client: %v", err)
	}
	// Polling signs a new proof for each poll.
	client, stub, _ = newOAuthStub(t, oauthError(400, "authorization_pending"), tokenAnswer())
	if _, err := client.Auth.PollBackchannelToken(ctx, "r", PollOptions{ClientAuth: auth}); err != nil {
		t.Fatal(err)
	}
	polls := stub.recorded()
	if len(polls) != 2 || polls[0].Headers.Get(ClientAttestationPoPHeader) == polls[1].Headers.Get(ClientAttestationPoPHeader) {
		t.Error("each poll needs a new proof")
	}
}
