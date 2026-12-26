package lumoauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client authentication at the OAuth endpoints (token, PAR, CIBA, device
// authorization, introspection).

// Header names of attestation-based client authentication
// (attest_jwt_client_auth).
const (
	ClientAttestationHeader    = "OAuth-Client-Attestation"
	ClientAttestationPoPHeader = "OAuth-Client-Attestation-PoP"
	// ClientAttestationTyp is the typ header of the attester's JWT.
	ClientAttestationTyp = "oauth-client-attestation+jwt"
	// ClientAttestationPoPTyp is the typ header of the proof of possession.
	ClientAttestationPoPTyp = "oauth-client-attestation-pop+jwt"
)

// ClientAuth is how your application authenticates at LumoAuth's OAuth
// endpoints. Set ClientID and at most one credential:
//
//   - nothing else: a public client, which sends only client_id;
//   - ClientSecret, sent as form fields (ClientSecretPost, the default) or
//     in an HTTP Basic header (ClientAuthMethod: ClientSecretBasic);
//   - AssertionSigner (private_key_jwt): a new client assertion is signed
//     for each request, so it also works for the polling calls;
//   - ClientAssertion: one assertion that you signed yourself. It works
//     once, so do not use it for polling;
//   - Attestation (attest_jwt_client_auth): the attester's JWT and a new
//     proof of possession for each request.
type ClientAuth struct {
	// ClientID is the application's client ID. Required.
	ClientID string
	// ClientSecret is the secret of a confidential application.
	ClientSecret string
	// ClientAuthMethod is how ClientSecret is sent: ClientSecretPost (the
	// default) or ClientSecretBasic.
	ClientAuthMethod string
	// AssertionSigner signs a private_key_jwt client assertion (RFC 7523)
	// for each request, addressed to the organization's issuer.
	AssertionSigner *ClientAssertionSigner
	// ClientAssertion is a client assertion that you signed. Single-use.
	ClientAssertion string
	// Attestation authenticates an instance of the application with an
	// attestation and a proof of possession of its key.
	Attestation *ClientAttestation
}

// ClientAttestation is what an instance of your application presents for
// attestation-based client authentication: the JWT that your attester
// issued for the instance and the instance's own key.
type ClientAttestation struct {
	// Attestation is the attester's JWT (typ oauth-client-attestation+jwt),
	// sent as it is. Its sub is the client ID and its cnf.jwk the public key
	// of InstanceKey. Required.
	Attestation string
	// InstanceKey is the instance's private key. It signs the proof of
	// possession; its algorithm must be one of RS256–RS512, PS256–PS512 or
	// ES256–ES512. Required.
	InstanceKey *ClientAssertionSigner
	// Challenge is a challenge that the server handed out, when it uses
	// them. It becomes the proof's challenge claim.
	Challenge string
}

// ClientAttestationHeaders builds the two request headers of
// attestation-based client authentication (attest_jwt_client_auth):
// OAuth-Client-Attestation, the attestation as given, and
// OAuth-Client-Attestation-PoP, a new proof of possession signed with the
// instance key. The proof's claims are iss (the client ID: the
// attestation's sub), aud (the organization's issuer identifier), iat, exp
// (the lifetime of InstanceKey, 60 s by default), a random jti and, when
// given, challenge. Each proof works once.
//
// The token, PAR, CIBA and introspection calls of this SDK send the headers
// themselves when ClientAuth.Attestation is set. Send client_id in the
// request body too: the headers do not replace it.
func (r *AuthResource) ClientAttestationHeaders(attestation ClientAttestation) (map[string]string, error) {
	issuer, err := r.http.issuer()
	if err != nil {
		return nil, err
	}
	return clientAttestationHeaders(attestation, issuer, time.Now)
}

func clientAttestationHeaders(attestation ClientAttestation, issuer string, now func() time.Time) (map[string]string, error) {
	if attestation.Attestation == "" {
		return nil, NewValidationError("Attestation is required: the JWT that your attester issued for this instance")
	}
	if attestation.InstanceKey == nil {
		return nil, NewValidationError("InstanceKey is required: the private key of this instance")
	}
	if !requestObjectAlgorithms[attestation.InstanceKey.Algorithm()] {
		return nil, validationErrorf("LumoAuth does not accept %s for the proof of possession: use an RSA or EC key (RS256–RS512, PS256–PS512, ES256–ES512)", attestation.InstanceKey.Algorithm())
	}
	clientID, err := attestedClientID(attestation)
	if err != nil {
		return nil, err
	}
	jti, err := newJTI()
	if err != nil {
		return nil, err
	}
	issuedAt := now().Unix()
	claims := map[string]any{
		"iss": clientID,
		"aud": issuer,
		"iat": issuedAt,
		"exp": issuedAt + attestation.InstanceKey.lifetimeSeconds(),
		"jti": jti,
	}
	if attestation.Challenge != "" {
		claims["challenge"] = attestation.Challenge
	}
	pop, err := attestation.InstanceKey.signCompact(map[string]any{"typ": ClientAttestationPoPTyp}, claims)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		ClientAttestationHeader:    attestation.Attestation,
		ClientAttestationPoPHeader: pop,
	}, nil
}

// attestedClientID reads the client ID (sub) from the attestation and checks
// that its cnf.jwk is the instance key, so that a mix-up is found before the
// server refuses the request. The attestation is the caller's own; its
// signature is the server's to check.
func attestedClientID(attestation ClientAttestation) (string, error) {
	parts := strings.Split(attestation.Attestation, ".")
	if len(parts) != 3 {
		return "", NewValidationError("Attestation is not a JWT")
	}
	header, err := decodeJWTSegment(parts[0])
	if err != nil {
		return "", NewValidationError("Attestation is not a JWT: " + err.Error())
	}
	if typ, _ := header["typ"].(string); typ != ClientAttestationTyp {
		return "", validationErrorf("the attestation's typ is %q; LumoAuth needs %q", typ, ClientAttestationTyp)
	}
	claims, err := decodeJWTSegment(parts[1])
	if err != nil {
		return "", NewValidationError("Attestation is not a JWT: " + err.Error())
	}
	clientID, _ := claims["sub"].(string)
	if clientID == "" {
		return "", NewValidationError("the attestation has no sub: it must name the client ID")
	}
	cnf, _ := claims["cnf"].(map[string]any)
	rawJWK, _ := cnf["jwk"].(map[string]any)
	if rawJWK == nil {
		return "", NewValidationError("the attestation has no cnf.jwk: it must carry the instance's public key")
	}
	var attested JWK
	if err := decodeInto(rawJWK, &attested); err != nil {
		return "", NewValidationError("the attestation's cnf.jwk is not a JWK: " + err.Error())
	}
	instance, err := attestation.InstanceKey.PublicJWK()
	if err != nil {
		return "", err
	}
	attestedThumbprint, err1 := attested.Thumbprint()
	instanceThumbprint, err2 := instance.Thumbprint()
	if err1 != nil || err2 != nil || attestedThumbprint != instanceThumbprint {
		return "", NewValidationError("the attestation's cnf.jwk is not the public key of InstanceKey")
	}
	return clientID, nil
}

// credentialCount is the number of credentials set on a ClientAuth.
func (a ClientAuth) credentialCount() int {
	n := 0
	for _, set := range []bool{a.ClientSecret != "", a.AssertionSigner != nil, a.ClientAssertion != "", a.Attestation != nil} {
		if set {
			n++
		}
	}
	return n
}

// isPublic reports whether the ClientAuth carries no credential.
func (a ClientAuth) isPublic() bool { return a.credentialCount() == 0 }

// validate checks the shape of the client authentication without signing
// anything. requireCredential refuses a public client.
func (a ClientAuth) validate(requireCredential bool) error {
	if a.ClientID == "" {
		return NewValidationError("ClientAuth.ClientID is required")
	}
	switch a.credentialCount() {
	case 0:
		if a.ClientAuthMethod != "" {
			return NewValidationError("ClientAuthMethod is set, but there is no ClientSecret")
		}
		if requireCredential {
			return NewValidationError("this call needs client authentication: set ClientSecret, AssertionSigner, ClientAssertion or Attestation in ClientAuth (a public client cannot make it)")
		}
		return nil
	case 1:
	default:
		return NewValidationError("set one credential in ClientAuth: ClientSecret, AssertionSigner, ClientAssertion or Attestation")
	}
	if a.ClientAuthMethod != "" && a.ClientSecret == "" {
		return NewValidationError("ClientAuthMethod applies to a ClientSecret only")
	}
	if a.ClientAuthMethod != "" && a.ClientAuthMethod != ClientSecretBasic && a.ClientAuthMethod != ClientSecretPost {
		return validationErrorf("ClientAuthMethod %q is not supported: use ClientSecretBasic or ClientSecretPost", a.ClientAuthMethod)
	}
	if err := checkClientSecret("ClientAuth.ClientSecret", a.ClientSecret); err != nil {
		return err
	}
	if a.Attestation != nil {
		attested, err := attestedClientID(*a.Attestation)
		if err != nil {
			return err
		}
		if attested != a.ClientID {
			return validationErrorf("the attestation names the client %q, ClientAuth.ClientID is %q", attested, a.ClientID)
		}
		if a.Attestation.InstanceKey == nil {
			return NewValidationError("InstanceKey is required: the private key of this instance")
		}
	}
	return nil
}

// clientAuthForm validates the client authentication and adds it to one
// request: form fields, or the headers it returns (HTTP Basic,
// attestation). A new assertion or proof is signed on every call.
// requireCredential refuses a public client.
func (r *AuthResource) clientAuthForm(form url.Values, auth ClientAuth, requireCredential bool) (map[string]string, error) {
	if err := auth.validate(requireCredential); err != nil {
		return nil, err
	}
	switch {
	case auth.isPublic():
		form.Set("client_id", auth.ClientID)
		return nil, nil
	case auth.ClientSecret != "":
		basic, err := applyClientAuth(form, clientAuth{
			clientID: auth.ClientID, secret: auth.ClientSecret,
			method: auth.ClientAuthMethod, defaultMethod: ClientSecretPost,
		})
		if err != nil {
			return nil, err
		}
		if basic != nil {
			return map[string]string{"Authorization": basic.header()}, nil
		}
		return nil, nil
	case auth.ClientAssertion != "":
		form.Set("client_id", auth.ClientID)
		form.Set("client_assertion_type", ClientAssertionType)
		form.Set("client_assertion", auth.ClientAssertion)
		return nil, nil
	case auth.AssertionSigner != nil:
		issuer, err := r.http.issuer()
		if err != nil {
			return nil, err
		}
		assertion, err := auth.AssertionSigner.Assertion(auth.ClientID, issuer)
		if err != nil {
			return nil, err
		}
		form.Set("client_id", auth.ClientID)
		form.Set("client_assertion_type", ClientAssertionType)
		form.Set("client_assertion", assertion)
		return nil, nil
	default:
		issuer, err := r.http.issuer()
		if err != nil {
			return nil, err
		}
		headers, err := clientAttestationHeaders(*auth.Attestation, issuer, time.Now)
		if err != nil {
			return nil, err
		}
		// The headers do not replace client_id in the body.
		form.Set("client_id", auth.ClientID)
		return headers, nil
	}
}

// oauthFormBuilder builds the form and headers of one attempt of an OAuth
// form post. It is called again for a retry, so single-use values (client
// assertions, attestation proofs) are new on every attempt.
type oauthFormBuilder func() (url.Values, map[string]string, error)

// postOAuthForm posts a form to an OAuth endpoint and decodes the JSON
// answer into out. The client's own credentials are never injected: the
// form or the headers authenticate. With withDPoP and a DPoP signer on the
// client, the request carries a proof over the endpoint (RFC 9449), and a
// use_dpop_nonce answer is retried once with a newly built form.
func (r *AuthResource) postOAuthForm(ctx context.Context, route string, build oauthFormBuilder, withDPoP bool, out any) error {
	endpoint, err := r.http.routeURL(route, nil)
	if err != nil {
		return err
	}
	return r.postOAuthFormTo(ctx, endpoint, build, withDPoP, request{}, out)
}

// postOAuthFormTo is postOAuthForm for an absolute endpoint URL: the DPoP
// proof is over that URL. base carries the transport switches of the call
// (NoCredentialHeaders, NoRedirect); its form and headers are not used.
func (r *AuthResource) postOAuthFormTo(ctx context.Context, endpoint string, build oauthFormBuilder, withDPoP bool, base request, out any) error {
	// One trace for the request and its retry after a DPoP nonce answer.
	ctx = r.http.traceContext(ctx)
	for attempt := 0; ; attempt++ {
		form, headers, err := build()
		if err != nil {
			return err
		}
		reqHeaders := map[string]string{}
		for k, v := range headers {
			reqHeaders[k] = v
		}
		useDPoP := withDPoP && r.http.dpop != nil
		if useDPoP {
			proof, err := r.http.dpop.Proof(http.MethodPost, endpoint)
			if err != nil {
				return err
			}
			reqHeaders[DPoPHeader] = proof
		}
		req := base
		req.Form, req.NoAuth, req.Headers = form, true, reqHeaders
		respHeaders, err := r.http.doHeaders(ctx, http.MethodPost, endpoint, &req, out)
		if err == nil {
			return nil
		}
		// doRaw already remembered the DPoP-Nonce for this origin; retry
		// once when that is all the server asked for.
		if useDPoP && attempt == 0 && isUseDPoPNonce(err) && respHeaders.Get(DPoPNonceHeader) != "" {
			continue
		}
		return err
	}
}

// decodeInto converts a decoded JSON object into a typed value.
func decodeInto(value map[string]any, into any) error {
	return json.Unmarshal([]byte(mustJSON(value)), into)
}
