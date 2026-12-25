package lumoauth

// Conformance with sdk-contract/vectors/dpop-proof.json: what a signer
// writes and what the verifier of this SDK accepts. The SDK has one verifier
// of DPoP proofs, VerifyAccessToken, which RequireAccessToken calls.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type dpopProofVector struct {
	Values struct {
		JTIMin         int `json:"jti_min_characters"`
		JTIMax         int `json:"jti_max_characters"`
		MaxAgeDefault  int `json:"max_age_seconds_default"`
		MaxAgeLimit    int `json:"max_age_seconds_limit"`
		FutureSkewSecs int `json:"future_skew_seconds"`
	} `json:"values"`
	JTICases []struct {
		JTI      json.RawMessage `json:"jti"`
		Accepted bool            `json:"accepted"`
		Why      string          `json:"why"`
	} `json:"jti_cases"`
	IATCases []struct {
		Offset   int  `json:"offset_seconds"`
		MaxAge   int  `json:"max_age_seconds"`
		Accepted bool `json:"accepted"`
	} `json:"iat_cases"`
	ReplayCases []struct {
		FirstAt        int  `json:"first_at"`
		SecondAt       int  `json:"second_at"`
		OtherKey       bool `json:"other_key"`
		AcceptedSecond bool `json:"accepted_second"`
	} `json:"replay_cases"`
}

// proofWithClaims signs a DPoP proof whose claims the test chooses, so that
// a claim can be missing or of another type.
func proofWithClaims(t *testing.T, signer *DPoPSigner, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": signer.alg, "jwk": signer.jwk})
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("claims: %v", err)
	}
	input := b64url(headerJSON) + "." + b64url(claimsJSON)
	signature, err := signer.sign([]byte(input))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return input + "." + b64url(signature)
}

func TestContractDPoPProofValues(t *testing.T) {
	var vector dpopProofVector
	loadVector(t, "dpop-proof.json", &vector)
	if vector.Values.JTIMin != dpopJTIMinChars || vector.Values.JTIMax != dpopJTIMaxChars {
		t.Errorf("jti limits %d to %d, contract %d to %d", dpopJTIMinChars, dpopJTIMaxChars, vector.Values.JTIMin, vector.Values.JTIMax)
	}
	if time.Duration(vector.Values.MaxAgeDefault)*time.Second != dpopProofWindow ||
		time.Duration(vector.Values.FutureSkewSecs)*time.Second != dpopProofWindow ||
		time.Duration(vector.Values.MaxAgeLimit)*time.Second != dpopMaxAgeLimit {
		t.Errorf("windows: default and future %v, limit %v; contract %+v", dpopProofWindow, dpopMaxAgeLimit, vector.Values)
	}

	// Every signer writes a new jti of at least 22 characters.
	signer, _ := NewDPoPSigner()
	seen := map[string]bool{}
	for range 20 {
		proof, err := signer.Proof("POST", testResource)
		if err != nil {
			t.Fatal(err)
		}
		claims, _ := decodeJWTSegment(strings.Split(proof, ".")[1])
		jti, _ := claims["jti"].(string)
		if utf8.RuneCountInString(jti) < 22 || seen[jti] {
			t.Errorf("DPoP jti %q: shorter than 22 characters, or repeated", jti)
		}
		seen[jti] = true
	}
	for name, generate := range map[string]func() (string, error){"client assertion": newJTI, "DPoP": randomJTI} {
		jti, err := generate()
		if err != nil || utf8.RuneCountInString(jti) < 22 {
			t.Errorf("%s jti %q (%v): shorter than 22 characters", name, jti, err)
		}
	}
}

func TestContractDPoPProofJTICases(t *testing.T) {
	var vector dpopProofVector
	loadVector(t, "dpop-proof.json", &vector)
	if len(vector.JTICases) == 0 {
		t.Fatal("dpop-proof.json has no jti_cases")
	}
	s := newTestTokenSigner(t)
	signer, _ := NewDPoPSigner()
	token := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": signer.Thumbprint()}}, nil)

	verify := func(jti any, present bool) error {
		claims := map[string]any{
			"htm": "POST", "htu": testResource, "iat": time.Now().Unix(), "ath": DPoPAccessTokenHash(token),
		}
		if present {
			claims["jti"] = jti
		}
		opts := s.opts()
		opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proofWithClaims(t, signer, claims), Scheme: "DPoP"}
		_, err := VerifyAccessToken(context.Background(), token, opts)
		return err
	}
	for _, tc := range vector.JTICases {
		var jti any
		present := string(tc.JTI) != "null" && len(tc.JTI) > 0
		if present {
			if err := json.Unmarshal(tc.JTI, &jti); err != nil {
				t.Fatal(err)
			}
		}
		err := verify(jti, present)
		if tc.Accepted && err != nil {
			t.Errorf("jti %s (%s): %v", tc.JTI, tc.Why, err)
		}
		if !tc.Accepted {
			if RejectionReason(err) != TokenRejectedDPoPProof {
				t.Errorf("jti %s (%s): err = %v, want a refused proof", tc.JTI, tc.Why, err)
			} else if text, isText := jti.(string); isText && len(text) > 3 && strings.Contains(err.Error(), text) {
				t.Errorf("jti %s: the refusal repeats the value", tc.JTI)
			}
		}
	}

	// The upper limit, counted in characters of the decoded claim.
	for length, accepted := range map[int]bool{dpopJTIMaxChars: true, dpopJTIMaxChars + 1: false} {
		if err := verify(strings.Repeat("ü", length), true); accepted != (err == nil) {
			t.Errorf("a jti of %d characters: %v", length, err)
		}
	}
	// A JSON null is a missing jti.
	if err := verify(nil, true); RejectionReason(err) != TokenRejectedDPoPProof {
		t.Errorf("a null jti: %v", err)
	}
}

func TestContractDPoPProofIATCases(t *testing.T) {
	var vector dpopProofVector
	loadVector(t, "dpop-proof.json", &vector)
	if len(vector.IATCases) == 0 {
		t.Fatal("dpop-proof.json has no iat_cases")
	}
	s := newTestTokenSigner(t)
	signer, _ := NewDPoPSigner()
	token := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": signer.Thumbprint()}}, nil)

	for _, tc := range vector.IATCases {
		proof, _ := signerWithClock(t, signer, time.Duration(tc.Offset)*time.Second).Proof("POST", testResource, WithProofAccessToken(token))
		opts := s.opts()
		opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proof, Scheme: "DPoP"}
		opts.DPoPMaxAge = time.Duration(tc.MaxAge) * time.Second
		_, err := VerifyAccessToken(context.Background(), token, opts)
		switch {
		case tc.Accepted && err != nil:
			t.Errorf("iat %+d s, max age %d: %v", tc.Offset, tc.MaxAge, err)
		case !tc.Accepted && err == nil:
			t.Errorf("iat %+d s, max age %d: accepted", tc.Offset, tc.MaxAge)
		case !tc.Accepted && tc.MaxAge > vector.Values.MaxAgeLimit:
			// An option above the limit never widens the window: the
			// verifier is not created.
			if !errors.Is(err, ErrConfig) {
				t.Errorf("max age %d: err = %v, want a ConfigError", tc.MaxAge, err)
			}
			if _, err := RequireAccessToken(opts); !errors.Is(err, ErrConfig) {
				t.Errorf("RequireAccessToken with max age %d: %v", tc.MaxAge, err)
			}
		case !tc.Accepted && RejectionReason(err) != TokenRejectedDPoPProof:
			t.Errorf("iat %+d s, max age %d: err = %v, want a refused proof", tc.Offset, tc.MaxAge, err)
		}
	}
	// The future window has no option: a proof 61 seconds ahead is refused
	// with the largest max age too.
	proof, _ := signerWithClock(t, signer, 61*time.Second).Proof("POST", testResource, WithProofAccessToken(token))
	opts := s.opts()
	opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proof, Scheme: "DPoP"}
	opts.DPoPMaxAge = dpopMaxAgeLimit
	if _, err := VerifyAccessToken(context.Background(), token, opts); RejectionReason(err) != TokenRejectedDPoPProof {
		t.Errorf("61 seconds ahead with max age 300: %v", err)
	}
	if _, err := VerifyAccessToken(context.Background(), token, AccessTokenVerifyOptions{
		Issuer: testIssuer, Resource: testResource, JWKS: s.jwks, DPoPMaxAge: -time.Second,
	}); !errors.Is(err, ErrConfig) {
		t.Errorf("a negative max age: %v", err)
	}
}

func TestContractDPoPProofReplayCases(t *testing.T) {
	var vector dpopProofVector
	loadVector(t, "dpop-proof.json", &vector)
	if len(vector.ReplayCases) == 0 {
		t.Fatal("dpop-proof.json has no replay_cases")
	}
	s := newTestTokenSigner(t)

	for _, maxAge := range []time.Duration{0, dpopMaxAgeLimit} {
		for _, tc := range vector.ReplayCases {
			signer, _ := NewDPoPSigner()
			other, _ := NewDPoPSigner()
			token := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": signer.Thumbprint()}}, nil)
			otherToken := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": other.Thumbprint()}}, nil)

			// One clock for the verifier and its replay record. The proof's
			// iat is as far ahead as a proof may be, so that the second
			// presentation is still inside the window of iat: only the
			// replay record can refuse it.
			base := time.Now()
			clock := base
			now := func() time.Time { return clock }
			cache := &MemoryReplayCache{now: now}
			claims := func(token string) map[string]any {
				return map[string]any{
					"jti": "0123456789abcdef-replay", "htm": "POST", "htu": testResource,
					"iat": base.Add(dpopProofWindow - time.Second).Unix(), "ath": DPoPAccessTokenHash(token),
				}
			}
			verify := func(token string, signer *DPoPSigner, at int) error {
				clock = base.Add(time.Duration(at) * time.Second)
				opts := s.opts()
				opts.ReplayCache, opts.now, opts.DPoPMaxAge = cache, now, maxAge
				opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proofWithClaims(t, signer, claims(token)), Scheme: "DPoP"}
				_, err := VerifyAccessToken(context.Background(), token, opts)
				return err
			}

			if err := verify(token, signer, tc.FirstAt); err != nil {
				t.Fatalf("the first presentation: %v", err)
			}
			var err error
			if tc.OtherKey {
				err = verify(otherToken, other, tc.SecondAt)
			} else {
				err = verify(token, signer, tc.SecondAt)
			}
			switch {
			case tc.AcceptedSecond && err != nil:
				t.Errorf("max age %v, second at %d s, other key %v: %v", maxAge, tc.SecondAt, tc.OtherKey, err)
			case !tc.AcceptedSecond && RejectionReason(err) != TokenRejectedDPoPReplay:
				t.Errorf("max age %v, second at %d s: err = %v, want a replay refusal", maxAge, tc.SecondAt, err)
			}
		}
	}

	// The record outlives the whole time in which a proof is accepted, for
	// the default and for the largest max age (120 and 360 seconds).
	for _, maxAge := range []time.Duration{dpopProofWindow, dpopMaxAgeLimit} {
		if ttl := dpopReplayTTL(maxAge); ttl < maxAge+dpopProofWindow {
			t.Errorf("max age %v: the record lives %v", maxAge, ttl)
		}
	}
	// A record that cannot be written refuses the proof.
	signer, _ := NewDPoPSigner()
	token := s.mint(t, map[string]any{"cnf": map[string]string{"jkt": signer.Thumbprint()}}, nil)
	proof, _ := signer.Proof("POST", testResource, WithProofAccessToken(token))
	opts := s.opts()
	opts.ReplayCache = &MemoryReplayCache{maxSize: 1, seen: map[string]time.Time{"full": time.Now().Add(time.Hour)}}
	opts.DPoP = &DPoPRequest{Method: "POST", URL: testResource, Proof: proof, Scheme: "DPoP"}
	if _, err := VerifyAccessToken(context.Background(), token, opts); RejectionReason(err) != TokenRejectedDPoPReplay {
		t.Errorf("a full replay record: %v", err)
	}
}

// The challenge of a refused request names the protected resource metadata
// when the middleware has its address (RFC 9728).
func TestBearerChallengeCarriesResourceMetadata(t *testing.T) {
	s := newTestTokenSigner(t)
	const metadata = "https://api.acme.com/.well-known/oauth-protected-resource"
	base := AccessTokenVerifyOptions{Issuer: testIssuer, Resource: testResource, JWKS: s.jwks, RequiredScopes: []string{"orders:write"}}

	challenge := func(opts AccessTokenVerifyOptions, authorization string) (int, []string) {
		protect, err := RequireAccessToken(opts)
		if err != nil {
			t.Fatalf("RequireAccessToken: %v", err)
		}
		request := httptest.NewRequest("GET", "https://api.acme.com/orders", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		protect(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("the handler ran for a refused request")
		})).ServeHTTP(recorder, request)
		return recorder.Code, recorder.Header().Values("WWW-Authenticate")
	}

	with := base
	with.ResourceMetadataURL = metadata
	want := `resource_metadata="` + metadata + `"`
	for name, authorization := range map[string]string{
		"no token":         "",
		"an invalid token": "Bearer not.a.token",
		"a missing scope":  "Bearer " + s.mint(t, nil, nil),
	} {
		status, values := challenge(with, authorization)
		if len(values) == 0 || !strings.HasPrefix(values[0], "Bearer ") || !strings.Contains(values[0], want) {
			t.Errorf("%s (%d): challenge = %q", name, status, values)
		}
		// Without the option the challenge has no such parameter.
		if _, values := challenge(base, authorization); strings.Contains(strings.Join(values, " "), "resource_metadata") {
			t.Errorf("%s without the option: challenge = %q", name, values)
		}
	}
	// With RequireDPoP the one challenge has the DPoP scheme.
	dpop := with
	dpop.RequireDPoP = true
	if _, values := challenge(dpop, ""); len(values) != 1 || !strings.HasPrefix(values[0], "DPoP ") || !strings.Contains(values[0], want) {
		t.Errorf("RequireDPoP: challenge = %q", values)
	}

	// An address that could change the header is refused at start-up.
	for _, address := range []string{
		"/.well-known/oauth-protected-resource", "api.acme.com/meta", "ftp://api.acme.com/meta",
		"https://api.acme.com/meta\", error=\"x", "https://api.acme.com/me ta", "https://api.acme.com/meta\r\nX-Other: 1",
		"https://user:pw@api.acme.com/meta", "https://api.acme.com/meta#part", "https://api.acme.com/m\\eta",
	} {
		opts := base
		opts.ResourceMetadataURL = address
		if protect, err := RequireAccessToken(opts); !errors.Is(err, ErrConfig) || protect != nil {
			t.Errorf("address %q: err = %v, want a ConfigError", address, err)
		}
	}
}
