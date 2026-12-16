package lumoauth

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// JWTs that the organization signs with its own keys (authorization
// responses, JIT tokens): parsing and the signature check against the
// organization's key set.

// compactJWT is a parsed, not yet verified, compact JWS.
type compactJWT struct {
	parts  []string
	header map[string]any
	claims map[string]any
}

// parseCompactJWT splits a compact JWS into its three base64url parts and
// decodes the header and the claims, which must be JSON objects.
func parseCompactJWT(token string) (*compactJWT, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, rejectToken(TokenRejectedMalformed, "not a JWT: expected three dot-separated segments")
	}
	for _, part := range parts {
		if part == "" || strings.Trim(part, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return nil, rejectToken(TokenRejectedMalformed, "not a JWT: each segment must be base64url")
		}
	}
	header, err := decodeJWTSegment(parts[0])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, "not a JWT: "+err.Error())
	}
	claims, err := decodeJWTSegment(parts[1])
	if err != nil {
		return nil, rejectToken(TokenRejectedMalformed, "not a JWT: "+err.Error())
	}
	return &compactJWT{parts: parts, header: header, claims: claims}, nil
}

// keyLookup finds the organization's signing key with a kid.
type keyLookup func(ctx context.Context, kid string) (*JWK, error)

// unknownKidRefetchInterval throttles the refetch of a key set for an
// unknown kid, so that tokens with made-up kids cannot drive a fetch per
// request.
const unknownKidRefetchInterval = 30 * time.Second

// unknownKidRefetchTimeout limits that refetch.
const unknownKidRefetchTimeout = 10 * time.Second

// orgKeyLookup finds keys in supplied, or else through cache, with one
// refetch (throttled) for an unknown kid.
func orgKeyLookup(supplied *JWKS, cache *AccessTokenKeyCache) keyLookup {
	return func(ctx context.Context, kid string) (*JWK, error) {
		if supplied != nil {
			if jwk, found := supplied.Find(kid); found {
				return jwk, nil
			}
			return nil, rejectToken(TokenRejectedUnknownKey, fmt.Sprintf("no key with kid %q in the supplied JWKS", kid))
		}
		keys, err := cache.Get(ctx)
		if err != nil {
			return nil, err
		}
		if jwk, found := keys.Find(kid); found {
			return jwk, nil
		}
		// The organization may have rotated its keys since the last fetch.
		if keys, err = cache.refetchForUnknownKid(); err != nil {
			return nil, err
		}
		if jwk, found := keys.Find(kid); found {
			return jwk, nil
		}
		return nil, rejectToken(TokenRejectedUnknownKey, fmt.Sprintf("no key with kid %q in the organization's keys", kid))
	}
}

// verifySignature checks alg (RSA and EC families only) and kid, finds the
// key, checks that it fits (use sig or absent, kty and curve of the alg,
// the key's own alg when it names one) and verifies the signature.
func (t *compactJWT) verifySignature(ctx context.Context, keys keyLookup) error {
	alg, _ := t.header["alg"].(string)
	if !accessTokenAlgAllowed(alg) {
		return rejectToken(TokenRejectedAlgorithm, fmt.Sprintf("algorithm %q is not accepted", alg))
	}
	kid, _ := t.header["kid"].(string)
	if kid == "" {
		return rejectToken(TokenRejectedMalformed, "the JOSE header has no kid")
	}
	jwk, err := keys(ctx, kid)
	if err != nil {
		return err
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return rejectToken(TokenRejectedUnknownKey, "the key with kid "+kid+" is not a signature key")
	}
	if !algMatchesKeyType(alg, jwk.Kty) || !dpopCurveMatches(alg, *jwk) {
		return rejectToken(TokenRejectedAlgorithm, fmt.Sprintf("algorithm %s does not fit the key (%s %s)", alg, jwk.Kty, jwk.Crv))
	}
	if jwk.Alg != "" && jwk.Alg != alg {
		return rejectToken(TokenRejectedAlgorithm, fmt.Sprintf("algorithm %s does not match the key's alg %s", alg, jwk.Alg))
	}
	publicKey, err := jwk.PublicKey()
	if err != nil {
		return rejectToken(TokenRejectedUnknownKey, err.Error())
	}
	signature, err := b64urlDecode(t.parts[2])
	if err != nil {
		return rejectToken(TokenRejectedMalformed, "could not decode the signature")
	}
	if !verifyJWS(alg, []byte(t.parts[0]+"."+t.parts[1]), signature, publicKey) {
		return rejectToken(TokenRejectedSignature, "signature verification failed")
	}
	return nil
}

// audienceOf reads an aud claim: a string or a list of strings.
func audienceOf(raw any) AudienceClaim {
	switch typed := raw.(type) {
	case string:
		return AudienceClaim{typed}
	case []any:
		var out AudienceClaim
		for _, item := range typed {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
