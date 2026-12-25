package lumoauth

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// maxCallNameChars is the longest name of a call that an approval can be
// bound to. It is LumoAuth's limit for authorization_details.type and for
// meta.tool. The SDK does not shorten a name: a longer one is an error.
const maxCallNameChars = 128

// callDigestPattern is the form of a call digest: 64 lower-case hexadecimal
// characters.
var callDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ActionCall is one exact call of a tool or an action: its name and its
// arguments. An approval or a grant that is bound to a call can be redeemed
// for that call only (see CallDigest).
type ActionCall struct {
	// Name is the name of the tool or action, exactly as the code that runs
	// it receives the name ("create_refund", "refunds:create"). The SDK does
	// not trim it and does not change its case.
	Name string
	// Arguments are the arguments of the call: a value whose JSON form is an
	// object (a map, a struct, a json.RawMessage). Nil is a call without
	// arguments.
	Arguments any
}

// CallDigest returns the digest of one exact call, the value of
// `call_sha256` in the authorization details of an approval or a grant, and
// in a redemption. LumoAuth computes the same value: the lower-case
// hexadecimal SHA-256 of the canonical JSON (RFC 8785) of
// {"arguments": arguments, "name": name}.
//
//	digest, err := lumoauth.CallDigest("create_refund", map[string]any{
//	    "order_id": "order_8841", "amount": "50.00", "currency": "USD",
//	})
//
// The order of the keys and the white space of the arguments do not change
// the digest. Every other difference does: another name, another value,
// another order in a list. Nil arguments count as the empty object.
//
// Numbers are IEEE 754 doubles, as in JSON. Write an amount of money and an
// integer outside ±(2^53−1) as a string, so that every language reads the
// same value.
//
// CallDigest returns a *ValidationError for an empty name, a name that is
// not valid UTF-8, arguments whose JSON form is not an object, and arguments
// that have no JSON form (a channel, a function, a number that is not
// finite, a value that contains itself).
func CallDigest(name string, arguments any) (string, error) {
	text, err := canonicalCall(name, arguments)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:]), nil
}

// canonicalCall is the text that CallDigest hashes.
func canonicalCall(name string, arguments any) (string, error) {
	if name == "" {
		return "", NewValidationError("the name of the call is required")
	}
	if !utf8.ValidString(name) {
		return "", NewValidationError("the name of the call is not valid UTF-8")
	}
	canonical, ok := canonicalJSON(arguments)
	if !ok {
		return "", NewValidationError("the arguments of the call have no JSON form, so the call has no digest")
	}
	if !strings.HasPrefix(canonical, "{") {
		return "", NewValidationError("the arguments of a call must be one JSON object (a map or a struct)")
	}
	var out strings.Builder
	out.WriteString(`{"arguments":`)
	out.WriteString(canonical)
	out.WriteString(`,"name":`)
	writeCanonicalString(&out, name)
	out.WriteByte('}')
	return out.String(), nil
}

// digest validates the call for an approval and returns its digest. The name
// is at most 128 characters there, LumoAuth's limit.
func (c ActionCall) digest() (string, error) {
	if utf8.RuneCountInString(c.Name) > maxCallNameChars {
		return "", validationErrorf("the name of the call is longer than %d characters", maxCallNameChars)
	}
	return CallDigest(c.Name, c.Arguments)
}
