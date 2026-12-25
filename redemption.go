package lumoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
)

// redemptionMembers validates what a redemption states about the call that
// is about to run, and returns the members of the request body. A member is
// sent only when the caller gave it.
func redemptionMembers(callSHA256 string, call *ActionCall, amount, currency string) (map[string]string, error) {
	if call != nil {
		digest, err := CallDigest(call.Name, call.Arguments)
		if err != nil {
			return nil, err
		}
		if callSHA256 != "" && callSHA256 != digest {
			return nil, NewValidationError("CallSHA256 is not the digest of Call: give one of the two, or the same call")
		}
		callSHA256 = digest
	}
	if callSHA256 != "" && !callDigestPattern.MatchString(callSHA256) {
		return nil, NewValidationError("CallSHA256 must be 64 lower-case hexadecimal characters (see CallDigest)")
	}
	if (amount == "") != (currency == "") {
		return nil, NewValidationError("Amount and Currency are given together: an amount as a decimal string and its currency code")
	}
	body := map[string]string{}
	for name, value := range map[string]string{"call_sha256": callSHA256, "amount": amount, "currency": currency} {
		if value != "" {
			body[name] = value
		}
	}
	return body, nil
}

// redeem sends one redemption request and returns the answer only when
// LumoAuth counted the use: status 200 and `redeemed` exactly true. Every
// other answer is an error. The request is sent once and is not redirected,
// because a second request could spend a second use.
func (c *httpClient) redeem(ctx context.Context, route string, pathParams map[string]string, req *request) (json.RawMessage, error) {
	var raw json.RawMessage
	var status int
	req.StatusOut = &status
	req.NoRedirect = true
	if err := c.call(ctx, route, pathParams, req, &raw); err != nil {
		return nil, err
	}
	var answer struct {
		Redeemed json.RawMessage `json:"redeemed"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &answer) != nil || string(bytes.TrimSpace(answer.Redeemed)) != "true" {
		return nil, &ApprovalError{BaseError: newError(ErrApprovalDenied, CodeApprovalDenied,
			"LumoAuth did not confirm the redemption, so the action must not run")}
	}
	return raw, nil
}
