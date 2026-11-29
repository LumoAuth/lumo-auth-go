package lumoauth

import "encoding/json"

// Rich authorization requests (RFC 9396): authorization_details is a list of
// objects, each with a "type". The SDK checks only that shape; LumoAuth
// checks the types and their members.

// validateAuthorizationDetails checks that each entry is an object with a
// non-empty string "type".
func validateAuthorizationDetails(details []map[string]any) error {
	for i, entry := range details {
		if entry == nil {
			return validationErrorf("AuthorizationDetails[%d] is empty: each entry is an object with a \"type\"", i)
		}
		if kind, ok := entry["type"].(string); !ok || kind == "" {
			return validationErrorf("AuthorizationDetails[%d] has no type: each entry needs a non-empty \"type\" (RFC 9396)", i)
		}
	}
	return nil
}

// encodeAuthorizationDetails is the JSON text of the list, for a query or
// form parameter.
func encodeAuthorizationDetails(details []map[string]any) (string, error) {
	if err := validateAuthorizationDetails(details); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return "", NewValidationError("could not encode AuthorizationDetails as JSON: " + err.Error())
	}
	return string(encoded), nil
}
