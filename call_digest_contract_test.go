package lumoauth

// Conformance with sdk-contract/vectors/call-digest.json: the digest of one
// exact call, as LumoAuth computes it.

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestContractCallDigest(t *testing.T) {
	var vector struct {
		Cases []struct {
			Description   string  `json:"description"`
			Name          string  `json:"name"`
			ArgumentsJSON *string `json:"arguments_json"`
			Canonical     string  `json:"canonical"`
			CallSHA256    string  `json:"call_sha256"`
		} `json:"cases"`
	}
	loadVector(t, "call-digest.json", &vector)
	if len(vector.Cases) < 27 {
		t.Fatalf("call-digest.json has %d cases, want at least 27", len(vector.Cases))
	}

	for _, tc := range vector.Cases {
		t.Run(tc.Description, func(t *testing.T) {
			// The arguments in every form that a caller has them: the JSON
			// text, and the value that the JSON parser of Go makes of it.
			forms := map[string]any{}
			if tc.ArgumentsJSON == nil {
				forms["nil"] = nil
				forms["a nil map"] = map[string]any(nil)
				forms["the text null"] = json.RawMessage("null")
			} else {
				forms["json.RawMessage"] = json.RawMessage(*tc.ArgumentsJSON)
				var parsed any
				if err := json.Unmarshal([]byte(*tc.ArgumentsJSON), &parsed); err != nil {
					t.Fatalf("arguments_json: %v", err)
				}
				forms["a parsed value"] = parsed
			}
			for form, arguments := range forms {
				canonical, err := canonicalCall(tc.Name, arguments)
				if err != nil {
					t.Fatalf("%s: %v", form, err)
				}
				if canonical != tc.Canonical {
					t.Errorf("%s: canonical text\n got %s\nwant %s", form, canonical, tc.Canonical)
				}
				digest, err := CallDigest(tc.Name, arguments)
				if err != nil || digest != tc.CallSHA256 {
					t.Errorf("%s: digest = %s (%v), want %s", form, digest, err, tc.CallSHA256)
				}
				if !callDigestPattern.MatchString(digest) {
					t.Errorf("%s: the digest is not 64 lower-case hexadecimal characters", form)
				}
			}
		})
	}
}

// A struct, a map with keys in another order and a pointer give the digest
// of the same JSON object.
func TestCallDigestOfGoValues(t *testing.T) {
	type refund struct {
		OrderID  string `json:"order_id"`
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	}
	want, err := CallDigest("create_refund", json.RawMessage(`{"order_id":"order_8841","amount":"50.00","currency":"USD"}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, arguments := range map[string]any{
		"a struct":           refund{OrderID: "order_8841", Amount: "50.00", Currency: "USD"},
		"a pointer":          &refund{OrderID: "order_8841", Amount: "50.00", Currency: "USD"},
		"a map":              map[string]any{"currency": "USD", "amount": "50.00", "order_id": "order_8841"},
		"a map of strings":   map[string]string{"amount": "50.00", "currency": "USD", "order_id": "order_8841"},
		"text with a escape": json.RawMessage(`{"amount":"50.00","currency":"\u0055SD","order_id":"order_8841"}`),
	} {
		if got, err := CallDigest("create_refund", arguments); err != nil || got != want {
			t.Errorf("%s: %s (%v), want %s", name, got, err, want)
		}
	}
	// Another name, another value and another order of a list are other calls.
	for name, call := range map[string]ActionCall{
		"another name":          {Name: "Create_refund", Arguments: refund{OrderID: "order_8841", Amount: "50.00", Currency: "USD"}},
		"a name with a space":   {Name: "create_refund ", Arguments: refund{OrderID: "order_8841", Amount: "50.00", Currency: "USD"}},
		"another amount":        {Name: "create_refund", Arguments: refund{OrderID: "order_8841", Amount: "500.00", Currency: "USD"}},
		"no arguments at all":   {Name: "create_refund"},
		"an amount as a number": {Name: "create_refund", Arguments: map[string]any{"order_id": "order_8841", "amount": 50.00, "currency": "USD"}},
	} {
		if got, err := CallDigest(call.Name, call.Arguments); err != nil || got == want {
			t.Errorf("%s: %s (%v) equals the digest of the first call", name, got, err)
		}
	}
}

// A call that has no digest is an error, never a fixed text: a digest that
// two different calls share would bind an approval to both.
func TestCallDigestRefusesWhatHasNoDigest(t *testing.T) {
	loop := map[string]any{}
	loop["self"] = loop
	for name, call := range map[string]ActionCall{
		"an empty name":             {Name: "", Arguments: map[string]any{}},
		"a name that is not UTF-8":  {Name: "tool\xff", Arguments: map[string]any{}},
		"NaN":                       {Name: "scale", Arguments: map[string]any{"factor": math.NaN()}},
		"Infinity":                  {Name: "scale", Arguments: map[string]any{"factor": math.Inf(1)}},
		"a number beyond a double":  {Name: "scale", Arguments: json.RawMessage(`{"factor":1e999}`)},
		"a channel":                 {Name: "send", Arguments: map[string]any{"to": make(chan int)}},
		"a function":                {Name: "send", Arguments: func() {}},
		"a value that holds itself": {Name: "send", Arguments: loop},
		"a list":                    {Name: "send", Arguments: []string{"a"}},
		"a string":                  {Name: "send", Arguments: "to=a"},
		"a number":                  {Name: "send", Arguments: 7},
		"text that is not JSON":     {Name: "send", Arguments: json.RawMessage(`{"to":`)},
	} {
		digest, err := CallDigest(call.Name, call.Arguments)
		if !errors.Is(err, ErrValidation) || digest != "" {
			t.Errorf("%s: digest = %q, err = %v; want a ValidationError and no digest", name, digest, err)
		}
	}
	// The receipt digest keeps its fixed text for such a value: a receipt is
	// a record, not a permission, and it is still sent.
	if ArgumentsSHA256(map[string]any{"factor": math.NaN()}) != ArgumentsSHA256(make(chan int)) {
		t.Error("the receipt digest of two values without a JSON form differs")
	}
	// Both digests come from one canonical JSON routine.
	arguments := json.RawMessage(`{"b":[1.0,2e0],"a":"é"}`)
	canonical, err := canonicalCall("x", arguments)
	if err != nil || !strings.Contains(canonical, canonicalArguments(arguments)) {
		t.Errorf("canonicalCall = %s (%v), without %s", canonical, err, canonicalArguments(arguments))
	}
	// A name is not shortened by the SDK: 129 characters are refused for an
	// approval, and the digest function itself has no limit.
	long := ActionCall{Name: strings.Repeat("n", maxCallNameChars+1)}
	if _, err := long.digest(); !errors.Is(err, ErrValidation) {
		t.Errorf("a name of 129 characters for an approval: %v", err)
	}
	if _, err := CallDigest(long.Name, nil); err != nil {
		t.Errorf("CallDigest with a long name: %v", err)
	}
	if _, err := (ActionCall{Name: strings.Repeat("ü", maxCallNameChars)}).digest(); err != nil {
		t.Errorf("a name of 128 characters: %v", err)
	}
}
