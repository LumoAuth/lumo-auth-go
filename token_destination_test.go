package lumoauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The token_destination cases of sdk-contract/vectors/request-address.json:
// a token that the SDK holds goes to LumoAuth and to the listed origins only.
func TestTokenDestination(t *testing.T) {
	var vector struct {
		BaseURL     string `json:"base_url"`
		Destination struct {
			AllowedOrigins  []string `json:"allowed_origins"`
			Sent            []string `json:"sent"`
			Refused         []string `json:"refused"`
			OriginsNotValid []string `json:"origins_not_valid"`
		} `json:"token_destination"`
	}
	loadVector(t, "request-address.json", &vector)
	cases := vector.Destination
	if len(cases.Sent) == 0 || len(cases.Refused) == 0 || len(cases.OriginsNotValid) == 0 {
		t.Fatal("the vector has no token_destination cases")
	}

	var sent []string // the Authorization headers of the requests
	wire := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Header.Get("Authorization"))
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r,
			Body: io.NopCloser(strings.NewReader(`{"access_token":"DELEGATED","expires_in":3600}`))}, nil
	})}
	agent, err := NewAgent(AgentConfig{BaseURL: vector.BaseURL, OrgID: "acme-corp", ClientID: "c", ClientSecret: "s", HTTPClient: wire})
	if err != nil {
		t.Fatal(err)
	}
	jit, err := NewJITContext(agent)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := NewDelegationChainForApplication(agent, DelegationApplication{ClientID: "app", RedirectURI: "https://app.example.com/cb"})
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SetUserToken("s1", "USER"); err != nil {
		t.Fatal(err)
	}
	// The two helpers build clients of their own: none may use the network.
	for _, client := range []*Client{agent.client, jit.client, chain.client, chain.agentClient} {
		client.http.doer = wire
	}
	ctx := context.Background()
	calls := map[string]func(address string, origins []string) error{
		"Do": func(address string, origins []string) error {
			return chain.Do(ctx, "s1", http.MethodGet, address, nil, nil, WithAllowedOrigins(origins...))
		},
		"DoRaw": func(address string, origins []string) error {
			response, err := chain.DoRaw(ctx, "s1", http.MethodGet, address, nil, WithAllowedOrigins(origins...))
			if err == nil {
				_ = response.Body.Close()
			}
			return err
		},
		"CallWithEscalation": func(address string, origins []string) error {
			response, err := jit.CallWithEscalation(ctx, http.MethodGet, address, nil, &RequestPermissionOptions{AllowedOrigins: origins})
			if err == nil {
				_ = response.Body.Close()
			}
			return err
		},
	}
	for name, call := range calls {
		refuse := func(address string, origins []string) {
			t.Helper()
			sent = nil
			if err := call(address, origins); !errors.Is(err, ErrValidation) {
				t.Errorf("%s(%q, %q): err = %v, want a ValidationError", name, address, origins, err)
			}
			if len(sent) != 0 {
				t.Errorf("%s(%q, %q) sent %d requests", name, address, origins, len(sent))
			}
		}
		for _, address := range cases.Refused {
			refuse(address, cases.AllowedOrigins)
		}
		for _, origin := range cases.OriginsNotValid {
			refuse(vector.BaseURL+"/x", []string{origin})
		}
		for _, address := range cases.Sent {
			if !strings.HasPrefix(address, vector.BaseURL+"/") {
				refuse(address, nil)
			}
			sent = nil
			if err := call(address, cases.AllowedOrigins); err != nil {
				t.Errorf("%s(%q): %v", name, address, err)
			} else if len(sent) == 0 {
				t.Errorf("%s(%q) sent nothing", name, address)
			} else if last := sent[len(sent)-1]; last != "Bearer DELEGATED" {
				t.Errorf("%s(%q): Authorization = %q", name, address, last)
			}
		}
		if err := call(vector.BaseURL+"/x", nil); err != nil {
			t.Errorf("%s: LumoAuth needs no list: %v", name, err)
		}
	}
}
