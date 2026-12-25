package lumoauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// toolNamesVector is sdk-contract/vectors/tool-names.json.
type toolNamesVector struct {
	Limits []struct {
		Place     string `json:"place"`
		Max       int    `json:"max"`
		CountedIn string `json:"counted_in"`
	} `json:"limits"`
	AuthorizationCases []struct {
		Tool  string `json:"tool"`
		Valid bool   `json:"valid"`
		Why   string `json:"why"`
	} `json:"authorization_cases"`
}

// The limits of this SDK are the limits of the contract, each at its place.
func TestContractToolNameLimits(t *testing.T) {
	var vector toolNamesVector
	loadVector(t, "tool-names.json", &vector)
	if len(vector.Limits) != 4 {
		t.Fatalf("the vector has %d limits, and this test covers 4", len(vector.Limits))
	}

	own := []struct {
		place string
		limit int
		unit  string
	}{
		{"MCP tool authorization", maxMcpIdentifierBytes, "bytes"},
		{"authorization_details.type", maxCallNameChars, "characters"},
		{"meta.tool", 0, "characters"}, // the SDK has no check there
		{"A tool-call receipt", maxToolNameChars, "characters"},
	}
	for i, limit := range vector.Limits {
		if !strings.Contains(limit.Place, own[i].place) {
			t.Fatalf("limit %d is %q, expected the place %q", i, limit.Place, own[i].place)
		}
		if !strings.HasPrefix(limit.CountedIn, own[i].unit) {
			t.Errorf("%s: counted in %q, the SDK counts %s", limit.Place, limit.CountedIn, own[i].unit)
		}
		if own[i].limit != 0 && own[i].limit != limit.Max {
			t.Errorf("%s: the SDK allows %d, the contract %d", limit.Place, own[i].limit, limit.Max)
		}
	}
}

// Every authorization case runs through both calls of the MCP tool
// authorization. A name that LumoAuth does not accept is a ValidationError
// before any request, and a valid name goes out unchanged.
func TestContractToolNameAuthorizationCases(t *testing.T) {
	var vector toolNamesVector
	loadVector(t, "tool-names.json", &vector)
	if len(vector.AuthorizationCases) == 0 {
		t.Fatal("the vector has no authorization_cases")
	}
	const serverID = "mcp_0123456789abcdef01234567"
	ctx := context.Background()

	calls := map[string]func(c *Client, tool string) error{
		"Mcp.AuthorizeTool": func(c *Client, tool string) error {
			_, err := c.Mcp.AuthorizeTool(ctx, McpToolAuthorizeParams{
				ServerID: serverID, SubjectType: "agent", SubjectID: "agent_agt_42", Tool: tool,
			})
			return err
		},
		"Agents.AuthorizeMcpTool": func(c *Client, tool string) error {
			_, err := c.Agents.AuthorizeMcpTool(ctx, serverID, tool)
			return err
		},
	}

	for name, call := range calls {
		for i, tc := range vector.AuthorizationCases {
			label := tc.Why
			if label == "" {
				label = tc.Tool
			}
			t.Run(name+"/"+label, func(t *testing.T) {
				var requests atomic.Int32
				var sent atomic.Value
				client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					var body map[string]any
					raw, _ := io.ReadAll(r.Body)
					_ = json.Unmarshal(raw, &body)
					tool, _ := body["tool"].(string)
					sent.Store(tool)
					writeJSON(w, 200, map[string]any{"allowed": true})
				}, WithAccessToken("mcp-server-token"))

				err := call(client, tc.Tool)
				if tc.Valid {
					if err != nil {
						t.Fatalf("case %d: a valid name was refused: %v", i, err)
					}
					if requests.Load() != 1 {
						t.Fatalf("case %d: %d requests, expected 1", i, requests.Load())
					}
					if got, _ := sent.Load().(string); got != tc.Tool {
						t.Errorf("case %d: the SDK sent %q, expected the name unchanged", i, got)
					}
					return
				}
				if !errors.Is(err, ErrValidation) {
					t.Fatalf("case %d: error = %v, expected a ValidationError", i, err)
				}
				if requests.Load() != 0 {
					t.Errorf("case %d: %d requests were sent for a name that is not valid", i, requests.Load())
				}
			})
		}
	}
}

// The server ID has the same limit, also counted in bytes.
func TestMcpServerIDLimitIsCountedInBytes(t *testing.T) {
	if err := validateMcpToolTarget(strings.Repeat("ä", 40), "send_email"); err != nil {
		t.Errorf("a server ID of 80 bytes was refused: %v", err)
	}
	for _, serverID := range []string{strings.Repeat("a", 81), strings.Repeat("ä", 41)} {
		err := validateMcpToolTarget(serverID, "send_email")
		if !errors.Is(err, ErrValidation) {
			t.Errorf("a server ID of %d bytes: error = %v, expected a ValidationError", len(serverID), err)
		}
	}
}
