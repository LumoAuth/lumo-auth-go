package lumoauth

import (
	"log/slog"
	"os"
	"sync"
)

// The environment values that this SDK reads. Every name starts with
// LUMOAUTH_. Some values had another name in earlier releases: the SDK still
// reads that name when the standard one is unset or empty, so an existing
// deployment keeps working. An argument or option always wins over the
// environment. The SDK never writes an environment value.
const (
	// EnvBaseURL is the base URL of the LumoAuth deployment.
	EnvBaseURL = "LUMOAUTH_URL"
	// EnvOrgID is the organization's slug. Not needed with a custom domain.
	EnvOrgID = "LUMOAUTH_ORG_ID"
	// EnvAPIKey is an organization API key (lmk_).
	EnvAPIKey = "LUMOAUTH_API_KEY"
	// EnvClientID is the client ID of a confidential application.
	EnvClientID = "LUMOAUTH_CLIENT_ID"
	// EnvClientSecret is the client secret of that application.
	EnvClientSecret = "LUMOAUTH_CLIENT_SECRET"
	// EnvAgentID is the agent's registry id (agt_...), for workload
	// attestation.
	EnvAgentID = "LUMOAUTH_AGENT_ID"
	// EnvAgentClientID is the client ID that the agent client sends to the
	// token endpoint.
	EnvAgentClientID = "LUMOAUTH_AGENT_CLIENT_ID"
	// EnvAgentClientSecret is the agent's client secret.
	EnvAgentClientSecret = "LUMOAUTH_AGENT_CLIENT_SECRET"
	// EnvAgentPrivateKey is the PEM private key of an agent that
	// authenticates with a signed assertion (private key JWT).
	EnvAgentPrivateKey = "LUMOAUTH_AGENT_PRIVATE_KEY"
	// EnvAgentKeyID is the kid of that key.
	EnvAgentKeyID = "LUMOAUTH_AGENT_KEY_ID"
	// EnvAgentAPIKey is the key (agk_) of an agent of the API key identity
	// type. It is the credential of each request to LumoAuth.
	EnvAgentAPIKey = "LUMOAUTH_AGENT_API_KEY"
	// EnvAgentProfile is the name of the stored enrollment that the agent
	// client loads. The default is "default".
	EnvAgentProfile = "LUMOAUTH_AGENT_PROFILE"
	// EnvHome is the directory of LumoAuth's files on this machine. The
	// default is ".lumoauth" in the user's home directory.
	EnvHome = "LUMOAUTH_HOME"
	// EnvAudience is the Resource URI of an API that verifies LumoAuth
	// access tokens: the value that its tokens carry in aud.
	EnvAudience = "LUMOAUTH_AUDIENCE"
	// EnvReportUsage switches on usage tracking of the agent client when it
	// is "1" or "true".
	EnvReportUsage = "LUMOAUTH_REPORT_USAGE"
)

// legacyEnvNames lists, for a standard name, the names that earlier releases
// read, in the order in which they are tried.
var legacyEnvNames = map[string][]string{
	EnvOrgID:             {"LUMO_ORG_ID"},
	EnvClientID:          {"LUMO_CLIENT_ID"},
	EnvClientSecret:      {"LUMO_CLIENT_SECRET"},
	EnvAgentClientID:     {"AGENT_CLIENT_ID"},
	EnvAgentClientSecret: {"AGENT_CLIENT_SECRET"},
	EnvAgentPrivateKey:   {"AGENT_PRIVATE_KEY"},
	EnvAgentKeyID:        {"AGENT_KEY_ID"},
}

// envValue is the one place where the SDK reads the environment. It returns
// the value of the standard name. When that is unset or empty, it returns
// the first non-empty value of the name's legacy names. When both are set,
// the standard name wins. When their values differ, one warning for each
// process names the two variables; a value is never logged.
func envValue(name string) string {
	value := os.Getenv(name)
	for _, legacy := range legacyEnvNames[name] {
		old := os.Getenv(legacy)
		if old == "" {
			continue
		}
		if value == "" {
			return old
		}
		if old != value {
			if _, logged := envConflictsLogged.LoadOrStore(name+" "+legacy, true); !logged {
				slog.Warn("lumoauth: two environment names of one value are set, with different values", "used", name, "remove", legacy)
			}
		}
	}
	return value
}

// envConflictsLogged holds the pairs of names that this process warned about.
var envConflictsLogged sync.Map
