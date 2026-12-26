package lumoauth

import (
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
)

// Rules for values that are secret: which ones can be a credential, and how
// the types that hold them print.

// checkCredential refuses a credential that cannot be sent in a header as it
// is: one of white space only, or with a line break, another control
// character or a character outside ASCII. "" means "not set" and passes. The
// error names the credential and never shows its value.
func checkCredential(name, value string) error {
	if err := checkClientSecret(name, value); err != nil {
		return err
	}
	for i := 0; i < len(value); i++ {
		if value[i] > 0x7e {
			return configErrorf("%s holds a character outside ASCII", name)
		}
	}
	return nil
}

// checkClientSecret is checkCredential for a client secret. The SDK sends it
// encoded (RFC 6749, section 2.3.1), so characters outside ASCII are allowed.
func checkClientSecret(name, value string) error {
	if value != "" && strings.TrimSpace(value) == "" {
		return configErrorf("%s holds only white space", name)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return configErrorf("%s holds a line break or another control character. "+
				"A line break at the end often comes from the file or the variable that the value was read from", name)
		}
	}
	return nil
}

// redacted stands for a secret that is set.
const redacted = "[redacted]"

// describe prints a struct without its secrets, for String, GoString and
// LogValue: the exported fields that are set, "[redacted]" for the fields
// that secrets names, and "[set]" for a value that could hold more (a map, a
// function, a pointer) and has no String method of its own.
func describe(value any, secrets ...string) string {
	v := reflect.ValueOf(value)
	t := v.Type()
	var fields []string
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() || v.Field(i).IsZero() {
			continue
		}
		shown := "[set]"
		if slices.Contains(secrets, field.Name) {
			shown = redacted
		} else {
			switch typed := v.Field(i).Interface().(type) {
			case fmt.Stringer:
				shown = typed.String()
			case string, []string:
				shown = fmt.Sprintf("%q", typed)
			case bool, int, int64, *bool:
				shown = fmt.Sprint(reflect.Indirect(v.Field(i)).Interface())
			}
		}
		fields = append(fields, field.Name+":"+shown)
	}
	return "lumoauth." + t.Name() + "{" + strings.Join(fields, " ") + "}"
}

// The types below hold a secret or a one-time code. fmt and log/slog print
// them without it. Reading a field gives the value, and encoding/json writes
// it, because the wire format needs it.

// String shows the value without its secrets. GoString and LogValue do the same.
func (v WebConfig) String() string {
	return describe(v, "ClientSecret", "SessionSecret")
}
func (v WebConfig) GoString() string     { return v.String() }
func (v WebConfig) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v SessionTokens) String() string {
	return describe(v, "AccessToken", "RefreshToken", "IDToken")
}
func (v SessionTokens) GoString() string     { return v.String() }
func (v SessionTokens) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v APIConfig) String() string {
	return describe(v, "DefaultHeader")
}
func (v APIConfig) GoString() string     { return v.String() }
func (v APIConfig) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v ClientAuth) String() string {
	return describe(v, "ClientSecret", "ClientAssertion")
}
func (v ClientAuth) GoString() string     { return v.String() }
func (v ClientAuth) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v ClientAttestation) String() string {
	return describe(v, "Attestation")
}
func (v ClientAttestation) GoString() string     { return v.String() }
func (v ClientAttestation) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v TokenResponse) String() string {
	return describe(v, "AccessToken", "RefreshToken", "IDToken")
}
func (v TokenResponse) GoString() string     { return v.String() }
func (v TokenResponse) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v McpToken) String() string {
	return describe(v, "AccessToken")
}
func (v McpToken) GoString() string     { return v.String() }
func (v McpToken) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v ApprovalResult) String() string {
	return describe(v, "Token")
}
func (v ApprovalResult) GoString() string     { return v.String() }
func (v ApprovalResult) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AttestResult) String() string {
	return describe(v, "AccessToken")
}
func (v AttestResult) GoString() string     { return v.String() }
func (v AttestResult) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AttestParams) String() string {
	return describe(v, "AttestationToken")
}
func (v AttestParams) GoString() string     { return v.String() }
func (v AttestParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AttestWorkloadOptions) String() string {
	return describe(v, "AttestationToken")
}
func (v AttestWorkloadOptions) GoString() string     { return v.String() }
func (v AttestWorkloadOptions) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v DelegationApplication) String() string {
	return describe(v, "ClientSecret")
}
func (v DelegationApplication) GoString() string     { return v.String() }
func (v DelegationApplication) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v Keypair) String() string {
	return describe(v, "PrivateKeyPEM")
}
func (v Keypair) GoString() string     { return v.String() }
func (v Keypair) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AAuthConfig) String() string {
	return describe(v, "PrivateKeyPEM")
}
func (v AAuthConfig) GoString() string     { return v.String() }
func (v AAuthConfig) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AAuthTokenResponse) String() string {
	return describe(v, "AuthToken", "RefreshToken", "RequestToken", "AuthorizationURI")
}
func (v AAuthTokenResponse) GoString() string     { return v.String() }
func (v AAuthTokenResponse) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AuthTokenParams) String() string {
	return describe(v, "ResourceToken", "AgentToken")
}
func (v AuthTokenParams) GoString() string     { return v.String() }
func (v AuthTokenParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RefreshParams) String() string {
	return describe(v, "RefreshToken", "ResourceToken", "AgentToken")
}
func (v RefreshParams) GoString() string     { return v.String() }
func (v RefreshParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v SignOptions) String() string {
	return describe(v, "AgentToken", "Authorization")
}
func (v SignOptions) GoString() string     { return v.String() }
func (v SignOptions) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v UserAuthorizationStart) String() string {
	return describe(v, "AuthReqID")
}
func (v UserAuthorizationStart) GoString() string     { return v.String() }
func (v UserAuthorizationStart) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v UserAuthorizationParams) String() string {
	return describe(v, "IDTokenHint")
}
func (v UserAuthorizationParams) GoString() string     { return v.String() }
func (v UserAuthorizationParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v DeviceAuthorizationResponse) String() string {
	return describe(v, "DeviceCode")
}
func (v DeviceAuthorizationResponse) GoString() string     { return v.String() }
func (v DeviceAuthorizationResponse) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v BackchannelAuthorizeParams) String() string {
	return describe(v, "IDTokenHint", "LoginHintToken")
}
func (v BackchannelAuthorizeParams) GoString() string     { return v.String() }
func (v BackchannelAuthorizeParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v BackchannelAuthorizeResponse) String() string {
	return describe(v, "AuthReqID")
}
func (v BackchannelAuthorizeResponse) GoString() string     { return v.String() }
func (v BackchannelAuthorizeResponse) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v AuthorizationResponse) String() string {
	return describe(v, "Code")
}
func (v AuthorizationResponse) GoString() string     { return v.String() }
func (v AuthorizationResponse) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v ExchangeCodeParams) String() string {
	return describe(v, "Code", "ClientSecret", "CodeVerifier")
}
func (v ExchangeCodeParams) GoString() string     { return v.String() }
func (v ExchangeCodeParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RefreshTokenParams) String() string {
	return describe(v, "RefreshToken", "ClientSecret")
}
func (v RefreshTokenParams) GoString() string     { return v.String() }
func (v RefreshTokenParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v ClientCredentialsParams) String() string {
	return describe(v, "ClientSecret", "ClientAssertion")
}
func (v ClientCredentialsParams) GoString() string     { return v.String() }
func (v ClientCredentialsParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v TokenExchangeParams) String() string {
	return describe(v, "SubjectToken", "ActorToken", "ClientSecret", "ClientAssertion")
}
func (v TokenExchangeParams) GoString() string     { return v.String() }
func (v TokenExchangeParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RevokeParams) String() string {
	return describe(v, "Token", "ClientSecret")
}
func (v RevokeParams) GoString() string     { return v.String() }
func (v RevokeParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v EndSessionURLParams) String() string {
	return describe(v, "IDTokenHint")
}
func (v EndSessionURLParams) GoString() string     { return v.String() }
func (v EndSessionURLParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RegisterClientOptions) String() string {
	return describe(v, "InitialAccessToken")
}
func (v RegisterClientOptions) GoString() string     { return v.String() }
func (v RegisterClientOptions) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RedeemGrantParams) String() string {
	return describe(v, "Token")
}
func (v RedeemGrantParams) GoString() string     { return v.String() }
func (v RedeemGrantParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RequestIdentityAssertionParams) String() string {
	return describe(v, "IDToken")
}
func (v RequestIdentityAssertionParams) GoString() string     { return v.String() }
func (v RequestIdentityAssertionParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RedeemIdentityAssertionParams) String() string {
	return describe(v, "Assertion")
}
func (v RedeemIdentityAssertionParams) GoString() string     { return v.String() }
func (v RedeemIdentityAssertionParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v TransactionTokenParams) String() string {
	return describe(v, "SubjectToken")
}
func (v TransactionTokenParams) GoString() string     { return v.String() }
func (v TransactionTokenParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RequestWorkloadGrantParams) String() string {
	return describe(v, "SubjectToken")
}
func (v RequestWorkloadGrantParams) GoString() string     { return v.String() }
func (v RequestWorkloadGrantParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String shows the value without its secrets. GoString and LogValue do the same.
func (v RedeemWorkloadGrantParams) String() string {
	return describe(v, "Assertion")
}
func (v RedeemWorkloadGrantParams) GoString() string     { return v.String() }
func (v RedeemWorkloadGrantParams) LogValue() slog.Value { return slog.StringValue(v.String()) }

// Clients and signers. They keep their credential in fields that are not
// exported, which fmt would print too.

// String describes the value without a credential. GoString and LogValue do the same.
func (c Client) String() string {
	return fmt.Sprintf("lumoauth.Client{BaseURL:%q OrgID:%q}", c.baseURL, c.orgID)
}
func (c Client) GoString() string     { return c.String() }
func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (r *AuthResource) String() string {
	return "lumoauth.AuthResource{}"
}
func (r *AuthResource) GoString() string     { return r.String() }
func (r *AuthResource) LogValue() slog.Value { return slog.StringValue(r.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (r PoppyResource) String() string {
	return "lumoauth.PoppyResource{}"
}
func (r PoppyResource) GoString() string     { return r.String() }
func (r PoppyResource) LogValue() slog.Value { return slog.StringValue(r.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (c *AAuthClient) String() string {
	return fmt.Sprintf("lumoauth.AAuthClient{AgentIdentifier:%q BaseURL:%q OrgID:%q}", c.agentIdentifier, c.baseURL, c.orgID)
}
func (c *AAuthClient) GoString() string     { return c.String() }
func (c *AAuthClient) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (j JITContext) String() string {
	return fmt.Sprintf("lumoauth.JITContext{TaskID:%q}", j.taskID)
}
func (j JITContext) GoString() string     { return j.String() }
func (j JITContext) LogValue() slog.Value { return slog.StringValue(j.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (c *DelegationChain) String() string {
	return "lumoauth.DelegationChain{}"
}
func (c *DelegationChain) GoString() string     { return c.String() }
func (c *DelegationChain) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (w WebAuth) String() string {
	return "lumoauth.WebAuth{" + w.cfg.String() + "}"
}
func (w WebAuth) GoString() string     { return w.String() }
func (w WebAuth) LogValue() slog.Value { return slog.StringValue(w.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (s *DPoPSigner) String() string {
	return fmt.Sprintf("lumoauth.DPoPSigner{Algorithm:%q Thumbprint:%q}", s.alg, s.jkt)
}
func (s *DPoPSigner) GoString() string     { return s.String() }
func (s *DPoPSigner) LogValue() slog.Value { return slog.StringValue(s.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (s ClientAssertionSigner) String() string {
	return fmt.Sprintf("lumoauth.ClientAssertionSigner{Algorithm:%q KeyID:%q}", s.alg, s.keyID)
}
func (s ClientAssertionSigner) GoString() string     { return s.String() }
func (s ClientAssertionSigner) LogValue() slog.Value { return slog.StringValue(s.String()) }

// String describes the value without a credential. GoString and LogValue do the same.
func (t *MCPTransport) String() string {
	return fmt.Sprintf("lumoauth.MCPTransport{Resource:%q}", t.configured)
}
func (t *MCPTransport) GoString() string     { return t.String() }
func (t *MCPTransport) LogValue() slog.Value { return slog.StringValue(t.String()) }
