package lumoauth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
)

// Token introspection (RFC 7662) and dynamic client registration (RFC 7591,
// with the read of RFC 7592).

// IntrospectOptions configures Introspect.
type IntrospectOptions struct {
	// TokenTypeHint is "access_token" or "refresh_token": where LumoAuth
	// looks first.
	TokenTypeHint string
	// ClientAuth authenticates your application (or agent), which must hold
	// a credential: public clients cannot introspect. Required.
	ClientAuth ClientAuth
}

// TokenIntrospection is the introspection answer (RFC 7662 §2.2). An
// inactive, expired, revoked or unknown token is only Active false. For an
// active token the other members are set when LumoAuth knows them.
type TokenIntrospection struct {
	Active bool `json:"active"`
	// TokenType is "Bearer" (or "DPoP") for access tokens, "refresh_token"
	// for refresh tokens.
	TokenType string `json:"token_type,omitempty"`
	// Scope is the space-separated scope string; see Scopes.
	Scope    string `json:"scope,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	// Subject is the user ID, or client_… / agent_… for other subjects.
	Subject string `json:"sub,omitempty"`
	// Username is the user's e-mail address (tokens of a user only).
	Username  string        `json:"username,omitempty"`
	Expires   int64         `json:"exp,omitempty"`
	IssuedAt  int64         `json:"iat,omitempty"`
	NotBefore int64         `json:"nbf,omitempty"`
	Issuer    string        `json:"iss,omitempty"`
	Audience  AudienceClaim `json:"aud,omitempty"`
	JTI       string        `json:"jti,omitempty"`
	// Act is the actor of a delegated token, earlier actors nested in it.
	Act *ActorClaim `json:"act,omitempty"`
	// Confirmation is the key binding of a DPoP-bound token (cnf.jkt).
	Confirmation *TokenConfirmation `json:"cnf,omitempty"`
	// AuthorizationDetails are the token's fine-grained permissions
	// (RFC 9396), when it has some.
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`

	// Raw is the complete answer, including members not modelled above.
	Raw map[string]any `json:"-"`
}

// Scopes splits the scope string.
func (t *TokenIntrospection) Scopes() []string { return splitScopes(t.Scope) }

// UnmarshalJSON decodes the typed members and keeps every member in Raw.
func (t *TokenIntrospection) UnmarshalJSON(data []byte) error {
	type plain TokenIntrospection
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = TokenIntrospection(decoded)
	return json.Unmarshal(data, &t.Raw)
}

// Introspect asks LumoAuth whether a token is active and what it carries
// (RFC 7662):
//
//	info, err := client.Auth.Introspect(ctx, token, lumoauth.IntrospectOptions{
//	    ClientAuth: lumoauth.ClientAuth{ClientID: apiClientID, ClientSecret: apiClientSecret},
//	})
//	if err != nil {
//	    return err
//	}
//	if !info.Active {
//	    // refuse the request
//	}
//
// LumoAuth answers only about tokens that were issued to the calling client
// or whose aud names it; any other token is inactive. An inactive token is
// a result, never an error. A refused client authentication is an error
// that matches ErrAuthentication.
func (r *AuthResource) Introspect(ctx context.Context, token string, opts IntrospectOptions) (*TokenIntrospection, error) {
	if token == "" {
		return nil, NewValidationError("a token is required to introspect")
	}
	if err := opts.ClientAuth.validate(true); err != nil {
		return nil, err
	}
	var answer TokenIntrospection
	err := r.postOAuthForm(ctx, RouteOAuthIntrospect, func() (url.Values, map[string]string, error) {
		form := url.Values{}
		form.Set("token", token)
		setIfNotEmpty(form, "token_type_hint", opts.TokenTypeHint)
		headers, err := r.clientAuthForm(form, opts.ClientAuth, true)
		return form, headers, err
	}, false, &answer)
	if err != nil {
		return nil, err
	}
	if answer.Raw == nil {
		return nil, NewValidationError("the introspection endpoint returned no answer")
	}
	if _, ok := answer.Raw["active"].(bool); !ok {
		return nil, NewValidationError("the introspection answer has no active member")
	}
	return &answer, nil
}

// ── Dynamic client registration (RFC 7591 / RFC 7592) ─────────────────

// ClientMetadata is the metadata of a client to register (RFC 7591 §2,
// OpenID Connect Dynamic Client Registration). Fields left empty are not
// sent; Extra adds any other member.
type ClientMetadata struct {
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	// Scope is the space-separated list of scopes the client may ask for.
	Scope                  string   `json:"scope,omitempty"`
	ApplicationType        string   `json:"application_type,omitempty"`
	ClientURI              string   `json:"client_uri,omitempty"`
	LogoURI                string   `json:"logo_uri,omitempty"`
	PolicyURI              string   `json:"policy_uri,omitempty"`
	TOSURI                 string   `json:"tos_uri,omitempty"`
	Contacts               []string `json:"contacts,omitempty"`
	JWKSURI                string   `json:"jwks_uri,omitempty"`
	JWKS                   *JWKS    `json:"jwks,omitempty"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	// Extra holds other members; a name that a field above also sets is
	// refused.
	Extra map[string]any `json:"-"`
}

// body is the JSON object to send: the fields and the members of Extra.
func (m ClientMetadata) body() (map[string]any, error) {
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, NewValidationError("could not encode the client metadata: " + err.Error())
	}
	var merged map[string]any
	if err := json.Unmarshal(encoded, &merged); err != nil {
		return nil, NewValidationError("could not encode the client metadata: " + err.Error())
	}
	for key, value := range m.Extra {
		if _, taken := merged[key]; taken {
			return nil, validationErrorf("ClientMetadata.Extra sets %q, which a field sets too", key)
		}
		merged[key] = value
	}
	return merged, nil
}

// RegisteredClient is the answer of a registration or of a read of the
// client configuration.
type RegisteredClient struct {
	ClientMetadata
	ClientID string `json:"client_id"`
	// ClientSecret is set for a confidential client at registration only.
	// Store it at once: it is not shown again.
	ClientSecret          string `json:"client_secret,omitempty"`
	ClientSecretExpiresAt int64  `json:"client_secret_expires_at,omitempty"`
	ClientIDIssuedAt      int64  `json:"client_id_issued_at,omitempty"`
	// RegistrationAccessToken reads the configuration later
	// (GetClientConfiguration). Set at registration only; keep it secret.
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string `json:"registration_client_uri,omitempty"`

	// Raw is the complete answer.
	Raw map[string]any `json:"-"`
}

// UnmarshalJSON decodes the typed members and keeps every member in Raw.
func (c *RegisteredClient) UnmarshalJSON(data []byte) error {
	type plain RegisteredClient
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*c = RegisteredClient(decoded)
	return json.Unmarshal(data, &c.Raw)
}

// String never shows the client secret or the registration access token.
func (c RegisteredClient) String() string {
	return "RegisteredClient{ClientID: " + c.ClientID + ", ClientName: " + c.ClientName + "}"
}

// GoString keeps the credentials out of %#v.
func (c RegisteredClient) GoString() string { return c.String() }

// LogValue keeps the credentials out of log/slog output.
func (c RegisteredClient) LogValue() slog.Value { return slog.StringValue(c.String()) }

// RegisterClientOptions configures RegisterClient.
type RegisterClientOptions struct {
	// InitialAccessToken is the token that your organization issued for
	// registrations. It is sent as the only credential. Without it, the
	// client's API key is sent when it has one (the key needs the scope
	// admin:clients:register), and nothing otherwise, for an organization
	// that allows open registration.
	InitialAccessToken string
}

// RegisterClient registers a client (RFC 7591), for example an MCP client
// or an agent that registers itself:
//
//	registered, err := client.Auth.RegisterClient(ctx, lumoauth.ClientMetadata{
//	    ClientName:              "Acme field app",
//	    RedirectURIs:            []string{"https://field.acme.com/callback"},
//	    TokenEndpointAuthMethod: "none",
//	}, lumoauth.RegisterClientOptions{InitialAccessToken: iat})
//
// Keep RegistrationAccessToken (and ClientSecret, for a confidential
// client) secret; neither is shown again. Refused metadata is an *APIError
// with Code invalid_client_metadata or invalid_redirect_uri.
func (r *AuthResource) RegisterClient(ctx context.Context, metadata ClientMetadata, opts RegisterClientOptions) (*RegisteredClient, error) {
	body, err := metadata.body()
	if err != nil {
		return nil, err
	}
	// One credential at most, never the client's bearer token: LumoAuth
	// reads a bearer token here as an initial access token.
	req := &request{JSON: body, NoAuth: true}
	switch {
	case opts.InitialAccessToken != "":
		req.Headers = map[string]string{"Authorization": "Bearer " + opts.InitialAccessToken}
	case r.http.apiKey != "":
		req.Headers = map[string]string{"X-API-Key": r.http.apiKey}
	}
	var registered RegisteredClient
	if err := r.http.call(ctx, RouteOAuthRegisterClient, nil, req, &registered); err != nil {
		return nil, err
	}
	if registered.ClientID == "" {
		return nil, NewValidationError("the registration endpoint returned no client_id")
	}
	return &registered, nil
}

// GetClientConfiguration reads the stored metadata of a registered client
// (RFC 7592 §2.1) with its registration access token, which is the only
// credential sent. The answer never holds the client secret or the token.
func (r *AuthResource) GetClientConfiguration(ctx context.Context, clientID, registrationAccessToken string) (*RegisteredClient, error) {
	if clientID == "" || registrationAccessToken == "" {
		return nil, NewValidationError("clientID and registrationAccessToken are both required")
	}
	req := &request{NoAuth: true, Headers: map[string]string{"Authorization": "Bearer " + registrationAccessToken}}
	var registered RegisteredClient
	if err := r.http.call(ctx, RouteOAuthGetClientConfiguration, map[string]string{"clientId": clientID}, req, &registered); err != nil {
		return nil, err
	}
	return &registered, nil
}
