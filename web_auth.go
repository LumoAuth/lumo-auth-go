package lumoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/gorilla/sessions"
)

// Web sign-in: the OAuth 2.1 Authorization Code + PKCE flow, wired into
// any net/http-compatible router and backed by an encrypted session cookie
// (see web_session_store.go) or a session store of your choice.

// WebConfig configures NewWebAuth.
type WebConfig struct {
	// BaseURL is the LumoAuth deployment, e.g. "https://app.lumoauth.dev".
	// Defaults to $LUMOAUTH_URL, then DefaultBaseURL.
	BaseURL string
	// Organization is the slug of the organization that owns the OAuth
	// client. Defaults to $LUMOAUTH_ORG_ID. Required unless CustomDomain is
	// set.
	Organization string
	// CustomDomain addresses the organization on its own domain, for
	// example "auth.acme.com". Defaults to $LUMOAUTH_CUSTOM_DOMAIN. It wins
	// over BaseURL: the sign-in, token and UserInfo addresses are then on
	// that domain, without the /orgs/{orgId} segment. See WithCustomDomain.
	CustomDomain string
	// ClientID is the OAuth client registered for this app. Defaults to
	// $LUMOAUTH_CLIENT_ID. Required.
	ClientID string
	// ClientSecret is required for confidential clients; omit for public
	// ones, which rely on PKCE alone. When ClientID comes from
	// $LUMOAUTH_CLIENT_ID and neither ClientSecret nor ClientAuth is set,
	// the secret comes from $LUMOAUTH_CLIENT_SECRET. The secret of the
	// environment is never used with a ClientID that you set here.
	ClientSecret string
	// SessionSecret is the secret from which the default store derives the
	// keys that encrypt and sign the session cookie. Use at least 32 random
	// bytes, and keep it stable across restarts or every session is
	// invalidated. Required unless Store is set.
	SessionSecret string
	// CallbackPath is the absolute path LumoAuth redirects back to. It
	// must match a redirect URI registered on the OAuth client.
	// Defaults to "/auth/callback".
	CallbackPath string
	// Scope is the space-separated scope list.
	// Defaults to "openid profile email".
	Scope string
	// AuthorizationDetails asks for fine-grained permissions (RFC 9396) at
	// each sign-in; see AuthorizationURLParams.AuthorizationDetails. What
	// LumoAuth granted is in SessionTokens.AuthorizationDetails.
	AuthorizationDetails []map[string]any
	// PostLoginRedirect is where users land after signing in.
	// Defaults to "/".
	PostLoginRedirect string
	// PostLogoutRedirect is where users land after signing out. Defaults to
	// "/". The logout route also ends the LumoAuth session, so LumoAuth
	// sends the browser here: a path is made absolute with the request's
	// origin, and the absolute address must be registered on the client as
	// a post-logout redirect URI.
	PostLogoutRedirect string
	// LogoutAllowedOrigins lists other origins (for example
	// "https://portal.example.com") whose POST to the logout route signs the
	// user out too. Empty (the default) means this app's own origin only. A
	// GET from another site always gets the confirmation page first.
	LogoutAllowedOrigins []string
	// LocalLogout makes the logout route end only this app's session: the
	// user stays signed in at LumoAuth, and the next sign-in needs no
	// password. False (the default) also ends the LumoAuth session through
	// the end-session endpoint (RP-initiated logout).
	LocalLogout bool
	// HTTPClient overrides the client used for token exchange and
	// UserInfo. Defaults to a 10s-timeout client.
	HTTPClient *http.Client
	// CookieName is the session cookie's name. Defaults to "lumo_session".
	CookieName string
	// CookieSecure controls the Secure flag. Nil means true — the cookie
	// is only sent over HTTPS. Set Bool(false) for local development over
	// plain HTTP, and leave it alone in production.
	CookieSecure *bool
	// SessionMaxAge bounds the session cookie's lifetime.
	// Defaults to 30 days.
	SessionMaxAge time.Duration
	// SkipCertValidation disables TLS verification. Local development only.
	SkipCertValidation bool
	// ClientAuth authenticates the app with a key instead of ClientSecret
	// (leave ClientSecret empty): AssertionSigner for private_key_jwt, which
	// signs a new client assertion for each request, or Attestation. The
	// pushed request, the code exchange, the refresh and the revocation at
	// logout use it. ClientAuth.ClientID may stay empty (it is ClientID).
	// ClientAssertion is refused: one assertion works once.
	ClientAuth *ClientAuth
	// RequestObjectSigner signs each sign-in request as a request object
	// (JAR, RFC 9101): with UsePAR it is pushed, otherwise it goes in the
	// redirect as the request parameter. Register its public key on the
	// application; it may be the key of ClientAuth.AssertionSigner. FAPI 2
	// Message Signing needs it.
	RequestObjectSigner *ClientAssertionSigner
	// DPoP binds the user's tokens to this key (RFC 9449): the pushed
	// request, the code exchange and the refresh carry a proof, and the
	// tokens are presented with the DPoP scheme (UserInfo, ClientForRequest).
	// Every instance of the app must load the same key (LoadDPoPSigner), or
	// a session's tokens stop working after a restart.
	DPoP *DPoPSigner
	// TraceparentFunc gives the W3C traceparent value of each request to
	// LumoAuth; see WithTraceparentFunc. Without it the SDK reads the
	// OpenTelemetry span of the request's context, or starts a trace.
	TraceparentFunc TraceparentFunc
	// UsePAR pushes each sign-in request to LumoAuth first (pushed
	// authorization requests, RFC 9126) and sends the browser to LumoAuth
	// with only client_id and request_uri. The parameters then never pass
	// through the browser. Applications with "Require PAR" or a FAPI
	// profile need it. False (the default) puts the parameters in the
	// redirect.
	UsePAR bool
	// ResponseMode asks LumoAuth to sign its answer (JARM): "jwt" or
	// "query.jwt". The callback then reads the `response` parameter,
	// verifies its signature, issuer, audience and expiry, and refuses an
	// unsigned answer. "" (the default) is the plain query answer.
	// form_post.jwt and fragment.jwt are refused: the session cookie
	// (SameSite=Lax) does not come with a cross-site POST, and a fragment
	// never reaches the server.
	ResponseMode string
	// Store replaces the session store, for example with a server-side
	// store (gorilla's FilesystemStore, a Redis store) that keeps only an
	// ID in the cookie. The session is named CookieName. With a Store,
	// SessionSecret, CookieSecure and SessionMaxAge are not used: the store
	// has its own keys and cookie options. At each sign-in the session gets a
	// new ID, and the entry of the old one is deleted: the store must delete
	// an entry that is saved with a negative Options.MaxAge, and create an ID
	// for a session without one, as every gorilla store does. Nil means
	// the default store: an encrypted, signed cookie that is split over
	// several cookies when the session does not fit in one.
	Store sessions.Store
}

// Bool returns a pointer to b — for optional *bool fields such as
// WebConfig.CookieSecure.
func Bool(b bool) *bool { return &b }

// User is the signed-in principal, as returned by the UserInfo endpoint.
type User struct {
	Sub           string `json:"sub"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	Name          string `json:"name,omitempty"`
	GivenName     string `json:"given_name,omitempty"`
	FamilyName    string `json:"family_name,omitempty"`
	Picture       string `json:"picture,omitempty"`
}

// SessionTokens are the OAuth tokens held for a signed-in user.
type SessionTokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	// AuthorizationDetails are the fine-grained permissions (RFC 9396) that
	// LumoAuth granted at sign-in (WebConfig.AuthorizationDetails).
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`
}

// Expired reports whether the access token has passed its expiry. Tokens
// with no known expiry never report expired.
func (t *SessionTokens) Expired() bool {
	return !t.ExpiresAt.IsZero() && time.Now().After(t.ExpiresAt)
}

// WebAuth drives the browser sign-in flow.
type WebAuth struct {
	cfg    WebConfig
	store  sessions.Store
	client *Client
}

// NewWebAuth validates configuration and returns a usable WebAuth.
func NewWebAuth(cfg WebConfig) (*WebAuth, error) {
	cfg.BaseURL = strings.TrimRight(
		firstNonEmpty(cfg.BaseURL, envValue(EnvBaseURL), DefaultBaseURL), "/")
	cfg.Organization = firstNonEmpty(cfg.Organization, envValue(EnvOrgID))
	customDomain, err := customDomainFrom(cfg.CustomDomain)
	if err != nil {
		return nil, err
	}
	cfg.CustomDomain = customDomain
	if customDomain != "" {
		// The custom domain wins: the base URL is not used for any request.
		cfg.BaseURL = customDomain
	}

	if cfg.Organization == "" && customDomain == "" {
		return nil, NewConfigError("Organization is required (or set LUMOAUTH_ORG_ID), unless CustomDomain is set")
	}
	if cfg.ClientID == "" {
		// The application of the environment: its ID, and its secret when
		// the configuration names no other client authentication.
		cfg.ClientID = envValue(EnvClientID)
		if cfg.ClientID != "" && cfg.ClientSecret == "" && cfg.ClientAuth == nil {
			cfg.ClientSecret = envValue(EnvClientSecret)
		}
	}
	if cfg.ClientID == "" {
		return nil, NewConfigError("ClientID is required (or set LUMOAUTH_CLIENT_ID)")
	}
	if cfg.SessionSecret == "" && cfg.Store == nil {
		return nil, NewConfigError("SessionSecret is required (use at least 32 random bytes), unless Store is set")
	}
	if err := checkClientSecret("ClientSecret", cfg.ClientSecret); err != nil {
		return nil, err
	}
	if cfg.ClientAuth != nil {
		auth := *cfg.ClientAuth
		if cfg.ClientSecret != "" {
			return nil, NewConfigError("set ClientSecret or ClientAuth, not both")
		}
		if auth.ClientID == "" {
			auth.ClientID = cfg.ClientID
		}
		if auth.ClientID != cfg.ClientID {
			return nil, configErrorf("ClientAuth.ClientID %q is not ClientID %q", auth.ClientID, cfg.ClientID)
		}
		if auth.ClientAssertion != "" {
			return nil, NewConfigError("ClientAuth.ClientAssertion works once, and WebAuth sends many requests: use AssertionSigner")
		}
		if err := auth.validate(true); err != nil {
			return nil, NewConfigError("ClientAuth: " + err.Error())
		}
		cfg.ClientAuth = &auth
	}
	if err := validateAuthorizationDetails(cfg.AuthorizationDetails); err != nil {
		return nil, NewConfigError(err.Error())
	}
	for i, allowed := range cfg.LogoutAllowedOrigins {
		origin, ok := originOf(allowed)
		parsed, _ := url.Parse(allowed)
		if !ok || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, configErrorf("LogoutAllowedOrigins: %q is not an origin such as \"https://portal.example.com\"", allowed)
		}
		cfg.LogoutAllowedOrigins[i] = origin
	}
	if cfg.RequestObjectSigner != nil && !requestObjectAlgorithms[cfg.RequestObjectSigner.Algorithm()] {
		return nil, configErrorf("RequestObjectSigner signs with %s, which LumoAuth does not accept for request objects: use RS256–RS512, PS256–PS512 or ES256–ES512", cfg.RequestObjectSigner.Algorithm())
	}
	switch cfg.ResponseMode {
	case "", "query", ResponseModeJWT, ResponseModeQueryJWT:
	default:
		return nil, configErrorf("ResponseMode %q is not supported by WebAuth: use \"jwt\" or \"query.jwt\" (a form_post answer arrives without the session cookie, a fragment never reaches the server)", cfg.ResponseMode)
	}
	if cfg.CallbackPath == "" {
		cfg.CallbackPath = "/auth/callback"
	}
	if cfg.Scope == "" {
		cfg.Scope = "openid profile email"
	}
	if cfg.PostLoginRedirect == "" {
		cfg.PostLoginRedirect = "/"
	}
	if cfg.PostLogoutRedirect == "" {
		cfg.PostLogoutRedirect = "/"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "lumo_session"
	}
	if cfg.SessionMaxAge <= 0 {
		cfg.SessionMaxAge = 30 * 24 * time.Hour
	}

	// Secure cookies by default; callers serving plain HTTP locally opt
	// out with CookieSecure: lumoauth.Bool(false).
	cookieSecure := true
	if cfg.CookieSecure != nil {
		cookieSecure = *cfg.CookieSecure
	}

	store := cfg.Store
	if store == nil {
		store = newChunkedCookieStore(cfg.SessionSecret, &sessions.Options{
			Path:     "/",
			HttpOnly: true,
			Secure:   cookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(cfg.SessionMaxAge / time.Second),
		})
	}

	client := newClient(&clientConfig{
		baseURL:            cfg.BaseURL,
		customDomain:       cfg.CustomDomain,
		orgID:              cfg.Organization,
		clientID:           cfg.ClientID,
		clientSecret:       cfg.ClientSecret,
		httpClient:         cfg.HTTPClient,
		skipCertValidation: cfg.SkipCertValidation,
		userAgent:          userAgent(),
		dpop:               cfg.DPoP,
		traceparentFunc:    cfg.TraceparentFunc,
	})

	return &WebAuth{cfg: cfg, store: store, client: client}, nil
}

// Client returns a LumoAuth client bound to this deployment and org, for
// calls made outside the sign-in flow. It carries no user credentials —
// use ClientForRequest for those. Its Poppy namespace authenticates with
// the ClientID and ClientSecret of this WebConfig.
func (w *WebAuth) Client() *Client { return w.client }

// ClientForRequest returns a client authenticated as the signed-in user of
// this request, so authorization checks run under their identity:
//
//	client, err := auth.ClientForRequest(req)
//	if err != nil {
//	    return err
//	}
//	ok, err := client.Permissions.Check(req.Context(), "document.edit", nil)
func (w *WebAuth) ClientForRequest(req *http.Request) (*Client, error) {
	tokens := TokensFromContext(req.Context())
	if tokens == nil {
		var err error
		if tokens, err = w.Tokens(req); err != nil {
			return nil, err
		}
	}
	if tokens == nil || tokens.AccessToken == "" {
		return nil, NewConfigError("no signed-in user on this request")
	}

	accessToken := tokens.AccessToken
	return newClient(&clientConfig{
		baseURL:         w.cfg.BaseURL,
		customDomain:    w.cfg.CustomDomain,
		orgID:           w.cfg.Organization,
		tokenProvider:   func(context.Context) (string, error) { return accessToken, nil },
		httpClient:      w.client.http.doer, // with SkipCertValidation applied
		userAgent:       userAgent(),
		dpop:            w.cfg.DPoP,
		traceparentFunc: w.cfg.TraceparentFunc,
	}), nil
}

// clientAuth is how this app authenticates at LumoAuth: WebConfig.ClientAuth,
// or the client ID with ClientSecret (none for a public client).
func (w *WebAuth) clientAuth() ClientAuth {
	if w.cfg.ClientAuth != nil {
		return *w.cfg.ClientAuth
	}
	return ClientAuth{ClientID: w.cfg.ClientID, ClientSecret: w.cfg.ClientSecret}
}

// Router serves the sign-in endpoints: login, callback, and logout.
//
// The paths come from CallbackPath, so the default "/auth/callback" gives
// /auth/login, /auth/callback, and /auth/logout. Mount it at that prefix:
//
//	mux := http.NewServeMux()
//	mux.Handle("/auth/", auth.Router())
//
// It returns a plain http.Handler, so it mounts into chi, gorilla/mux, or
// net/http alike. The bare /login, /callback, and /logout paths are also
// registered, so mounting behind http.StripPrefix works too.
func (w *WebAuth) Router() http.Handler {
	mux := http.NewServeMux()

	handlers := map[string]http.HandlerFunc{
		"/login":    w.handleLogin,
		"/callback": w.handleCallback,
		"/logout":   w.handleLogout,
	}

	// Register under the callback's own prefix and bare, so the router
	// behaves the same mounted directly or behind StripPrefix.
	prefix := path.Dir(w.cfg.CallbackPath)
	if prefix == "/" || prefix == "." {
		prefix = ""
	}

	registered := map[string]bool{}
	register := func(pattern string, handler http.HandlerFunc) {
		if pattern == "" || registered[pattern] {
			return
		}
		registered[pattern] = true
		mux.HandleFunc(pattern, handler)
	}

	for suffix, handler := range handlers {
		register(prefix+suffix, handler)
		register(suffix, handler)
	}
	// A callback path that does not end in /callback still resolves.
	register(w.cfg.CallbackPath, w.handleCallback)

	return mux
}

// LoginHandler starts the sign-in flow. Mount it directly when you would
// rather wire routes yourself than mount Router.
func (w *WebAuth) LoginHandler() http.HandlerFunc { return w.handleLogin }

// CallbackHandler completes the sign-in flow.
func (w *WebAuth) CallbackHandler() http.HandlerFunc { return w.handleCallback }

// LogoutHandler ends the session: it revokes the refresh token, clears the
// local session and, unless LocalLogout is set, sends the browser to
// LumoAuth's end-session endpoint, which returns it to PostLogoutRedirect.
//
// Another site cannot sign the user out: a GET signs out at once only when
// the browser's Sec-Fetch-Site is same-origin or none (a link of this app, a
// typed address); otherwise it answers with a page that asks first and
// posts to the same route. A POST signs out when its Origin is this app's
// origin (or one of LogoutAllowedOrigins), or, without an Origin, when
// Sec-Fetch-Site is same-origin; anything else gets 403.
func (w *WebAuth) LogoutHandler() http.HandlerFunc { return w.handleLogout }

// ── Route handlers ────────────────────────────────────────────────────

func (w *WebAuth) handleLogin(rw http.ResponseWriter, req *http.Request) {
	verifier, challenge, err := pkcePair()
	if err != nil {
		http.Error(rw, "could not start login: "+err.Error(), http.StatusInternalServerError)
		return
	}
	state, err := randomToken(32)
	if err != nil {
		http.Error(rw, "could not start login: "+err.Error(), http.StatusInternalServerError)
		return
	}

	returnTo := sanitizeReturnTo(req.URL.Query().Get("return_to"), w.cfg.PostLoginRedirect)
	redirectURI := absoluteURL(req, w.cfg.CallbackPath)

	session := w.session(req)
	session.Values[sessionKeyFlow] = mustEncode(flowState{
		Verifier:     verifier,
		State:        state,
		RedirectURI:  redirectURI,
		ReturnTo:     returnTo,
		ResponseMode: w.cfg.ResponseMode,
	})
	if err := session.Save(req, rw); err != nil {
		http.Error(rw, "could not save the session: "+err.Error(), http.StatusInternalServerError)
		return
	}

	params := AuthorizationURLParams{
		ClientID:             w.cfg.ClientID,
		RedirectURI:          redirectURI,
		Scope:                w.cfg.Scope,
		State:                state,
		CodeChallenge:        challenge,
		CodeChallengeMethod:  "S256",
		AuthorizationDetails: w.cfg.AuthorizationDetails,
	}
	if w.cfg.ResponseMode != "query" {
		params.ResponseMode = w.cfg.ResponseMode
	}
	if w.cfg.RequestObjectSigner != nil {
		object, err := w.client.Auth.CreateRequestObject(params, RequestObjectOptions{Signer: w.cfg.RequestObjectSigner})
		if err != nil {
			http.Error(rw, "could not sign the request object: "+err.Error(), http.StatusInternalServerError)
			return
		}
		params = AuthorizationURLParams{ClientID: w.cfg.ClientID, Request: object}
	}
	if w.cfg.UsePAR {
		pushed, err := w.client.Auth.PushAuthorizationRequest(req.Context(), params, w.clientAuth())
		if err != nil {
			writeSignInFailure(rw, req, "the pushed authorization request", err)
			return
		}
		params = AuthorizationURLParams{ClientID: w.cfg.ClientID, RequestURI: pushed.RequestURI}
	}
	authorizeURL, err := w.client.Auth.AuthorizationURL(params)
	if err != nil {
		http.Error(rw, "could not build the authorization URL: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(rw, req, authorizeURL, http.StatusFound)
}

func (w *WebAuth) handleCallback(rw http.ResponseWriter, req *http.Request) {
	query := req.URL.Query()
	session := w.session(req)
	var flow flowState
	rawFlow, _ := session.Values[sessionKeyFlow].(string)
	flowErr := ""
	if rawFlow == "" {
		flowErr = "no login in progress"
	} else if err := json.Unmarshal([]byte(rawFlow), &flow); err != nil {
		flowErr = "corrupt session"
	}

	var code, state string
	if flowErr == "" && IsJARMResponseMode(flow.ResponseMode) {
		// The sign-in asked for a signed answer: an unsigned one is refused,
		// so that nobody can strip the signature off.
		signed := query.Get("response")
		if signed == "" {
			http.Error(rw, "the authorization response is not signed, and this sign-in asked for a signed one (response mode "+flow.ResponseMode+")", http.StatusBadRequest)
			return
		}
		answer, err := w.client.Auth.VerifyAuthorizationResponse(req.Context(), signed, AuthorizationResponseOptions{
			ClientID: w.cfg.ClientID, ExpectedState: flow.State,
		})
		if err != nil {
			writeAuthorizationResponseFailure(rw, req, err)
			return
		}
		if answer.Error != "" {
			http.Error(rw, answer.Error+": "+answer.ErrorDescription, http.StatusBadRequest)
			return
		}
		code, state = answer.Code, answer.State
	} else {
		if errCode := query.Get("error"); errCode != "" {
			http.Error(rw, errCode+": "+query.Get("error_description"), http.StatusBadRequest)
			return
		}
		code, state = query.Get("code"), query.Get("state")
		if flowErr != "" && query.Get("response") != "" {
			http.Error(rw, flowErr, http.StatusBadRequest)
			return
		}
		if code == "" || state == "" {
			http.Error(rw, "missing code or state", http.StatusBadRequest)
			return
		}
		if flowErr != "" {
			http.Error(rw, flowErr, http.StatusBadRequest)
			return
		}
	}
	// Constant-time-ish comparison is unnecessary here: the state is a
	// random value the attacker would have to guess in one shot, and a
	// mismatch reveals nothing about it.
	if state != flow.State {
		http.Error(rw, "CSRF state mismatch", http.StatusBadRequest)
		return
	}

	exchange := ExchangeCodeParams{Code: code, RedirectURI: flow.RedirectURI, CodeVerifier: flow.Verifier}
	if w.cfg.ClientAuth != nil {
		exchange.ClientAuth = w.cfg.ClientAuth
	} else {
		exchange.ClientID, exchange.ClientSecret = w.cfg.ClientID, w.cfg.ClientSecret
	}
	token, err := w.client.Auth.ExchangeCode(req.Context(), exchange)
	if err == nil && token.AccessToken == "" {
		err = NewValidationError("the token answer has no access token")
	}
	if err != nil {
		writeSignInFailure(rw, req, "the token request of the sign-in callback", err)
		return
	}

	info, err := w.client.Auth.UserInfo(req.Context(), token.AccessToken)
	if err == nil && info.Sub == "" {
		err = NewValidationError("the userinfo answer names no user")
	}
	if err != nil {
		// Nobody is signed in without the user.
		writeSignInFailure(rw, req, "the userinfo request of the sign-in callback", err)
		return
	}

	delete(session.Values, sessionKeyFlow)
	session.Values[sessionKeyUser] = mustEncode(userFromInfo(info))
	session.Values[sessionKeyTokens] = mustEncode(tokensFromResponse(token))
	if err := w.saveUnderNewID(rw, req, session); err != nil {
		http.Error(rw, "could not save the session: "+err.Error(), http.StatusInternalServerError)
		return
	}

	http.Redirect(rw, req, flow.ReturnTo, http.StatusFound)
}

func (w *WebAuth) handleLogout(rw http.ResponseWriter, req *http.Request) {
	// Another site can send the browser here (logout CSRF): a GET signs out
	// at once only when the browser says that it did not come from another
	// site, and a POST only from this app's own origin.
	redirectStatus := http.StatusFound
	switch req.Method {
	case http.MethodGet:
		if site := req.Header.Get("Sec-Fetch-Site"); site != "same-origin" && site != "none" {
			writeLogoutConfirmation(rw)
			return
		}
	case http.MethodHead:
		writeLogoutConfirmation(rw)
		return
	case http.MethodPost:
		if !w.logoutPostAllowed(req) {
			http.Error(rw, "sign-out refused: the request does not come from this app", http.StatusForbidden)
			return
		}
		redirectStatus = http.StatusSeeOther
	default:
		rw.Header().Set("Allow", "GET, POST")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	session := w.session(req)

	var tokens SessionTokens
	signedIn := false
	if raw, ok := session.Values[sessionKeyTokens].(string); ok && raw != "" {
		signedIn = json.Unmarshal([]byte(raw), &tokens) == nil
	}

	// Best-effort server-side revocation before dropping local state: a
	// failure here must not strand the user in a session they asked to end.
	if signedIn && tokens.RefreshToken != "" {
		revoke := RevokeParams{Token: tokens.RefreshToken, TokenTypeHint: "refresh_token"}
		if w.cfg.ClientAuth != nil {
			revoke.ClientAuth = w.cfg.ClientAuth
		} else {
			revoke.ClientID, revoke.ClientSecret = w.cfg.ClientID, w.cfg.ClientSecret
		}
		_ = w.client.Auth.Revoke(req.Context(), revoke)
	}

	delete(session.Values, sessionKeyUser)
	delete(session.Values, sessionKeyTokens)
	delete(session.Values, sessionKeyFlow)
	if session.Options == nil {
		session.Options = &sessions.Options{Path: "/"}
	}
	session.Options.MaxAge = -1 // expire the cookie
	_ = session.Save(req, rw)

	// End the LumoAuth session too, or the next sign-in needs no password.
	// A visitor who was not signed in has nothing to end there.
	if w.cfg.LocalLogout || !signedIn {
		http.Redirect(rw, req, w.cfg.PostLogoutRedirect, redirectStatus)
		return
	}
	endSession, err := w.client.Auth.EndSessionURL(EndSessionURLParams{
		// With the hint LumoAuth ends the session at once and redirects;
		// without one (a session without the openid scope) the user
		// confirms the sign-out on LumoAuth's page.
		IDTokenHint:           tokens.IDToken,
		PostLogoutRedirectURI: w.postLogoutRedirectURI(req),
	})
	if err != nil {
		http.Redirect(rw, req, w.cfg.PostLogoutRedirect, redirectStatus)
		return
	}
	http.Redirect(rw, req, endSession, redirectStatus)
}

// logoutPostAllowed reports whether a POST to the logout route comes from
// this app: its Origin is the app's own origin (or one of
// LogoutAllowedOrigins), or, without an Origin (or with Origin: null), the
// browser marks the request as same-origin.
func (w *WebAuth) logoutPostAllowed(req *http.Request) bool {
	origin := req.Header.Get("Origin")
	// A page with Referrer-Policy no-referrer makes the browser send
	// Origin: null; Sec-Fetch-Site, which no page can set, then decides.
	if origin == "" || origin == "null" {
		return req.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	got, ok := originOf(origin)
	if !ok {
		return false
	}
	if own, ok := originOf(absoluteURL(req, "/")); ok && got == own {
		return true
	}
	for _, allowed := range w.cfg.LogoutAllowedOrigins {
		if got == allowed {
			return true
		}
	}
	return false
}

// originOf is scheme://host[:port] of an http(s) URL, in lower case and
// without a default port; ok is false for anything else ("null" too).
func originOf(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	return strings.ToLower(parsed.Scheme) + "://" + canonicalHost(parsed), true
}

// logoutConfirmationPage asks before a sign-out that another site may have
// started. It posts to the address that showed it.
const logoutConfirmationPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign out</title>
</head>
<body>
<main>
<p>Do you want to sign out?</p>
<form method="post"><button type="submit">Sign out</button></form>
</main>
</body>
</html>
`

// writeLogoutConfirmation answers with the confirmation page. It changes
// nothing: no cookie, no revocation, no redirect.
func writeLogoutConfirmation(rw http.ResponseWriter) {
	h := rw.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// same-origin, not no-referrer: with no-referrer the browser sends the
	// button's POST with Origin: null.
	h.Set("Referrer-Policy", "same-origin")
	// No form-action: the sign-out redirects on to LumoAuth's end-session
	// endpoint, which a form-action of this page would block.
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write([]byte(logoutConfirmationPage))
}

// postLogoutRedirectURI is PostLogoutRedirect as an absolute URL: as
// configured when it is one, otherwise resolved against this request's
// origin (honouring the proxy's forwarding headers, as the callback does).
// LumoAuth accepts only an absolute, registered address.
func (w *WebAuth) postLogoutRedirectURI(req *http.Request) string {
	target, err := url.Parse(w.cfg.PostLogoutRedirect)
	if err != nil {
		return ""
	}
	if target.IsAbs() {
		return target.String()
	}
	base, err := url.Parse(absoluteURL(req, "/"))
	if err != nil {
		return ""
	}
	return base.ResolveReference(target).String()
}

// ── Middleware ────────────────────────────────────────────────────────

type userContextKey struct{}
type tokensContextKey struct{}

// Middleware reads the signed-in user from the session and attaches the
// user and their tokens to the request context. It does NOT enforce
// authentication — compose it with RequireAuth to gate a route.
func (w *WebAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		session := w.session(req)
		ctx := req.Context()

		if raw, ok := session.Values[sessionKeyUser].(string); ok && raw != "" {
			var user User
			if json.Unmarshal([]byte(raw), &user) == nil {
				ctx = context.WithValue(ctx, userContextKey{}, &user)
			}
		}
		if raw, ok := session.Values[sessionKeyTokens].(string); ok && raw != "" {
			var tokens SessionTokens
			if json.Unmarshal([]byte(raw), &tokens) == nil {
				ctx = context.WithValue(ctx, tokensContextKey{}, &tokens)
			}
		}

		next.ServeHTTP(rw, req.WithContext(ctx))
	})
}

// RequireAuth gates a handler on a signed-in user, answering 401 when
// there is none. It must run inside Middleware, which is what puts the
// user on the context.
func (w *WebAuth) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if UserFromContext(req.Context()) == nil {
			http.Error(rw, "unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(rw, req)
	})
}

// RequireAuthRedirect gates a handler on a signed-in user, sending anyone
// else to loginPath with a return_to pointing back here — the right
// behaviour for HTML pages, where RequireAuth's bare 401 is not.
func (w *WebAuth) RequireAuthRedirect(loginPath string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if UserFromContext(req.Context()) == nil {
				target := loginPath + "?return_to=" + url.QueryEscape(req.URL.RequestURI())
				http.Redirect(rw, req, target, http.StatusFound)
				return
			}
			next.ServeHTTP(rw, req)
		})
	}
}

// UserFromContext returns the signed-in user for a request, or nil when
// the request is unauthenticated.
func UserFromContext(ctx context.Context) *User {
	user, _ := ctx.Value(userContextKey{}).(*User)
	return user
}

// TokensFromContext returns the signed-in user's OAuth tokens, or nil.
func TokensFromContext(ctx context.Context) *SessionTokens {
	tokens, _ := ctx.Value(tokensContextKey{}).(*SessionTokens)
	return tokens
}

// ── Session access ────────────────────────────────────────────────────

// User reads the signed-in user straight from the request's session,
// without requiring Middleware. It returns nil when nobody is signed in.
func (w *WebAuth) User(req *http.Request) (*User, error) {
	session := w.session(req)
	raw, _ := session.Values[sessionKeyUser].(string)
	if raw == "" {
		return nil, nil
	}
	var user User
	if err := json.Unmarshal([]byte(raw), &user); err != nil {
		return nil, NewValidationError("could not decode the session user: " + err.Error())
	}
	return &user, nil
}

// Tokens reads the signed-in user's OAuth tokens from the session.
func (w *WebAuth) Tokens(req *http.Request) (*SessionTokens, error) {
	session := w.session(req)
	raw, _ := session.Values[sessionKeyTokens].(string)
	if raw == "" {
		return nil, nil
	}
	var tokens SessionTokens
	if err := json.Unmarshal([]byte(raw), &tokens); err != nil {
		return nil, NewValidationError("could not decode the session tokens: " + err.Error())
	}
	return &tokens, nil
}

// RefreshSession renews an expired access token using the stored refresh
// token and writes the result back to the session. It reports whether a
// refresh actually happened.
//
// An error leaves the session as it was. When ErrorCode(err) is
// "invalid_grant", LumoAuth refused the refresh token: the sign-in is over,
// so answer 401 or send the user to the login route. For every other error
// call WriteCheckError, which answers 503 or 502.
func (w *WebAuth) RefreshSession(rw http.ResponseWriter, req *http.Request) (bool, error) {
	tokens, err := w.Tokens(req)
	if err != nil {
		return false, err
	}
	if tokens == nil || tokens.RefreshToken == "" || !tokens.Expired() {
		return false, nil
	}

	refresh := RefreshTokenParams{RefreshToken: tokens.RefreshToken}
	if w.cfg.ClientAuth != nil {
		refresh.ClientAuth = w.cfg.ClientAuth
	} else {
		refresh.ClientID, refresh.ClientSecret = w.cfg.ClientID, w.cfg.ClientSecret
	}
	refreshed, err := w.client.Auth.RefreshToken(req.Context(), refresh)
	if err != nil {
		return false, err
	}
	if refreshed.AccessToken == "" {
		// An answer without a token must not replace the tokens of the session.
		return false, NewValidationError("the answer of the refresh has no access token")
	}

	updated := tokensFromResponse(refreshed)
	if updated.RefreshToken == "" {
		updated.RefreshToken = tokens.RefreshToken // not rotated
	}
	if updated.IDToken == "" {
		// LumoAuth sends no ID token on a refresh; keep the earlier one for
		// the id_token_hint of the logout (an expired hint is accepted).
		updated.IDToken = tokens.IDToken
	}

	session := w.session(req)
	session.Values[sessionKeyTokens] = mustEncode(updated)
	if err := session.Save(req, rw); err != nil {
		return false, NewValidationError("could not save the refreshed session: " + err.Error())
	}
	return true, nil
}

// ── Internal ──────────────────────────────────────────────────────────

// Session keys. They are namespaced so an app sharing the cookie store for
// its own values cannot collide with the SDK's.
const (
	sessionKeyFlow   = "lumo_flow"
	sessionKeyUser   = "lumo_user"
	sessionKeyTokens = "lumo_tokens"
)

func (w *WebAuth) session(req *http.Request) *sessions.Session {
	// A decode failure (rotated secret, tampered cookie) still yields a
	// usable new session, so the user can simply sign in again.
	session, _ := w.store.Get(req, w.cfg.CookieName)
	return session
}

// saveUnderNewID saves the session of a person who has just signed in. A
// server-side store finds the session by an ID in the cookie, and that ID
// existed before the sign-in: another person could know it. So the entry is
// deleted and the session is saved under an ID that the store creates now. A
// store without IDs keeps the whole session in the cookie, which every save
// replaces.
func (w *WebAuth) saveUnderNewID(rw http.ResponseWriter, req *http.Request, session *sessions.Session) error {
	oldID := session.ID
	if oldID == "" {
		return session.Save(req, rw)
	}

	// Every gorilla store deletes the entry of a session with a negative
	// MaxAge. The cookie that it sets then is not for the browser.
	old := *session
	old.Options = &sessions.Options{Path: "/"}
	if session.Options != nil {
		*old.Options = *session.Options
	}
	old.Options.MaxAge = -1
	if err := old.Save(req, discardedResponse{}); err != nil {
		return fmt.Errorf("the session from before the sign-in could not be deleted: %w", err)
	}

	// A request without cookies gives a new session. Some stores set its ID
	// in New, most of them in Save.
	blank := req.Clone(context.Background())
	blank.Header = http.Header{}
	fresh, err := w.store.New(blank, w.cfg.CookieName)
	if fresh == nil {
		return fmt.Errorf("the session store created no new session: %w", err)
	}
	session.ID, session.IsNew = fresh.ID, true
	if err := session.Save(req, rw); err != nil {
		return err
	}
	if session.ID == "" || session.ID == oldID {
		return errors.New("the session store gave the session no new ID after the sign-in")
	}
	return nil
}

// discardedResponse is a ResponseWriter that keeps nothing.
type discardedResponse struct{}

func (discardedResponse) Header() http.Header         { return http.Header{} }
func (discardedResponse) Write(p []byte) (int, error) { return len(p), nil }
func (discardedResponse) WriteHeader(int)             {}

// flowState is the per-login state carried across the redirect.
type flowState struct {
	Verifier    string `json:"v"`
	State       string `json:"s"`
	RedirectURI string `json:"r"`
	ReturnTo    string `json:"t"`
	// ResponseMode is the response mode that the sign-in asked for.
	ResponseMode string `json:"m,omitempty"`
}

func userFromInfo(info *UserInfo) User {
	return User{
		Sub:           info.Sub,
		Email:         info.Email,
		EmailVerified: info.EmailVerified,
		Name:          info.Name,
		GivenName:     info.GivenName,
		FamilyName:    info.FamilyName,
		Picture:       info.Picture,
	}
}

func tokensFromResponse(token *TokenResponse) SessionTokens {
	tokens := SessionTokens{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		IDToken:      token.IDToken,
		TokenType:    token.TokenType,
		Scope:        token.Scope,
		// What LumoAuth granted, as it said; a refresh answer replaces it.
		AuthorizationDetails: token.AuthorizationDetails,
	}
	if token.ExpiresIn > 0 {
		tokens.ExpiresAt = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	}
	return tokens
}

// pkcePair generates an RFC 7636 verifier and its S256 challenge.
func pkcePair() (verifier, challenge string, err error) {
	raw, err := randomBytes(48)
	if err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func randomToken(byteLen int) (string, error) {
	raw, err := randomBytes(byteLen)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, newError(ErrLumoAuth, CodeError,
			"could not read random bytes: "+err.Error())
	}
	return buf, nil
}

// absoluteURL rebuilds this request's origin plus a path, honouring the
// forwarding headers a proxy or load balancer sets.
func absoluteURL(req *http.Request, path string) string {
	scheme := "https"
	if forwarded := req.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = forwarded
	} else if req.TLS == nil {
		scheme = "http"
	}
	host := req.Host
	if forwarded := req.Header.Get("X-Forwarded-Host"); forwarded != "" {
		host = forwarded
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

// sanitizeReturnTo blocks open redirects through the return_to parameter:
// only same-origin absolute paths are allowed.
func sanitizeReturnTo(value, fallback string) string {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return fallback
	}
	// Browsers read a backslash as a slash and drop tabs and line breaks, so
	// "/\evil.com" and "/<tab>/evil.com" both lead to evil.com.
	if strings.ContainsFunc(value, func(r rune) bool { return r == '\\' || r < 0x20 || r == 0x7f }) {
		return fallback
	}
	return value
}

func mustEncode(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}
