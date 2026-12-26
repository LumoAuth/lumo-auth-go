package lumoauth_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"

	lumoauth "github.com/lumoauth/lumo-auth-go/v2"
)

// The general-purpose client: check a permission for the authenticated
// principal.
func ExampleNew() {
	client, err := lumoauth.New(
		lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
		lumoauth.WithOrgID("acme-corp"),
	)
	if err != nil {
		log.Fatal(err)
	}

	allowed, err := client.Permissions.Check(context.Background(), "document.edit", nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(allowed)
}

// An organization on its own domain: no organization ID, and no path with
// an /orgs/ segment.
func ExampleWithCustomDomain() {
	client, err := lumoauth.New(
		lumoauth.WithCustomDomain("auth.acme.com"),
		lumoauth.WithAPIKey("lmk_example"),
	)
	if err != nil {
		log.Fatal(err)
	}

	issuer, _ := client.Issuer()
	adminUsers, _ := client.OrgPath("/admin/users")
	fmt.Println(issuer)
	fmt.Println(client.BaseURL() + adminUsers)
	// Output:
	// https://auth.acme.com
	// https://auth.acme.com/api/v1/admin/users
}

// Relationship-based checks read as questions about a tuple.
func ExampleZanzibarResource_Check() {
	client, _ := lumoauth.New(
		lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
		lumoauth.WithOrgID("acme-corp"),
	)

	allowed, err := client.Zanzibar.Check(context.Background(),
		"document:readme", lumoauth.RelationViewer, "user:bob")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(allowed)
}

// ABAC decisions carry the policies that produced them. ABAC routes refuse
// an organization API key: they need a user access token with the
// abac:read scope (abac:write for writes).
func ExampleAbacResource_Check() {
	client, _ := lumoauth.New(
		lumoauth.WithAccessToken(os.Getenv("LUMOAUTH_ACCESS_TOKEN")), // a user token with abac:read
		lumoauth.WithOrgID("acme-corp"),
	)

	decision, err := client.Abac.Check(context.Background(), lumoauth.AbacCheckParams{
		ResourceType: "document",
		Action:       "read",
		ResourceID:   "doc-123",
		Context: map[string]any{
			"pep": map[string]any{"ip": "10.0.0.1"}, // sent as the request's environment
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	if !decision.Allowed {
		fmt.Println("denied:", decision.Reason)
		return
	}
	for _, policy := range decision.MatchedPolicies {
		fmt.Printf("matched %s (%s)\n", policy.Name, policy.Effect)
	}
}

// An agent checks whether it may act before acting.
func ExampleNewAgent() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	allowed, err := agent.IsAllowed(ctx, "document:read", map[string]any{"id": "doc_99"})
	if err != nil {
		log.Fatal(err)
	}
	if !allowed {
		return
	}
	// ... read the document
}

// Capability gating at the top of a tool implementation.
func ExampleAgent_RequireCapability() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}

	if err := agent.RequireCapability(context.Background(), "web:search"); err != nil {
		if errors.Is(err, lumoauth.ErrPermissionDenied) {
			fmt.Println("this agent is not registered for web search")
			return
		}
		log.Fatal(err)
	}
	// ... run the search
}

// Human approval before an irreversible action. Require returns a result
// only for an approval of which LumoAuth counted one use. Every other outcome
// is an error and a nil result, so the happy path reads as a guard.
func ExampleApprovalsResource_Require() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}

	approval, err := agent.Approvals.Require(context.Background(), lumoauth.ApprovalParams{
		TaskID:     "wire-2026-05-07-001",
		Reason:     "Wire $4,500 to vendor INV-7741",
		Impact:     lumoauth.ImpactHigh,
		OnBehalfOf: "ada@acme.com",
		Meta:       map[string]any{"amount": 4500, "vendor": "INV-7741"},
	}, nil)

	switch {
	case errors.Is(err, lumoauth.ErrApprovalDenied):
		fmt.Println("a human declined the transfer")
		return
	case errors.Is(err, lumoauth.ErrApprovalTimeout):
		fmt.Println("nobody responded in time")
		return
	case errors.Is(err, lumoauth.ErrApprovalNotDelivered):
		// No push device received the request. Reason is
		// ApprovalReasonEmailFallbackSent or ApprovalReasonNoEnrolledDevice.
		fmt.Println("ask the user to check their email or enrol a device")
		return
	case err != nil:
		log.Fatal(err)
	}

	// Approved, and one use is counted: run the action now.
	fmt.Println("approved by user", approval.ApprovedBy.UserID, "use", approval.Redemption.Use)
}

// An approval for one exact call. The SDK sends the digest of the call with
// the request and with the redemption, so the approval cannot be used for
// another call or a second time.
func ExampleApprovalsResource_Require_call() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}
	arguments := map[string]any{"to": "cfo@acme.com", "subject": "Q4 summary"}

	_, err = agent.Approvals.Require(context.Background(), lumoauth.ApprovalParams{
		TaskID: "email-q4-summary",
		Reason: "Email the Q4 summary to the CFO",
		Call:   &lumoauth.ActionCall{Name: "send_email", Arguments: arguments},
	}, &lumoauth.WaitOptions{
		OnCreated: func(created lumoauth.ApprovalResult) {
			fmt.Println("Approve here:", created.ApprovalURL)
		},
	})
	var limit *lumoauth.LimitError
	switch {
	case errors.As(err, &limit):
		fmt.Println("the use is over a limit:", limit.Message)
		return
	case err != nil:
		fmt.Println("not approved or not redeemed:", err)
		return
	}
	// Send the email with exactly these arguments.
}

// The digest of one exact call, as LumoAuth computes it.
func ExampleCallDigest() {
	digest, err := lumoauth.CallDigest("create_refund", map[string]any{"order_id": "order_8841"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(digest))
	// Output: 64
}

// A JIT task scopes permissions to one unit of work, and revokes every
// token it issued when the task closes.
func ExampleNewJITContext() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}

	jit, err := lumoauth.NewJITContext(agent)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	defer jit.Close(ctx) // completes the task and revokes its tokens

	if _, err := jit.CreateTask(ctx, lumoauth.CreateTaskParams{
		Name: "Analyse Q4 report",
		Type: "analysis",
	}); err != nil {
		log.Fatal(err)
	}

	result, err := jit.RequestPermission(ctx, map[string]any{
		"type":       "file_access",
		"actions":    []string{"read"},
		"identifier": "report_q4.pdf",
	}, &lumoauth.RequestPermissionOptions{
		Justification: "The user asked for a Q4 summary",
	})
	if err != nil {
		log.Fatal(err)
	}
	if !result.Approved() {
		fmt.Println("not approved:", result.Status)
		return
	}

	token, err := jit.Token(ctx, result.RequestID)
	if err != nil {
		log.Fatal(err)
	}
	_ = token // present it to the resource
}

// Acting on behalf of a user, with the chain recorded in the token. The
// person signs in to an application of the organization; the agent then
// exchanges the person's token.
func ExampleNewDelegationChainForApplication() {
	agent, err := lumoauth.NewAgent(lumoauth.AgentConfig{})
	if err != nil {
		log.Fatal(err)
	}

	chain, err := lumoauth.NewDelegationChainForApplication(agent, lumoauth.DelegationApplication{
		ClientID:      os.Getenv("LUMOAUTH_CLIENT_ID"),
		ClientSecret:  os.Getenv("LUMOAUTH_CLIENT_SECRET"), // empty for a public application
		RedirectURI:   "https://app.example.com/agent/callback",
		OfflineAccess: true, // a refresh token, to renew the person's token and to revoke
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	// 1. Send the person here to sign in to the application.
	consentURL, err := chain.ConsentURL("session-1", []string{"documents:read"}, "")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("visit:", consentURL)

	// 2. Your callback receives ?code=…&state=… (compare the state with
	// chain.ConsentState). The application redeems the code.
	if err := chain.HandleConsentCallback(ctx, "session-1", "code-from-callback"); err != nil {
		log.Fatal(err)
	}

	// 3. Call as "agent acting for user". The exchange happens on demand.
	resp, err := chain.DoRaw(ctx, "session-1", http.MethodGet, "https://api.example.com/documents", nil,
		lumoauth.WithAllowedOrigins("https://api.example.com"))
	if err != nil {
		log.Fatal(err)
	}
	_ = resp.Body.Close()

	// 4. End the delegation: the application revokes the person's refresh token.
	if err := chain.Revoke(ctx, "session-1"); err != nil {
		log.Print(err)
	}
}

// Browser sign-in over the Authorization Code + PKCE flow.
func ExampleNewWebAuth() {
	auth, err := lumoauth.NewWebAuth(lumoauth.WebConfig{
		Organization:  os.Getenv("LUMOAUTH_ORG_ID"),
		ClientID:      os.Getenv("LUMOAUTH_CLIENT_ID"),
		ClientSecret:  os.Getenv("LUMOAUTH_CLIENT_SECRET"),
		SessionSecret: os.Getenv("LUMOAUTH_SECRET"),
	})
	if err != nil {
		log.Fatal(err)
	}

	dashboard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := lumoauth.UserFromContext(r.Context())
		fmt.Fprintf(w, "Hi %s", user.Email)
	})

	mux := http.NewServeMux()
	mux.Handle("/auth/", auth.Router())
	mux.Handle("/", auth.Middleware(auth.RequireAuth(dashboard)))

	log.Fatal(http.ListenAndServe(":8080", mux))
}

// An API that personal agents call: the middleware asks LumoAuth to verify
// each request before the handler runs.
func ExamplePoppyResource_Middleware() {
	client, err := lumoauth.New(
		lumoauth.WithOrgID("acme-corp"),
		// A confidential application whose allowed scopes include poppy:verify.
		lumoauth.WithClientCredentials(os.Getenv("SHOP_API_CLIENT_ID"), os.Getenv("SHOP_API_CLIENT_SECRET")),
	)
	if err != nil {
		log.Fatal(err)
	}

	verified, err := client.Poppy.Middleware(lumoauth.PoppyMiddlewareOptions{
		PublicOrigin:  os.Getenv("PUBLIC_ORIGIN"), // for example https://shop.example.com
		RequiredScope: []string{"orders:read"},
		OnError: func(w http.ResponseWriter, r *http.Request, err error) {
			// The error is about this service. Log it, and never send it.
			log.Printf("Session verification failed: %v", err)
			http.Error(w, "not available now", http.StatusServiceUnavailable)
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	orders := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, _ := lumoauth.PoppyFromContext(r.Context())
		fmt.Fprintf(w, "orders of account %s, asked by %s", who.Account.Subject, who.ClientID)
	})

	mux := http.NewServeMux()
	mux.Handle("GET /api/orders", verified(orders))

	log.Fatal(http.ListenAndServe(":8787", mux))
}

// Without the middleware: verify a request in a handler and relay a refusal.
func ExamplePoppyResource_VerifyHTTPRequest() {
	client, err := lumoauth.New(
		lumoauth.WithOrgID("acme-corp"),
		lumoauth.WithClientCredentials(os.Getenv("SHOP_API_CLIENT_ID"), os.Getenv("SHOP_API_CLIENT_SECRET")),
	)
	if err != nil {
		log.Fatal(err)
	}
	publicOrigin := os.Getenv("PUBLIC_ORIGIN")

	http.HandleFunc("POST /api/orders/{id}/return", func(w http.ResponseWriter, r *http.Request) {
		verification, err := client.Poppy.VerifyHTTPRequest(r.Context(), publicOrigin, r,
			&lumoauth.PoppyVerifyOptions{RequiredScope: []string{"orders:write"}})
		if err != nil {
			log.Printf("Session verification failed: %v", err)
			http.Error(w, "not available now", http.StatusServiceUnavailable)
			return
		}
		if !verification.Active {
			_ = lumoauth.WritePoppyRefusal(w, verification)
			return
		}
		fmt.Fprintf(w, "order %s returned for account %s", r.PathValue("id"), verification.Account.Subject)
	})
}

// An AAuth agent signs its requests with its own key.
func ExampleNewAAuthClient() {
	client, err := lumoauth.NewAAuthClient(lumoauth.AAuthConfig{
		AgentIdentifier: "https://my-agent.example.com",
		PrivateKeyPEM:   os.Getenv("LUMOAUTH_AGENT_PRIVATE_KEY"),
		OrgID:           "acme-corp",
	})
	if err != nil {
		log.Fatal(err)
	}

	result, err := client.RequestAuthToken(context.Background(), lumoauth.AuthTokenParams{
		ResourceToken: os.Getenv("RESOURCE_TOKEN"),
		Scope:         "read write",
		AgentToken:    os.Getenv("AGENT_TOKEN"),
	})
	if err != nil {
		log.Fatal(err)
	}

	if result.AuthorizationRequired {
		fmt.Println("send the user to:", result.AuthorizationURI)
		return
	}

	response, err := client.SignedRequest(context.Background(),
		http.MethodGet, "https://api.example.com/v1/data", result.AuthToken, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer response.Body.Close()
}

// Publish a JWKS so LumoAuth can verify the agent's signatures.
func ExampleGenerateKeypair() {
	keypair, err := lumoauth.GenerateKeypair("")
	if err != nil {
		log.Fatal(err)
	}

	// Store this in a secret manager.
	_ = keypair.PrivateKeyPEM
	// Register this with LumoAuth, or serve it at /.well-known/jwks.json.
	_ = keypair.JWKS

	fmt.Println(keypair.JWK.Kty, keypair.JWK.Crv, keypair.JWK.Kid)
	// Output: OKP Ed25519 key-1
}

// The resource-server side: verify the token, then prove the caller holds
// the key it is bound to.
func ExampleVerifyAuthToken() {
	handler := func(w http.ResponseWriter, r *http.Request, body []byte) {
		token := r.Header.Get("Authorization")[len("Bearer "):]

		claims, err := lumoauth.VerifyAuthToken(r.Context(), token, lumoauth.VerifyOptions{
			Issuer:   "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
			Resource: "https://api.example.com",
		})
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		// AAuth tokens are proof-of-possession: verifying the JWT alone
		// would let a stolen token through.
		if err := claims.VerifyProofOfPossession(r, body); err != nil {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		if !claims.HasScope("read") {
			http.Error(w, "insufficient scope", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "hello %s", claims.Agent)
	}
	_ = handler
}

// Reaching past the curated namespaces to the rest of the REST API.
func ExampleClient_Do() {
	client, err := lumoauth.New(
		lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
		lumoauth.WithOrgID("acme-corp"),
	)
	if err != nil {
		log.Fatal(err)
	}

	path, err := client.OrgPath("/admin/users")
	if err != nil {
		log.Fatal(err)
	}

	var page struct {
		Data []map[string]any `json:"data"`
	}
	if err := client.Do(context.Background(), http.MethodGet, path, nil, &page); err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(page.Data), "users")
}

// Errors are matched with the standard library.
func Example_errorHandling() {
	client, err := lumoauth.New(
		lumoauth.WithAPIKey(os.Getenv("LUMOAUTH_API_KEY")),
		lumoauth.WithOrgID("acme-corp"),
	)
	if err != nil {
		log.Fatal(err)
	}

	_, err = client.Permissions.Check(context.Background(), "document.edit", nil)
	switch {
	case err == nil:
		// allowed or denied — check the returned bool

	case errors.Is(err, lumoauth.ErrAuthentication):
		fmt.Println("the credential is invalid or expired")

	case errors.Is(err, lumoauth.ErrRateLimited):
		var apiErr *lumoauth.APIError
		errors.As(err, &apiErr)
		fmt.Println("retry after", apiErr.RetryAfter)

	case errors.Is(err, lumoauth.ErrNetwork):
		fmt.Println("could not reach LumoAuth:", err)

	default:
		fmt.Println("unexpected:", err)
	}
}
