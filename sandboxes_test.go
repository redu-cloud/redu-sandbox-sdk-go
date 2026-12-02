package redu_test

// The client against a fake redu that answers as the redu API's sandbox routes do. Each test names the real behaviour
// it checks.

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

var bg = context.Background()

func newClient(t *testing.T, f *fakeRedu, opts ...redu.Option) *redu.Client {
	t.Helper()
	base := []redu.Option{
		redu.WithBaseURL(f.URL()), redu.WithPollInterval(time.Millisecond), redu.WithRequestTimeout(3 * time.Second),
	}
	c, err := redu.NewClient(append(base, opts...)...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// setup is a fake and a client with the key that reaches sandboxes.
func setup(t *testing.T) (*fakeRedu, *redu.Client) {
	f := newFake(t)
	return f, newClient(t, f, redu.WithAPIKey(keyOK))
}

// refusal is the *redu.Error of a call that must fail.
func refusal(t *testing.T, err error) *redu.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error, got none")
	}
	e, ok := redu.AsError(err)
	if !ok {
		t.Fatalf("expected a *redu.Error, got %T: %v", err, err)
	}
	return e
}

func eq[T comparable](t *testing.T, got, want T, what string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func bodyOf(t *testing.T, r seenRequest) map[string]any {
	t.Helper()
	m, isMap := r.body.(map[string]any)
	if !isMap {
		t.Fatalf("the request had no JSON object body: %q", r.raw)
	}
	return m
}

// -- construction and credentials -----------------------------------------------------------------------------

func TestAPIKeyIsSentAsBearer(t *testing.T) {
	// the API reads an API key from "Authorization: Bearer <64 hex>".
	f, c := setup(t)
	_, err := c.Sandboxes.List(bg)
	ok(t, err)
	r := f.last()
	eq(t, r.header.Get("Authorization"), "Bearer "+keyOK, "Authorization")
	eq(t, r.header.Get("X-Api-Key"), "", "x-api-key")
	if !strings.HasPrefix(r.header.Get("User-Agent"), "redu-sandbox-sdk-go/") {
		t.Fatalf("User-Agent %q", r.header.Get("User-Agent"))
	}
	eq(t, r.header.Get("Accept"), "application/json", "Accept")
}

func TestTokenSourceIsAskedForEachRequest(t *testing.T) {
	f := newFake(t)
	calls := 0
	c := newClient(t, f, redu.WithTokenSource(func(context.Context) (string, error) { calls++; return "session-token", nil }))
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 0, "sandboxes")
	eq(t, f.last().header.Get("Authorization"), "Bearer session-token", "Authorization")
	eq(t, calls, 1, "token calls")

	c2 := newClient(t, f, redu.WithToken("session-token"))
	_, err = c2.Sandboxes.Templates(bg)
	ok(t, err)
}

func TestCredentialsAreCheckedBeforeAnyRequest(t *testing.T) {
	f := newFake(t)
	t.Setenv("REDU_API_KEY", "")
	_, err := redu.NewClient(redu.WithBaseURL(f.URL()))
	if err == nil || !strings.Contains(err.Error(), "no credential") {
		t.Fatalf("got %v", err)
	}
	_, err = redu.NewClient(redu.WithBaseURL(f.URL()), redu.WithAPIKey("a"), redu.WithToken("b"))
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("got %v", err)
	}
	_, err = redu.NewClient(redu.WithAPIKey("a"), redu.WithBaseURL("console.redu.cloud"))
	if err == nil {
		t.Fatal("a base URL without a scheme was taken")
	}
	eq(t, f.seenCount(), 0, "requests")
}

func TestEnvironmentDefaults(t *testing.T) {
	f := newFake(t)
	t.Setenv("REDU_API_KEY", keyOK)
	t.Setenv("REDU_API_BASE", "")
	c, err := redu.NewClient()
	ok(t, err)
	eq(t, c.BaseURL(), redu.DefaultBaseURL, "default base URL")
	eq(t, redu.DefaultBaseURL, "https://console.redu.cloud", "the TS SDK's default")

	t.Setenv("REDU_API_BASE", f.URL()+"/")
	c, err = redu.NewClient()
	ok(t, err)
	eq(t, c.BaseURL(), f.URL(), "base URL without its trailing slash")
	_, err = c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, f.last().header.Get("Authorization"), "Bearer "+keyOK, "Authorization")
}

// -- errors ---------------------------------------------------------------------------------------------------

func TestUnknownAPIKeyIsUnauthorized(t *testing.T) {
	// answers {error: "Invalid API Key"}: a bare string, given its code from the status
	f := newFake(t)
	_, err := newClient(t, f, redu.WithAPIKey(keyNope)).Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Status, 401, "status")
	eq(t, e.Code, "unauthorized", "code")
	eq(t, e.Message, "Invalid API Key", "message")
}

func TestRefusedTokenIsPlainTextForbidden(t *testing.T) {
	f := newFake(t)
	_, err := newClient(t, f, redu.WithToken("expired")).Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, "forbidden", "code")
	eq(t, e.Message, "Access denied", "message")
}

func TestInsufficientScopeKeepsDetails(t *testing.T) {
	f := newFake(t)
	_, err := newClient(t, f, redu.WithAPIKey(keyStar)).Sandboxes.Templates(bg)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, "insufficient_scope", "code")
	if !strings.Contains(e.Hint, "sandbox:*") {
		t.Fatalf("hint %q", e.Hint)
	}
	var d struct {
		RequiredScope string   `json:"required_scope"`
		GrantedScopes []string `json:"granted_scopes"`
	}
	ok(t, json.Unmarshal(e.Details, &d))
	eq(t, d.RequiredScope, "sandbox:list", "required_scope")
	eq(t, strings.Join(d.GrantedScopes, ","), "*", "granted_scopes")
}

func TestPreviewNotAdmitted(t *testing.T) {
	f := newFake(t)
	_, err := newClient(t, f, redu.WithAPIKey(keyClosed)).Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, "sandboxes_not_available", "code")
}

func TestNotTheCallersSandboxIsNotFoundWithHint(t *testing.T) {
	f, c := setup(t)
	theirs := f.addSandbox("proj-b", nil)
	_, err := c.Sandboxes.Get(bg, theirs.ID)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, "sandbox_not_found", "code")
	eq(t, e.Message, ansNotFound.Message, "message")
	eq(t, e.Hint, ansNotFound.Hint, "hint")
	if !redu.IsCode(err, "sandbox_not_found") || redu.IsCode(err, "other") || redu.IsCode(errors.New("x"), "sandbox_not_found") {
		t.Fatal("IsCode")
	}
	if !strings.Contains(err.Error(), "sandbox_not_found") || !strings.Contains(err.Error(), "404") {
		t.Fatalf("Error() %q", err.Error())
	}
	eq(t, e.Method, "GET", "method")
	eq(t, e.Path, "/v1/sandboxes/"+theirs.ID, "path")
}

func TestValidationErrorKeepsIssues(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Get(bg, "not-a-uuid")
	e := refusal(t, err)
	eq(t, e.Code, "validation_error", "code")
	var issues []map[string]any
	ok(t, json.Unmarshal(e.Details, &issues))
	eq(t, len(issues), 1, "issues")
	eq(t, issues[0]["path"].([]any)[0].(string), "id", "issue path")
}

func TestProxyPageIsBadGatewayWithOurSentence(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "POST", path: regexp.MustCompile(`^/v1/sandboxes$`),
		respond: &fakeResp{status: 502, text: "<html><body>Bad Gateway</body></html>"}})
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 502, "status")
	eq(t, e.Code, "bad_gateway", "code")
	if strings.Contains(e.Message, "html") {
		t.Fatalf("the page leaked into the message: %q", e.Message)
	}
}

func TestEnvelopeWithoutCodeGetsStatusCode(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{respond: &fakeResp{status: 504, json: map[string]any{"error": map[string]any{"message": "slow"}}}})
	f.inject(injection{respond: &fakeResp{status: 504, json: map[string]any{"error": map[string]any{"message": "slow"}}}})
	f.inject(injection{respond: &fakeResp{status: 504, json: map[string]any{"error": map[string]any{"message": "slow"}}}})
	_, err := c.Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Code, "gateway_timeout", "code")
	eq(t, e.Message, "slow", "message")
	eq(t, redu.CodeForStatus(418), "error", "an unnamed status")
}

// -- rate limits ----------------------------------------------------------------------------------------------

func rateLimited(after string) *fakeResp {
	return &fakeResp{status: 429, headers: map[string]string{"Retry-After": after},
		json: map[string]any{"error": map[string]any{"code": "rate_limited", "message": "Too many requests, please slow down."}}}
}

func TestRateLimitedIsSentAgainAfterRetryAfter(t *testing.T) {
	// the limiters answer before any route, so nothing was done
	f, c := setup(t)
	f.inject(injection{respond: rateLimited("0"), times: 2})
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 0, "sandboxes")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes$`))), 3, "requests")
}

func TestRateLimitPastRetriesOrLongRetryAfterIsReturned(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{respond: rateLimited("120")})
	_, err := c.Sandboxes.Templates(bg)
	e := refusal(t, err)
	eq(t, e.Code, "rate_limited", "code")
	eq(t, e.HasRetryAfter, true, "has Retry-After")
	eq(t, e.RetryAfter, 120*time.Second, "Retry-After")
	eq(t, f.seenCount(), 1, "requests")

	f2 := newFake(t)
	c2 := newClient(t, f2, redu.WithAPIKey(keyOK), redu.WithMaxRateLimitRetries(1))
	f2.inject(injection{respond: rateLimited("0"), times: 5})
	_, err = c2.Sandboxes.Templates(bg)
	eq(t, refusal(t, err).Code, "rate_limited", "code")
	eq(t, f2.seenCount(), 2, "requests")
}

// -- reads ----------------------------------------------------------------------------------------------------

func TestTemplates(t *testing.T) {
	_, c := setup(t)
	ts, err := c.Sandboxes.Templates(bg)
	ok(t, err)
	eq(t, len(ts), 1, "templates")
	eq(t, ts[0].Name, "ubuntu-node", "name")
	eq(t, *ts[0].VCPUs, 1, "vcpus")
	eq(t, *ts[0].MemoryMB, 1024, "memory_mb")
	if ts[0].Price != nil {
		t.Fatal("a price without billing")
	}
}

func TestReadPendingIsAskedAgain(t *testing.T) {
	// a read's 202 id is not one GET /v1/sandboxes/requests reads
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.get = 2
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, got.ID, sb.ID, "id")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/`+sb.ID+`$`))), 3, "reads")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`))), 0, "request reads")
}

func TestReadPendingThreeTimesIsStillPending(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.templates = 3
	_, err := c.Sandboxes.Templates(bg)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeStillPending, "code")
	eq(t, e.Status, 202, "status")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-templates-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

func TestReadWithDroppedConnectionIsReadAgain(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "GET", drop: true})
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 0, "sandboxes")
	eq(t, f.seenCount(), 2, "requests")
}

func TestReadRefusalIsNotRetried(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Get(bg, randomUUIDForTest())
	eq(t, refusal(t, err).Code, "sandbox_not_found", "code")
	eq(t, f.seenCount(), 1, "requests")
}

func randomUUIDForTest() string { return randomUUID() }

func TestListShowsOnlyTheCallersLiveSandboxes(t *testing.T) {
	f, c := setup(t)
	mine := f.addSandbox("proj-a", nil)
	f.addSandbox("proj-b", nil)
	gone := f.addSandbox("proj-a", nil)
	f.row(gone.ID).deleted = true
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 1, "sandboxes")
	eq(t, list[0].ID, mine.ID, "id")
	eq(t, list[0].Status, "running", "status")
	if list[0].CreatedAt == nil || list[0].ExpiresAt == nil {
		t.Fatal("times missing")
	}
}

func TestPathSegmentsAreEscapedAndEmptyIDRefused(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Get(bg, "")
	if err == nil {
		t.Fatal("an empty id was sent")
	}
	_, err = c.Sandboxes.Get(bg, "a/../b")
	eq(t, refusal(t, err).Code, "validation_error", "code")
	eq(t, f.last().path, "/v1/sandboxes/a%2F..%2Fb", "escaped path")
}

// -- create ---------------------------------------------------------------------------------------------------

func TestCreateSendsOnlyGivenFields(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", TimeoutS: 600}, nil)
	ok(t, err)
	eq(t, sb.Template, "ubuntu-node", "template")
	eq(t, sb.Status, "running", "status")
	b := bodyOf(t, f.last())
	eq(t, len(b), 2, "fields sent")
	eq(t, b["timeout_s"].(float64), 600, "timeout_s")
	eq(t, f.last().header.Get("Content-Type"), "application/json", "Content-Type")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key unless given")
}

func TestCreateAllFields(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{
		Template: "ubuntu-node", Name: "build-42", TimeoutS: 3600, Env: map[string]string{"NODE_ENV": "test"}, Public: true, MaxSpend: 2,
	}, nil)
	ok(t, err)
	eq(t, *sb.Name, "build-42", "name")
	eq(t, sb.Public, true, "public")
	b := bodyOf(t, f.last())
	eq(t, len(b), 6, "fields sent")
	eq(t, b["env"].(map[string]any)["NODE_ENV"].(string), "test", "env")
}

func TestCreatePendingIsWaitedOn(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 2
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	eq(t, sb.Status, "running", "status")
	reads := f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-create-`))
	eq(t, len(reads), 3, "request reads")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))), 1, "creates")
}

func TestStartCreateHandsBackThePendingRequest(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 1
	sb, p, err := c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	if sb != nil || p == nil {
		t.Fatalf("got sandbox %v, pending %v", sb, p)
	}
	eq(t, p.Status, "pending", "status")
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestCreate, "kind")
	if !strings.Contains(p.Message, "GET /v1/sandboxes/requests/") {
		t.Fatalf("message %q", p.Message)
	}
	st, err := c.Sandboxes.GetRequest(bg, p.WorkflowID)
	ok(t, err)
	eq(t, st.Done, false, "done")
	eq(t, st.Kind, redu.RequestCreate, "kind")
	st, err = c.Sandboxes.GetRequest(bg, p.WorkflowID)
	ok(t, err)
	eq(t, st.Done, true, "done")
	if st.Sandbox == nil || st.Sandbox.ID == "" {
		t.Fatal("no sandbox")
	}

	sb, p, err = c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	if sb == nil || p != nil {
		t.Fatal("a 201 is the sandbox")
	}
}

func TestCreateFailureAfter202IsThatFailureWithWorkflowID(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 1
	f.nextCreateFailure = &ansQuota
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "quota_exceeded", "code")
	eq(t, e.Status, 409, "status")
	eq(t, e.Hint, ansQuota.Hint, "hint")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-create-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

func TestRequestReadMissIsReadAgain(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 1
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`), drop: true})
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`),
		respond: &fakeResp{status: 504, text: "<html>Gateway Timeout</html>"}})
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`), respond: rateLimited("120")})
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	eq(t, sb.Status, "running", "status")
}

func TestRequestFailedOnceIsReadAgainTwiceIsTheOutcome(t *testing.T) {
	f, c := setup(t)
	failed := func() injection {
		return injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`), respond: &fakeResp{status: 500,
			json: map[string]any{"error": map[string]any{"code": ansFailed.Code, "message": ansFailed.Message, "hint": ansFailed.Hint}}}}
	}
	f.pendingRead.create = 1
	f.inject(failed())
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)

	f.pendingRead.create = 1
	f.inject(failed())
	f.inject(failed())
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_request_failed", "code")
	if e.WorkflowID == "" {
		t.Fatal("no workflow id")
	}
}

func TestRequestOfAnotherProjectIsNotFound(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 1
	_, p, err := c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	other := newClient(t, f, redu.WithAPIKey(keyOther))
	_, err = other.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_request_not_found", "code")
	eq(t, e.WorkflowID, p.WorkflowID, "workflow id")
}

func TestWaitTimeoutCarriesWorkflowIDAndHint(t *testing.T) {
	f, c := setup(t)
	f.pendingRead.create = 1000
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"},
		&redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 20 * time.Millisecond}})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-create-") || !strings.Contains(e.Hint, "Do not create another sandbox") {
		t.Fatalf("workflow id %q, hint %q", e.WorkflowID, e.Hint)
	}
}

func TestLostCreateAnswerIsNeverRepeated(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "POST", dropAfter: true})
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))), 1, "creates")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 1, "the first create's sandbox")
}

func TestCreateIdempotencyKeyIsSent(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, &redu.CreateOptions{IdempotencyKey: "create-1"})
	ok(t, err)
	eq(t, f.last().header.Get("Idempotency-Key"), "create-1", "Idempotency-Key")
}

func TestCreateUnknownTemplate(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "nope"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 400, "status")
	eq(t, e.Code, "template_not_found", "code")
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{}, nil)
	if err == nil {
		t.Fatal("a create without a template was sent")
	}
}

func TestBillingGate402IsReturnedAsItIs(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "POST", respond: &fakeResp{status: 402, json: map[string]any{"error": map[string]any{
		"code": "billing_inactive", "message": "Your billing is not active.", "hint": "Add a card in the console."}}}})
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 402, "status")
	eq(t, e.Code, "billing_inactive", "code")
	eq(t, e.Hint, "Add a card in the console.", "hint")
}

// -- max_spend ------------------------------------------------------------------------------------------------

func TestMaxSpendRefusedByAnAPIWithoutSpendCaps(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", MaxSpend: 2}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "validation_error", "code")
	if !strings.Contains(e.Message, "max_spend") {
		t.Fatalf("message %q", e.Message)
	}
}

func TestMaxSpendWithSpendCaps(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", MaxSpend: 2}, nil)
	ok(t, err)
	eq(t, *sb.MaxSpend, 2.0, "max_spend")
	eq(t, *sb.Spend, 0.0, "spend")
	if sb.SpendUpdatedAt != nil {
		t.Fatal("spend_updated_at before the first read")
	}
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", MaxSpend: 0.09}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "validation_error", "code")
	eq(t, e.Message, "A spend cap is at least GBP 0.10", "message")
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", MaxSpend: 0.1}, nil)
	ok(t, err)
}

func TestTemplatePriceWithBilling(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	ts, err := c.Sandboxes.Templates(bg)
	ok(t, err)
	p := ts[0].Price
	if p == nil {
		t.Fatal("no price")
	}
	eq(t, p.Currency, "GBP", "currency")
	eq(t, p.CPUPerVCPUHourBusy, 0.038, "cpu")
	eq(t, p.MemoryPerGBHour, 0.012, "memory")
	eq(t, p.IncludedDiskGB, 10.0, "disk")
	// a 1 vCPU / 1 GB sandbox: GBP 0.012 an hour idle (its memory) and GBP 0.05 an hour busy
	eq(t, p.IdlePerHour, 0.012, "idle")
	eq(t, p.BusyPerHour, 0.05, "busy")
}

func TestKeySpendCapReached(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "POST", respond: &fakeResp{status: 402, json: map[string]any{"error": map[string]any{
		"code": "spend_cap_reached", "message": "This API key's sandbox spend cap for this month (GBP 5) is reached.",
		"hint": "Create the key's sandboxes again from the 1st of next month (UTC)."}}}})
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "spend_cap_reached", "code")
	if e.Hint == "" {
		t.Fatal("no hint")
	}
}

// -- delete ---------------------------------------------------------------------------------------------------

func TestDeleteSendsNoBody(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	ok(t, c.Sandboxes.Delete(bg, sb.ID, nil))
	r := f.last()
	eq(t, r.method, "DELETE", "method")
	eq(t, r.raw, "", "body")
	eq(t, r.header.Get("Content-Type"), "", "Content-Type")
	eq(t, f.row(sb.ID).deleted, true, "deleted")
}

func TestDeletePendingIsWaitedOn(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.delete = 2
	ok(t, c.Sandboxes.Delete(bg, sb.ID, nil))
	eq(t, f.row(sb.ID).deleted, true, "deleted")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-delete-`))), 3, "request reads")
}

func TestStartDeleteThenWaitForRequest(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.delete = 1
	p, err := c.Sandboxes.StartDelete(bg, sb.ID)
	ok(t, err)
	if p == nil {
		t.Fatal("no pending request")
	}
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestDelete, "kind")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Done, true, "done")
	eq(t, st.Kind, redu.RequestDelete, "kind")

	sb2 := f.addSandbox("proj-a", nil)
	p, err = c.Sandboxes.StartDelete(bg, sb2.ID)
	ok(t, err)
	if p != nil {
		t.Fatal("a 204 is no pending request")
	}
}

func TestDeleteMissingSandbox(t *testing.T) {
	_, c := setup(t)
	e := refusal(t, c.Sandboxes.Delete(bg, randomUUID(), nil))
	eq(t, e.Code, "sandbox_not_found", "code")
}

// -- public names ---------------------------------------------------------------------------------------------

func TestAddPublicName(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	n, err := c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	eq(t, n.Port, 8000, "port")
	eq(t, n.URL, "https://"+n.Domain, "url")
	if n.ID == "" {
		t.Fatal("no id")
	}
	b := bodyOf(t, f.last())
	eq(t, len(b), 1, "fields sent")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, len(got.DNS), 1, "names")
	eq(t, got.DNS[0].ID, n.ID, "name id")
	eq(t, got.PublicAddress, "203.0.113.20", "public address")

	_, err = c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 9000, Domain: "app.example.com"}, &redu.CreateOptions{IdempotencyKey: "n1"})
	ok(t, err)
	eq(t, bodyOf(t, f.last())["domain"].(string), "app.example.com", "domain")
	eq(t, f.last().header.Get("Idempotency-Key"), "n1", "Idempotency-Key")
}

func TestPublicNameRefusals(t *testing.T) {
	f, c := setup(t)
	private := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.AddPublicName(bg, private.ID, redu.PublicNameInput{Port: 8000}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_public", "code")

	pub := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	_, err = c.Sandboxes.AddPublicName(bg, pub.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	_, err = c.Sandboxes.AddPublicName(bg, pub.ID, redu.PublicNameInput{Port: 8000}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "port_already_named", "code")
	eq(t, e.Status, 409, "status")
}

func TestAddPublicNamePendingIsWaitedOn(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	f.pendingRead.dnsAdd = 2
	n, err := c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	eq(t, n.Port, 8000, "port")

	f.pendingRead.dnsAdd = 1
	n2, p, err := c.Sandboxes.StartAddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8001}, nil)
	ok(t, err)
	if n2 != nil || p == nil {
		t.Fatal("expected the 202")
	}
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestAddPublicName, "kind")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Name.Port, 8001, "port")
}

func TestRemovePublicName(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	n, err := c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	ok(t, c.Sandboxes.RemovePublicName(bg, sb.ID, n.ID, nil))
	eq(t, f.last().path, "/v1/sandboxes/"+sb.ID+"/dns/"+n.ID, "path")
	eq(t, len(f.row(sb.ID).sb.DNS), 0, "names")

	n, err = c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	f.pendingRead.dnsRemove = 2
	ok(t, c.Sandboxes.RemovePublicName(bg, sb.ID, n.ID, nil))
	eq(t, len(f.row(sb.ID).sb.DNS), 0, "names")

	f.pendingRead.dnsRemove = 1
	n, err = c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	p, err := c.Sandboxes.StartRemovePublicName(bg, sb.ID, n.ID)
	ok(t, err)
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestRemovePublicName, "kind")
	_, err = c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)

	e := refusal(t, c.Sandboxes.RemovePublicName(bg, sb.ID, "999", nil))
	eq(t, e.Code, "sandbox_dns_not_found", "code")
}

func TestNameOnDeletedSandboxCanBeRemoved(t *testing.T) {
	// a public name's removal reads the row deleted or not
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	n, err := c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	f.row(sb.ID).deleted = true
	ok(t, c.Sandboxes.RemovePublicName(bg, sb.ID, n.ID, nil))
}

// -- capabilities and contexts --------------------------------------------------------------------------------

func TestSandboxesEnabled(t *testing.T) {
	f, c := setup(t)
	on, err := c.SandboxesEnabled(bg)
	ok(t, err)
	eq(t, on, true, "enabled")
	on, err = newClient(t, f, redu.WithAPIKey(keyClosed)).SandboxesEnabled(bg)
	ok(t, err)
	eq(t, on, false, "enabled for an account the preview does not admit")
	caps, err := c.Capabilities(bg)
	ok(t, err)
	eq(t, caps["service"].(string), "redu.cloud", "service")
}

func TestCanceledContext(t *testing.T) {
	f, c := setup(t)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, err := c.Sandboxes.List(ctx)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeCanceled, "code")
	if !errors.Is(err, context.Canceled) {
		t.Fatal("errors.Is(err, context.Canceled)")
	}
	eq(t, f.seenCount(), 0, "requests")

	// a wait ends with its context
	f.pendingRead.create = 1000
	ctx, cancel = context.WithTimeout(bg, 30*time.Millisecond)
	defer cancel()
	_, err = c.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeCanceled, "code")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("errors.Is(err, context.DeadlineExceeded): %v", err)
	}
	if !strings.HasPrefix(e.WorkflowID, "sandbox-create-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

func TestRequestTimeoutIsNetworkError(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f, redu.WithAPIKey(keyOK), redu.WithRequestTimeout(50*time.Millisecond))
	f.inject(injection{delay: time.Second, times: 3})
	_, err := c.Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeNetworkError, "code")
	eq(t, e.Status, 0, "status")
	if !strings.Contains(e.Message, "No answer from redu within") {
		t.Fatalf("message %q", e.Message)
	}
	eq(t, f.seenCount(), 3, "reads")
}

func TestUnexpectedAnswer(t *testing.T) {
	f, c := setup(t)
	f.inject(injection{method: "GET", respond: &fakeResp{status: 200, json: map[string]any{"nothing": true}}})
	_, err := c.Sandboxes.List(bg)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "code")
	eq(t, string(e.Details), `{"nothing":true}`, "details")
}
