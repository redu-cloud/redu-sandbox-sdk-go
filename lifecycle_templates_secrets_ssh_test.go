package redu_test

// The routes of 27 Nov 2026, against the fake redu: a sandbox's lifecycle (and
// idle_pause_s at create and fork), the account's limits, ended sandboxes, templates built from container images,
// secrets bound to hosts, SSH, and the terminal over the platform's websocket (fake_mfb_test.go says where each answer
// comes from). The same cases as redu-sandbox-sdk-ts test/lifecycle-templates-secrets-ssh.test.ts.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

const (
	someUUID    = "11111111-1111-4111-8111-111111111111"
	sshKeyLine  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop"
	secretValue = "sk-test-0123456789-never-echoed"
)

func ip(n int) *int               { return &n }
func fp(x float64) *float64       { return &x }
func jsonOf(v any) string         { b, _ := json.Marshal(v); return string(b) }
func lastBody(f *fakeRedu) string { return f.last().raw }

// echoes tells whether an error carries text anywhere a log could show it: its message, hint, details or cause.
func echoes(err error, text string) bool {
	if err == nil {
		return false
	}
	if strings.Contains(err.Error(), text) || strings.Contains(fmt.Sprintf("%+v %#v", err, err), text) {
		return true
	}
	if e, isErr := redu.AsError(err); isErr {
		return strings.Contains(e.Hint, text) || strings.Contains(string(e.Details), text)
	}
	return false
}

// -- sizes --------------------------------------------------------------------------------------------------------

func TestSandboxMemorySizesStartAt1024(t *testing.T) {
	if !reflect.DeepEqual(redu.SandboxMemoryMB, []int{1024, 2048, 4096, 8192}) {
		t.Fatalf("got %v", redu.SandboxMemoryMB)
	}
}

func TestACreateWith512MBIsRefusedByRedu(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", MemoryMB: 512}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 400, "status")
	eq(t, e.Code, "validation_error", "code")
}

// -- lifecycle ----------------------------------------------------------------------------------------------------

func TestGetLifecycle(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.IdlePauseS, s.Spend, s.MaxSpend = ip(300), fp(0.2), fp(1) })
	l, err := c.Sandboxes.GetLifecycle(bg, sb.ID)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "GET /v1/sandboxes/"+sb.ID+"/lifecycle", "route")
	eq(t, l.ID, sb.ID, "id")
	eq(t, *l.IdlePauseS, 300, "idle pause")
	eq(t, l.IdlePauseChangeable, true, "changeable")
	eq(t, l.Spend, 0.2, "spend")
	eq(t, *l.MaxSpend, 1.0, "max spend")
	if l.KeySpendCap != nil || l.MaxExpiresAt == nil {
		t.Fatalf("lifecycle %+v", l)
	}
	eq(t, *l.ExpiresAt, sb.ExpiresAt, "expires at")
}

func TestGetLifecyclePendingIsReadAgainAndAnotherAccountsIsNotFound(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingChange.lifecycleRead = 1
	l, err := c.Sandboxes.GetLifecycle(bg, sb.ID)
	ok(t, err)
	eq(t, l.ID, sb.ID, "id")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/lifecycle$`))), 2, "a 202, then the answer")
	if l.IdlePauseS != nil {
		t.Fatal("an idle pause that was never set")
	}
	_, err = c.Sandboxes.GetLifecycle(bg, f.addSandbox("proj-b", nil).ID)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's")
}

func TestSetLifecycleSendsOnlyTheFieldsGivenAndSaysWhatItChanged(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.MaxSpend, s.Spend = fp(2), fp(0.1) })
	a, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{IdlePauseS: ip(600)}, nil)
	ok(t, err)
	eq(t, f.last().method, "PUT", "method")
	eq(t, lastBody(f), `{"idle_pause_s":600}`, "body")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	if a.Changed.IdlePauseS == nil || a.Changed.IdlePauseS.From != nil || a.Changed.IdlePauseS.To != 600 || a.Changed.MaxSpend != nil || a.Changed.ExpiresAt != nil {
		t.Fatalf("changed %+v", a.Changed)
	}
	eq(t, *a.IdlePauseS, 600, "idle pause")
	b, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{RemoveMaxSpend: true, TimeoutS: 7200}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"max_spend":null,"timeout_s":7200}`, "null removes the cap")
	if b.Changed.MaxSpend == nil || *b.Changed.MaxSpend.From != 2 || b.Changed.MaxSpend.To != nil {
		t.Fatalf("changed %+v", b.Changed.MaxSpend)
	}
	eq(t, b.Changed.ExpiresAt.Extended, true, "extended")
	if b.MaxSpend != nil {
		t.Fatal("the cap is still there")
	}
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{MaxSpend: fp(3)}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"max_spend":3}`, "a new cap")
}

func TestSetLifecyclePendingIsWaitedOnAndStartSetLifecycleHandsItBack(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	wf := "sandbox-lifecycle-" + sb.ID
	f.pendingChange.lifecycle = 2
	a, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{IdlePauseS: ip(0)}, nil)
	ok(t, err)
	eq(t, f.requestsTo("PUT", regexp.MustCompile(`/lifecycle$`))[0].raw, `{"idle_pause_s":0}`, "0 is sent: never pause")
	if a.Changed.IdlePauseS == nil || a.Changed.IdlePauseS.From != nil || a.Changed.IdlePauseS.To != 0 {
		t.Fatalf("changed %+v", a.Changed)
	}
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`+wf+`$`))), 3, "two 202s, then the end")
	f.pendingChange.lifecycle = 1
	l, p, err := c.Sandboxes.StartSetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 600})
	ok(t, err)
	if l != nil || p == nil {
		t.Fatalf("expected the 202, got %+v", l)
	}
	eq(t, p.WorkflowID, wf, "workflow id")
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestLifecycle, "kind")
	eq(t, redu.RequestLimits[redu.RequestLifecycle], 25*time.Minute, "limit")
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 600}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeLifecycleBusy, "one change at a time")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if !st.Done || st.Kind != redu.RequestLifecycle || st.Lifecycle == nil || st.Lifecycle.Changed.ExpiresAt == nil {
		t.Fatalf("state %+v", st)
	}
}

func TestSetLifecycleRefusalsAndAFailureThatSaysWhatItApplied(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Spend = fp(0.5) })
	puts := func() int { return len(f.requestsTo("PUT", regexp.MustCompile(`/lifecycle$`))) }
	if _, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{}, nil); err == nil {
		t.Fatal("an empty change was not refused")
	}
	if _, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{MaxSpend: fp(5), RemoveMaxSpend: true}, nil); err == nil {
		t.Fatal("a cap and its removal together were not refused")
	}
	eq(t, puts(), 0, "nothing sent")
	_, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{MaxSpend: fp(0.4)}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeMaxSpendBelowSpend, "below its spend")
	f.idlePauseChangeable = false
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{IdlePauseS: ip(60)}, nil)
	eq(t, refusal(t, err).Code, redu.CodeIdlePauseNotChangeable, "not changeable")
	f.idlePauseChangeable = true
	f.nextChangeFailure.lifecycle = &changeFailure{answer: ansIdlePauseOutcomeUnknown,
		extra: map[string]any{"applied": map[string]any{"max_spend": map[string]any{"from": nil, "to": 5}}}}
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{MaxSpend: fp(5), IdlePauseS: ip(60)}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 502, "status")
	eq(t, e.Code, redu.CodeIdlePauseOutcomeUnknown, "code")
	applied := redu.LifecycleAppliedOf(err)
	if applied == nil || applied.IdlePauseS != nil || applied.MaxSpend == nil || applied.MaxSpend.From != nil || *applied.MaxSpend.To != 5 {
		t.Fatalf("applied %+v", applied)
	}
	// a 502 of redu's own is its answer, never read again as a lost one
	eq(t, redu.IsSandboxAnswerCode(redu.CodeIdlePauseOutcomeUnknown), true, "redu's own code")
	eq(t, puts(), 3, "each sent once")
	if redu.LifecycleAppliedOf(fmt.Errorf("not redu's")) != nil {
		t.Fatal("applied from another error")
	}

	// the same failure at the request's end
	f.pendingChange.lifecycle = 1
	f.nextChangeFailure.lifecycle = &changeFailure{answer: ansIdlePauseOutcomeUnknown,
		extra: map[string]any{"applied": map[string]any{"idle_pause_s": map[string]any{"from": nil, "to": 60}}}}
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{IdlePauseS: ip(60)}, nil)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeIdlePauseOutcomeUnknown, "code at the end")
	eq(t, e.WorkflowID, "sandbox-lifecycle-"+sb.ID, "workflow id")
	if a := redu.LifecycleAppliedOf(err); a == nil || a.IdlePauseS == nil || a.IdlePauseS.To != 60 || a.MaxSpend != nil {
		t.Fatalf("applied %+v", a)
	}
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/sandbox-lifecycle-`))), 2, "read until it ended, not again after")
}

func TestIdlePauseAtCreateAndFork(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", IdlePauseS: ip(120)}, nil)
	ok(t, err)
	eq(t, bodyOf(t, f.last())["idle_pause_s"], any(float64(120)), "sent")
	eq(t, *sb.IdlePauseS, 120, "read")
	copy1, err := c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{IdlePauseS: ip(30)}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"idle_pause_s":30}`, "the fork's own")
	eq(t, *copy1.IdlePauseS, 30, "the copy's")
	copy2, err := c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{}`, "left out")
	eq(t, *copy2.IdlePauseS, 120, "a copy without one keeps the original's")
	never, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", IdlePauseS: ip(0)}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node","idle_pause_s":0}`, "0 is sent: never pause")
	eq(t, *never.IdlePauseS, 0, "never")
}

// -- limits and ended sandboxes -------------------------------------------------------------------------------------

func TestLimits(t *testing.T) {
	f, c := setup(t)
	f.addSandbox("proj-a", func(s *fakeSandbox) { s.VCPUs, s.MemoryMB, s.DiskGB = ip(2), ip(2048), ip(4) })
	f.addSandbox("proj-a", func(s *fakeSandbox) { s.VCPUs, s.MemoryMB, s.DiskGB, s.Status = ip(1), ip(1024), ip(4), "paused" })
	f.addSandbox("proj-b", func(s *fakeSandbox) { s.VCPUs = ip(4) })
	f.pendingChange.limits = 1
	l, err := c.Sandboxes.Limits(bg)
	ok(t, err)
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/limits$`))), 2, "a 202, then the answer")
	eq(t, l.Used, redu.SandboxResourceCounts{Sandboxes: 2, VCPUs: 3, MemoryMB: 3072, DiskGB: 8}, "used")
	eq(t, l.Available, redu.SandboxResourceCounts{Sandboxes: 8, VCPUs: 13, MemoryMB: 29696, DiskGB: 92}, "available")
	eq(t, l.Limits, redu.SandboxResourceCounts{Sandboxes: 10, VCPUs: 16, MemoryMB: 32768, DiskGB: 100}, "limits")
	eq(t, l.ByStatus, redu.SandboxCountsByStatus{Running: 1, Paused: 1}, "by status")
	eq(t, l.Snapshots, redu.SnapshotCounts{Limit: 10, Used: 0}, "snapshots")
	if !strings.Contains(l.Raise, "support@redu.cloud") || l.Counted == "" {
		t.Fatalf("limits %+v", l)
	}
}

func TestListEndedPagesNewestFirstAndGetEndedReadsOne(t *testing.T) {
	f, c := setup(t)
	old := f.addEnded("proj-a", 3*time.Hour, func(s map[string]any) { s["end_reason"] = "expired" })
	mid := f.addEnded("proj-a", 2*time.Hour, func(s map[string]any) { s["end_reason"], s["spend"], s["max_spend"] = "max_spend", 1, 1 })
	recent := f.addEnded("proj-a", time.Hour, nil)
	f.addEnded("proj-b", time.Hour, nil)
	ids := func(p *redu.EndedSandboxPage) string {
		var out []string
		for _, s := range p.Sandboxes {
			out = append(out, s.ID)
		}
		return strings.Join(out, ",")
	}
	p1, err := c.Sandboxes.ListEnded(bg, &redu.EndedListOptions{Limit: 2})
	ok(t, err)
	eq(t, f.last().path, "/v1/sandboxes", "path")
	eq(t, f.last().query.Get("state"), "ended", "state")
	eq(t, f.last().query.Get("limit"), "2", "limit")
	eq(t, ids(p1), recent["id"].(string)+","+mid["id"].(string), "newest end first")
	if p1.NextCursor == "" {
		t.Fatal("no next cursor")
	}
	p2, err := c.Sandboxes.ListEnded(bg, &redu.EndedListOptions{Limit: 2, Cursor: p1.NextCursor})
	ok(t, err)
	eq(t, f.last().query.Get("cursor"), p1.NextCursor, "cursor sent as it is")
	eq(t, ids(p2), old["id"].(string), "the last page")
	eq(t, p2.NextCursor, "", "none after the last page")
	all, err := c.Sandboxes.ListEnded(bg, nil)
	ok(t, err)
	if f.last().query.Has("limit") || f.last().query.Has("cursor") {
		t.Fatalf("query %v", f.last().query)
	}
	eq(t, len(all.Sandboxes), 3, "the account's own")
	one, err := c.Sandboxes.GetEnded(bg, mid["id"].(string))
	ok(t, err)
	eq(t, f.last().path, "/v1/sandboxes/"+mid["id"].(string), "path")
	eq(t, f.last().query.Get("state"), "ended", "state")
	eq(t, one.Status, "ended", "status")
	eq(t, *one.EndReason, redu.EndMaxSpend, "end reason")
	eq(t, one.Spend, 1.0, "spend")
	eq(t, *one.MaxSpend, 1.0, "max spend")
	if one.ReadableUntil == nil || one.EndedAt == nil {
		t.Fatalf("ended %+v", one)
	}
}

func TestGetEndedOfALiveSandboxIsNotFoundAndALimitOutOfRangeIsRedus(t *testing.T) {
	f, c := setup(t)
	live := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.GetEnded(bg, live.ID)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, "sandbox_not_found", "a live one is not ended")
	_, err = c.Sandboxes.ListEnded(bg, &redu.EndedListOptions{Limit: redu.EndedPageMaxLimit + 1})
	eq(t, refusal(t, err).Code, "validation_error", "101")
	n := f.seenCount()
	if _, err := c.Sandboxes.ListEnded(bg, &redu.EndedListOptions{Limit: -1}); err == nil {
		t.Fatal("a negative limit was not refused")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestEndedReadsNeverHandBackALiveAnswer(t *testing.T) {
	// an API that does not know state answers the live list, or the live sandbox: never taken for ended ones
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes$`), respond: &fakeResp{status: 200, json: map[string]any{"sandboxes": []any{}}}})
	_, err := c.Sandboxes.ListEnded(bg, nil)
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "a live list")
	f.inject(injection{method: "GET", respond: &fakeResp{status: 200, json: map[string]any{"id": sb.ID, "status": "running", "template": "ubuntu-node"}}})
	_, err = c.Sandboxes.GetEnded(bg, sb.ID)
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "a live sandbox")
}

// -- templates built from container images --------------------------------------------------------------------------

func TestBuildTemplateListGetAndCreateFromIt(t *testing.T) {
	f, c := setup(t)
	b, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{
		Name: "my-py", Image: "ghcr.io/acme/app:1.0", MemoryMB: 2048, RegistryAuth: &redu.RegistryAuth{Username: "acme", Password: "tok-secret"},
	}, nil)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "POST /v1/sandboxes/templates/builds", "route")
	eq(t, lastBody(f), `{"name":"my-py","image":"ghcr.io/acme/app:1.0","memory_mb":2048,"registry_auth":{"username":"acme","password":"tok-secret"}}`, "body")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	eq(t, b.Name, "my-py", "name")
	eq(t, b.Status, redu.TemplateBuildQueued, "queued")
	eq(t, *b.MemoryMB, 2048, "memory")
	if b.TemplateID != nil || strings.Contains(jsonOf(b), "tok-secret") {
		t.Fatalf("build %+v", b)
	}
	eq(t, b.Price.Currency, "GBP", "price")
	listed, err := c.Sandboxes.ListTemplateBuilds(bg)
	ok(t, err)
	eq(t, len(listed), 1, "listed")
	eq(t, listed[0].ID, b.ID, "its id")
	f.finishBuild(b.ID, "done")
	done, err := c.Sandboxes.GetTemplateBuild(bg, b.ID)
	ok(t, err)
	eq(t, done.Status, redu.TemplateBuildDone, "done")
	if !strings.Contains(done.Log, "registering") || done.TemplateID == nil || done.SizeBytes == nil || done.Price.PerMonth == nil {
		t.Fatalf("build %+v", done)
	}
	// a create from one's own template, by its id
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: *done.TemplateID}, nil)
	ok(t, err)
	eq(t, sb.Template, "my-py", "made from it")
}

func TestBuildTemplatePendingIsWaitedOnUntilIts201(t *testing.T) {
	f, c := setup(t)
	f.pendingChange.build = 2
	b, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "slow", Image: "python:3.12"}, nil)
	ok(t, err)
	eq(t, b.Status, redu.TemplateBuildQueued, "queued")
	reads := f.requestsTo("GET", regexp.MustCompile(`/requests/sandbox-template-build-`))
	eq(t, len(reads), 3, "two 202s, then the 201")
	parts := strings.Split(reads[0].path, "/")
	eq(t, redu.RequestKindOf(parts[len(parts)-1]), redu.RequestTemplateBuild, "kind")
	eq(t, redu.RequestLimits[redu.RequestTemplateBuild], 12*time.Minute, "limit")
	eq(t, redu.RequestKindOf("sandbox-template-build-get-"+someUUID+"-"+someUUID), "", "a build's read is no request")
	eq(t, redu.RequestKindOf("sandbox-template-build-delete-"+someUUID+"-"+someUUID), "", "nor its cancel")
	f.finishBuild(b.ID, "failed")
	f.pendingChange.build = 1
	nb, p, err := c.Sandboxes.StartBuildTemplate(bg, redu.TemplateBuildInput{Name: "slow-2", Image: "python:3.12"})
	ok(t, err)
	if nb != nil || p == nil || redu.RequestKindOf(p.WorkflowID) != redu.RequestTemplateBuild {
		t.Fatalf("got %+v %+v", nb, p)
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if st.Build == nil || st.Build.Name != "slow-2" {
		t.Fatalf("state %+v", st)
	}
}

func TestBuildTemplateOneAtATimeANameOnceAndItsOwnChecks(t *testing.T) {
	f, c := setup(t)
	one, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "one", Image: "python:3.12"}, nil)
	ok(t, err)
	_, err = c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "two", Image: "python:3.12"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeTemplateBuildInProgress, "one at a time")
	f.finishBuild(one.ID, "done")
	_, err = c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "one", Image: "python:3.12"}, nil)
	eq(t, refusal(t, err).Code, redu.CodeTemplateNameTaken, "a name once")
	n := f.seenCount()
	if _, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "x"}, nil); err == nil {
		t.Fatal("a build with no image was not refused")
	}
	_, err = c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "x", Image: "y", RegistryAuth: &redu.RegistryAuth{Password: "pw-should-not-leak"}}, nil)
	if err == nil || echoes(err, "pw-should-not-leak") {
		t.Fatalf("got %v", err)
	}
	eq(t, f.seenCount(), n, "nothing sent")
	_, err = c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "x", Image: "python:3.12", MemoryMB: 512}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "512 MB")
	// redu's refusal of the credentials never carries them
	_, err = c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "x", Image: "python:3.12", RegistryAuth: &redu.RegistryAuth{Username: "u", Password: strings.Repeat("p", 5000)}}, nil)
	e = refusal(t, err)
	eq(t, e.Code, "validation_error", "too long")
	if echoes(err, strings.Repeat("p", 100)) {
		t.Fatal("the password is in the error")
	}
}

func TestCancelTemplateBuild(t *testing.T) {
	f, c := setup(t)
	b, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "c1", Image: "python:3.12"}, nil)
	ok(t, err)
	x, err := c.Sandboxes.CancelTemplateBuild(bg, b.ID)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "DELETE /v1/sandboxes/templates/builds/"+b.ID, "route")
	eq(t, x.ID, b.ID, "id")
	eq(t, x.Status, redu.TemplateBuildCancelling, "cancelling")
	if x.Message == "" {
		t.Fatal("no message")
	}
	f.pendingChange.buildCancel = 1
	x, err = c.Sandboxes.CancelTemplateBuild(bg, b.ID)
	ok(t, err)
	eq(t, x.Status, redu.TemplateBuildCancelPending, "no answer within redu's wait")
	if !strings.HasPrefix(x.WorkflowID, "sandbox-template-build-delete-") || redu.RequestKindOf(x.WorkflowID) != "" {
		t.Fatalf("cancel %+v", x)
	}
	f.finishBuild(b.ID, "registering")
	x, err = c.Sandboxes.CancelTemplateBuild(bg, b.ID)
	ok(t, err)
	eq(t, x.Status, redu.TemplateBuildFinishing, "too late")
	if x.Hint == "" {
		t.Fatal("no hint")
	}
	f.finishBuild(b.ID, "failed")
	x, err = c.Sandboxes.CancelTemplateBuild(bg, b.ID)
	ok(t, err)
	eq(t, *x, redu.TemplateBuildCancel{ID: b.ID, Status: redu.TemplateBuildForgotten}, "forgotten")
	_, err = c.Sandboxes.CancelTemplateBuild(bg, b.ID)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, redu.CodeTemplateBuildNotFound, "gone")
}

func TestDeleteTemplate(t *testing.T) {
	f, c := setup(t)
	b, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "d1", Image: "python:3.12"}, nil)
	ok(t, err)
	tid := *f.finishBuild(b.ID, "done").TemplateID
	pt := f.privateTemplates[tid]
	pt.snapshots = append(pt.snapshots, map[string]any{"id": someUUID, "name": "before-upgrade"})
	err = c.Sandboxes.DeleteTemplate(bg, tid, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeTemplateInUse, "in use")
	snaps := redu.TemplateInUseSnapshots(err)
	if len(snaps) != 1 || snaps[0].ID != someUUID || snaps[0].Name == nil || *snaps[0].Name != "before-upgrade" {
		t.Fatalf("snapshots %+v", snaps)
	}
	pt.snapshots = nil
	f.pendingChange.templateDelete = 1
	ok(t, c.Sandboxes.DeleteTemplate(bg, tid, nil))
	eq(t, f.last().raw, "", "no body")
	reads := f.requestsTo("GET", regexp.MustCompile(`/requests/sandbox-template-delete-`))
	eq(t, len(reads), 2, "a 202, then the 204")
	parts := strings.Split(reads[0].path, "/")
	eq(t, redu.RequestKindOf(parts[len(parts)-1]), redu.RequestDeleteTemplate, "kind")
	eq(t, redu.RequestLimits[redu.RequestDeleteTemplate], 10*time.Minute, "limit")
	eq(t, len(f.privateTemplates), 0, "deleted")
	err = c.Sandboxes.DeleteTemplate(bg, tid, nil)
	e = refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, "template_not_found", "gone")
}

func TestStartDeleteTemplateHandsBackThe202AndAFailureAtItsEndNamesTheSnapshots(t *testing.T) {
	f, c := setup(t)
	b, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "d2", Image: "python:3.12"}, nil)
	ok(t, err)
	tid := *f.finishBuild(b.ID, "done").TemplateID
	f.privateTemplates[tid].snapshots = []map[string]any{{"id": someUUID, "name": nil}}
	f.pendingChange.templateDelete = 1
	p, err := c.Sandboxes.StartDeleteTemplate(bg, tid)
	ok(t, err)
	if p == nil || !strings.HasPrefix(p.WorkflowID, "sandbox-template-delete-"+tid+"-") {
		t.Fatalf("pending %+v", p)
	}
	_, err = c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeTemplateInUse, "at its end")
	eq(t, e.WorkflowID, p.WorkflowID, "workflow id")
	snaps := redu.TemplateInUseSnapshots(err)
	if len(snaps) != 1 || snaps[0].ID != someUUID || snaps[0].Name != nil {
		t.Fatalf("snapshots %+v", snaps)
	}
}

// -- secrets --------------------------------------------------------------------------------------------------------

func TestSecretsAtCreateAreSentAndEveryReadShowsNamesAndHostsOnly(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node",
		Secrets: []redu.SecretInput{{Name: "OPENAI_API_KEY", Value: secretValue, Hosts: []string{"api.openai.com"}}}}, nil)
	ok(t, err)
	eq(t, jsonOf(bodyOf(t, f.last())["secrets"]), `[{"hosts":["api.openai.com"],"name":"OPENAI_API_KEY","value":"`+secretValue+`"}]`, "sent")
	eq(t, jsonOf(sb.Secrets), `[{"name":"OPENAI_API_KEY","hosts":["api.openai.com"]}]`, "names and hosts")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	if strings.Contains(jsonOf(got), secretValue) || len(got.Secrets) != 1 {
		t.Fatalf("read %+v", got)
	}
}

func TestSetSecretsReplacesThemAndRemoveSecretsRemovesThem(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	a, err := c.Sandboxes.SetSecrets(bg, sb.ID, []redu.SecretInput{{Name: "TOKEN", Value: secretValue, Hosts: []string{"api.example.com", "API.Example.com."}}}, nil)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "PUT /v1/sandboxes/"+sb.ID+"/secrets", "route")
	eq(t, lastBody(f), `{"secrets":[{"name":"TOKEN","value":"`+secretValue+`","hosts":["api.example.com","API.Example.com."]}]}`, "body")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	eq(t, jsonOf(a), `{"id":"`+sb.ID+`","secrets":[{"name":"TOKEN","hosts":["api.example.com"]}]}`, "answer")
	f.pendingChange.secrets = 1
	r, err := c.Sandboxes.RemoveSecrets(bg, sb.ID, nil)
	ok(t, err)
	deletes := f.requestsTo("DELETE", regexp.MustCompile(`/secrets$`))
	eq(t, len(deletes), 1, "one removal")
	eq(t, deletes[0].raw, "", "no body")
	eq(t, jsonOf(r), `{"id":"`+sb.ID+`","secrets":[]}`, "none left")
	eq(t, redu.RequestKindOf("sandbox-secrets-"+sb.ID), redu.RequestSecrets, "kind")
	eq(t, redu.RequestLimits[redu.RequestSecrets], 55*time.Minute, "limit")
	_, err = c.Sandboxes.SetSecrets(bg, sb.ID, nil, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"secrets":[]}`, "no list is [], which removes them")
}

func TestASecretValueIsNeverEchoed(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.SetSecrets(bg, sb.ID, []redu.SecretInput{{Name: "lower", Value: secretValue, Hosts: []string{"api.example.com"}}}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "redu's refusal")
	if echoes(err, secretValue) {
		t.Fatal("the value is in redu's refusal")
	}
	f.nextChangeFailure.secrets = &changeFailure{answer: ansSecretsOutcomeUnknown}
	_, err = c.Sandboxes.SetSecrets(bg, sb.ID, []redu.SecretInput{{Name: "TOKEN", Value: secretValue, Hosts: []string{"api.example.com"}}}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 502, "status")
	eq(t, e.Code, redu.CodeSecretsOutcomeUnknown, "code")
	if echoes(err, secretValue) {
		t.Fatal("the value is in the failure")
	}
	// redu's own 502: returned at once, never sent again
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/secrets$`))), 2, "each sent once")
	n := f.seenCount()
	_, err = c.Sandboxes.SetSecrets(bg, sb.ID, []redu.SecretInput{{Name: "TOKEN", Value: secretValue}}, nil)
	if err == nil || echoes(err, secretValue) || !strings.Contains(err.Error(), "secrets[0]") || !strings.Contains(err.Error(), "TOKEN") {
		t.Fatalf("got %v", err)
	}
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node",
		Secrets: []redu.SecretInput{{Name: "A", Value: "x", Hosts: []string{"a.example.com"}}, {Name: "B", Value: secretValue}}}, nil)
	if err == nil || echoes(err, secretValue) || !strings.Contains(err.Error(), "Secrets[1]") {
		t.Fatalf("got %v", err)
	}
	eq(t, f.seenCount(), n, "nothing sent")
	// printed with fmt, an input shows no value
	in := redu.CreateSandboxInput{Template: "ubuntu-node", Secrets: []redu.SecretInput{{Name: "TOKEN", Value: secretValue, Hosts: []string{"api.example.com"}}}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
		for _, v := range []any{in, &in, in.Secrets[0], in.Secrets} {
			if s := fmt.Sprintf(verb, v); strings.Contains(s, secretValue) {
				t.Fatalf("%s of %T shows the value: %s", verb, v, s)
			}
		}
	}
	if s := in.Secrets[0].String(); !strings.Contains(s, "TOKEN") || !strings.Contains(s, "[redacted]") {
		t.Fatalf("String %q", s)
	}
	build := redu.TemplateBuildInput{Name: "x", Image: "y", RegistryAuth: &redu.RegistryAuth{Username: "acme", Password: "tok-secret"}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if s := fmt.Sprintf(verb, build); strings.Contains(s, "tok-secret") {
			t.Fatalf("%s shows the password: %s", verb, s)
		}
	}
}

func TestSecretsChangeBusyAndUnsupported(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingChange.secrets = 3
	x, p, err := c.Sandboxes.StartRemoveSecrets(bg, sb.ID)
	ok(t, err)
	if x != nil || p == nil || p.WorkflowID != "sandbox-secrets-"+sb.ID {
		t.Fatalf("got %+v %+v", x, p)
	}
	_, err = c.Sandboxes.SetSecrets(bg, sb.ID, []redu.SecretInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeSecretsChangeBusy, "one change at a time")
	other := f.addSandbox("proj-a", nil)
	f.nextChangeFailure.secrets = &changeFailure{answer: ansSecretsUnsupported}
	_, err = c.Sandboxes.SetSecrets(bg, other.ID, []redu.SecretInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSecretsUnsupported, "unsupported")
}

// -- SSH ------------------------------------------------------------------------------------------------------------

func TestSSHIsUnavailableWhereThePlatformHasNoWayIn(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.GetSSH(bg, sb.ID)
	eq(t, refusal(t, err).Code, redu.CodeSSHUnavailable, "read")
	_, err = c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{})
	eq(t, refusal(t, err).Code, redu.CodeSSHUnavailable, "open")
	_, err = c.Sandboxes.AddSSHKey(bg, sb.ID, sshKeyLine, nil)
	eq(t, refusal(t, err).Code, redu.CodeSSHUnavailable, "add")
}

func TestSSHKeysAddReadRemoveAndRemoveAll(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	added, err := c.Sandboxes.AddSSHKey(bg, sb.ID, sshKeyLine, nil)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "POST /v1/sandboxes/"+sb.ID+"/ssh/keys", "route")
	eq(t, lastBody(f), `{"key":"`+sshKeyLine+`"}`, "body")
	eq(t, added.Server, redu.SSHServerRunning, "server")
	eq(t, len(added.Keys), 1, "keys")
	key := added.Keys[0]
	if !strings.HasPrefix(key.Fingerprint, "SHA256:") || key.Type != "ssh-ed25519" || key.Comment != "me@laptop" {
		t.Fatalf("key %+v", key)
	}
	eq(t, added.Connect.User, "root", "user")
	if !strings.Contains(added.Connect.SSHConfig, sb.ID) || len(added.KnownHosts) == 0 || len(added.HostKeys) == 0 {
		t.Fatalf("ssh %+v", added)
	}
	got, err := c.Sandboxes.GetSSH(bg, sb.ID)
	ok(t, err)
	eq(t, got.Keys[0].Fingerprint, key.Fingerprint, "read")
	removed, err := c.Sandboxes.RemoveSSHKey(bg, sb.ID, key.Fingerprint, nil)
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "DELETE /v1/sandboxes/"+sb.ID+"/ssh/keys", "route")
	// the fingerprint's + and / are sent encoded, so they arrive as they are
	eq(t, f.last().query.Get("fingerprint"), key.Fingerprint, "fingerprint")
	eq(t, f.last().raw, "", "no body")
	eq(t, len(removed.Keys), 0, "removed")
	_, err = c.Sandboxes.AddSSHKey(bg, sb.ID, sshKeyLine, nil)
	ok(t, err)
	none, err := c.Sandboxes.RemoveAllSSHKeys(bg, sb.ID, nil)
	ok(t, err)
	eq(t, f.last().query.Get("all"), "true", "all")
	eq(t, none.Server, redu.SSHServerStopped, "stopped")
	eq(t, len(none.Keys), 0, "none left")
}

func TestAFingerprintWithPlusAndSlashArrivesAsItIs(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	fingerprint := "SHA256:ab+cd/" + strings.Repeat("x", 37)
	_, err := c.Sandboxes.RemoveSSHKey(bg, sb.ID, fingerprint, nil)
	ok(t, err)
	eq(t, f.last().query.Get("fingerprint"), fingerprint, "decoded as sent")
}

func TestAChangeOfSSHKeysThatAnswers202IsWaitedOn(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	f.pendingChange.ssh = 1
	a, err := c.Sandboxes.AddSSHKey(bg, sb.ID, sshKeyLine, nil)
	ok(t, err)
	eq(t, len(a.Keys), 1, "added")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/sandbox-ssh-keys-`+sb.ID+`$`))), 2, "a 202, then the end")
	f.pendingChange.ssh = 1
	x, p, err := c.Sandboxes.StartRemoveAllSSHKeys(bg, sb.ID)
	ok(t, err)
	if x != nil || p == nil {
		t.Fatalf("got %+v %+v", x, p)
	}
	eq(t, p.WorkflowID, "sandbox-ssh-revoke-"+sb.ID, "its own id")
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestSSHKeys, "kind")
	eq(t, redu.RequestKindOf("sandbox-ssh-keys-"+sb.ID), redu.RequestSSHKeys, "kind of an add")
	eq(t, redu.RequestLimits[redu.RequestSSHKeys], 170*time.Minute, "the revoke's limit")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if !st.Done || st.Kind != redu.RequestSSHKeys || st.SSH == nil || len(st.SSH.Keys) != 0 {
		t.Fatalf("state %+v", st)
	}
}

func TestAKeyReduRefusesIsNotEchoed(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.AddSSHKey(bg, sb.ID, "-----BEGIN OPENSSH PRIVATE KEY----- abc", nil)
	eq(t, refusal(t, err).Code, "validation_error", "refused")
	if echoes(err, "PRIVATE KEY") {
		t.Fatal("the line is in the error")
	}
	n := f.seenCount()
	if _, err := c.Sandboxes.AddSSHKey(bg, sb.ID, "", nil); err == nil {
		t.Fatal("an empty key was not refused")
	}
	if _, err := c.Sandboxes.RemoveSSHKey(bg, sb.ID, "", nil); err == nil {
		t.Fatal("an empty fingerprint was not refused")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestOpenSSH(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	o, err := c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{IdleTimeoutS: 600})
	ok(t, err)
	eq(t, f.last().method+" "+f.last().path, "POST /v1/sandboxes/"+sb.ID+"/ssh", "route")
	eq(t, lastBody(f), `{"idle_timeout_s":600}`, "body")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	eq(t, o.Kind, redu.TerminalKindWebsocket, "kind")
	eq(t, o.Token, f.sessionTokens[len(f.sessionTokens)-1], "token")
	eq(t, o.IdleTimeoutS, 600, "idle timeout")
	eq(t, len(o.Subprotocols), 2, "subprotocols")
	eq(t, o.User, "root", "user")
	if !strings.Contains(o.SSH, o.Token) || len(o.KnownHosts) == 0 || o.HostKeyAlias != sb.ID || o.SessionID == "" || o.ExpiresAt == "" {
		t.Fatalf("session %+v", o)
	}
	_, err = c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{})
	ok(t, err)
	eq(t, lastBody(f), "", "no body")
	_, err = c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{IdleTimeoutS: 10})
	eq(t, refusal(t, err).Code, "validation_error", "60 to 3600")
}

func TestOpenSSHPendingIsOpenedAgainUpToSessionOpenAttempts(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	posts := func() int { return len(f.requestsTo("POST", regexp.MustCompile(`/ssh$`))) }
	f.pendingSessions = 1
	o, err := c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{})
	ok(t, err)
	eq(t, o.Token, f.sessionTokens[len(f.sessionTokens)-1], "token")
	eq(t, posts(), 2, "a 202, then opened again")
	f.pendingSessions = redu.SessionOpenAttempts
	_, err = c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{})
	e := refusal(t, err)
	eq(t, e.Status, 202, "status")
	eq(t, e.Code, redu.CodeStillPending, "still pending")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-stream-ssh-") || e.Hint == "" {
		t.Fatalf("error %+v", e)
	}
	eq(t, posts(), 2+redu.SessionOpenAttempts, "SessionOpenAttempts in all")
	f.pendingSessions = 1
	x, p, err := c.Sandboxes.StartOpenSSH(bg, sb.ID, redu.SSHSessionInput{})
	ok(t, err)
	if x != nil || p == nil || p.Status != "pending" || !strings.HasPrefix(p.WorkflowID, "sandbox-stream-ssh-") {
		t.Fatalf("got %+v %+v", x, p)
	}
	eq(t, posts(), 3+redu.SessionOpenAttempts, "StartOpenSSH sends one")
}

func TestASessionAnswerThisClientDoesNotKnowNeverCarriesTheTokenIntoTheError(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	for _, r := range []*fakeResp{
		{status: 200, json: map[string]any{"token": "tok-should-not-leak"}},
		{status: 201, json: map[string]any{"kind": "websocket", "token": "tok-should-not-leak"}},
	} {
		f.inject(injection{method: "POST", path: regexp.MustCompile(`/ssh$`), respond: r})
		_, err := c.Sandboxes.OpenSSH(bg, sb.ID, redu.SSHSessionInput{})
		e := refusal(t, err)
		eq(t, e.Code, redu.CodeUnexpectedAnswer, "ssh")
		if e.Details != nil || echoes(err, "tok-should-not-leak") {
			t.Fatal("the token is in the error")
		}
		f.inject(injection{method: "POST", path: regexp.MustCompile(`/terminal$`), respond: r})
		_, err = c.Sandboxes.OpenTerminal(bg, sb.ID, redu.TerminalInput{}, nil)
		e = refusal(t, err)
		eq(t, e.Code, redu.CodeUnexpectedAnswer, "terminal")
		if e.Details != nil || echoes(err, "tok-should-not-leak") {
			t.Fatal("the token is in the error")
		}
	}
}

// -- the terminal over the platform's websocket ---------------------------------------------------------------------

func TestTerminalOverTheWebsocketForAnyLiveSandbox(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil) // private
	o, err := c.Sandboxes.OpenTerminal(bg, sb.ID, redu.TerminalInput{Cols: 120, Rows: 40, IdleTimeoutS: 300}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"cols":120,"rows":40,"idle_timeout_s":300}`, "body")
	eq(t, o.Kind, redu.TerminalKindWebsocket, "kind")
	if o.Session == nil || o.Web != nil {
		t.Fatalf("opened %+v", o)
	}
	s := o.Session
	eq(t, s.Token, f.sessionTokens[len(f.sessionTokens)-1], "token")
	eq(t, s.IdleTimeoutS, 300, "idle timeout")
	if !strings.HasPrefix(s.URL, "wss://") || s.Note == "" || s.ID != sb.ID {
		t.Fatalf("session %+v", s)
	}
	closed, err := c.Sandboxes.CloseTerminal(bg, sb.ID, nil)
	ok(t, err)
	eq(t, closed.PlatformTerminals, redu.TerminalsEnded, "ended")
	eq(t, *closed.PlatformTerminalsEnded, 1, "one")
	if closed.PlatformTerminalsNote == "" {
		t.Fatal("no note")
	}
	_, err = c.Sandboxes.OpenTerminal(bg, sb.ID, redu.TerminalInput{Cols: 2000}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "1 to 1000")
}

func TestTerminalOverTheWebsocketPendingIsOpenedAgain(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	posts := func() int { return len(f.requestsTo("POST", regexp.MustCompile(`/terminal$`))) }
	f.pendingSessions = 2
	o, err := c.Sandboxes.OpenTerminal(bg, sb.ID, redu.TerminalInput{}, nil)
	ok(t, err)
	eq(t, o.Kind, redu.TerminalKindWebsocket, "kind")
	eq(t, posts(), 3, "two 202s, then opened")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`))), 0, "its 202 is never read at /requests")
	f.pendingSessions = 1
	x, p, err := c.Sandboxes.StartOpenTerminal(bg, sb.ID, redu.TerminalInput{})
	ok(t, err)
	if x != nil || p == nil || !strings.HasPrefix(p.WorkflowID, "sandbox-stream-terminal-") || p.Password != "" || p.Kind != "" {
		t.Fatalf("got %+v %+v", x, p)
	}
	f.pendingSessions = redu.SessionOpenAttempts
	_, err = c.Sandboxes.OpenTerminal(bg, sb.ID, redu.TerminalInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 202, "status")
	eq(t, e.Code, redu.CodeStillPending, "still pending")
}

func TestWithoutItAPublicSandboxStillGetsTheWebTerminal(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	term := webTerminal(t)(c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil))
	eq(t, term.Password, f.passwords[len(f.passwords)-1], "password")
	closed, err := c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalStopped, "stopped")
	eq(t, closed.PlatformTerminals, redu.TerminalsNotClosed, "the platform's terminals were not closed")
	if closed.PlatformTerminalsEnded != nil {
		t.Fatal("a count without the platform's terminals")
	}
}

// -- error codes ----------------------------------------------------------------------------------------------------

func TestRedusOwn5xxCodesOfTheseRoutesAreItsAnswers(t *testing.T) {
	for _, code := range []string{
		redu.CodeIdlePauseOutcomeUnknown, redu.CodeUsageNotCurrent, redu.CodeSecretsFailed, redu.CodeSecretsOutcomeUnknown,
		redu.CodeSSHFailed, redu.CodeSSHOutcomeUnknown, redu.CodeCommandStopUnconfirmed,
	} {
		eq(t, redu.IsSandboxAnswerCode(code), true, code)
	}
	eq(t, redu.IsSandboxAnswerCode("bad_gateway"), false, "a proxy's")
	// a read that meets one is answered at once, never read again as a lost answer
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/ssh$`), respond: &fakeResp{status: 502, json: map[string]any{"error": map[string]any{"code": "ssh_failed", "message": "The sandbox could not set its SSH server up."}}}})
	_, err := c.Sandboxes.GetSSH(bg, sb.ID)
	eq(t, refusal(t, err).Code, redu.CodeSSHFailed, "code")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/ssh$`))), 1, "read once")
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/lifecycle$`), respond: &fakeResp{status: 502, text: "<html>bad gateway</html>"}})
	_, err = c.Sandboxes.GetLifecycle(bg, sb.ID)
	ok(t, err)
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/lifecycle$`))), 2, "a proxy's 502 is read again")
}

func TestABuildRefusedForItsRateIsNotSentAgain(t *testing.T) {
	f, c := setup(t)
	f.nextChangeFailure.build = &changeFailure{answer: ansTemplateBuildRateLimited}
	_, err := c.Sandboxes.BuildTemplate(bg, redu.TemplateBuildInput{Name: "r", Image: "python:3.12"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 429, "status")
	eq(t, e.Code, redu.CodeTemplateBuildRateLimited, "its own code, not rate_limited")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/templates/builds$`))), 1, "sent once")
	builds, err := c.Sandboxes.ListTemplateBuilds(bg)
	ok(t, err)
	eq(t, len(builds), 0, "nothing was started")
}

func TestTheNewRequestKinds(t *testing.T) {
	u := someUUID
	cases := map[string]redu.RequestKind{
		"sandbox-lifecycle-" + u:                    redu.RequestLifecycle,
		"sandbox-secrets-" + u:                      redu.RequestSecrets,
		"sandbox-ssh-keys-" + u:                     redu.RequestSSHKeys,
		"sandbox-ssh-revoke-" + u:                   redu.RequestSSHKeys,
		"sandbox-template-build-" + u:               redu.RequestTemplateBuild,
		"SANDBOX-TEMPLATE-BUILD-" + u:               redu.RequestTemplateBuild,
		"sandbox-template-delete-" + u + "-" + u:    redu.RequestDeleteTemplate,
		"sandbox-template-build-get-" + u + "-" + u: "",
		"sandbox-ssh-get-" + u + "-" + u:            "",
		"sandbox-stream-ssh-" + u + "-" + u:         "",
		"sandbox-stream-terminal-" + u + "-" + u:    "",
		"sandbox-limits-proj-" + u:                  "",
	}
	for id, want := range cases {
		eq(t, redu.RequestKindOf(id), want, id)
	}
	want := map[redu.RequestKind]time.Duration{
		redu.RequestLifecycle: 25 * time.Minute, redu.RequestSecrets: 55 * time.Minute, redu.RequestSSHKeys: 170 * time.Minute,
		redu.RequestTemplateBuild: 12 * time.Minute, redu.RequestDeleteTemplate: 10 * time.Minute,
	}
	for k, d := range want {
		eq(t, redu.RequestLimits[k], d, string(k))
	}
}

func TestAWaitThatEndsEarlySaysWhatNotToDoMeanwhile(t *testing.T) {
	f, c := setup(t)
	f.streams = true
	sb := f.addSandbox("proj-a", nil)
	for _, tc := range []struct {
		start func() (*redu.PendingRequest, error)
		hint  string
	}{
		{func() (*redu.PendingRequest, error) {
			f.pendingChange.lifecycle = 50
			_, p, err := c.Sandboxes.StartSetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 600})
			return p, err
		}, "lifecycle_busy"},
		{func() (*redu.PendingRequest, error) {
			f.pendingChange.secrets = 50
			_, p, err := c.Sandboxes.StartRemoveSecrets(bg, sb.ID)
			return p, err
		}, "secrets_change_busy"},
		{func() (*redu.PendingRequest, error) {
			f.pendingChange.ssh = 50
			_, p, err := c.Sandboxes.StartAddSSHKey(bg, sb.ID, sshKeyLine)
			return p, err
		}, "ssh_keys_busy"},
		{func() (*redu.PendingRequest, error) {
			f.pendingChange.build = 50
			_, p, err := c.Sandboxes.StartBuildTemplate(bg, redu.TemplateBuildInput{Name: "w", Image: "python:3.12"})
			return p, err
		}, "ListTemplateBuilds"},
	} {
		p, err := tc.start()
		ok(t, err)
		_, err = c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 20*time.Millisecond)
		e := refusal(t, err)
		eq(t, e.Code, redu.CodeWaitTimeout, "wait timeout")
		if !strings.Contains(e.Hint, tc.hint) {
			t.Fatalf("hint %q", e.Hint)
		}
	}
}
