package redu_test

// The API of 1 Dec 2026, against the fake redu: a sandbox with no end, each account's own longest life (this client
// caps no lifetime: redu does), the free sandbox with its own lifetime, size and cap, every field of the limits'
// free_sandbox, all nine codes, and the end reason lost.

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

var createRoute = regexp.MustCompile(`^/v1/sandboxes$`)

// noEndSetup is a fake whose platform offers no end (SANDBOX_MAX_LIFETIME_DAYS=0), and a client of an account with a
// card.
func noEndSetup(t *testing.T) (*fakeRedu, *redu.Client) {
	f, c := setup(t)
	f.lifeDays = 0
	return f, c
}

// -- no end ---------------------------------------------------------------------------------------------------------

func TestCreateWithNoEndSendsTimeout0AndEveryReadShowsNoEnd(t *testing.T) {
	f, c := noEndSetup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node","timeout_s":0}`, "body")
	if sb.ExpiresAt != nil || sb.MaxExpiresAt != nil {
		t.Fatalf("a sandbox with no end reads an end: %+v", sb)
	}
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	if got.ExpiresAt != nil || got.MaxExpiresAt != nil {
		t.Fatal("Get reads an end")
	}
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	if len(list) != 1 || list[0].ExpiresAt != nil || list[0].CreatedAt == nil {
		t.Fatalf("List: %+v", list)
	}
	l, err := c.Sandboxes.GetLifecycle(bg, sb.ID)
	ok(t, err)
	if l.ExpiresAt != nil || l.MaxExpiresAt != nil {
		t.Fatal("GetLifecycle reads an end")
	}
	st, err := c.Sandboxes.Pause(bg, sb.ID, nil)
	ok(t, err)
	if st.ExpiresAt != nil {
		t.Fatal("Pause reads an end")
	}
}

func TestACreateWithoutNoEndSendsItsBodyAsBefore(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Name: "a", TimeoutS: 600, Env: map[string]string{"A": "1"}}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node","name":"a","timeout_s":600,"env":{"A":"1"}}`, "its fields in their order")
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node"}`, "a zero TimeoutS is left out")
	// the input marshals the same way outside the client
	b, err := json.Marshal(redu.CreateSandboxInput{Template: "t", Name: "n", NoEnd: true})
	ok(t, err)
	eq(t, string(b), `{"name":"n","template":"t","timeout_s":0}`, "NoEnd is timeout_s 0")
	b, err = json.Marshal(redu.CreateSandboxInput{Template: "t", NoEnd: true, TimeoutS: 600})
	ok(t, err)
	eq(t, string(b), `{"template":"t","timeout_s":0}`, "one timeout_s, never two")
}

func TestNoEndAndTimeoutSAreRefusedTogetherBeforeAnythingIsSent(t *testing.T) {
	f, c := noEndSetup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true, TimeoutS: 600}, nil)
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("got %v", err)
	}
	if _, fromRedu := redu.AsError(err); fromRedu {
		t.Fatal("the client's own refusal reads as redu's")
	}
	eq(t, f.seenCount(), 0, "nothing sent")
}

func TestNoEndNeedsACard(t *testing.T) {
	f := newFake(t)
	f.lifeDays = 0
	c := newClient(t, f, redu.WithAPIKey(keyNoCard))
	paid := false // without it, an account with no card asks for its free sandbox
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true, Free: &paid}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeNoEndNeedsCard, "code")
	eq(t, e.Message, ansNoEndNeedsCard.Message, "redu's sentence")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 0, "nothing was made")
	sb := f.addSandbox("proj-d", nil)
	_, err = c.Sandboxes.Extend(bg, sb.ID, 0, nil)
	eq(t, refusal(t, err).Code, redu.CodeNoEndNeedsCard, "an extend's")
	eq(t, f.row(sb.ID).sb.ExpiresAt != "", true, "it keeps its end")
}

func TestTimeout0WhereThePlatformDoesNotOfferNoEndIsRedusToRefuse(t *testing.T) {
	f, c := setup(t) // the platform's longest life is 30 days: no end is not offered
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 400, "status")
	eq(t, e.Code, "validation_error", "code")
	eq(t, e.Message, noEndNotOfferedText(2592000), "redu's sentence")
	eq(t, len(f.requestsTo("POST", createRoute)), 1, "sent: redu decides, not the client")
	sb := f.addSandbox("proj-a", nil)
	_, err = c.Sandboxes.Extend(bg, sb.ID, 0, nil)
	eq(t, refusal(t, err).Code, "validation_error", "an extend's")
	eq(t, lastBody(f), `{"timeout_s":0}`, "the extend sent 0")
}

func TestNoEndWithVolumesIsRedusToRefuse(t *testing.T) {
	f, c := noEndSetup(t)
	vol := f.addVolume("proj-a", nil)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true, Volumes: []redu.VolumeInput{{ID: vol.id}}}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "validation_error", "code")
	eq(t, e.Message, noEndWithVolumesText, "redu's sentence")
	var issues []struct {
		Path []any `json:"path"`
	}
	ok(t, json.Unmarshal(e.Details, &issues))
	eq(t, issues[0].Path[0], any("timeout_s"), "an issue on timeout_s")
	eq(t, len(f.requestsTo("POST", createRoute)), 1, "sent")
	attached := f.addSandbox("proj-a", func(s *fakeSandbox) {
		s.Volumes = []map[string]any{{"volume_id": vol.id, "mount_path": "/work", "status": "attached"}}
	})
	_, err = c.Sandboxes.Extend(bg, attached.ID, 0, nil)
	eq(t, refusal(t, err).Message, noEndWithVolumesText, "an extend's")
}

func TestExtendWith0TakesTheEndAwayAndALaterExtendKeepsNoEnd(t *testing.T) {
	f, c := noEndSetup(t)
	sb := f.addSandbox("proj-a", nil)
	before := sb.ExpiresAt
	x, err := c.Sandboxes.Extend(bg, sb.ID, 0, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"timeout_s":0}`, "body")
	if x.ExpiresAt != nil || x.MaxExpiresAt != nil {
		t.Fatalf("no end reads an end: %+v", x)
	}
	eq(t, *x.PreviousExpiresAt, before, "previous_expires_at")
	eq(t, x.Extended, true, "extended")
	eq(t, x.Capped, false, "capped")
	again, err := c.Sandboxes.Extend(bg, sb.ID, 7200, nil)
	ok(t, err)
	if again.ExpiresAt != nil || again.PreviousExpiresAt != nil {
		t.Fatalf("a sandbox with no end keeps it: %+v", again)
	}
	eq(t, again.Extended, false, "nothing changed")
	l, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 600}, nil)
	ok(t, err)
	if l.ExpiresAt != nil || l.Changed.ExpiresAt == nil || l.Changed.ExpiresAt.To != nil || l.Changed.ExpiresAt.Extended {
		t.Fatalf("a lifecycle change gave it an end: %+v", l)
	}
	// a 202 is waited on, and its end is a sandbox with no end
	other := f.addSandbox("proj-a", nil)
	f.pendingState.extend = 1
	y, err := c.Sandboxes.Extend(bg, other.ID, 0, nil)
	ok(t, err)
	if y.ExpiresAt != nil || !y.Extended {
		t.Fatalf("after its 202: %+v", y)
	}
}

func TestALifetimePast30DaysIsSentAsItIsAndRedusLimitHolds(t *testing.T) {
	f, c := setup(t)
	f.lifeDays = 365
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", TimeoutS: 31536000}, nil)
	ok(t, err)
	eq(t, bodyOf(t, f.last())["timeout_s"], any(float64(31536000)), "a create's")
	x, err := c.Sandboxes.Extend(bg, sb.ID, 31536000, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"timeout_s":31536000}`, "an extend's")
	if x.ExpiresAt == nil || x.MaxExpiresAt == nil {
		t.Fatalf("an extend on a platform with a longest life: %+v", x)
	}
	end, err := time.Parse(time.RFC3339Nano, *x.ExpiresAt)
	ok(t, err)
	most, err := time.Parse(time.RFC3339Nano, *x.MaxExpiresAt)
	ok(t, err)
	if end.After(most) {
		t.Fatalf("extended past the platform's longest life: %s after %s", end, most)
	}
	_, err = c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{TimeoutS: 5184000}, nil)
	ok(t, err)
	eq(t, bodyOf(t, f.last())["timeout_s"], any(float64(5184000)), "a fork's")
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 5184000}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"timeout_s":5184000}`, "a lifecycle change's")
	// an account with no card lives at most 30 days: redu says so, not the client
	nc := newClient(t, f, redu.WithAPIKey(keyNoCard))
	paid := false
	_, err = nc.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", TimeoutS: 5184000, Free: &paid}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "validation_error", "code")
	eq(t, e.Message, noCardMaxText(2592000), "redu's sentence")
	eq(t, bodyOf(t, f.last())["timeout_s"], any(float64(5184000)), "sent as it is")
}

func TestNoEndUnavailableIsReturnedAtOnceNeverReadAgainAsALostAnswer(t *testing.T) {
	f, c := noEndSetup(t)
	f.noEndUnavailable = true
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 503, "status")
	eq(t, e.Code, redu.CodeNoEndUnavailable, "code")
	eq(t, len(f.requestsTo("POST", createRoute)), 1, "a create is never sent again")
	// at the end of a create that answered 202: the wait ends with it at once, not at the wait's own end
	f.pendingRead.create = 1
	f.nextCreateFailure = &ansNoEndUnavailable
	wait := &redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 5 * time.Second}}
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, wait)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeNoEndUnavailable, "the request's end")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-create-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-create-`))), 2, "a 202, then the failure")
	// an extend's: the sandbox keeps the end it had
	sb := f.addSandbox("proj-a", nil)
	f.noEndUnavailable = true
	f.pendingState.extend = 1
	_, err = c.Sandboxes.Extend(bg, sb.ID, 0, &redu.ExtendOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 5 * time.Second}})
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeNoEndUnavailable, "an extend's")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-extend-"+sb.ID) {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-extend-`+sb.ID))), 2, "a 202, then the failure: never read again")
	eq(t, f.row(sb.ID).sb.ExpiresAt != "", true, "it keeps its end")
	// an extend answered 503 at once: returned as it is, the extend sent once
	other := f.addSandbox("proj-a", nil)
	f.noEndUnavailable = true
	_, err = c.Sandboxes.Extend(bg, other.ID, 0, nil)
	e = refusal(t, err)
	eq(t, e.Status, 503, "status")
	eq(t, e.Code, redu.CodeNoEndUnavailable, "code")
	eq(t, e.Message, ansNoEndUnavailable.Message, "redu's sentence")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes/`+other.ID+`/extend$`))), 1, "an extend is never sent again")
	eq(t, f.row(other.ID).sb.ExpiresAt != "", true, "it keeps its end")
	// and the rule is not true of every 503: one without redu's own code (a proxy's page) is a lost answer
	eq(t, redu.IsSandboxAnswerCode("service_unavailable"), false, "a bare 503 is not redu's answer")
}

// -- the free sandbox -----------------------------------------------------------------------------------------------

func TestFreeIsSentOnlyWhenGiven(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	if _, sent := bodyOf(t, f.last())["free"]; sent {
		t.Fatal("free was sent though not given")
	}
	paid := false
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &paid}, nil)
	ok(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node","free":false}`, "false is sent")
	free := true
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	e := refusal(t, err)
	eq(t, lastBody(f), `{"template":"ubuntu-node","free":true}`, "true is sent")
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxMCPOnly, "created through the redu MCP only")
	eq(t, e.Message, ansFreeMCPOnly.Message, "redu's sentence")
}

func TestTheFreeSandboxAsItsGateAnswers(t *testing.T) {
	f, c := setup(t)
	free := true
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free, Public: true}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxOptions, "an option it does not take")
	// a request the redu MCP signed (modelled by the fake): made at its size, one at a time, within its hours
	f.freeThroughMCP = true
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	ok(t, err)
	eq(t, *sb.VCPUs, 1, "1 vCPU")
	eq(t, *sb.MemoryMB, 1024, "1 GB")
	eq(t, sb.Free, true, "its 201 says it is the free one")
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxExists, "one at a time")
	ok(t, c.Sandboxes.Delete(bg, sb.ID, nil))
	f.freeCreating = "sandbox-create-" + someUUID
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeFreeSandboxCreating, "one being made")
	f.freeCreating, f.freeHoursUsed = "", true
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 402, "status")
	eq(t, e.Code, redu.CodeFreeSandboxHoursUsed, "the month's hours")
	eq(t, len(f.requestsTo("POST", createRoute)), 5, "each create sent once")
	// an account with no card asks for its free sandbox when it leaves Free out
	f.freeHoursUsed, f.freeThroughMCP = false, false
	_, err = newClient(t, f, redu.WithAPIKey(keyNoCard)).Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	eq(t, refusal(t, err).Code, redu.CodeFreeSandboxMCPOnly, "no card: its free sandbox")
}

// freeRow is the account's free sandbox as its create records it: 1 vCPU and 1 GB, and every read says it is the free
// one.
func freeRow(f *fakeRedu, project string) *fakeSandbox {
	return f.addSandbox(project, func(s *fakeSandbox) { s.VCPUs, s.MemoryMB, s.Free = intp(1), intp(1024), true })
}

func TestTheFreeSandboxNeverHasNoEnd(t *testing.T) {
	f, c := noEndSetup(t) // no end is offered, and the account has a card: never for its free sandbox all the same
	f.freeThroughMCP = true
	free := true
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free, NoEnd: true}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxOptions, "no end is what the free sandbox does not take")
	eq(t, e.Message, ansFreeOptions.Message, "redu's sentence")
	eq(t, lastBody(f), `{"free":true,"template":"ubuntu-node","timeout_s":0}`, "sent as given")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 0, "nothing was made")
	// an extend of it with 0: the same code, about the sandbox, never the account's no_end_needs_card
	for _, who := range []struct{ key, project string }{{keyOK, "proj-a"}, {keyNoCard, "proj-d"}} {
		sb := freeRow(f, who.project)
		_, err = newClient(t, f, redu.WithAPIKey(who.key)).Sandboxes.Extend(bg, sb.ID, 0, nil)
		e = refusal(t, err)
		eq(t, e.Status, 403, "status")
		eq(t, e.Code, redu.CodeFreeSandboxOptions, "an extend's, whatever the account")
		eq(t, e.Message, ansFreeNoEnd.Message, "redu's sentence")
		eq(t, lastBody(f), `{"timeout_s":0}`, "sent as given")
		eq(t, f.row(sb.ID).sb.ExpiresAt != "", true, "it keeps its end")
	}
	// a paid sandbox of the same account may have no end
	paid, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, nil)
	ok(t, err)
	if paid.ExpiresAt != nil || paid.Free {
		t.Fatalf("a paid sandbox with no end: %+v", paid)
	}
}

func TestTheFreeSandboxLivesAtMost30DaysAfterItsCreate(t *testing.T) {
	f, c := setup(t)
	f.lifeDays = 365 // the platform allows a year and the account has a card: the free sandbox still lives 30 days
	f.freeThroughMCP = true
	free := true
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free, TimeoutS: 31 * 86400}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 400, "status")
	eq(t, e.Code, "validation_error", "code")
	eq(t, e.Message, freeMaxText(2592000), "redu's sentence, for the free sandbox")
	var issues []struct {
		Path []any `json:"path"`
	}
	ok(t, json.Unmarshal(e.Details, &issues))
	eq(t, issues[0].Path[0], any("timeout_s"), "an issue on timeout_s")
	eq(t, bodyOf(t, f.last())["timeout_s"], any(float64(31*86400)), "sent as it is: redu decides, not the client")
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free, TimeoutS: 2592000}, nil)
	ok(t, err)
	eq(t, sb.Free, true, "the free one")
	_, err = c.Sandboxes.Extend(bg, sb.ID, 31*86400, nil)
	eq(t, refusal(t, err).Message, freeMaxText(2592000), "an extend's")
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 31 * 86400}, nil)
	eq(t, refusal(t, err).Message, freeMaxText(2592000), "a lifecycle change's")
	// within its 30 days an extend is taken, and cut at 30 days after its create
	x, err := c.Sandboxes.Extend(bg, sb.ID, 2592000, nil)
	ok(t, err)
	eq(t, x.Capped, true, "cut at its longest life")
	end, err := time.Parse(time.RFC3339Nano, *x.ExpiresAt)
	ok(t, err)
	created, err := time.Parse(time.RFC3339Nano, *x.CreatedAt)
	ok(t, err)
	eq(t, end.Equal(created.Add(30*24*time.Hour)), true, "30 days after its create")
	// a paid sandbox of the same account lives as long as the account's own longest life
	paid, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", TimeoutS: 31 * 86400}, nil)
	ok(t, err)
	eq(t, paid.Free, false, "a paid sandbox")
	_, err = c.Sandboxes.Extend(bg, paid.ID, 31*86400, nil)
	ok(t, err)
}

func TestTheFreeSandboxTakesNoSpendCapAndKeepsItsSize(t *testing.T) {
	f, c := setup(t)
	sb := freeRow(f, "proj-a")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, got.Free, true, "every read says it is the free one")
	budget := 5.0
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{MaxSpend: &budget}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxOptions, "it costs nothing: no cap")
	eq(t, e.Message, ansFreeNoMaxSpend.Message, "redu's sentence")
	eq(t, lastBody(f), `{"max_spend":5}`, "sent as given")
	_, err = c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{RemoveMaxSpend: true}, nil)
	eq(t, refusal(t, err).Code, redu.CodeFreeSandboxOptions, "nor its removal")
	eq(t, lastBody(f), `{"max_spend":null}`, "sent as given")
	if f.row(sb.ID).sb.MaxSpend != nil {
		t.Fatal("its cap changed")
	}
	_, err = c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxSize, "it keeps its size")
	eq(t, e.Message, ansFreeNotResizable.Message, "redu's sentence")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes/`+sb.ID+`/resize$`))), 1, "sent once")
	eq(t, *f.row(sb.ID).sb.VCPUs, 1, "1 vCPU still")
	// its lifetime and idle pause change as any sandbox's
	idle := 300
	l, err := c.Sandboxes.SetLifecycle(bg, sb.ID, redu.LifecycleInput{TimeoutS: 7200, IdlePauseS: &idle}, nil)
	ok(t, err)
	if l.Changed.ExpiresAt == nil || !l.Changed.ExpiresAt.Extended || l.Changed.IdlePauseS == nil || l.Changed.IdlePauseS.To != 300 {
		t.Fatalf("a lifecycle change of the free sandbox: %+v", l.Changed)
	}
	// a paid sandbox takes both
	paid := f.addSandbox("proj-a", func(s *fakeSandbox) { s.VCPUs, s.MemoryMB, s.DiskGB = intp(1), intp(1024), intp(4) })
	_, err = c.Sandboxes.SetLifecycle(bg, paid.ID, redu.LifecycleInput{MaxSpend: &budget}, nil)
	ok(t, err)
	r, err := c.Sandboxes.Resize(bg, paid.ID, redu.ResizeInput{VCPUs: 2}, nil)
	ok(t, err)
	eq(t, *r.VCPUs, 2, "resized")
	eq(t, r.Free, false, "a paid sandbox")
}

func TestAnAccountWhoseSetupIsNotCompleteHasNoFreeSandbox(t *testing.T) {
	f, c := setup(t)
	f.freeUnavailable, f.freeThroughMCP = true, true
	free := true
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 403, "status")
	eq(t, e.Code, redu.CodeFreeSandboxUnavailable, "code")
	eq(t, e.Message, ansFreeUnavailable.Message, "redu's sentence")
	eq(t, e.Hint, ansFreeUnavailable.Hint, "redu's hint")
	// the account's own refusal comes before the options it asked for
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &free, Public: true}, nil)
	eq(t, refusal(t, err).Code, redu.CodeFreeSandboxUnavailable, "before free_sandbox_options")
	// a paid create is not the free path
	paid := false
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Free: &paid}, nil)
	ok(t, err)
	// the limits say so too
	f.freeSandbox = freeSandboxView(0, nil)
	f.freeSandbox["available"], f.freeSandbox["reason"] = false, map[string]any{
		"code": ansFreeUnavailable.Code, "message": ansFreeUnavailable.Message, "hint": ansFreeUnavailable.Hint,
	}
	l, err := c.Sandboxes.Limits(bg)
	ok(t, err)
	if l.FreeSandbox == nil || l.FreeSandbox.Available || l.FreeSandbox.Reason == nil {
		t.Fatalf("free sandbox %+v", l.FreeSandbox)
	}
	eq(t, l.FreeSandbox.Reason.Code, redu.CodeFreeSandboxUnavailable, "the reason's code")
}

// -- the limits -----------------------------------------------------------------------------------------------------

func TestLimitsSayHowLongSandboxesLiveAndTheFreeSandbox(t *testing.T) {
	f, c := setup(t)
	l, err := c.Sandboxes.Limits(bg)
	ok(t, err)
	eq(t, l.MaxLifetimeS, 2592000, "30 days, the platform's")
	eq(t, l.NoEnd, false, "not offered")
	if l.FreeSandbox != nil {
		t.Fatalf("a free sandbox the API did not send: %+v", l.FreeSandbox)
	}
	f.lifeDays = 0
	f.freeSandbox = freeSandboxView(12.5, someUUID)
	l, err = c.Sandboxes.Limits(bg)
	ok(t, err)
	eq(t, l.MaxLifetimeS, 31536000, "365 days at once")
	eq(t, l.NoEnd, true, "no end, for an account with a card")
	fs := l.FreeSandbox
	if fs == nil || fs.Reason != nil {
		t.Fatalf("free sandbox %+v", fs)
	}
	eq(t, fs.Available, true, "available")
	eq(t, fs.HoursUsed, 12.5, "hours used")
	eq(t, fs.HoursLeft, 37.5, "hours left")
	eq(t, fs.ResetsAt, freeNextMonth(), "resets at")
	f.freeSandbox["available"], f.freeSandbox["reason"] = false, map[string]any{
		"code": "trial_exhausted", "message": "Your seven-day free trial has expired, and with it the free sandbox.", "hint": "Add a verified card.",
	}
	l, err = c.Sandboxes.Limits(bg)
	ok(t, err)
	if l.FreeSandbox.Available || l.FreeSandbox.Reason == nil || l.FreeSandbox.Reason.Code != "trial_exhausted" || l.FreeSandbox.Reason.Hint == "" {
		t.Fatalf("a free sandbox the account cannot have: %+v", l.FreeSandbox)
	}
	nl, err := newClient(t, f, redu.WithAPIKey(keyNoCard)).Sandboxes.Limits(bg)
	ok(t, err)
	eq(t, nl.MaxLifetimeS, 2592000, "30 days for an account with no card")
	eq(t, nl.NoEnd, false, "never no end without a card")
}

func TestLimitsFromAnAPIBeforeTheNewFieldsStillRead(t *testing.T) {
	f, c := setup(t)
	f.limitsBefore1Dec = true
	l, err := c.Sandboxes.Limits(bg)
	ok(t, err)
	eq(t, l.MaxLifetimeS, 0, "not sent")
	eq(t, l.NoEnd, false, "not sent")
	if l.FreeSandbox != nil {
		t.Fatal("a free sandbox that was not sent")
	}
	eq(t, l.Limits.Sandboxes, 10, "the rest as before")
}

func TestEveryFieldOfTheFreeSandboxViewIsReadAndEachMayBeAbsent(t *testing.T) {
	f, c := setup(t)
	f.freeSandbox = freeSandboxView(12.5, someUUID)
	l, err := c.Sandboxes.Limits(bg)
	ok(t, err)
	fs := l.FreeSandbox
	if fs == nil || fs.Reason != nil || fs.Size == nil || fs.SandboxID == nil {
		t.Fatalf("free sandbox %+v", fs)
	}
	eq(t, fs.Available, true, "available")
	eq(t, *fs.Size, redu.SandboxSize{VCPUs: 1, MemoryMB: 1024}, "size")
	eq(t, fs.HoursPerMonth, 50.0, "hours a month")
	eq(t, fs.HoursUsed, 12.5, "hours used")
	eq(t, fs.HoursLeft, 37.5, "hours left")
	eq(t, fs.Month, time.Now().UTC().Format("2006-01"), "month")
	eq(t, fs.ResetsAt, freeNextMonth(), "resets at")
	eq(t, *fs.SandboxID, someUUID, "the live one")
	eq(t, fs.Counted, freeCountedText, "what counts, in redu's words")
	eq(t, fs.AtLimit, freeAtLimitText, "what happens at the limit, in redu's words")
	eq(t, fs.MaxLifetimeS, 2592000, "its own longest life: 30 days")
	// no live free sandbox: sandbox_id null
	f.freeSandbox = freeSandboxView(0, nil)
	l, err = c.Sandboxes.Limits(bg)
	ok(t, err)
	if l.FreeSandbox == nil || l.FreeSandbox.SandboxID != nil {
		t.Fatalf("a free sandbox with none live: %+v", l.FreeSandbox)
	}
	// every field may be absent, one by one and all at once: the rest still reads
	for k := range freeSandboxView(1, someUUID) {
		view := freeSandboxView(1, someUUID)
		delete(view, k)
		f.freeSandbox = view
		l, err = c.Sandboxes.Limits(bg)
		ok(t, err)
		if l.FreeSandbox == nil || l.FreeSandbox.HoursLeft+l.FreeSandbox.HoursUsed == 0 {
			t.Fatalf("without %s: %+v", k, l.FreeSandbox)
		}
	}
	f.freeSandbox = map[string]any{}
	l, err = c.Sandboxes.Limits(bg)
	ok(t, err)
	if l.FreeSandbox == nil || *l.FreeSandbox != (redu.FreeSandboxLimits{}) {
		t.Fatalf("an empty free_sandbox: %+v", l.FreeSandbox)
	}
	eq(t, l.MaxLifetimeS, 2592000, "the account's own beside it")
}

// -- codes ----------------------------------------------------------------------------------------------------------

func TestTheNineCodesOfNoEndAndTheFreeSandboxAreRedusAnswers(t *testing.T) {
	// each constant, the code it is (the and answers), and its status there
	codes := []struct {
		got, want string
		status    int
	}{
		{redu.CodeNoEndNeedsCard, "no_end_needs_card", 403},
		{redu.CodeNoEndUnavailable, "no_end_unavailable", 503},
		{redu.CodeFreeSandboxOptions, "free_sandbox_options", 403},
		{redu.CodeFreeSandboxMCPOnly, "free_sandbox_mcp_only", 403},
		{redu.CodeFreeSandboxExists, "free_sandbox_exists", 403},
		{redu.CodeFreeSandboxCreating, "free_sandbox_creating", 409},
		{redu.CodeFreeSandboxHoursUsed, "free_sandbox_hours_used", 402},
		{redu.CodeFreeSandboxSize, "free_sandbox_size", 403},
		{redu.CodeFreeSandboxUnavailable, "free_sandbox_unavailable", 403},
	}
	eq(t, len(codes), 9, "nine codes")
	answers := map[string]int{}
	for _, a := range []fakeAnswer{ansNoEndNeedsCard, ansNoEndUnavailable, ansFreeOptions, ansFreeMCPOnly, ansFreeExists(someUUID),
		ansFreeCreating("sandbox-create-" + someUUID), ansFreeHoursUsed(), ansFreeNotResizable, ansFreeUnavailable, ansFreeNoEnd, ansFreeNoMaxSpend} {
		answers[a.Code] = a.Status
	}
	seen := map[string]bool{}
	for _, c := range codes {
		eq(t, c.got, c.want, c.want)
		eq(t, redu.IsSandboxAnswerCode(c.got), true, c.want+" is redu's own answer")
		eq(t, answers[c.got], c.status, c.want+"'s status in the fake")
		seen[c.got] = true
	}
	eq(t, len(seen), 9, "nine different codes")
	// a known negative, so a check that takes every code cannot pass
	eq(t, redu.IsSandboxAnswerCode("rate_limited"), false, "rate_limited is not a sandbox route's answer")
	eq(t, redu.EndLost, "lost", "a lost sandbox with no end's end reason")
}

func TestAnEndedSandboxReadsTheEndReasonLost(t *testing.T) {
	f, c := setup(t)
	lost := f.addEnded("proj-a", time.Minute, func(s map[string]any) { s["end_reason"] = redu.EndLost })
	e, err := c.Sandboxes.GetEnded(bg, lost["id"].(string))
	ok(t, err)
	if e.EndReason == nil || *e.EndReason != "lost" {
		t.Fatalf("end reason %v", e.EndReason)
	}
	page, err := c.Sandboxes.ListEnded(bg, nil)
	ok(t, err)
	if len(page.Sandboxes) != 1 || page.Sandboxes[0].EndReason == nil || *page.Sandboxes[0].EndReason != redu.EndLost {
		t.Fatalf("ended page %+v", page)
	}
}
