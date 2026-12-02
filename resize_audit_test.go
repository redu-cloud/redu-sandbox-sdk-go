package redu_test

// The routes of the API of 21 Nov 2026, against the fake redu: a create's size and private
// network, resize, and the audit log with its iterator and its hash chain check. testdata/audit-chain.json was
// written by Python with the sandbox service's own hash; every redu sandbox SDK checks the same records.

import (
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

type auditFixture struct {
	Records   []string  `json:"records"`
	Canonical []*string `json:"canonical"`
	Hashes    []string  `json:"hashes"`
	Withheld  []int     `json:"withheld"`
}

func loadAuditFixture(t *testing.T) auditFixture {
	t.Helper()
	b, err := os.ReadFile("testdata/audit-chain.json")
	ok(t, err)
	var fx auditFixture
	ok(t, json.Unmarshal(b, &fx))
	if len(fx.Records) != 9 {
		t.Fatalf("the fixture has %d records", len(fx.Records))
	}
	return fx
}

// fixtureEvents are the fixture's records as AuditLog hands them out: each decoded, with its own text in Raw.
func fixtureEvents(t *testing.T, texts []string) []redu.AuditEvent {
	t.Helper()
	out := make([]redu.AuditEvent, len(texts))
	for i, raw := range texts {
		ok(t, json.Unmarshal([]byte(raw), &out[i]))
		out[i].Raw = json.RawMessage(raw)
	}
	return out
}

// -- create: size and private network ---------------------------------------------------------------------------

func TestCreateSendsTheSizeAndNetworkAndReadsThemBack(t *testing.T) {
	f, c := setup(t)
	net := f.addNetwork("proj-a", true)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", VCPUs: 2, MemoryMB: 2048, DiskGB: 8, NetworkID: strings.ToUpper(net)}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"template":"ubuntu-node","vcpus":2,"memory_mb":2048,"disk_gb":8,"network_id":"`+strings.ToUpper(net)+`"}`, "body")
	eq(t, *sb.VCPUs, 2, "vcpus")
	eq(t, *sb.MemoryMB, 2048, "memory_mb")
	eq(t, *sb.DiskGB, 8, "disk_gb")
	eq(t, sb.NetworkID, net, "network_id, lowercased")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, *got.VCPUs, 2, "read back")
	eq(t, got.NetworkID, net, "network read back")
}

func TestCreateWithoutASizeSendsNothingMoreAndHasTheTemplatesSize(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"template":"ubuntu-node"}`, "body")
	eq(t, *sb.VCPUs, 1, "vcpus")
	eq(t, *sb.MemoryMB, 1024, "memory_mb")
	eq(t, *sb.DiskGB, 4, "disk_gb")
	eq(t, sb.NetworkID, "", "no network")
}

func TestCreateRefusesASizeWithASnapshotAndPublicWithANetworkBeforeSending(t *testing.T) {
	f, c := setup(t)
	n := f.seenCount()
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: randomUUID(), VCPUs: 2}, nil)
	if err == nil || !strings.Contains(err.Error(), "snapshot's size") {
		t.Fatalf("got %v", err)
	}
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Public: true, NetworkID: f.addNetwork("proj-a", true)}, nil)
	if err == nil || !strings.Contains(err.Error(), "Public or NetworkID") {
		t.Fatalf("got %v", err)
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestCreateSizesOutsideTheBoundsAreRedusValidationErrors(t *testing.T) {
	_, c := setup(t)
	for _, tc := range []struct {
		in   redu.CreateSandboxInput
		want string
	}{
		{redu.CreateSandboxInput{Template: "ubuntu-node", VCPUs: 5}, "vcpus is 1 to 4"},
		{redu.CreateSandboxInput{Template: "ubuntu-node", MemoryMB: 3000}, "memory_mb is one of 1024, 2048, 4096, 8192"},
		{redu.CreateSandboxInput{Template: "ubuntu-node", DiskGB: 11}, "disk_gb is 1 to 10"},
		{redu.CreateSandboxInput{Template: "ubuntu-node", NetworkID: "not-a-uuid"}, "network_id is the id of one of your private networks (see GET /v1/private_networks)"},
	} {
		_, err := c.Sandboxes.Create(bg, tc.in, nil)
		e := refusal(t, err)
		eq(t, e.Status, 400, "status")
		eq(t, e.Code, "validation_error", "code")
		eq(t, e.Message, tc.want, "message")
	}
}

func TestCreateNetworkAndSizeRefusalsAreSentOnce(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NetworkID: f.addNetwork("proj-b", true)}, nil)
	eq(t, refusal(t, err).Code, redu.CodeNetworkNotFound, "another account's network")
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", NetworkID: f.addNetwork("proj-a", false)}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeNetworkUnusable, "no IPv4 subnet")
	eq(t, e.Status, 409, "status")
	f.sizeUnsupported = true
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", VCPUs: 4}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSizeUnsupported, "size")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))), 3, "each sent once")
}

// -- resize -------------------------------------------------------------------------------------------------------

func TestResize(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.VCPUs, s.MemoryMB, s.DiskGB = intp(1), intp(1024), intp(4) })
	r, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"vcpus":2}`, "only the field given")
	eq(t, f.last().header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	eq(t, r.ID, sb.ID, "id")
	eq(t, *r.VCPUs, 2, "vcpus")
	eq(t, *r.DiskGB, 4, "disk unchanged")
	eq(t, r.Resize.From, redu.SandboxSize{VCPUs: 1, MemoryMB: 1024}, "from")
	eq(t, r.Resize.To, redu.SandboxSize{VCPUs: 2, MemoryMB: 1024}, "to")
	eq(t, r.Price.BusyPerHour, 0.088, "price at the new size")
	r, err = c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{MemoryMB: 2048}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"memory_mb":2048}`, "memory only")
	eq(t, r.Resize.To, redu.SandboxSize{VCPUs: 2, MemoryMB: 2048}, "to")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, *got.MemoryMB, 2048, "read back")
}

func TestResizePendingIsWaitedOnAndStartResizeHandsItBack(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	eq(t, redu.RequestKindOf("sandbox-resize-"+sb.ID), redu.RequestResize, "kind")
	eq(t, redu.RequestLimits[redu.RequestResize], 20*time.Minute, "limit")
	f.pendingRead.resize = 2
	r, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 4, MemoryMB: 4096}, nil)
	ok(t, err)
	eq(t, r.Resize.To, redu.SandboxSize{VCPUs: 4, MemoryMB: 4096}, "to")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/sandbox-resize-`+sb.ID+`$`))), 3, "two 202s, then the end")
	f.pendingRead.resize = 1
	r, p, err := c.Sandboxes.StartResize(bg, sb.ID, redu.ResizeInput{VCPUs: 1})
	ok(t, err)
	if r != nil || p == nil || p.WorkflowID != "sandbox-resize-"+sb.ID {
		t.Fatalf("got %+v %+v", r, p)
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if !st.Done || st.Kind != redu.RequestResize || st.Resized == nil || *st.Resized.VCPUs != 1 {
		t.Fatalf("state %+v", st)
	}
}

func TestResizeNeedsAField(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Resize(bg, randomUUID(), redu.ResizeInput{}, nil)
	if err == nil {
		t.Fatal("no error")
	}
	eq(t, f.seenCount(), 0, "nothing sent")
}

func TestResizeRefusals(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.resizeOff = true
	_, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, nil)
	eq(t, refusal(t, err).Code, redu.CodeResizeNotAvailable, "not available")
	f.resizeOff = false
	f.pendingRead.resize = 5
	_, _, err = c.Sandboxes.StartResize(bg, sb.ID, redu.ResizeInput{VCPUs: 2})
	ok(t, err)
	_, err = c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 3}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeResizeBusy, "busy")
	if !strings.Contains(e.Hint, "sandbox-resize-"+sb.ID) {
		t.Fatalf("hint %q", e.Hint)
	}
	other := f.addSandbox("proj-a", nil)
	f.sizeChanges[other.ID] = 100
	_, err = c.Sandboxes.Resize(bg, other.ID, redu.ResizeInput{VCPUs: 2}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 429, "limit status")
	eq(t, e.Code, redu.CodeResizeLimitReached, "limit")
	f.row(other.ID).deleting = true
	_, err = c.Sandboxes.Resize(bg, other.ID, redu.ResizeInput{VCPUs: 2}, nil)
	eq(t, refusal(t, err).Code, "sandbox_ending", "ending")
	_, err = c.Sandboxes.Resize(bg, f.addSandbox("proj-a", nil).ID, redu.ResizeInput{MemoryMB: 9000}, nil)
	e = refusal(t, err)
	eq(t, e.Message, "memory_mb is 1024 to 8192", "bounds")
	for _, a := range []fakeAnswer{ansResizeOutOfRange, ansResizeRefused, ansQuota} {
		a := a
		f.nextResizeFailure = &a
		_, err = c.Sandboxes.Resize(bg, f.addSandbox("proj-a", nil).ID, redu.ResizeInput{VCPUs: 2}, nil)
		e = refusal(t, err)
		eq(t, e.Code, a.Code, "code")
		eq(t, e.Status, a.Status, "status")
	}
}

func TestResize502sAreRedusAnswersReturnedAtOnce(t *testing.T) {
	f, c := setup(t)
	for _, a := range []fakeAnswer{ansResizeFailed, ansResizeIncomplete, ansResizeOutcomeUnknown} {
		a := a
		sb := f.addSandbox("proj-a", nil)
		f.nextResizeFailure = &a
		_, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, nil)
		eq(t, refusal(t, err).Code, a.Code, "at once")
		f.nextResizeFailure = &a
		f.pendingRead.resize = 1
		before := len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))
		// a short wait: a 502 taken for a lost answer would be read again until the wait's end
		_, err = c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, &redu.WaitOptions{WaitTimeout: 2 * time.Second})
		e := refusal(t, err)
		eq(t, e.Code, a.Code, "at the request's end")
		eq(t, e.WorkflowID, "sandbox-resize-"+sb.ID, "workflow id")
		eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))-before, 2, "the 202, then the failure: never read again")
	}
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/resize$`))), 6, "each resize sent once")
}

func TestResizeWaitTimeoutSaysNotToResizeAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.resize = 100000
	_, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2}, &redu.WaitOptions{WaitTimeout: 30 * time.Millisecond})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	if !strings.Contains(e.Hint, "resize_busy") {
		t.Fatalf("hint %q", e.Hint)
	}
}

// -- the audit log ------------------------------------------------------------------------------------------------

func TestAuditLogPage(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records...)
	page, err := c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Limit: 50})
	ok(t, err)
	q := f.last().query
	eq(t, q.Get("limit"), "50", "limit")
	eq(t, q.Has("kind"), false, "no kind")
	eq(t, len(page.Events), 9, "events")
	eq(t, page.NextSince, int64(9), "next_since")
	eq(t, page.More, false, "more")
	for i, e := range page.Events {
		eq(t, string(e.Raw), fx.Records[i], "each record's own text, byte for byte")
	}
	first := page.Events[0]
	eq(t, first.Seq, int64(1), "seq")
	eq(t, first.TNs, int64(1763700000124456792), "t_ns, whole past 2^53")
	eq(t, first.Prev, redu.AuditChainStart, "prev of seq 1")
	eq(t, first.H, fx.Hashes[0], "h")
	eq(t, first.Kind, "sandbox.claim", "kind")
	eq(t, first.Trust, "host", "trust")
	w := page.Events[3]
	eq(t, w.Withheld, "platform_detail", "withheld")
	eq(t, w.H, fx.Hashes[3], "a withheld record's h")
	eq(t, w.Prev, fx.Hashes[2], "and prev")
	eq(t, *w.At, "2025-11-21T04:40:00.123Z", "at")
}

func TestAuditLogKinds(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records...)
	page, err := c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Kinds: []string{"exec", "file.write"}})
	ok(t, err)
	eq(t, strings.Join(f.last().query["kind"], "|"), "exec,file.write", "one value, comma-separated")
	var kinds []string
	for _, e := range page.Events {
		kinds = append(kinds, e.Kind)
	}
	eq(t, strings.Join(kinds, " "), "exec.request exec.result file.write", "kinds")
	n := f.seenCount()
	_, err = c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Kinds: []string{"exec", ""}})
	if err == nil {
		t.Fatal("an empty kind was sent")
	}
	_, err = c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Since: -1})
	if err == nil {
		t.Fatal("a negative since was sent")
	}
	eq(t, f.seenCount(), n, "nothing sent")
	_, err = c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Kinds: []string{"Exec"}})
	eq(t, refusal(t, err).Code, "validation_error", "redu's own check")
}

func TestAuditLogRereadsA202ADropAndTooManyLogReads(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records[:2]...)
	auditPath := regexp.MustCompile(`/audit$`)
	f.pendingRead.auditLog = 1
	f.inject(injection{method: "GET", path: auditPath, times: 1, drop: true})
	page, err := c.Sandboxes.AuditLog(bg, sb.ID, nil)
	ok(t, err)
	eq(t, len(page.Events), 2, "events")
	eq(t, len(f.requestsTo("GET", auditPath)), 3, "a drop, a 202, the page")
	a := ansAuditLogReads
	busy := func(after string) *fakeResp {
		return &fakeResp{status: 429, headers: map[string]string{"Retry-After": after},
			json: map[string]any{"error": map[string]any{"code": a.Code, "message": a.Message, "hint": a.Hint}}}
	}
	f.inject(injection{method: "GET", path: auditPath, times: 1, respond: busy("1")})
	start := time.Now()
	_, err = c.Sandboxes.AuditLog(bg, sb.ID, nil)
	ok(t, err)
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("read again after %v: the Retry-After was not waited out", time.Since(start))
	}
	f.inject(injection{method: "GET", path: auditPath, times: 3, respond: busy("0")})
	_, err = c.Sandboxes.AuditLog(bg, sb.ID, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeTooManyLogReads, "after three tries")
	eq(t, e.Status, 429, "status")
}

func TestAuditLogUnreadableIsReturnedAtOnce(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	a := ansEventLogUnreadable
	auditPath := regexp.MustCompile(`/audit$`)
	f.inject(injection{method: "GET", path: auditPath, times: 1, respond: &fakeResp{status: 502,
		json: map[string]any{"error": map[string]any{"code": a.Code, "message": a.Message, "hint": a.Hint}}}})
	_, err := c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Since: 7})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeEventLogUnreadable, "code")
	eq(t, e.Hint, a.Hint, "redu's hint")
	eq(t, len(f.requestsTo("GET", auditPath)), 1, "read once")
	_, err = c.Sandboxes.AuditLog(bg, f.addSandbox("proj-b", nil).ID, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's sandbox")
}

func TestEachAuditEventFollowsNextSinceToTheEnd(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records...)
	var got []string
	next, err := c.Sandboxes.EachAuditEvent(bg, sb.ID, &redu.AuditLogOptions{Limit: 4}, func(e *redu.AuditEvent) error {
		got = append(got, string(e.Raw))
		return nil
	})
	ok(t, err)
	eq(t, strings.Join(got, "\n"), strings.Join(fx.Records, "\n"), "every record once, in order, as it was written")
	eq(t, next, int64(9), "where to read on from")
	var sinces []string
	for _, r := range f.requestsTo("GET", regexp.MustCompile(`/audit$`)) {
		sinces = append(sinces, r.query.Get("since"))
	}
	eq(t, strings.Join(sinces, ","), ",4,8", "pages from 0, 4 and 8")

	// a stretch of other kinds: an empty page that says more is followed
	f.auditScan = 3
	var seqs []int64
	_, err = c.Sandboxes.EachAuditEvent(bg, sb.ID, &redu.AuditLogOptions{Kinds: []string{"rule"}}, func(e *redu.AuditEvent) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	ok(t, err)
	if len(seqs) != 1 || seqs[0] != 9 {
		t.Fatalf("seqs %v", seqs)
	}
}

func TestEachAuditEventNeverLoopsOnARepeatedNextSince(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	stuck := &fakeResp{status: 200, contentType: "application/json", text: `{"events":[` + fx.Records[6] + `],"next_since":7,"more":true}`}
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/audit$`), times: 50, respond: stuck})
	calls := 0
	next, err := c.Sandboxes.EachAuditEvent(bg, sb.ID, nil, func(*redu.AuditEvent) error { calls++; return nil })
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "code")
	eq(t, calls, 1, "the first page's event once, never its repeat")
	eq(t, next, int64(7), "where to read on from")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/audit$`))), 2, "the page and its repeat: then it stops")
}

func TestEachAuditEventStopsAtFnsError(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records...)
	stop := errors.New("enough")
	seen := 0
	next, err := c.Sandboxes.EachAuditEvent(bg, sb.ID, nil, func(*redu.AuditEvent) error {
		seen++
		if seen == 3 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("fn's error not returned: %v", err)
	}
	eq(t, next, int64(2), "read on after the last event fn took")
}

func TestAuditLogAnswerThatIsNotAPage(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/audit$`), times: 1,
		respond: &fakeResp{status: 200, json: map[string]any{"events": "no", "next_since": 1}}})
	_, err := c.Sandboxes.AuditLog(bg, sb.ID, nil)
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "code")
}

// -- the chain ----------------------------------------------------------------------------------------------------

func TestVerifyAuditChainOnTheServicesOwnChain(t *testing.T) {
	fx := loadAuditFixture(t)
	r := redu.VerifyAuditChain(fixtureEvents(t, fx.Records), nil)
	if !r.OK || r.Problem != nil {
		t.Fatalf("problem %+v", r.Problem)
	}
	eq(t, r.Checked, 8, "checked")
	eq(t, r.Withheld, 1, "withheld")
	eq(t, *r.Last, redu.AuditChainLink{Seq: 9, H: fx.Hashes[8]}, "last")
}

func TestAuditCanonicalIsWhatPythonWrites(t *testing.T) {
	fx := loadAuditFixture(t)
	for i, raw := range fx.Records {
		if fx.Canonical[i] == nil {
			continue
		}
		got, err := redu.AuditCanonical([]byte(raw))
		ok(t, err)
		eq(t, got, *fx.Canonical[i], "record "+fx.Hashes[i][:8])
		h, err := redu.AuditRecordHash([]byte(raw))
		ok(t, err)
		eq(t, h, fx.Hashes[i], "hash")
	}
	if _, err := redu.AuditCanonical([]byte(`[1]`)); err == nil {
		t.Fatal("an array is not a record")
	}
}

func TestVerifyAuditChainEndToEnd(t *testing.T) {
	f, c := setup(t)
	fx := loadAuditFixture(t)
	sb := f.addSandbox("proj-a", nil)
	f.logAudit(sb.ID, fx.Records...)
	p1, err := c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Limit: 5})
	ok(t, err)
	r1 := redu.VerifyAuditChain(p1.Events, nil)
	if !r1.OK || r1.Last.Seq != 5 {
		t.Fatalf("page 1 %+v", r1)
	}
	p2, err := c.Sandboxes.AuditLog(bg, sb.ID, &redu.AuditLogOptions{Since: p1.NextSince, Limit: 5})
	ok(t, err)
	eq(t, redu.VerifyAuditChain(p2.Events, &redu.AuditChainOptions{After: r1.Last}).OK, true, "page 2 from page 1's last")
	var all []redu.AuditEvent
	_, err = c.Sandboxes.EachAuditEvent(bg, sb.ID, &redu.AuditLogOptions{Limit: 2}, func(e *redu.AuditEvent) error {
		all = append(all, *e)
		return nil
	})
	ok(t, err)
	eq(t, redu.VerifyAuditChain(all, nil).Checked, 8, "the whole log")
}

func problemOf(t *testing.T, r redu.AuditChainResult) redu.AuditChainProblem {
	t.Helper()
	if r.OK || r.Problem == nil {
		t.Fatalf("no problem found: %+v", r)
	}
	return *r.Problem
}

func TestVerifyAuditChainProblems(t *testing.T) {
	fx := loadAuditFixture(t)
	recs := func() []string { return append([]string(nil), fx.Records...) }

	changed := recs()
	changed[2] = strings.Replace(changed[2], `"exit_code":0`, `"exit_code":1`, 1)
	r := redu.VerifyAuditChain(fixtureEvents(t, changed), nil)
	p := problemOf(t, r)
	eq(t, p.Reason, redu.AuditHashMismatch, "a changed byte")
	eq(t, *p.Seq, int64(3), "at its seq")
	eq(t, p.Index, 2, "index")
	eq(t, r.Checked, 2, "checked before it")

	removed := append(recs()[:4], recs()[5:]...)
	p = problemOf(t, redu.VerifyAuditChain(fixtureEvents(t, removed), nil))
	eq(t, p.Reason, redu.AuditSeqGap, "a record removed")
	eq(t, *p.Seq, int64(6), "found 6 where 5 was due")

	prev := recs()
	prev[3] = strings.Replace(prev[3], fx.Hashes[2], strings.Repeat("f", 64), 1)
	p = problemOf(t, redu.VerifyAuditChain(fixtureEvents(t, prev), nil))
	eq(t, p.Reason, redu.AuditPrevMismatch, "a withheld record's prev")
	eq(t, *p.Seq, int64(4), "seq")

	h := recs()
	h[3] = strings.Replace(h[3], `"h":"`+fx.Hashes[3]+`"`, `"h":"`+strings.Repeat("e", 64)+`"`, 1)
	p = problemOf(t, redu.VerifyAuditChain(fixtureEvents(t, h), nil))
	eq(t, p.Reason, redu.AuditPrevMismatch, "a withheld record's changed h breaks the next prev")
	eq(t, *p.Seq, int64(5), "seq")

	later := fixtureEvents(t, fx.Records[3:])
	p = problemOf(t, redu.VerifyAuditChain(later, nil))
	eq(t, p.Reason, redu.AuditSeqGap, "a later page without After")
	if !strings.Contains(p.Message, "Since 0") {
		t.Fatalf("message %q", p.Message)
	}
	eq(t, redu.VerifyAuditChain(later, &redu.AuditChainOptions{After: &redu.AuditChainLink{Seq: 3, H: fx.Hashes[2]}}).OK, true, "with After")

	some := fixtureEvents(t, []string{fx.Records[1], fx.Records[3], fx.Records[6]})
	eq(t, problemOf(t, redu.VerifyAuditChain(some, nil)).Reason, redu.AuditSeqGap, "kinds read: the chain cannot be checked")
	r = redu.VerifyAuditChain(some, &redu.AuditChainOptions{OwnHashesOnly: true})
	eq(t, r.OK, true, "own hashes only")
	eq(t, r.Checked, 2, "checked")
	eq(t, r.Withheld, 1, "withheld")

	for _, raw := range []string{`{`, `[1,2]`, `{"seq":1}`, `{"seq":"1","h":"` + strings.Repeat("a", 64) + `"}`, `{"seq":1,"h":"` + strings.Repeat("A", 64) + `"}`} {
		eq(t, problemOf(t, redu.VerifyAuditChain([]redu.AuditEvent{{Raw: json.RawMessage(raw)}}, nil)).Reason, redu.AuditNotARecord, raw)
	}
	eq(t, problemOf(t, redu.VerifyAuditChain([]redu.AuditEvent{{Seq: 1}}, nil)).Reason, redu.AuditNotARecord, "no Raw")
}
