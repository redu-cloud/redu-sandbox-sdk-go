package redu_test

// Snapshots, a create from one, and forks (the API of 20 Nov 2026), against the fake redu.

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func TestRequestKindsOfSnapshotsAndForks(t *testing.T) {
	u := "11111111-1111-4111-8111-111111111111"
	eq(t, redu.RequestKindOf("sandbox-snapshot-"+u), redu.RequestSnapshot, "take")
	eq(t, redu.RequestKindOf("SANDBOX-SNAPSHOT-"+strings.ToUpper(u)), redu.RequestSnapshot, "take, any case")
	eq(t, redu.RequestKindOf("sandbox-snapshot-delete-"+u+"-"+u), redu.RequestDeleteSnapshot, "delete")
	eq(t, redu.RequestKindOf("sandbox-fork-"+u), redu.RequestFork, "fork")
	eq(t, redu.RequestKindOf("sandbox-snapshot-get-"+u+"-"+u), redu.RequestKind(""), "a read's id is no request")
	eq(t, redu.RequestKindOf("sandbox-snapshots-proj-"+u), redu.RequestKind(""), "the list's id is no request")
	eq(t, redu.RequestLimits[redu.RequestSnapshot], 40*time.Minute, "take limit")
	eq(t, redu.RequestLimits[redu.RequestDeleteSnapshot], 30*time.Minute, "delete limit")
	eq(t, redu.RequestLimits[redu.RequestFork], 45*time.Minute, "fork limit")
}

// -- take ----------------------------------------------------------------------------------------------------------

func TestTakeSnapshot(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{Name: "before-upgrade"}, nil)
	ok(t, err)
	eq(t, *sn.Name, "before-upgrade", "name")
	eq(t, sn.SandboxID, sb.ID, "sandbox_id")
	eq(t, sn.Template, "ubuntu-node", "template")
	eq(t, sn.Status, redu.SnapshotAvailable, "status")
	eq(t, *sn.VCPUs, 1, "vcpus")
	eq(t, *sn.MemoryMB, 1024, "memory_mb")
	eq(t, *sn.DiskGB, 4, "disk_gb")
	if sn.ID == "" || sn.SizeBytes == nil || *sn.SizeBytes <= 0 || sn.CreatedAt == nil {
		t.Fatalf("snapshot %+v", sn)
	}
	r := f.last()
	eq(t, r.path, "/v1/sandboxes/"+sb.ID+"/snapshots", "path")
	eq(t, r.raw, `{"name":"before-upgrade"}`, "body")
	eq(t, r.header.Get("Idempotency-Key"), "", "no key unless given")

	unnamed, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, &redu.CreateOptions{IdempotencyKey: "take-1"})
	ok(t, err)
	if unnamed.Name != nil {
		t.Fatalf("name %v", *unnamed.Name)
	}
	eq(t, f.last().raw, `{}`, "an empty body")
	eq(t, f.last().header.Get("Idempotency-Key"), "take-1", "a given key is sent")
	_, err = c.Sandboxes.TakeSnapshot(bg, "", redu.SnapshotInput{}, nil)
	if err == nil {
		t.Fatal("an empty id was taken")
	}
}

func TestTakeSnapshotPendingIsWaitedOn(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.snapshot = 2
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	eq(t, sn.SandboxID, sb.ID, "the snapshot after the wait")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-snapshot-`))), 3, "request reads")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/snapshots$`))), 1, "takes")

	f.pendingRead.snapshot = 2
	got, p, err := c.Sandboxes.StartTakeSnapshot(bg, sb.ID, redu.SnapshotInput{Name: "b"}, nil)
	ok(t, err)
	if got != nil || p == nil {
		t.Fatalf("want a pending take, got %+v %+v", got, p)
	}
	eq(t, p.WorkflowID, "sandbox-snapshot-"+sb.ID, "workflow id: one take per sandbox")
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestSnapshot, "kind")
	// a second take while the first runs
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeSnapshotInProgress, "code")
	if !strings.Contains(e.Hint, "/v1/sandboxes/requests/"+p.WorkflowID) {
		t.Fatalf("hint %q", e.Hint)
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Kind, redu.RequestSnapshot, "kind")
	eq(t, *st.Snapshot.Name, "b", "the taken snapshot")
	if st.Sandbox != nil {
		t.Fatal("a take is no sandbox")
	}
}

func TestTakeSnapshotRefusals(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.nextSnapshotFailure = &ansSnapshotSandboxBusy
	_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeSnapshotSandboxBusy, "busy")
	eq(t, e.Hint, ansSnapshotSandboxBusy.Hint, "hint")

	_, err = c.Sandboxes.Suspend(bg, sb.ID, nil)
	ok(t, err)
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSnapshotNotPossible, "a suspended sandbox")
	_, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	ok(t, err)

	f.snapshotMax = 1
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeSnapshotLimitReached, "limit")
	eq(t, e.Status, 409, "limit status")

	theirs := f.addSandbox("proj-b", nil)
	_, err = c.Sandboxes.TakeSnapshot(bg, theirs.ID, redu.SnapshotInput{}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's sandbox")
}

func TestSnapshotNotTakenAndOutcomeUnknownAreToldApart(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	takes := regexp.MustCompile(`/snapshots$`)
	f.nextSnapshotFailure = &ansSnapshotNotTaken
	_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	notTaken := refusal(t, err)
	eq(t, notTaken.Status, 503, "status")
	eq(t, notTaken.Code, redu.CodeSnapshotNotTaken, "not taken")
	eq(t, redu.IsCode(err, redu.CodeSnapshotOutcomeUnknown), false, "not taken is not unknown")
	eq(t, len(f.requestsTo("POST", takes)), 1, "a 503 of redu's is not sent again")

	f.nextSnapshotFailure = &ansSnapshotOutcomeUnknown
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	unknown := refusal(t, err)
	eq(t, unknown.Status, 503, "status")
	eq(t, unknown.Code, redu.CodeSnapshotOutcomeUnknown, "unknown")
	eq(t, redu.IsCode(err, redu.CodeSnapshotNotTaken), false, "unknown is not not taken")
	if !strings.Contains(unknown.Hint, "Wait a few minutes before you take another") {
		t.Fatalf("hint %q", unknown.Hint)
	}
	eq(t, len(f.requestsTo("POST", takes)), 2, "not sent again")
	if redu.CodeSnapshotNotTaken == redu.CodeSnapshotOutcomeUnknown {
		t.Fatal("one code for both")
	}
}

// A 503 of redu's own after a 202 is how the request ended: never read again as an answer that did not come
// (sandboxAnswerCodes), which would wait out the request's whole limit.
func TestSnapshotAndForkFailuresAfter202AreReturnedAtOnce(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	// bounded, so that a code read as "no answer" fails as a wait_timeout here rather than waiting 40 minutes
	bounded := &redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 2 * time.Second}}
	for _, a := range []*fakeAnswer{&ansSnapshotOutcomeUnknown, &ansSnapshotNotTaken} {
		before := len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`)))
		f.pendingRead.snapshot = 1
		f.nextSnapshotFailure = a
		_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, bounded)
		e := refusal(t, err)
		eq(t, e.Code, a.Code, "code")
		eq(t, e.WorkflowID, "sandbox-snapshot-"+sb.ID, "workflow id")
		eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`)))-before, 2, "one 202 read, then the outcome")
	}
	f.pendingRead.fork = 1
	f.nextForkFailure = &ansForkNoRoom
	_, err := c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{}, bounded)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeForkNoRoom, "fork_no_room")
	eq(t, e.Status, 503, "status")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-fork-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

func TestLostSnapshotAnswerIsNeverSentAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "POST", path: regexp.MustCompile(`/snapshots$`), dropAfter: true})
	_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/snapshots$`))), 1, "one take sent")
	// the take was done, so the list shows it: list before taking another
	list, err := c.Sandboxes.ListSnapshots(bg)
	ok(t, err)
	eq(t, len(list), 1, "the lost answer's snapshot")
}

func TestSnapshotWaitTimeoutSaysNotToTakeAnother(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.snapshot = 1000
	_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, &redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 20 * time.Millisecond}})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	eq(t, e.WorkflowID, "sandbox-snapshot-"+sb.ID, "workflow id")
	if !strings.Contains(e.Hint, "do not take another") {
		t.Fatalf("hint %q", e.Hint)
	}
}

// -- list, get, delete ---------------------------------------------------------------------------------------------

func TestListAndGetSnapshots(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	a, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{Name: "a"}, nil)
	ok(t, err)
	b, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{Name: "b"}, nil)
	ok(t, err)
	theirs := f.addSandbox("proj-b", nil)
	other := f.addSnapshot("proj-b", theirs.ID, "available")

	list, err := c.Sandboxes.ListSnapshots(bg)
	ok(t, err)
	eq(t, len(list), 2, "only the caller's")
	eq(t, list[0].ID, a.ID, "oldest first")
	eq(t, list[1].ID, b.ID, "then the next")
	eq(t, f.last().path, "/v1/sandboxes/snapshots", "path")

	got, err := c.Sandboxes.GetSnapshot(bg, b.ID)
	ok(t, err)
	eq(t, *got.Name, "b", "name")
	eq(t, f.last().path, "/v1/sandboxes/snapshots/"+b.ID, "path")
	_, err = c.Sandboxes.GetSnapshot(bg, other.ID)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, redu.CodeSnapshotNotFound, "another account's snapshot")

	n := f.seenCount()
	if _, err := c.Sandboxes.GetSnapshot(bg, ""); err == nil {
		t.Fatal("an empty snapshot id was taken")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestSnapshotReadsThatAnswer202AreAskedAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	sn := f.addSnapshot("proj-a", sb.ID, "available")
	f.pendingRead.snapshots = 2
	list, err := c.Sandboxes.ListSnapshots(bg)
	ok(t, err)
	eq(t, len(list), 1, "listed")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/snapshots$`))), 3, "list reads")
	f.pendingRead.snapshotGet = 1
	got, err := c.Sandboxes.GetSnapshot(bg, sn.ID)
	ok(t, err)
	eq(t, got.ID, sn.ID, "read")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`))), 0, "a read's 202 is not a request")

	f.pendingRead.snapshots = 3
	_, err = c.Sandboxes.ListSnapshots(bg)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeStillPending, "still pending after three")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-snapshots-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

func TestDeleteSnapshot(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	ok(t, c.Sandboxes.DeleteSnapshot(bg, sn.ID, nil))
	r := f.last()
	eq(t, r.method, "DELETE", "method")
	eq(t, r.path, "/v1/sandboxes/snapshots/"+sn.ID, "path")
	eq(t, r.raw, "", "no body")
	list, err := c.Sandboxes.ListSnapshots(bg)
	ok(t, err)
	eq(t, len(list), 0, "gone")
	err = c.Sandboxes.DeleteSnapshot(bg, sn.ID, nil)
	eq(t, refusal(t, err).Code, redu.CodeSnapshotNotFound, "deleted already")

	sn2, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	f.pendingRead.snapshotDelete = 2
	ok(t, c.Sandboxes.DeleteSnapshot(bg, sn2.ID, nil))
	reads := f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-snapshot-delete-`))
	eq(t, len(reads), 3, "request reads")
	_, err = c.Sandboxes.GetSnapshot(bg, sn2.ID)
	eq(t, refusal(t, err).Code, redu.CodeSnapshotNotFound, "gone after the wait")

	sn3, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	f.pendingRead.snapshotDelete = 1
	p, err := c.Sandboxes.StartDeleteSnapshot(bg, sn3.ID)
	ok(t, err)
	if p == nil || !strings.HasPrefix(p.WorkflowID, "sandbox-snapshot-delete-"+sn3.ID+"-") {
		t.Fatalf("pending %+v", p)
	}
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestDeleteSnapshot, "kind")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Done, true, "done")
	eq(t, st.Kind, redu.RequestDeleteSnapshot, "kind")
}

func TestDeleteASnapshotStillBeingTaken(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	sn := f.addSnapshot("proj-a", sb.ID, redu.SnapshotCreating)
	err := c.Sandboxes.DeleteSnapshot(bg, sn.ID, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeSnapshotDeleting, "code")
	f.pendingRead.snapshotDelete = 1
	err = c.Sandboxes.DeleteSnapshot(bg, sn.ID, nil)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeSnapshotDeleting, "the delete's outcome")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-snapshot-delete-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
}

// -- create from a snapshot ----------------------------------------------------------------------------------------

func TestCreateFromASnapshot(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	made, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: sn.ID, Name: "from-snap"}, nil)
	ok(t, err)
	eq(t, made.FromSnapshot, sn.ID, "from_snapshot")
	eq(t, made.Template, sn.Template, "the snapshot's template")
	if made.ID == sb.ID {
		t.Fatal("not a new sandbox")
	}
	b := bodyOf(t, f.last())
	eq(t, b["snapshot"].(string), sn.ID, "snapshot sent")
	if _, has := b["template"]; has {
		t.Fatal("a template was sent with the snapshot")
	}
	eq(t, len(b), 2, "fields sent")

	got, err := c.Sandboxes.Get(bg, made.ID)
	ok(t, err)
	eq(t, got.FromSnapshot, sn.ID, "read back")
	eq(t, got.ForkedFrom, "", "not a fork")
}

func TestCreateNeedsExactlyOneOfTemplateAndSnapshot(t *testing.T) {
	f, c := setup(t)
	n := f.seenCount()
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Snapshot: randomUUID()}, nil)
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("both were taken: %v", err)
	}
	_, _, err = c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Name: "x"}, nil)
	if err == nil {
		t.Fatal("neither was taken")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestCreateFromASnapshotRefusals(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: randomUUID()}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, redu.CodeSnapshotNotFound, "no such snapshot")

	creating := f.addSnapshot("proj-a", sb.ID, redu.SnapshotCreating)
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: creating.ID}, nil)
	e = refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, redu.CodeSnapshotUnavailable, "not available yet")

	theirs := f.addSandbox("proj-b", nil)
	other := f.addSnapshot("proj-b", theirs.ID, redu.SnapshotAvailable)
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: other.ID}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSnapshotNotFound, "another account's snapshot")

	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: "not-a-uuid"}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "a snapshot id is a UUID")

	// the server that keeps it is full: 503 after the 202, answered at once
	ready := f.addSnapshot("proj-a", sb.ID, redu.SnapshotAvailable)
	f.pendingRead.create = 1
	f.nextCreateFailure = &ansSnapshotServerUnavailable
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: ready.ID},
		&redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 2 * time.Second}})
	e = refusal(t, err)
	eq(t, e.Status, 503, "status")
	eq(t, e.Code, redu.CodeSnapshotServerUnavailable, "server unavailable")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-create-`))), 2, "one 202 read, then the outcome")
}

// -- fork ----------------------------------------------------------------------------------------------------------

func TestFork(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	parent := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	cp, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{
		Name: "copy", TimeoutS: 600, Env: map[string]string{"A": "1"}, MaxSpend: 1.5,
	}, nil)
	ok(t, err)
	eq(t, cp.ForkedFrom, parent.ID, "forked_from")
	eq(t, cp.Template, parent.Template, "the original's template")
	eq(t, cp.Public, true, "public when the original is")
	eq(t, *cp.Name, "copy", "name")
	eq(t, *cp.MaxSpend, 1.5, "its own cap")
	if cp.ID == parent.ID {
		t.Fatal("the copy has the original's id")
	}
	r := f.last()
	eq(t, r.path, "/v1/sandboxes/"+parent.ID+"/fork", "path")
	eq(t, r.raw, `{"name":"copy","timeout_s":600,"env":{"A":"1"},"max_spend":1.5}`, "body")
	eq(t, r.header.Get("Idempotency-Key"), "", "no key unless given")

	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, &redu.CreateOptions{IdempotencyKey: "fork-1"})
	ok(t, err)
	eq(t, f.last().raw, `{}`, "an empty body")
	eq(t, f.last().header.Get("Idempotency-Key"), "fork-1", "a given key is sent")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 3, "the original and two copies")
}

func TestForkPendingIsWaitedOn(t *testing.T) {
	f, c := setup(t)
	parent := f.addSandbox("proj-a", nil)
	f.pendingRead.fork = 2
	cp, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
	ok(t, err)
	eq(t, cp.ForkedFrom, parent.ID, "the copy after the wait")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-fork-`))), 3, "request reads")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/fork$`))), 1, "forks")

	f.pendingRead.fork = 1
	got, p, err := c.Sandboxes.StartFork(bg, parent.ID, redu.ForkInput{Name: "later"}, nil)
	ok(t, err)
	if got != nil || p == nil {
		t.Fatalf("want a pending fork, got %+v %+v", got, p)
	}
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestFork, "kind")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Kind, redu.RequestFork, "kind")
	eq(t, *st.Sandbox.Name, "later", "the copy")
	eq(t, st.Sandbox.ForkedFrom, parent.ID, "forked_from")
}

func TestForkRefusals(t *testing.T) {
	f, c := setup(t)
	parent := f.addSandbox("proj-a", nil)
	for _, a := range []*fakeAnswer{&ansForkNotNow, &ansForkUnsupported, &ansForkNoRoom} {
		before := len(f.requestsTo("POST", regexp.MustCompile(`/fork$`)))
		f.nextForkFailure = a
		_, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
		e := refusal(t, err)
		eq(t, e.Status, a.Status, a.Code+" status")
		eq(t, e.Code, a.Code, "code")
		eq(t, e.Hint, a.Hint, a.Code+" hint")
		eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/fork$`)))-before, 1, a.Code+": not sent again")
	}
	eq(t, redu.CodeForkNotNow, "fork_not_now", "constant")
	eq(t, redu.CodeForkUnsupported, "fork_unsupported", "constant")

	_, err := c.Sandboxes.Suspend(bg, parent.ID, nil)
	ok(t, err)
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_running", "a suspended original")
	theirs := f.addSandbox("proj-b", nil)
	_, err = c.Sandboxes.Fork(bg, theirs.ID, redu.ForkInput{}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's")
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{TimeoutS: 30}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "a lifetime under a minute")
}

func TestLostForkAnswerIsNeverSentAgain(t *testing.T) {
	f, c := setup(t)
	parent := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "POST", path: regexp.MustCompile(`/fork$`), dropAfter: true})
	_, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/fork$`))), 1, "one fork sent")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 2, "the original and the one copy")
}

func TestForkWaitTimeoutSaysNotToForkAgain(t *testing.T) {
	f, c := setup(t)
	parent := f.addSandbox("proj-a", nil)
	f.pendingRead.fork = 1000
	_, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, &redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 20 * time.Millisecond}})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-fork-") || !strings.Contains(e.Hint, "Do not fork the sandbox again") {
		t.Fatalf("workflow id %q, hint %q", e.WorkflowID, e.Hint)
	}
}

// -- the request read's wait -----------------------------------------------------------------------------------

// GET /v1/sandboxes/requests/{workflow_id} holds a read of a request still running for up to about 10 s, and a
// POST up to about 40 s: one HTTP request must outlast both.
func TestDefaultRequestTimeoutOutlastsRedusWaits(t *testing.T) {
	if redu.DefaultRequestTimeout < 40*time.Second+30*time.Second {
		t.Fatalf("DefaultRequestTimeout %s is not well above redu's waits (10 s on a request read, 40 s on a POST)", redu.DefaultRequestTimeout)
	}
}

// A request read that redu holds (the fake waits before it answers) is waited for, not cut and read again.
func TestAHeldRequestReadIsWaitedFor(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.snapshot = 1
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`), delay: 300 * time.Millisecond})
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	eq(t, sn.SandboxID, sb.ID, "the snapshot")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`))), 2, "the held read answered 202, then the result")
}

// A wait never runs past its own WaitTimeout. redu holds a read of a request still running for up to about 10 s
// before it answers 202, so a read that was not cut at the wait's end ran a wait of
// 200 ms for as long as redu held the read. Here each read is held 2 s.
func TestAWaitEndsAtItsTimeoutWhileARequestReadIsHeld(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.snapshot = 1000
	f.inject(injection{method: "GET", path: regexp.MustCompile(`^/v1/sandboxes/requests/`), times: 10, delay: 2 * time.Second})
	start := time.Now()
	_, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{},
		&redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 200 * time.Millisecond}})
	took := time.Since(start)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	eq(t, e.WorkflowID, "sandbox-snapshot-"+sb.ID, "workflow id")
	if !strings.Contains(e.Hint, "do not take another") {
		t.Fatalf("hint %q", e.Hint)
	}
	if took > time.Second {
		t.Fatalf("a wait of 200 ms took %s: the held read ran it past its timeout", took)
	}

	// WaitForRequest itself; the caller's own context still ends a wait as canceled
	wf := "sandbox-snapshot-" + sb.ID
	start = time.Now()
	_, err = c.Sandboxes.WaitForRequest(bg, wf, 200*time.Millisecond)
	eq(t, refusal(t, err).Code, redu.CodeWaitTimeout, "code")
	if took := time.Since(start); took > time.Second {
		t.Fatalf("WaitForRequest of 200 ms took %s", took)
	}
	cctx, cancel := context.WithTimeout(bg, 200*time.Millisecond)
	defer cancel()
	_, err = c.Sandboxes.WaitForRequest(cctx, wf, time.Minute)
	eq(t, refusal(t, err).Code, redu.CodeCanceled, "the caller's context")
}

// -- an earlier request's stored answer --------------------------------------------------------------------------

// replayed is redu's answer to a POST that repeats an Idempotency-Key: redu keeps the first
// 2xx answer per key and credential for 24 hours, whatever the route or the body, and answers it again with
// "Idempotent-Replayed: true" without running the route.
func replayed(status int, body any) *fakeResp {
	return &fakeResp{status: status, json: body, headers: map[string]string{"Idempotent-Replayed": "true"}}
}

// A call sent with a key used before for another request gets that request's answer, and does nothing. Handed back
// as this call's result, a create's sandbox would be "the copy" of a fork (and deleting the copy deletes the
// original), another sandbox's snapshot "the snapshot" of a take, and a plain sandbox "the restore" of a snapshot.
func TestAnEarlierRequestsStoredAnswerIsNeverThisCallsResult(t *testing.T) {
	f, c := setup(t)
	parent := f.addSandbox("proj-a", nil)
	other := f.addSandbox("proj-a", nil)
	plain, err := c.Sandboxes.Get(bg, parent.ID)
	ok(t, err)
	otherCopy, err := c.Sandboxes.Fork(bg, other.ID, redu.ForkInput{}, nil)
	ok(t, err)
	otherSnap, err := c.Sandboxes.TakeSnapshot(bg, other.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	snap, err := c.Sandboxes.TakeSnapshot(bg, parent.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	key := &redu.CreateOptions{IdempotencyKey: "job-1"}
	refused := func(err error, what string) {
		t.Helper()
		e := refusal(t, err)
		eq(t, e.Code, redu.CodeUnexpectedAnswer, what)
		// a stored answer marked as one says for certain that this call did nothing
		if !strings.Contains(e.Hint, "Idempotency-Key") || !strings.Contains(e.Hint, "this call did nothing") {
			t.Fatalf("%s: hint %q", what, e.Hint)
		}
	}
	forks := regexp.MustCompile(`/fork$`)
	takes := regexp.MustCompile(`/snapshots$`)
	creates := regexp.MustCompile(`^/v1/sandboxes$`)

	f.inject(injection{method: "POST", path: forks, respond: replayed(201, plain)})
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	refused(err, "a fork answered with a create's sandbox (the original itself)")
	// not marked as a stored answer: refused all the same, without saying that nothing was done
	f.inject(injection{method: "POST", path: forks, respond: &fakeResp{status: 201, json: plain}})
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "an unmarked answer that is not a copy")
	if !strings.Contains(e.Hint, "Idempotency-Key") || strings.Contains(e.Hint, "did nothing") {
		t.Fatalf("hint %q", e.Hint)
	}
	f.inject(injection{method: "POST", path: forks, respond: replayed(201, otherCopy)})
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	refused(err, "a fork answered with a copy of another sandbox")
	f.inject(injection{method: "POST", path: takes, respond: replayed(201, otherSnap)})
	_, err = c.Sandboxes.TakeSnapshot(bg, parent.ID, redu.SnapshotInput{}, key)
	refused(err, "a take answered with another sandbox's snapshot")
	f.inject(injection{method: "POST", path: takes, respond: replayed(201, plain)})
	_, err = c.Sandboxes.TakeSnapshot(bg, parent.ID, redu.SnapshotInput{}, key)
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "a take answered with a sandbox (it has no sandbox_id)")
	f.inject(injection{method: "POST", path: creates, respond: replayed(201, plain)})
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: snap.ID}, key)
	refused(err, "a create from a snapshot answered with a sandbox not made from it")
	f.inject(injection{method: "POST", path: creates, respond: replayed(201, otherCopy)})
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, key)
	refused(err, "a create from a template answered with a fork's copy")

	// a stored 202: another kind of request's workflow, or another sandbox's take, is never followed as this one's
	reads := func() int { return len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`))) }
	before := reads()
	f.inject(injection{method: "POST", path: forks, respond: replayed(202, pendingBody("sandbox-create-"+randomUUID(), "x"))})
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	refused(err, "a fork answered with a create's 202")
	f.inject(injection{method: "POST", path: takes, respond: replayed(202, pendingBody("sandbox-snapshot-"+other.ID, "x"))})
	_, err = c.Sandboxes.TakeSnapshot(bg, parent.ID, redu.SnapshotInput{}, key)
	refused(err, "a take answered with another sandbox's take")
	f.inject(injection{method: "POST", path: creates, respond: replayed(202, pendingBody("sandbox-fork-"+randomUUID(), "x"))})
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, key)
	refused(err, "a create answered with a fork's 202")
	eq(t, reads()-before, 0, "no other request was followed")

	// a stored 202 of an earlier fork of another sandbox: its outcome is a copy of that one, never this fork's
	f.pendingRead.fork = 1
	_, p, err := c.Sandboxes.StartFork(bg, other.ID, redu.ForkInput{}, nil)
	ok(t, err)
	f.inject(injection{method: "POST", path: forks, respond: replayed(202, pendingBody(p.WorkflowID, "x"))})
	_, err = c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "the outcome of another sandbox's fork")
	eq(t, e.WorkflowID, p.WorkflowID, "workflow id")
	// and of an earlier create from a template: its sandbox is not made from the snapshot asked for
	f.pendingRead.create = 1
	_, pc, err := c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	f.inject(injection{method: "POST", path: creates, respond: replayed(202, pendingBody(pc.WorkflowID, "x"))})
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: snap.ID}, key)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "the outcome of another create")
	eq(t, e.WorkflowID, pc.WorkflowID, "workflow id")

	// the same request repeated under its own key gets its own stored answer, as before
	cp, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
	ok(t, err)
	f.inject(injection{method: "POST", path: forks, respond: replayed(201, cp)})
	again, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, key)
	ok(t, err)
	eq(t, again.ID, cp.ID, "the stored copy of this sandbox")
	f.inject(injection{method: "POST", path: takes, respond: replayed(201, snap)})
	sameSnap, err := c.Sandboxes.TakeSnapshot(bg, strings.ToUpper(parent.ID), redu.SnapshotInput{}, key)
	ok(t, err)
	eq(t, sameSnap.ID, snap.ID, "the stored snapshot of this sandbox, its id in any case")
}

// A create from a template answered with the stored 201 of a snapshot's take or of a public name's add, an earlier
// request that sent the same Idempotency-Key (redu answers it again, whatever the route), is
// not a sandbox. Both carry an id, and neither is made from a snapshot or a fork, so a check by from_snapshot and
// forked_from alone takes them as the new sandbox: the caller would then run commands in, or delete, a sandbox
// that is not there.
func TestACreateFromATemplateRefusesAStoredSnapshotOrPublicName(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	snap, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	name, err := c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
	ok(t, err)
	key := &redu.CreateOptions{IdempotencyKey: "job-1"}
	creates := regexp.MustCompile(`^/v1/sandboxes$`)
	for _, stored := range []struct {
		what string
		body any
	}{{"a snapshot", snap}, {"a public name", name}} {
		f.inject(injection{method: "POST", path: creates, respond: replayed(201, stored.body)})
		got, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, key)
		if err == nil {
			t.Fatalf("%s was handed back as the new sandbox: %+v", stored.what, got)
		}
		e := refusal(t, err)
		eq(t, e.Code, redu.CodeUnexpectedAnswer, stored.what)
		if !strings.Contains(e.Hint, "this call did nothing") {
			t.Fatalf("%s: hint %q", stored.what, e.Hint)
		}
		if len(e.Details) == 0 {
			t.Fatalf("%s: the answer is not in Details", stored.what)
		}
		f.inject(injection{method: "POST", path: creates, respond: replayed(201, stored.body)})
		_, _, err = c.Sandboxes.StartCreate(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, key)
		eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, stored.what+" (StartCreate)")
	}
	// a sandbox made from a template, stored under the key, is still the create's own answer
	mine, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	f.inject(injection{method: "POST", path: creates, respond: replayed(201, mine)})
	again, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, key)
	ok(t, err)
	eq(t, again.ID, mine.ID, "the stored sandbox of this create")
}
