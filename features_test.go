package redu_test

// The routes of the API of 20 Nov 2026, against the fake redu: extend, pause, suspend and resume, files, and background
// commands.

import (
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func TestRequestKindsOfTheNewRoutes(t *testing.T) {
	u := "11111111-1111-4111-8111-111111111111"
	eq(t, redu.RequestKindOf("sandbox-extend-"+u+"-"+u), redu.RequestExtend, "extend")
	eq(t, redu.RequestKindOf("sandbox-state-"+u), redu.RequestStateChange, "state")
	eq(t, redu.RequestLimits[redu.RequestExtend], 10*time.Minute, "extend limit")
	eq(t, redu.RequestLimits[redu.RequestStateChange], 35*time.Minute, "state limit")
}

// -- extend ------------------------------------------------------------------------------------------------------

func TestExtend(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	before := sb.ExpiresAt
	x, err := c.Sandboxes.Extend(bg, sb.ID, 7200, nil)
	ok(t, err)
	eq(t, x.ID, sb.ID, "id")
	eq(t, *x.PreviousExpiresAt, before, "previous_expires_at")
	eq(t, x.Extended, true, "extended")
	eq(t, x.Capped, false, "capped")
	if x.MaxExpiresAt == nil || x.ExpiresAt == nil || *x.ExpiresAt <= before {
		t.Fatalf("no later end: %+v", x)
	}
	r := f.last()
	eq(t, r.raw, `{"timeout_s":7200}`, "body")
	eq(t, r.header.Get("Idempotency-Key"), "", "no key")
}

func TestExtendShorterKeepsTheEndAndPast30DaysIsCapped(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	short, err := c.Sandboxes.Extend(bg, sb.ID, 60, nil)
	ok(t, err)
	eq(t, short.Extended, false, "extended")
	eq(t, *short.ExpiresAt, sb.ExpiresAt, "end kept")
	long, err := c.Sandboxes.Extend(bg, sb.ID, 2592000, nil)
	ok(t, err)
	eq(t, long.Capped, true, "capped")
	eq(t, *long.ExpiresAt, *long.MaxExpiresAt, "end at the 30 days")
}

func TestExtendSendsAGivenKey(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Extend(bg, sb.ID, 600, &redu.ExtendOptions{IdempotencyKey: "keep-1"})
	ok(t, err)
	eq(t, f.last().header.Get("Idempotency-Key"), "keep-1", "key")
}

func TestExtendPending(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingState.extend = 2
	x, err := c.Sandboxes.Extend(bg, sb.ID, 3600, nil)
	ok(t, err)
	eq(t, x.ID, sb.ID, "id after the wait")
	f.pendingState.extend = 1
	got, p, err := c.Sandboxes.StartExtend(bg, sb.ID, 3600, nil)
	ok(t, err)
	if got != nil || p == nil || !strings.HasPrefix(p.WorkflowID, "sandbox-extend-") {
		t.Fatalf("want a pending extend, got %+v %+v", got, p)
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Kind, redu.RequestExtend, "kind")
	eq(t, st.Extended.ID, sb.ID, "extended")
}

func TestExtendRefusals(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Extend(bg, sb.ID, 2592001, nil)
	eq(t, refusal(t, err).Code, "validation_error", "past 30 days")
	theirs := f.addSandbox("proj-b", nil)
	_, err = c.Sandboxes.Extend(bg, theirs.ID, 600, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's")
	f.pendingRead.delete = 5
	_, err = c.Sandboxes.StartDelete(bg, sb.ID)
	ok(t, err)
	_, err = c.Sandboxes.Extend(bg, sb.ID, 600, nil)
	e := refusal(t, err)
	eq(t, e.Status, 409, "status")
	eq(t, e.Code, "sandbox_deleting", "code")
}

func TestExtendLostAnswerIsNotSentAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "POST", path: regexp.MustCompile(`/extend$`), dropAfter: true})
	_, err := c.Sandboxes.Extend(bg, sb.ID, 600, nil)
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/extend$`))), 1, "one request")
}

// -- pause, suspend, resume --------------------------------------------------------------------------------------

func TestPause(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	r, err := c.Sandboxes.Pause(bg, sb.ID, nil)
	ok(t, err)
	eq(t, r.ID, sb.ID, "id")
	eq(t, r.Action, "pause", "action")
	eq(t, r.Status, "paused", "status")
	eq(t, r.Already, false, "already")
	eq(t, *r.ExpiresAt, sb.ExpiresAt, "expires_at")
	last := f.last()
	eq(t, last.path, "/v1/sandboxes/"+sb.ID+"/pause", "path")
	eq(t, last.raw, "", "no body")
	eq(t, last.header.Get("Idempotency-Key"), "", "no key")
	again, err := c.Sandboxes.Pause(bg, sb.ID, nil)
	ok(t, err)
	eq(t, again.Already, true, "already")
	_, err = c.Sandboxes.Exec(bg, sb.ID, redu.ExecInput{Command: "true"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_not_running", "a paused sandbox runs no commands")
	eq(t, e.Ran, redu.RanNo, "ran")
}

func TestSuspendResumeFromDisk(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	r, err := c.Sandboxes.Suspend(bg, sb.ID, nil)
	ok(t, err)
	eq(t, r.Status, "suspended", "suspended")
	_, err = c.Sandboxes.Pause(bg, sb.ID, nil)
	eq(t, refusal(t, err).Code, "sandbox_suspended", "no pause while suspended")
	r, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	ok(t, err)
	eq(t, r.Status, "running", "running")
	eq(t, r.From, "disk", "from")
	r, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	ok(t, err)
	eq(t, r.Already, true, "already")
}

func TestACommandResumesASuspendedSandbox(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Suspend(bg, sb.ID, nil)
	ok(t, err)
	out, err := c.Sandboxes.Exec(bg, sb.ID, redu.ExecInput{Command: "true"}, nil)
	ok(t, err)
	eq(t, out.Resumed, true, "resumed")
	eq(t, *out.DurationMs, 12.5, "duration with a fraction")
}

func TestCannotSuspendAndResumeUnavailable(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.cannotSuspend = true
	_, err := c.Sandboxes.Suspend(bg, sb.ID, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_cannot_suspend", "code")
	if e.Hint == "" {
		t.Fatal("no hint")
	}
	_, err = c.Sandboxes.Suspend(bg, sb.ID, nil)
	ok(t, err)
	f.resumeUnavailable = true
	_, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	eq(t, refusal(t, err).Code, "sandbox_resume_unavailable", "code")
}

func TestStatePendingAndBusy(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingState.state = 3
	r, p, err := c.Sandboxes.StartSuspend(bg, sb.ID)
	ok(t, err)
	if r != nil || p == nil {
		t.Fatalf("want a pending suspend, got %+v %+v", r, p)
	}
	eq(t, p.WorkflowID, "sandbox-state-"+sb.ID, "workflow id")
	_, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_state_busy", "busy")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	eq(t, st.Kind, redu.RequestStateChange, "kind")
	eq(t, st.State.Status, "suspended", "state")
	f.pendingState.state = 1
	r, err = c.Sandboxes.Resume(bg, sb.ID, nil)
	ok(t, err)
	eq(t, r.From, "disk", "waited resume")
}

func TestStateFailureAfter202(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Suspend(bg, sb.ID, nil)
	ok(t, err)
	f.pendingState.state = 1
	_, err = c.Sandboxes.Pause(bg, sb.ID, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_suspended", "code")
	eq(t, e.WorkflowID, "sandbox-state-"+sb.ID, "workflow id")
}

func TestCloseTerminalOnAPausedSandbox(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	_, err := c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil)
	ok(t, err)
	_, err = c.Sandboxes.Pause(bg, id, nil)
	ok(t, err)
	closed, err := c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalNotStopped, "terminal")
	eq(t, closed.Stopped, false, "stopped")
}

// -- files -------------------------------------------------------------------------------------------------------

func TestReadFile(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	data := []byte{0, 1, 2, 255, 254, 10, 13}
	f.putFileOf(sb.ID, "/root/a b?.bin", data)
	got, err := c.Sandboxes.ReadFile(bg, sb.ID, "/root/a b?.bin")
	ok(t, err)
	if !bytes.Equal(got, data) {
		t.Fatalf("got %v", got)
	}
	r := f.last()
	eq(t, r.query.Get("path"), "/root/a b?.bin", "path")
	eq(t, r.header.Get("Range"), "", "no range")
	f.putFileOf(sb.ID, "/e", []byte{})
	empty, err := c.Sandboxes.ReadFile(bg, sb.ID, "/e")
	ok(t, err)
	eq(t, len(empty), 0, "empty file")
}

func TestReadFileRefusals(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.ReadFile(bg, sb.ID, "/nope")
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, "file_not_found", "code")
	f.fileReadMax = 4
	f.putFileOf(sb.ID, "/big", []byte("0123456789"))
	_, err = c.Sandboxes.ReadFile(bg, sb.ID, "/big")
	e = refusal(t, err)
	eq(t, e.Status, 413, "status")
	eq(t, e.Code, "file_too_large", "code")
	if !strings.Contains(e.Message, "10 bytes") {
		t.Fatalf("no size in %q", e.Message)
	}
	n := f.seenCount()
	for _, bad := range []string{"root/a", "/a\x00b", "/" + strings.Repeat("a", 4096)} {
		if _, err := c.Sandboxes.ReadFile(bg, sb.ID, bad); err == nil {
			t.Fatalf("%q was taken", bad)
		}
	}
	eq(t, f.seenCount(), n, "nothing sent for a bad path")
}

func TestReadFileRange(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.putFileOf(sb.ID, "/f", []byte("0123456789"))
	r, err := c.Sandboxes.ReadFileRange(bg, sb.ID, "/f", 2, 3)
	ok(t, err)
	eq(t, f.last().header.Get("Range"), "bytes=2-4", "range")
	eq(t, string(r.Data), "234", "data")
	eq(t, r.Offset, int64(2), "offset")
	eq(t, r.Next, int64(5), "next")
	eq(t, r.Size, int64(10), "size")
	tail, err := c.Sandboxes.ReadFileRange(bg, sb.ID, "/f", 7, 0)
	ok(t, err)
	eq(t, f.last().header.Get("Range"), "bytes=7-", "open range")
	eq(t, string(tail.Data), "789", "tail")
	f.fileReadMax = 4
	short, err := c.Sandboxes.ReadFileRange(bg, sb.ID, "/f", 0, 8)
	ok(t, err)
	eq(t, string(short.Data), "0123", "capped part")
	eq(t, short.Next, int64(4), "next of a capped part")
	_, err = c.Sandboxes.ReadFileRange(bg, sb.ID, "/f", 10, 0)
	e := refusal(t, err)
	eq(t, e.Status, 416, "status")
	eq(t, e.Code, "range_not_satisfiable", "code")
}

func TestReadLargeFile(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.fileReadMax = 4
	data := make([]byte, 23)
	for i := range data {
		data[i] = byte(i * 7 % 256)
	}
	f.putFileOf(sb.ID, "/big.bin", data)
	var buf bytes.Buffer
	n, err := c.Sandboxes.ReadLargeFile(bg, sb.ID, "/big.bin", &buf, nil)
	ok(t, err)
	eq(t, n, int64(23), "bytes written")
	if !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("got %v", buf.Bytes())
	}
	var ranges []string
	for _, r := range f.requestsTo("GET", regexp.MustCompile(`/files$`)) {
		ranges = append(ranges, r.header.Get("Range"))
	}
	eq(t, strings.Join(ranges, " "), "bytes=0-8388607 bytes=4-8388611 bytes=8-8388615 bytes=12-8388619 bytes=16-8388623 bytes=20-8388627", "ranges")
}

func TestReadFileRangesWithAnUnknownSize(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.unknownSize = true
	f.putFileOf(sb.ID, "/f", []byte("abcdefghij"))
	var parts []string
	err := c.Sandboxes.ReadFileRanges(bg, sb.ID, "/f", &redu.FileReadOptions{Offset: 1, ChunkBytes: 4}, func(p *redu.FileRange) error {
		eq(t, p.Size, int64(-1), "unknown size")
		parts = append(parts, string(p.Data))
		return nil
	})
	ok(t, err)
	eq(t, strings.Join(parts, ","), "bcde,fghi,j", "parts")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/files$`))), 4, "reads, the last a 416")

	stop := errors.New("enough")
	err = c.Sandboxes.ReadFileRanges(bg, sb.ID, "/f", &redu.FileReadOptions{ChunkBytes: 2}, func(*redu.FileRange) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("fn's error not returned: %v", err)
	}

	f.putFileOf(sb.ID, "/e", []byte{})
	var buf bytes.Buffer
	n, err := c.Sandboxes.ReadLargeFile(bg, sb.ID, "/e", &buf, nil)
	ok(t, err)
	eq(t, n, int64(0), "an empty file")
}

func TestWriteFile(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	data := []byte{0, 200, 13, 10, 0}
	w, err := c.Sandboxes.WriteFile(bg, sb.ID, "/root/x/y.bin", data, &redu.WriteFileOptions{Mode: "755"})
	ok(t, err)
	eq(t, w.Path, "/root/x/y.bin", "path")
	eq(t, w.Bytes, int64(5), "bytes")
	r := f.last()
	eq(t, r.method, "PUT", "method")
	eq(t, r.header.Get("Content-Type"), "application/octet-stream", "content type")
	eq(t, r.query.Get("mode"), "755", "mode")
	got := f.fileOf(sb.ID, "/root/x/y.bin")
	if !bytes.Equal(got.data, data) || got.mode != "755" {
		t.Fatalf("written %+v", got)
	}
	n := f.seenCount()
	for _, bad := range []string{"rwx", "99", "07777"} {
		if _, err := c.Sandboxes.WriteFile(bg, sb.ID, "/t", []byte("x"), &redu.WriteFileOptions{Mode: bad}); err == nil {
			t.Fatalf("mode %q was taken", bad)
		}
	}
	if _, err := c.Sandboxes.WriteFile(bg, sb.ID, "/big", make([]byte, redu.FileWriteMaxBytes+1), nil); err == nil {
		t.Fatal("a file over the limit was taken")
	}
	eq(t, f.seenCount(), n, "nothing sent")
	eq(t, redu.FileWriteMaxBytes, 12517376, "limit")
	w, err = c.Sandboxes.WriteFile(bg, sb.ID, "/big", make([]byte, redu.FileWriteMaxBytes), nil)
	ok(t, err)
	eq(t, w.Bytes, int64(redu.FileWriteMaxBytes), "the limit itself")
	w, err = c.Sandboxes.WriteFile(bg, sb.ID, "/empty", nil, nil)
	ok(t, err)
	eq(t, w.Bytes, int64(0), "an empty file")
}

func TestFileOnAPausedSandbox(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Pause(bg, sb.ID, nil)
	ok(t, err)
	_, err = c.Sandboxes.WriteFile(bg, sb.ID, "/a", []byte("x"), nil)
	eq(t, refusal(t, err).Code, "sandbox_not_running", "code")
}

// -- background commands -----------------------------------------------------------------------------------------

func TestStartCommand(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Argv: []string{"npm", "run", "build"}, Cwd: "/app", TimeoutMs: 600000}, nil)
	ok(t, err)
	eq(t, cmd.Status, redu.CommandRunning, "status")
	eq(t, cmd.Cmdline, "npm run build", "cmdline")
	eq(t, cmd.Attempts, 1, "attempts")
	if !strings.HasPrefix(cmd.IdempotencyKey, "sdk-") {
		t.Fatalf("key %q", cmd.IdempotencyKey)
	}
	r := f.last()
	eq(t, r.raw, `{"argv":["npm","run","build"],"cwd":"/app","timeout_ms":600000}`, "body")
	eq(t, r.header.Get("Idempotency-Key"), cmd.IdempotencyKey, "key sent")
	n := f.seenCount()
	if _, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{}, nil); err == nil {
		t.Fatal("neither argv nor command was taken")
	}
	if _, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Argv: []string{"a"}, Command: "a"}, nil); err == nil {
		t.Fatal("both argv and command were taken")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestStartCommandLostAnswerSameKey(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.inject(injection{method: "POST", path: regexp.MustCompile(`/commands$`), dropAfter: true})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "sleep 100"}, nil)
	ok(t, err)
	eq(t, cmd.Attempts, 2, "attempts")
	eq(t, f.commandsStarted, 1, "started once")
	keys := map[string]bool{}
	for _, r := range f.requestsTo("POST", regexp.MustCompile(`/commands$`)) {
		keys[r.header.Get("Idempotency-Key")] = true
	}
	eq(t, len(keys), 1, "one key")

	f.startPlans = append(f.startPlans, []startStep{{pending: true}, {}})
	cmd, err = c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "true"}, nil)
	ok(t, err)
	eq(t, cmd.Attempts, 2, "a 202 pending is sent again")
	eq(t, f.commandsStarted, 2, "started once more")
}

func TestStartCommandBusyAndNotStarted(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	for i := 0; i < 16; i++ {
		_, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "sleep " + string(rune('a'+i))}, nil)
		ok(t, err)
	}
	before := len(f.requestsTo("POST", regexp.MustCompile(`/commands$`)))
	_, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "one more"}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 429, "status")
	eq(t, e.Code, "sandbox_busy", "code")
	eq(t, e.Ran, redu.RanNo, "ran")
	reqs := f.requestsTo("POST", regexp.MustCompile(`/commands$`))[before:]
	eq(t, len(reqs), 2, "a new key once")
	if reqs[0].header.Get("Idempotency-Key") == reqs[1].header.Get("Idempotency-Key") {
		t.Fatal("the same key twice")
	}

	other := f.addSandbox("proj-a", nil)
	f.startPlans = append(f.startPlans, []startStep{{answer: &ansNotStarted}})
	_, err = c.Sandboxes.StartCommand(bg, other.ID, redu.CommandInput{Command: "true"}, &redu.ExecOptions{IdempotencyKey: "mine-1"})
	e = refusal(t, err)
	eq(t, e.Code, "exec_not_started", "code")
	eq(t, e.Ran, redu.RanNo, "ran")
	eq(t, e.IdempotencyKey, "mine-1", "key")
	_, err = c.Sandboxes.Pause(bg, other.ID, nil)
	ok(t, err)
	_, err = c.Sandboxes.StartCommand(bg, other.ID, redu.CommandInput{Command: "true"}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_running", "paused")
}

func TestGetCommand(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "hello\n", stderr: "warn\n"}, {stdout: "bye\n", exit: intp(3)}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	o1, err := c.Sandboxes.GetCommand(bg, sb.ID, cmd.ID, &redu.GetCommandOptions{WaitMs: 1000})
	ok(t, err)
	eq(t, f.last().query.Get("wait_ms"), "1000", "wait_ms")
	eq(t, o1.Stdout, "hello\n", "stdout")
	eq(t, o1.Stderr, "warn\n", "stderr")
	eq(t, o1.StdoutNext, int64(6), "next")
	eq(t, o1.Command.Status, redu.CommandRunning, "running")
	eq(t, *o1.Command.PID, 4242, "pid")
	o2, err := c.Sandboxes.GetCommand(bg, sb.ID, cmd.ID, &redu.GetCommandOptions{StdoutOffset: o1.StdoutNext, StderrOffset: o1.StderrNext})
	ok(t, err)
	eq(t, f.last().query.Get("stdout_offset"), "6", "offset sent")
	eq(t, o2.Stdout, "bye\n", "stdout")
	eq(t, o2.Command.Status, redu.CommandExited, "exited")
	eq(t, *o2.Command.ExitCode, 3, "exit code")
	eq(t, *o2.Command.DurationMs, 1234.5, "duration with a fraction")
	eq(t, o2.Command.StdoutBytes, int64(10), "stdout bytes")
}

func TestListCommandsAndNotFound(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	a, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "a"}, nil)
	ok(t, err)
	b, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "b"}, nil)
	ok(t, err)
	list, err := c.Sandboxes.ListCommands(bg, sb.ID)
	ok(t, err)
	eq(t, len(list), 2, "two")
	eq(t, list[0].ID, a.ID, "first")
	eq(t, list[1].ID, b.ID, "second")
	_, err = c.Sandboxes.GetCommand(bg, sb.ID, "6d0f2c1e-0000-4000-8000-000000000000", nil)
	e := refusal(t, err)
	eq(t, e.Status, 404, "status")
	eq(t, e.Code, "command_not_found", "code")
}

func TestStopCommand(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	a, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "sleep 1000"}, nil)
	ok(t, err)
	stopped, err := c.Sandboxes.StopCommand(bg, sb.ID, a.ID, "")
	ok(t, err)
	eq(t, f.last().query.Get("signal"), "TERM", "TERM by default")
	eq(t, stopped.Status, redu.CommandExited, "status")
	eq(t, *stopped.Signal, 15, "signal")
	b, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "sleep 1000"}, nil)
	ok(t, err)
	killed, err := c.Sandboxes.StopCommand(bg, sb.ID, b.ID, redu.SignalKill)
	ok(t, err)
	eq(t, *killed.Signal, 9, "KILL")
	if _, err := c.Sandboxes.StopCommand(bg, sb.ID, b.ID, "STOP"); err == nil {
		t.Fatal("STOP was taken")
	}
}

func TestFollowCommand(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "a"}, {}, {stdout: "b", stderr: "e"}, {stdout: "c", exit: intp(0)}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	var outs []string
	end, err := c.Sandboxes.FollowCommand(bg, sb.ID, cmd.ID, nil, func(o *redu.CommandOutput) error {
		outs = append(outs, o.Stdout)
		return nil
	})
	ok(t, err)
	eq(t, strings.Join(outs, ","), "a,b,c", "outputs")
	eq(t, end.Status, redu.CommandExited, "ended")
	reads := f.requestsTo("GET", regexp.MustCompile(`/commands/[^/]+$`))
	eq(t, len(reads), 4, "reads")
	eq(t, reads[0].query.Get("wait_ms"), "20000", "wait_ms")
	eq(t, reads[3].query.Get("stdout_offset"), "2", "offset")
}

func TestWaitForCommandReadsOnWhileMore(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.maxOutputBytes = 3
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "0123456789", exit: intp(0)}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	end, err := c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, nil)
	ok(t, err)
	eq(t, end.Stdout, "0123456789", "stdout")
	eq(t, *end.Command.ExitCode, 0, "exit code")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/commands/[^/]+$`))), 4, "reads")
}

func TestWaitForCommandCountsLostOutput(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.keepBytes = 4
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "abcdefgh", stderr: "xy", exit: intp(1)}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	end, err := c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, nil)
	ok(t, err)
	eq(t, end.Stdout, "efgh", "stdout kept")
	eq(t, end.StdoutLost, int64(4), "stdout lost")
	eq(t, end.Stderr, "xy", "stderr")
	eq(t, end.StderrLost, int64(0), "stderr lost")
}

func TestALostCommand(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "x", lost: "ConnectionError: the sandbox went away"}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	end, err := c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, nil)
	ok(t, err)
	eq(t, end.Command.Status, redu.CommandLost, "lost")
	if end.Command.Error == nil || !strings.Contains(*end.Command.Error, "went away") {
		t.Fatalf("error %v", end.Command.Error)
	}
}

func TestFollowCommandTimeout(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	script := []commandStep{{stdout: "a"}}
	for i := 0; i < 8; i++ {
		script = append(script, commandStep{})
	}
	f.commandScripts = append(f.commandScripts, append(script, commandStep{exit: intp(0)}))
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	_, err = c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, &redu.FollowOptions{Timeout: time.Nanosecond})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	eq(t, string(e.Details), `{"stderr_offset":0,"stdout_offset":1}`, "offsets to follow on from")
	eq(t, f.last().query.Get("wait_ms"), "", "no wait once the time is up")
}

func TestAReadOfACommandThatDropsIsReadAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/commands/`), drop: true})
	o, err := c.Sandboxes.GetCommand(bg, sb.ID, cmd.ID, nil)
	ok(t, err)
	eq(t, o.Command.ID, cmd.ID, "id")
}

func TestFollowCommandTimeoutBoundsEachReadToTheTimeLeft(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	// a quiet command that runs on past the follow's time (the fake answers each read at once)
	var script []commandStep
	for i := 0; i < 2000; i++ {
		script = append(script, commandStep{})
	}
	f.commandScripts = append(f.commandScripts, append(script, commandStep{exit: intp(0)}))
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	_, err = c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, &redu.FollowOptions{Timeout: 50 * time.Millisecond})
	eq(t, refusal(t, err).Code, redu.CodeWaitTimeout, "code")
	reads := f.requestsTo("GET", regexp.MustCompile(`/commands/[^/]+$`))
	if len(reads) == 0 {
		t.Fatal("no reads")
	}
	for _, r := range reads {
		w, _ := strconv.Atoi(r.query.Get("wait_ms"))
		if w > 50 {
			t.Fatalf("a read waited %d ms with 50 ms left to follow", w)
		}
	}
}

func TestABusyReadIsReadAgainAndTheFollowGoesOn(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.commandScripts = append(f.commandScripts, []commandStep{{stdout: "a"}, {stdout: "b", exit: intp(0)}})
	cmd, err := c.Sandboxes.StartCommand(bg, sb.ID, redu.CommandInput{Command: "x"}, nil)
	ok(t, err)
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/commands/[^/]+$`), respond: &fakeResp{status: 429, json: map[string]any{
		"error": map[string]any{
			"code": "sandbox_busy", "message": "Too many of your commands are running or being waited on at once.",
			"hint": "Retry in a moment, or wait on fewer commands at once (wait_ms).",
		},
	}}})
	end, err := c.Sandboxes.WaitForCommand(bg, sb.ID, cmd.ID, nil)
	ok(t, err)
	eq(t, end.Stdout, "ab", "stdout")
	eq(t, *end.Command.ExitCode, 0, "exit code")
}
