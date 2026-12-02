package redu_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

var execPath = regexp.MustCompile(`/exec$`)

func execSetup(t *testing.T) (*fakeRedu, *redu.Client, string) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	return f, c, sb.ID
}

func keysOf(rs []seenRequest) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.header.Get("Idempotency-Key"))
	}
	return out
}

func allSame(xs []string) bool {
	for _, x := range xs {
		if x != xs[0] {
			return false
		}
	}
	return true
}

func TestExecResultAndAKeyOnEveryCall(t *testing.T) {
	f, c, id := execSetup(t)
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "echo hi"}, nil)
	ok(t, err)
	eq(t, *r.ExitCode, 0, "exit code")
	eq(t, r.Stdout, "ran: echo hi\n", "stdout")
	eq(t, r.Attempts, 1, "attempts")
	eq(t, *r.DurationMs, 12.5, "duration")
	if r.Signal != nil {
		t.Fatal("signal")
	}
	key := f.last().header.Get("Idempotency-Key")
	if !regexp.MustCompile(`^sdk-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(key) {
		t.Fatalf("key %q", key)
	}
	eq(t, r.IdempotencyKey, key, "the outcome's key")
	b := bodyOf(t, f.last())
	eq(t, len(b), 1, "fields sent")

	_, err = c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "echo hi"}, nil)
	ok(t, err)
	if f.last().header.Get("Idempotency-Key") == key {
		t.Fatal("two calls shared a key")
	}
}

func TestExecArgvAndOptionsAreSentAsGivenWithTheCallersKey(t *testing.T) {
	f, c, id := execSetup(t)
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{
		Argv: []string{"node", "-e", "console.log(1 + 1)"}, Env: map[string]string{"A": "1"}, Cwd: "/root", Stdin: "...", TimeoutMs: 30000,
	}, &redu.ExecOptions{IdempotencyKey: "my-key"})
	ok(t, err)
	eq(t, r.IdempotencyKey, "my-key", "key")
	b := bodyOf(t, f.last())
	eq(t, len(b), 5, "fields sent")
	eq(t, b["argv"].([]any)[2].(string), "console.log(1 + 1)", "argv")
	eq(t, b["cwd"].(string), "/root", "cwd")
	eq(t, f.last().header.Get("Idempotency-Key"), "my-key", "Idempotency-Key")
}

func TestExecArgvAndCommandTogetherOrNeitherAreRefused(t *testing.T) {
	f, c, id := execSetup(t)
	n := f.seenCount()
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Argv: []string{"ls"}, Command: "ls"}, nil)
	if err == nil {
		t.Fatal("both were sent")
	}
	_, err = c.Sandboxes.Exec(bg, id, redu.ExecInput{}, nil)
	if err == nil {
		t.Fatal("neither was sent")
	}
	eq(t, f.seenCount(), n, "requests")
}

func TestExecPendingIsSentAgainWithTheSameKeyAndRunsOnce(t *testing.T) {
	f, c, id := execSetup(t)
	f.execPlans = append(f.execPlans, []execStep{{pending: true}, {pending: true}, {result: map[string]any{"stdout": "done\n"}}})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "sleep 50"}, nil)
	ok(t, err)
	eq(t, r.Stdout, "done\n", "stdout")
	eq(t, r.Attempts, 3, "attempts")
	keys := keysOf(f.requestsTo("POST", execPath))
	eq(t, len(keys), 3, "requests")
	eq(t, allSame(keys), true, "one key")
	eq(t, f.runsStarted, 1, "runs")
}

func TestExecLostConnectionAfterStartIsSentAgainWithTheSameKey(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, dropAfter: true})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
	eq(t, allSame(keysOf(f.requestsTo("POST", execPath))), true, "one key")
	eq(t, f.runsStarted, 1, "runs")
}

func TestExecProxyPageIsSentAgainWithTheSameKey(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, respond: &fakeResp{status: 502, text: "<html>Bad Gateway</html>"}})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
	eq(t, allSame(keysOf(f.requestsTo("POST", execPath))), true, "one key")
}

func TestExecNonJSON2xxGotThroughAndIsSentAgainWithTheSameKey(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, replaceAfter: &fakeResp{status: 200, text: "<html>ok</html>"}})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
	eq(t, f.runsStarted, 1, "runs")
	eq(t, allSame(keysOf(f.requestsTo("POST", execPath))), true, "one key")
}

func TestExecNonJSON2xxOnTheLastAttemptIsRanUnknown(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, replaceAfter: &fakeResp{status: 200, text: "garbled"}, times: 2})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, &redu.ExecOptions{MaxAttempts: 2})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
	if e.IdempotencyKey == "" {
		t.Fatal("no key")
	}
}

func outcomeUnknownStep() execStep { a := ansOutcomeUnknown; return execStep{answer: &a} }

func TestExecOutcomeUnknownOnceIsAskedAgain(t *testing.T) {
	f, c, id := execSetup(t)
	f.execPlans = append(f.execPlans, []execStep{outcomeUnknownStep(), {result: map[string]any{}}})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
}

func TestExecOutcomeUnknownTwiceIsRanUnknown(t *testing.T) {
	f, c, id := execSetup(t)
	f.execPlans = append(f.execPlans, []execStep{outcomeUnknownStep()})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "exec_outcome_unknown", "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
	eq(t, len(f.requestsTo("POST", execPath)), 2, "requests")
	eq(t, e.IdempotencyKey, f.last().header.Get("Idempotency-Key"), "key")
}

func TestExecResultLostRanAndIsNeverRepeated(t *testing.T) {
	f, c, id := execSetup(t)
	a := ansResultLost
	f.execPlans = append(f.execPlans, []execStep{{answer: &a}})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "exec_result_lost", "code")
	eq(t, e.Ran, redu.RanYes, "ran")
	eq(t, len(f.requestsTo("POST", execPath)), 1, "requests")
}

func TestExecNotStartedUnderOwnKeyIsTriedOnceUnderANewKey(t *testing.T) {
	f, c, id := execSetup(t)
	a := ansNotStarted
	f.execPlans = append(f.execPlans, []execStep{{answer: &a}})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
	keys := keysOf(f.requestsTo("POST", execPath))
	eq(t, len(keys), 2, "requests")
	if keys[0] == keys[1] {
		t.Fatal("the same key after exec_not_started")
	}
	eq(t, r.IdempotencyKey, keys[1], "the outcome's key")
}

func TestExecNotStartedUnderCallersKeyIsReturnedRanNo(t *testing.T) {
	f, c, id := execSetup(t)
	a := ansNotStarted
	f.execPlans = append(f.execPlans, []execStep{{answer: &a}})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, &redu.ExecOptions{IdempotencyKey: "mine"})
	e := refusal(t, err)
	eq(t, e.Code, "exec_not_started", "code")
	eq(t, e.Ran, redu.RanNo, "ran")
	eq(t, e.IdempotencyKey, "mine", "key")
	eq(t, e.Hint, execKeyedRanNothingHint, "hint")
	eq(t, len(f.requestsTo("POST", execPath)), 1, "requests")
}

func TestExecSandboxBusyIsNotARateLimit(t *testing.T) {
	f, c, id := execSetup(t)
	a := ansBusy
	f.execPlans = append(f.execPlans, []execStep{{answer: &a}}, []execStep{{answer: &a}})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_busy", "code")
	eq(t, e.Status, 429, "status")
	eq(t, e.Ran, redu.RanNo, "ran")
	keys := keysOf(f.requestsTo("POST", execPath))
	eq(t, len(keys), 2, "requests")
	if keys[0] == keys[1] {
		t.Fatal("no new key")
	}
}

func TestExecKeyReusedForAnotherCommand(t *testing.T) {
	_, c, id := execSetup(t)
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "echo a"}, &redu.ExecOptions{IdempotencyKey: "k1"})
	ok(t, err)
	_, err = c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "echo b"}, &redu.ExecOptions{IdempotencyKey: "k1"})
	e := refusal(t, err)
	eq(t, e.Code, "idempotency_key_reused", "code")
	eq(t, e.Status, 409, "status")
	eq(t, e.Ran, redu.RanNo, "ran")
}

func TestExecSameKeySameCommandIsAnsweredFromTheFirstRun(t *testing.T) {
	f, c, id := execSetup(t)
	in := redu.ExecInput{Command: "echo a"}
	r1, err := c.Sandboxes.Exec(bg, id, in, &redu.ExecOptions{IdempotencyKey: "k2"})
	ok(t, err)
	r2, err := c.Sandboxes.Exec(bg, id, in, &redu.ExecOptions{IdempotencyKey: "k2"})
	ok(t, err)
	eq(t, r1.Stdout, r2.Stdout, "stdout")
	eq(t, f.runsStarted, 1, "runs")
}

func TestExecNotFoundAfterLostAnswerIsRanUnknown(t *testing.T) {
	// a refusal from before the run says nothing about the first run
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, dropAfter: true})
	f.inject(injection{method: "POST", path: execPath, respond: &fakeResp{status: 404,
		json: map[string]any{"error": map[string]any{"code": ansNotFound.Code, "message": ansNotFound.Message}}}})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_not_found", "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
}

func TestExecRunsOwnNothingRanOutcomeAfterLostAnswerIsRanNo(t *testing.T) {
	f, c, id := execSetup(t)
	a := ansNotRunning
	f.execPlans = append(f.execPlans, []execStep{{answer: &a}})
	f.inject(injection{method: "POST", path: execPath, dropAfter: true})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_not_running", "code")
	eq(t, e.Ran, redu.RanNo, "ran")
}

func TestExecNotFoundOnTheFirstRequestRanNothing(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Exec(bg, randomUUID(), redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "sandbox_not_found", "code")
	eq(t, e.Ran, redu.RanNo, "ran")
}

func TestExecPendingOnEveryAttemptIsStillPending(t *testing.T) {
	f, c, id := execSetup(t)
	f.execPlans = append(f.execPlans, []execStep{{pending: true}})
	_, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "sleep 99"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeStillPending, "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
	if !strings.Contains(e.Hint, e.IdempotencyKey) || e.IdempotencyKey == "" {
		t.Fatalf("hint %q, key %q", e.Hint, e.IdempotencyKey)
	}
	eq(t, len(f.requestsTo("POST", execPath)), redu.DefaultExecAttempts, "requests")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-exec-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}

	// repeating it with the error's key attaches to the same run
	f.execPlans = nil
	before := f.runsStarted
	_, err = c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "sleep 99"}, &redu.ExecOptions{IdempotencyKey: e.IdempotencyKey, MaxAttempts: 1})
	eq(t, refusal(t, err).Code, redu.CodeStillPending, "code")
	eq(t, f.runsStarted, before, "runs")
}

func TestExecNoAnswerWithinRequestTimeoutIsRetriedWithTheSameKey(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f, redu.WithAPIKey(keyOK), redu.WithRequestTimeout(50*time.Millisecond))
	id := f.addSandbox("proj-a", nil).ID
	f.inject(injection{method: "POST", path: execPath, delay: 500 * time.Millisecond})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 2, "attempts")
	eq(t, allSame(keysOf(f.requestsTo("POST", execPath))), true, "one key")

	f.inject(injection{method: "POST", path: execPath, delay: 500 * time.Millisecond, times: 4})
	_, err = c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeNetworkError, "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
}

func TestExecCanceledInFlightIsRanUnknown(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, delay: time.Second})
	ctx, cancel := context.WithTimeout(bg, 30*time.Millisecond)
	defer cancel()
	_, err := c.Sandboxes.Exec(ctx, id, redu.ExecInput{Command: "date"}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeCanceled, "code")
	eq(t, e.Ran, redu.RanUnknown, "ran")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("errors.Is(err, context.DeadlineExceeded)")
	}
}

func TestExecRateLimitIsSentAgainWithTheSameKey(t *testing.T) {
	f, c, id := execSetup(t)
	f.inject(injection{method: "POST", path: execPath, respond: rateLimited("0")})
	r, err := c.Sandboxes.Exec(bg, id, redu.ExecInput{Command: "date"}, nil)
	ok(t, err)
	eq(t, r.Attempts, 1, "attempts (a rate limit is the transport's)")
	eq(t, allSame(keysOf(f.requestsTo("POST", execPath))), true, "one key")
}
