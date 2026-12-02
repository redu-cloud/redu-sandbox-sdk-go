package redu

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// ExecOptions are the options of Exec. A nil *ExecOptions is the defaults.
type ExecOptions struct {
	// IdempotencyKey is the command's Idempotency-Key. Empty: a new random key per call. redu binds the key to
	// the first command started with it in the account for about a day, and answers a repeat from that command
	// without running it again, which is what lets this client repeat a command whose answer was lost. With a
	// key of your own, a failure that ran nothing (exec_not_started, sandbox_busy) is returned to you, since
	// that key keeps that answer for about a day; with the default key the client tries once more under a new
	// key.
	IdempotencyKey string
	// MaxAttempts is how many requests one call may send in all (repeats after a lost answer included).
	// 0: 4.
	MaxAttempts int
}

// DefaultExecAttempts is how many requests one Exec sends at most when ExecOptions.MaxAttempts is 0.
const DefaultExecAttempts = 4

// ranNothingKeyBound are the codes of a command's run that say it ran nothing
// and that stay its key's answer.
var ranNothingKeyBound = map[string]bool{"exec_not_started": true, "sandbox_busy": true}

// runOutcomeRanNothing are codes that only a command's own run answers with, never the route before it.
var runOutcomeRanNothing = map[string]bool{"exec_not_started": true, "sandbox_busy": true, "sandbox_not_running": true}

// newKey is a random Idempotency-Key: "sdk-" and a version 4 UUID.
func newKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("redu: no random source: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return "sdk-" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Exec sends POST /v1/sandboxes/{id}/exec: one command, answered with its exit code and output once it has
// ended (at most 30 s: start longer work in the background and read its output later).
//
// A command is not safe to run twice, so every call carries an Idempotency-Key (yours, or a new random one),
// and the answers decide what happens next:
//   - 202 (no result after about 40 s), a lost connection, a proxy's error page, or a 2xx whose body is not
//     JSON: sent again with the SAME key, which never runs the command twice and answers from its first run;
//   - 502 exec_outcome_unknown: sent once more with the same key; a second one is how the run ended
//     (Ran RanUnknown);
//   - 502 exec_result_lost: returned, Ran RanYes: check its effects before running it again;
//   - 503 exec_not_started and 429 sandbox_busy: nothing ran, and the key keeps that answer for about a day,
//     so the client tries once more under a NEW key when the key is its own, and otherwise returns (RanNo);
//   - 409 idempotency_key_reused, and any other refusal: returned, RanNo, or RanUnknown when an earlier
//     request of this call may have started it.
//
// Every error of Exec is an *Error whose Ran and IdempotencyKey say whether running it again is safe, and
// under which key it was tried. To repeat a command yourself after RanUnknown, call Exec again with the same
// input and ExecOptions{IdempotencyKey: err.IdempotencyKey}.
func (s *SandboxService) Exec(ctx context.Context, id string, in ExecInput, opts *ExecOptions) (*ExecOutcome, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	if (len(in.Argv) == 0) == (in.Command == "") {
		return nil, errors.New("redu: give exactly one of Argv (a program and its arguments) and Command (a shell command line)")
	}
	path := "/v1/sandboxes/" + pid + "/exec"
	var r ExecResult
	accept := func(a *answer) bool {
		if a.status != http.StatusOK {
			return false
		}
		m := object(a.body)
		if m == nil {
			return false
		}
		if _, ok := m["exit_code"]; !ok {
			return false
		}
		r = ExecResult{}
		return json.Unmarshal(a.body, &r) == nil
	}
	key, attempts, err := s.keyed(ctx, path, in, opts, "Exec", "the command", accept)
	if err != nil {
		return nil, err
	}
	return &ExecOutcome{ExecResult: r, IdempotencyKey: key, Attempts: attempts}, nil
}

// keyed is the loop every command start follows (Exec, StartCommand): each request carries an
// Idempotency-Key, and the answers' own rules decide what happens next (see Exec). accept reads a successful
// answer, and says whether it was one. It returns the key the command ran under and how many requests it took.
func (s *SandboxService) keyed(ctx context.Context, path string, body any, opts *ExecOptions, method, what string, accept func(*answer) bool) (string, int, error) {
	if opts == nil {
		opts = &ExecOptions{}
	}
	ownKey := opts.IdempotencyKey != ""
	key := opts.IdempotencyKey
	if !ownKey {
		key = newKey()
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultExecAttempts
	}
	poll := s.t.c.pollInterval
	// An earlier request under this key may have started the command (its answer was lost, or was a 202).
	mayHaveStarted := false
	outcomeUnknownSeen := false
	renewed := false
	var last *Error

	fail := func(e *Error, ran Ran) *Error {
		c := e.clone()
		c.Ran, c.IdempotencyKey = ran, key
		return c
	}
	// canceled is the error of a call whose context ended: a request in flight may have reached redu.
	canceled := func(cause error, inFlight bool) *Error {
		ran := RanNo
		if inFlight || mayHaveStarted {
			ran = RanUnknown
		}
		return fail(canceledError(cause, http.MethodPost, path), ran)
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		a, err := s.t.request(ctx, http.MethodPost, path, body, map[string]string{"Idempotency-Key": key})
		if err != nil {
			e, ok := AsError(err)
			if !ok {
				return key, attempt, err
			}
			if e.Code == CodeCanceled {
				return key, attempt, canceled(e.Err, true)
			}
			// A 2xx whose body is not JSON got through, so the command may have run: the same as a lost
			// answer, never RanNo.
			gotThrough := e.Status >= 200 && e.Status < 300
			if isNoAnswer(e) || gotThrough {
				mayHaveStarted = true
				last = fail(e, RanUnknown)
				if attempt < maxAttempts {
					if serr := sleep(ctx, poll); serr != nil {
						return key, attempt, canceled(serr, false)
					}
				}
				continue
			}
			switch {
			case e.Code == "exec_outcome_unknown":
				// A run can end this way, and the route can also lose sight of a run that goes on: one repeat
				// with the key tells the two apart.
				last = fail(e, RanUnknown)
				if outcomeUnknownSeen {
					return key, attempt, last
				}
				outcomeUnknownSeen, mayHaveStarted = true, true
				continue
			case e.Code == "exec_result_lost":
				return key, attempt, fail(e, RanYes)
			case ranNothingKeyBound[e.Code]:
				// The key's own run ran nothing, and keeps this answer about a day.
				if !ownKey && !renewed && attempt < maxAttempts {
					last = fail(e, RanNo)
					renewed = true
					key = newKey()
					mayHaveStarted, outcomeUnknownSeen = false, false
					if serr := sleep(ctx, poll); serr != nil {
						return key, attempt, canceled(serr, false)
					}
					continue
				}
				return key, attempt, fail(e, RanNo)
			}
			// A refusal. After a request whose answer was lost, only a run's own outcome says nothing ran; a
			// refusal from before the run (404 once the sandbox is deleted, a gate) says nothing about that run.
			if mayHaveStarted && !runOutcomeRanNothing[e.Code] {
				return key, attempt, fail(e, RanUnknown)
			}
			return key, attempt, fail(e, RanNo)
		}
		if accept(a) {
			return key, attempt, nil
		}
		if p := pendingOf(a); p != nil {
			// Sent within 30 s of its request or never, and one already sent may still start later: asking
			// again with the key answers from that run once it has a result.
			mayHaveStarted = true
			last = &Error{
				Status: http.StatusAccepted, Code: CodeStillPending, Method: http.MethodPost, Path: path,
				WorkflowID: p.WorkflowID, Ran: RanUnknown, IdempotencyKey: key, Message: p.Message,
				Hint: fmt.Sprintf("Call %s again with exactly the same command and IdempotencyKey %q: that never runs it twice. Check its effects before running it under a new key.", method, key),
			}
			continue
		}
		e := unexpected(a, http.MethodPost, path, what)
		return key, attempt, fail(e, RanUnknown)
	}
	return key, maxAttempts, last
}
