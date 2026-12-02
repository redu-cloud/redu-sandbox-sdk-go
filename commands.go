package redu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Background commands: /v1/sandboxes/{id}/commands. They need the redu API version that adds them; an API
// from before answers 404 not_found.

// CommandWaitMaxMs is the longest wait GetCommand takes: 20 s.
const CommandWaitMaxMs = 20000

// The signals StopCommand sends. SignalTerm is the default.
const (
	SignalTerm = "TERM"
	SignalKill = "KILL"
	SignalInt  = "INT"
	SignalHup  = "HUP"
	SignalQuit = "QUIT"
	SignalUsr1 = "USR1"
	SignalUsr2 = "USR2"
)

var signals = map[string]bool{SignalTerm: true, SignalKill: true, SignalInt: true, SignalHup: true, SignalQuit: true, SignalUsr1: true, SignalUsr2: true}

// GetCommandOptions are the options of GetCommand. A nil *GetCommandOptions is the defaults.
type GetCommandOptions struct {
	// StdoutOffset and StderrOffset are the bytes of each stream already read: the answer holds what follows.
	// Give the last answer's StdoutNext and StderrNext. Default 0.
	StdoutOffset int64
	StderrOffset int64
	// WaitMs is 0 to 20000: how long redu waits for output past the offsets, or the command's end. Default 0.
	WaitMs int
}

// FollowOptions are the options of FollowCommand and WaitForCommand. A nil *FollowOptions is the defaults.
type FollowOptions struct {
	StdoutOffset int64
	StderrOffset int64
	// WaitMs is how long each read waits for output: 1 to 20000. 0: 20000.
	WaitMs int
	// Timeout stops following with CodeWaitTimeout while the command runs on. 0: until it ends (or ctx ends).
	Timeout time.Duration
}

func decodeCommandField(b json.RawMessage) (*Command, bool) {
	m := object(b)
	if m == nil || !hasString(m, "id") || !hasString(m, "status") {
		return nil, false
	}
	var c Command
	if json.Unmarshal(b, &c) != nil {
		return nil, false
	}
	return &c, true
}

// commandOf reads {command: {...}} from an answer.
func commandOf(a *answer) (*Command, bool) {
	m := object(a.body)
	if m == nil || m["command"] == nil {
		return nil, false
	}
	return decodeCommandField(m["command"])
}

func (s *SandboxService) commandPath(id, commandID string) (string, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return "", err
	}
	cid, err := seg(commandID, "commandID")
	if err != nil {
		return "", err
	}
	return "/v1/sandboxes/" + pid + "/commands/" + cid, nil
}

// StartCommand sends POST /v1/sandboxes/{id}/commands: a command started in the background (at most an hour,
// TimeoutMs), returned at once with its state. Read its output with GetCommand, FollowCommand or
// WaitForCommand; end it with StopCommand. At most 16 run at once per sandbox (429 sandbox_busy).
//
// It is sent within 30 s of its request or never, as with Exec, and follows Exec's rules for a lost answer and
// its Idempotency-Key: the same key never starts it twice. Every error is an *Error with Ran and
// IdempotencyKey set.
func (s *SandboxService) StartCommand(ctx context.Context, id string, in CommandInput, opts *ExecOptions) (*StartedCommand, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	if (len(in.Argv) == 0) == (in.Command == "") {
		return nil, errors.New("redu: give exactly one of Argv (a program and its arguments) and Command (a shell command line)")
	}
	path := "/v1/sandboxes/" + pid + "/commands"
	var c *Command
	accept := func(a *answer) bool {
		if a.status < 200 || a.status >= 300 {
			return false
		}
		got, ok := commandOf(a)
		c = got
		return ok
	}
	key, attempts, err := s.keyed(ctx, path, in, opts, "StartCommand", "the command's start", accept)
	if err != nil {
		return nil, err
	}
	return &StartedCommand{Command: *c, IdempotencyKey: key, Attempts: attempts}, nil
}

// ListCommands reads GET /v1/sandboxes/{id}/commands: the running background commands and the last 32 that
// ended.
func (s *SandboxService) ListCommands(ctx context.Context, id string) ([]Command, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + pid + "/commands"
	a, err := s.read(ctx, path, "the commands")
	if err != nil {
		return nil, err
	}
	var out struct {
		Commands []Command `json:"commands"`
	}
	if a.status != http.StatusOK || object(a.body) == nil || json.Unmarshal(a.body, &out) != nil || out.Commands == nil {
		return nil, unexpected(a, http.MethodGet, path, "the commands")
	}
	return out.Commands, nil
}

// GetCommand reads GET /v1/sandboxes/{id}/commands/{command_id}: the command and its output past the offsets.
// With WaitMs (up to 20000) redu waits for output past the offsets, or the command's end. Ask again from
// StdoutNext and StderrNext. 404 command_not_found once it is forgotten (the last 32 ended ones are kept). A
// read that gets no answer is read again, up to three times in all (a read changes nothing).
func (s *SandboxService) GetCommand(ctx context.Context, id, commandID string, opts *GetCommandOptions) (*CommandOutput, error) {
	base, err := s.commandPath(id, commandID)
	if err != nil {
		return nil, err
	}
	var o GetCommandOptions
	if opts != nil {
		o = *opts
	}
	if o.StdoutOffset < 0 || o.StderrOffset < 0 || o.WaitMs < 0 {
		return nil, errors.New("redu: offsets and WaitMs cannot be negative")
	}
	q := url.Values{}
	if o.StdoutOffset > 0 {
		q.Set("stdout_offset", strconv.FormatInt(o.StdoutOffset, 10))
	}
	if o.StderrOffset > 0 {
		q.Set("stderr_offset", strconv.FormatInt(o.StderrOffset, 10))
	}
	if o.WaitMs > 0 {
		q.Set("wait_ms", strconv.Itoa(o.WaitMs))
	}
	path := base
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	a, err := s.read(ctx, path, "the command")
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusOK {
		if _, ok := commandOf(a); ok {
			var out CommandOutput
			if json.Unmarshal(a.body, &out) == nil {
				return &out, nil
			}
		}
	}
	return nil, unexpected(a, http.MethodGet, path, "the command")
}

// StopCommand sends DELETE /v1/sandboxes/{id}/commands/{command_id}: signal (SignalTerm when empty) sent to
// the command and what it started, answered with its state. Its end then shows in GetCommand. A command that
// has ended is answered as it is.
func (s *SandboxService) StopCommand(ctx context.Context, id, commandID, signal string) (*Command, error) {
	base, err := s.commandPath(id, commandID)
	if err != nil {
		return nil, err
	}
	if signal == "" {
		signal = SignalTerm
	}
	if !signals[signal] {
		return nil, fmt.Errorf("redu: signal must be one of TERM, KILL, INT, HUP, QUIT, USR1, USR2, got %q", signal)
	}
	path := base + "?signal=" + signal
	a, err := s.t.request(ctx, http.MethodDelete, path, nil, nil)
	if err != nil {
		return nil, err
	}
	if a.status >= 200 && a.status < 300 {
		if c, ok := commandOf(a); ok {
			return c, nil
		}
	}
	return nil, unexpected(a, http.MethodDelete, path, "the command's stop")
}

// FollowCommand reads a background command's output as it comes: GetCommand again and again from where the
// last answer ended, each waiting up to WaitMs for more, until the command has ended and all its output is
// read. It hands fn each answer that carries output, and the last one, and returns the command as it ended.
// It stops at fn's first error. Timeout stops following with CodeWaitTimeout (Details holds the offsets to
// follow on from) while the command runs on.
func (s *SandboxService) FollowCommand(ctx context.Context, id, commandID string, opts *FollowOptions, fn func(*CommandOutput) error) (*Command, error) {
	var o FollowOptions
	if opts != nil {
		o = *opts
	}
	if o.StdoutOffset < 0 || o.StderrOffset < 0 || o.WaitMs < 0 || o.Timeout < 0 {
		return nil, errors.New("redu: FollowOptions cannot be negative")
	}
	if o.WaitMs == 0 || o.WaitMs > CommandWaitMaxMs {
		o.WaitMs = CommandWaitMaxMs
	}
	var deadline time.Time
	if o.Timeout > 0 {
		deadline = time.Now().Add(o.Timeout)
	}
	timed := o.Timeout > 0
	so, se := o.StdoutOffset, o.StderrOffset
	for {
		// Never wait past the follow's own end: a read waits at most the time that is left of it.
		wait := o.WaitMs
		if timed {
			left := time.Until(deadline)
			if left <= 0 {
				wait = 0
			} else if ms := int((left + time.Millisecond - 1) / time.Millisecond); ms < wait {
				wait = ms
			}
		}
		out, err := s.GetCommand(ctx, id, commandID, &GetCommandOptions{StdoutOffset: so, StderrOffset: se, WaitMs: wait})
		if err != nil {
			return nil, err
		}
		running := out.Command.Status == CommandRunning
		ready := out.StdoutMore || out.StderrMore
		if out.Stdout != "" || out.Stderr != "" || out.StdoutLost > 0 || out.StderrLost > 0 || !running {
			if err := fn(out); err != nil {
				return nil, err
			}
		}
		if out.StdoutNext > so {
			so = out.StdoutNext
		}
		if out.StderrNext > se {
			se = out.StderrNext
		}
		if !running && !ready {
			c := out.Command
			return &c, nil
		}
		if !ready && timed && !time.Now().Before(deadline) {
			path, _ := s.commandPath(id, commandID)
			details, _ := json.Marshal(map[string]int64{"stdout_offset": so, "stderr_offset": se})
			return nil, &Error{
				Status: http.StatusOK, Code: CodeWaitTimeout, Method: http.MethodGet, Path: path, Details: details,
				Message: fmt.Sprintf("The command was still running after %s of following it.", o.Timeout.Round(time.Millisecond)),
				Hint:    fmt.Sprintf("It runs on. Follow it again from StdoutOffset %d and StderrOffset %d, or stop it with StopCommand.", so, se),
			}
		}
	}
}

// WaitForCommand follows a command (FollowCommand) to its end, with its output joined. The sandbox keeps the
// last 1 MiB of each stream, so output written faster than it is read can be lost: StdoutLost and StderrLost
// count it.
func (s *SandboxService) WaitForCommand(ctx context.Context, id, commandID string, opts *FollowOptions) (*CommandEnd, error) {
	end := &CommandEnd{}
	var stdout, stderr []byte
	c, err := s.FollowCommand(ctx, id, commandID, opts, func(o *CommandOutput) error {
		stdout = append(stdout, o.Stdout...)
		stderr = append(stderr, o.Stderr...)
		end.StdoutLost += o.StdoutLost
		end.StderrLost += o.StderrLost
		return nil
	})
	if err != nil {
		return nil, err
	}
	end.Command, end.Stdout, end.Stderr = *c, string(stdout), string(stderr)
	return end, nil
}
