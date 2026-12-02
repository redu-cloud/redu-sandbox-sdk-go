package redu

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// A sandbox's lifetime and state: extend (the sandbox specs of 19 Nov 2026)
// and pause, suspend and resume. They need the redu API version that adds them; an API from
// before answers 404 not_found.

// ExtendOptions are the options of Extend. A nil *ExtendOptions is the defaults.
type ExtendOptions struct {
	WaitOptions
	// IdempotencyKey is sent as Idempotency-Key. Leave it empty for a keep-alive: redu replays the first
	// answer to a repeated key for 24 hours, so an extend repeated under one key extends nothing. Extending
	// again without a key is always safe: it never shortens the sandbox's life.
	IdempotencyKey string
}

func (o *ExtendOptions) wait() *WaitOptions {
	if o == nil {
		return nil
	}
	return &o.WaitOptions
}

func decodeExtended(a *answer) (*ExtendedSandbox, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return nil, false
	}
	var x ExtendedSandbox
	if json.Unmarshal(a.body, &x) != nil {
		return nil, false
	}
	return &x, true
}

func decodeState(a *answer) (*SandboxStateResult, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "action") || !hasString(m, "status") {
		return nil, false
	}
	var r SandboxStateResult
	if json.Unmarshal(a.body, &r) != nil {
		return nil, false
	}
	return &r, true
}

// Extend sends POST /v1/sandboxes/{id}/extend: the sandbox then lives timeoutS seconds from now (60 or more, up to
// the account's longest life: SandboxLimits.MaxLifetimeS), never less than it already would, and never past its
// longest life (Capped says it cut the ask: the platform's, or 30 days from its create for an account with no card
// and for the free sandbox, whose timeoutS above 2592000 is a 400 validation_error on timeout_s). timeoutS 0 takes its
// end away: a sandbox with no end, only where SandboxLimits.NoEnd is true, and never the free sandbox (403
// no_end_needs_card for an account with no card; 403 free_sandbox_options for the free sandbox; 400 validation_error
// for a sandbox with volumes; 503 no_end_unavailable when no end cannot be given now, and it keeps the end it had). The
// client sends timeoutS as given: redu checks it. A sandbox with no end keeps it: a later extend changes nothing. It
// returns the sandbox with its new ExpiresAt (nil: no end), PreviousExpiresAt and Extended (false when it already
// lived longer, or had no end). A 202 is waited on; StartExtend does not wait.
//
// Safe to call again, so it works as a keep-alive: send no IdempotencyKey then. It is not sent again by the
// client on a lost answer: call it again. It keeps costing while it lives. 409 sandbox_deleting; 402
// max_spend_reached or spend_cap_reached; 404 sandbox_not_found once it has ended.
func (s *SandboxService) Extend(ctx context.Context, id string, timeoutS int, opts *ExtendOptions) (*ExtendedSandbox, error) {
	x, p, err := s.StartExtend(ctx, id, timeoutS, opts)
	if err != nil || x != nil {
		return x, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.wait().timeout())
	if err != nil {
		return nil, err
	}
	if st.Extended == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the extend without the sandbox."}
	}
	return st.Extended, nil
}

// StartExtend sends POST /v1/sandboxes/{id}/extend and does not wait: the extended sandbox (200), or the 202's
// PendingRequest.
func (s *SandboxService) StartExtend(ctx context.Context, id string, timeoutS int, opts *ExtendOptions) (*ExtendedSandbox, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/extend"
	var headers map[string]string
	if opts != nil && opts.IdempotencyKey != "" {
		headers = map[string]string{"Idempotency-Key": opts.IdempotencyKey}
	}
	a, err := s.t.request(ctx, http.MethodPost, path, map[string]int{"timeout_s": timeoutS}, headers)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if x, ok := decodeExtended(a); ok {
			return x, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the extend")
}

// Pause sends POST /v1/sandboxes/{id}/pause: its CPUs stop and it keeps its memory. While paused it runs no
// commands (409 sandbox_not_running) and its public names do not answer; it is billed for its memory as while
// it runs, never for CPU, and is still deleted at its ExpiresAt. Already is true when it was paused. 409
// sandbox_suspended (a suspended sandbox cannot be paused), 409 sandbox_state_busy while another pause, suspend
// or resume of it runs. A 202 is waited on.
//
// No Idempotency-Key is ever sent with a state change: redu keys its replay cache on the credential and the
// key whatever the route, so a reused key would replay a pause's answer for a resume. A lost answer is not
// sent again by the client: calling again is safe.
func (s *SandboxService) Pause(ctx context.Context, id string, opts *WaitOptions) (*SandboxStateResult, error) {
	return s.changeState(ctx, id, "pause", opts)
}

// Resume sends POST /v1/sandboxes/{id}/resume: a paused or suspended sandbox runs again as it was (From
// "disk" after a suspend), billed for its memory again and for CPU while busy. Already is true when it was
// running. 409 sandbox_resume_unavailable: no room right now, it stays suspended with its memory and files
// (try again in a few minutes). Needs an account that can pay, as a create does (402 otherwise).
func (s *SandboxService) Resume(ctx context.Context, id string, opts *WaitOptions) (*SandboxStateResult, error) {
	return s.changeState(ctx, id, "resume", opts)
}

// Suspend sends POST /v1/sandboxes/{id}/suspend: its memory and disk are saved and its memory freed, so it is
// not billed for memory while suspended. Its programs stop until Resume, or its next command (which resumes it
// first). It still counts against the account's limits and is still deleted at its ExpiresAt. 409
// sandbox_cannot_suspend while a command or file transfer runs in it, or a moment after its create (try again
// in a minute, or pause it).
func (s *SandboxService) Suspend(ctx context.Context, id string, opts *WaitOptions) (*SandboxStateResult, error) {
	return s.changeState(ctx, id, "suspend", opts)
}

// StartPause, StartResume and StartSuspend send their request and do not wait: the state (200), or the
// 202's PendingRequest (its WorkflowID is "sandbox-state-<id>", one per sandbox).
func (s *SandboxService) StartPause(ctx context.Context, id string) (*SandboxStateResult, *PendingRequest, error) {
	return s.startState(ctx, id, "pause")
}

// StartResume: see StartPause.
func (s *SandboxService) StartResume(ctx context.Context, id string) (*SandboxStateResult, *PendingRequest, error) {
	return s.startState(ctx, id, "resume")
}

// StartSuspend: see StartPause.
func (s *SandboxService) StartSuspend(ctx context.Context, id string) (*SandboxStateResult, *PendingRequest, error) {
	return s.startState(ctx, id, "suspend")
}

func (s *SandboxService) changeState(ctx context.Context, id, action string, opts *WaitOptions) (*SandboxStateResult, error) {
	r, p, err := s.startState(ctx, id, action)
	if err != nil || r != nil {
		return r, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.State == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the " + action + " without the sandbox's state."}
	}
	return st.State, nil
}

func (s *SandboxService) startState(ctx context.Context, id, action string) (*SandboxStateResult, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	if action != "pause" && action != "resume" && action != "suspend" {
		return nil, nil, errors.New("redu: a state change is pause, resume or suspend")
	}
	path := "/v1/sandboxes/" + pid + "/" + action
	// No body: the route takes none.
	a, err := s.t.request(ctx, http.MethodPost, path, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if r, ok := decodeState(a); ok {
			return r, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the "+action)
}

// -- what puts it to sleep and what ends it, in one place (GET and PUT /v1/sandboxes/{id}/lifecycle) ---------------
//
// They need the API version of 27 Nov 2026; an API from before answers 404
// not_found.

// isLifecycle: a lifecycle answer has its id and idle_pause_changeable.
func isLifecycle(a *answer) bool {
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return false
	}
	b := strings.TrimSpace(string(m["idle_pause_changeable"]))
	return b == "true" || b == "false"
}

func decodeLifecycleChanged(a *answer) (*LifecycleChanged, bool) {
	if !isLifecycle(a) {
		return nil, false
	}
	var l LifecycleChanged
	if json.Unmarshal(a.body, &l) != nil {
		return nil, false
	}
	return &l, true
}

// MarshalJSON sends the fields given, and max_spend null for RemoveMaxSpend.
func (in LifecycleInput) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	if in.TimeoutS != 0 {
		m["timeout_s"] = in.TimeoutS
	}
	if in.RemoveMaxSpend {
		m["max_spend"] = nil
	} else if in.MaxSpend != nil {
		m["max_spend"] = *in.MaxSpend
	}
	if in.IdlePauseS != nil {
		m["idle_pause_s"] = *in.IdlePauseS
	}
	return json.Marshal(m)
}

// GetLifecycle reads GET /v1/sandboxes/{id}/lifecycle: what puts the sandbox to sleep and what ends it: its idle
// pause (IdlePauseS, and whether it can be changed now), its end (ExpiresAt, MaxExpiresAt), and its spend against its
// cap (Spend, MaxSpend, and the API key's monthly cap). A read: a 202 or a lost answer is read again (CodeStillPending
// after three tries). 404 sandbox_not_found.
func (s *SandboxService) GetLifecycle(ctx context.Context, id string) (*SandboxLifecycle, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + pid + "/lifecycle"
	a, err := s.read(ctx, path, "the sandbox's lifecycle")
	if err != nil {
		return nil, err
	}
	var l SandboxLifecycle
	if a.status != http.StatusOK || !isLifecycle(a) || json.Unmarshal(a.body, &l) != nil {
		return nil, unexpected(a, http.MethodGet, path, "the sandbox's lifecycle")
	}
	return &l, nil
}

// SetLifecycle sends PUT /v1/sandboxes/{id}/lifecycle: what ends the sandbox, changed in one place, each field by its
// own rule, a field left out staying as it is: TimeoutS as Extend does (it never shortens its life, and never gives
// no end: Extend with 0 does that), MaxSpend a new cap above what it has cost so far (RemoveMaxSpend removes it),
// IdlePauseS a new idle pause (0 never pauses it). It returns the lifecycle after the change and Changed, what it did. A 202 is waited on through
// GET /v1/sandboxes/requests/sandbox-lifecycle-{id}; StartSetLifecycle does not wait.
//
// Sending the same change again is safe; the client never sends it twice by itself, and never with an
// Idempotency-Key. One change of a sandbox's lifecycle runs at a time: 409 lifecycle_busy. 409
// max_spend_below_spend, idle_pause_not_changeable, idle_pause_change_unsupported, sandbox_deleting; 402
// max_spend_reached, spend_cap_reached; 502 idle_pause_outcome_unknown; 503 usage_not_current. A change that failed
// after its idle pause or its cap was applied says so in the error (LifecycleAppliedOf). The free sandbox costs
// nothing, so it takes no spend cap (MaxSpend or RemoveMaxSpend: 403 free_sandbox_options), and it lives at most 30
// days after its create (a TimeoutS above 2592000 for it is a 400 validation_error on timeout_s).
func (s *SandboxService) SetLifecycle(ctx context.Context, id string, in LifecycleInput, opts *WaitOptions) (*LifecycleChanged, error) {
	l, p, err := s.StartSetLifecycle(ctx, id, in)
	if err != nil || l != nil {
		return l, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.Lifecycle == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the lifecycle change without the sandbox's lifecycle."}
	}
	return st.Lifecycle, nil
}

// StartSetLifecycle sends PUT /v1/sandboxes/{id}/lifecycle and does not wait: the lifecycle after the change (200),
// or the 202's PendingRequest, whose WorkflowID (sandbox-lifecycle-{id}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartSetLifecycle(ctx context.Context, id string, in LifecycleInput) (*LifecycleChanged, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	if in.MaxSpend != nil && in.RemoveMaxSpend {
		return nil, nil, errors.New("redu: give MaxSpend or RemoveMaxSpend, not both")
	}
	if in.TimeoutS == 0 && in.MaxSpend == nil && !in.RemoveMaxSpend && in.IdlePauseS == nil {
		return nil, nil, errors.New("redu: SetLifecycle needs TimeoutS, MaxSpend, RemoveMaxSpend or IdlePauseS")
	}
	path := "/v1/sandboxes/" + pid + "/lifecycle"
	a, err := s.t.request(ctx, http.MethodPut, path, in, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if l, ok := decodeLifecycleChanged(a); ok {
			return l, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestLifecycle {
			return nil, nil, notThisCall(a, http.MethodPut, path, "the lifecycle change", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPut, path, "the lifecycle change")
}

// LifecycleAppliedOf is what a lifecycle change that failed had applied before a later step failed (the error's
// "applied": its idle pause, its cap, or both), or nil when the error says nothing was.
func LifecycleAppliedOf(err error) *LifecycleApplied {
	e, ok := AsError(err)
	if !ok || len(e.Details) == 0 {
		return nil
	}
	var d struct {
		Applied *LifecycleApplied `json:"applied"`
	}
	if json.Unmarshal(e.Details, &d) != nil || d.Applied == nil || (d.Applied.IdlePauseS == nil && d.Applied.MaxSpend == nil) {
		return nil
	}
	return d.Applied
}
