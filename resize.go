package redu

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// A running sandbox's live resize (POST /v1/sandboxes/{id}/resize, the API of 21 Nov 2026). It needs the
// redu API version of 21 Nov 2026; an API from before answers 404 not_found.

func decodeResized(a *answer) (*ResizedSandbox, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return nil, false
	}
	var r ResizedSandbox
	if json.Unmarshal(a.body, &r) != nil {
		return nil, false
	}
	return &r, true
}

// Resize sends POST /v1/sandboxes/{id}/resize: a running sandbox's vCPUs (1 to 4) and memory (up to 8192 MB, in
// 2 MB steps within the range its template allows), live: nothing restarts, and its files and programs stay. It
// returns the sandbox at its new size, with Resize.From, Resize.To and its Price at that size; it is billed at the
// new size from then on. A 202 is waited on through GET /v1/sandboxes/requests/sandbox-resize-{id}; StartResize
// does not wait.
//
// The size is a target, not a step, so calling it again for the same size is safe. The client never sends it
// twice by itself, and never with an Idempotency-Key (a repeated key would replay the first answer). 409
// resize_not_available (its template cannot be resized), resize_busy (one is under way), resize_refused (no room
// right now: try again in a minute), sandbox_not_running (resume it first), quota_exceeded; 400
// resize_out_of_range; 429 resize_limit_reached; 502 resize_failed (nothing changed), resize_incomplete and
// resize_outcome_unknown (Get shows the size it has, which is what it is billed at). 403 free_sandbox_size: the free
// sandbox keeps its size (a paid sandbox, or a paid fork of it, can be any size).
func (s *SandboxService) Resize(ctx context.Context, id string, in ResizeInput, opts *WaitOptions) (*ResizedSandbox, error) {
	r, p, err := s.StartResize(ctx, id, in)
	if err != nil || r != nil {
		return r, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.Resized == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the resize without the sandbox."}
	}
	return st.Resized, nil
}

// StartResize sends POST /v1/sandboxes/{id}/resize and does not wait: the resized sandbox (200), or the 202's
// PendingRequest, whose WorkflowID (sandbox-resize-{id}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartResize(ctx context.Context, id string, in ResizeInput) (*ResizedSandbox, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	if in.VCPUs == 0 && in.MemoryMB == 0 {
		return nil, nil, errors.New("redu: Resize needs VCPUs, MemoryMB or both")
	}
	path := "/v1/sandboxes/" + pid + "/resize"
	a, err := s.t.request(ctx, http.MethodPost, path, in, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if r, ok := decodeResized(a); ok {
			return r, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestResize {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the resize", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the resize")
}
