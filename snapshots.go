package redu

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Snapshots and forks (answered as the API answers them). A
// snapshot is a sandbox's files, memory and running programs at one moment, kept until it is deleted (also after
// the sandbox is gone) on the server the sandbox ran on: it is not a backup. CreateSandboxInput.Snapshot starts
// sandboxes from it. A fork is a new running copy of a sandbox as it is now. They need the redu API version that
// adds them (20 Nov 2026); an API from before answers 404 not_found.
//
// A take and a fork are never sent again by this client on a lost answer: either may still be done by redu, and
// a second fork makes a second copy. CreateOptions.IdempotencyKey repeats one safely once it has answered: redu
// keeps that first answer for the key for 24 hours, whatever the route, so give each call its own key.

// decodeSnapshot reads a snapshot: it has an id and a sandbox_id (a sandbox has no sandbox_id).
func decodeSnapshot(a *answer, status int) (*Snapshot, bool) {
	if a.status != status {
		return nil, false
	}
	m := object(a.body)
	if m == nil || !hasString(m, "id") || m["sandbox_id"] == nil {
		return nil, false
	}
	var sn Snapshot
	if json.Unmarshal(a.body, &sn) != nil {
		return nil, false
	}
	return &sn, true
}

func snapshotPath(snapshotID string) (string, error) {
	p, err := seg(snapshotID, "snapshotID")
	if err != nil {
		return "", err
	}
	return "/v1/sandboxes/snapshots/" + p, nil
}

// TakeSnapshot sends POST /v1/sandboxes/{id}/snapshots: a snapshot of a running or paused sandbox, returned once
// it is taken (201, Status SnapshotAvailable). The sandbox pauses for about a second while it is written, then
// goes on. A 202 is waited on through GET /v1/sandboxes/requests/{workflow_id}; StartTakeSnapshot does not wait.
//
// 409 CodeSnapshotInProgress while another take of the sandbox runs, CodeSnapshotSandboxBusy while a command or
// a file transfer runs in it, CodeSnapshotNotPossible when it is not running or paused, CodeSnapshotLimitReached
// at the account's limit. 503 CodeSnapshotNotTaken: nothing was kept, take it again. 503
// CodeSnapshotOutcomeUnknown, a lost answer (CodeNetworkError) or a wait that ended (CodeWaitTimeout): it may
// have been taken, so list the snapshots before taking another.
func (s *SandboxService) TakeSnapshot(ctx context.Context, id string, in SnapshotInput, opts *CreateOptions) (*Snapshot, error) {
	sn, p, err := s.StartTakeSnapshot(ctx, id, in, opts)
	if err != nil || sn != nil {
		return sn, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.wait().timeout())
	if err != nil {
		return nil, err
	}
	if st.Snapshot == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the snapshot's take without a snapshot."}
	}
	return st.Snapshot, nil
}

// StartTakeSnapshot sends POST /v1/sandboxes/{id}/snapshots and does not wait: the snapshot (201), or the 202's
// PendingRequest (its WorkflowID is "sandbox-snapshot-<id>", one per sandbox).
func (s *SandboxService) StartTakeSnapshot(ctx context.Context, id string, in SnapshotInput, opts *CreateOptions) (*Snapshot, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/snapshots"
	a, err := s.t.request(ctx, http.MethodPost, path, in, opts.headers())
	if err != nil {
		return nil, nil, err
	}
	// Only this sandbox's take is this call's: the stored answer of an earlier request with the same
	// Idempotency-Key can be another sandbox's snapshot, or another request's 202 (notThisCall).
	if sn, ok := decodeSnapshot(a, http.StatusCreated); ok {
		if !strings.EqualFold(sn.SandboxID, id) {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the snapshot's take", "a snapshot of another sandbox ("+sn.SandboxID+")")
		}
		return sn, nil, nil
	}
	if p := pendingOf(a); p != nil {
		if !strings.EqualFold(p.WorkflowID, "sandbox-snapshot-"+id) {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the snapshot's take",
				"the workflow id of another request ("+p.WorkflowID+"), not this sandbox's take")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the snapshot's take")
}

// ListSnapshots reads GET /v1/sandboxes/snapshots: the caller's snapshots, oldest first.
func (s *SandboxService) ListSnapshots(ctx context.Context) ([]Snapshot, error) {
	const path = "/v1/sandboxes/snapshots"
	a, err := s.read(ctx, path, "the list of snapshots")
	if err != nil {
		return nil, err
	}
	var out struct {
		Snapshots []Snapshot `json:"snapshots"`
	}
	if a.status != http.StatusOK || object(a.body) == nil || json.Unmarshal(a.body, &out) != nil || out.Snapshots == nil {
		return nil, unexpected(a, http.MethodGet, path, "the snapshots")
	}
	return out.Snapshots, nil
}

// GetSnapshot reads GET /v1/sandboxes/snapshots/{snapshot_id}: one of the caller's snapshots. 404
// CodeSnapshotNotFound once it is deleted, or for another account's.
func (s *SandboxService) GetSnapshot(ctx context.Context, snapshotID string) (*Snapshot, error) {
	path, err := snapshotPath(snapshotID)
	if err != nil {
		return nil, err
	}
	a, err := s.read(ctx, path, "the snapshot")
	if err != nil {
		return nil, err
	}
	sn, ok := decodeSnapshot(a, http.StatusOK)
	if !ok {
		return nil, unexpected(a, http.MethodGet, path, "the snapshot")
	}
	return sn, nil
}

// DeleteSnapshot sends DELETE /v1/sandboxes/snapshots/{snapshot_id} and returns once the snapshot is gone (204).
// Sandboxes made from it keep running. A 202 is waited on; StartDeleteSnapshot does not wait. 409
// CodeSnapshotDeleting while it is still being taken or another delete holds it: try again in a minute.
func (s *SandboxService) DeleteSnapshot(ctx context.Context, snapshotID string, opts *WaitOptions) error {
	p, err := s.StartDeleteSnapshot(ctx, snapshotID)
	if err != nil || p == nil {
		return err
	}
	_, err = s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	return err
}

// StartDeleteSnapshot sends DELETE /v1/sandboxes/snapshots/{snapshot_id} and does not wait: nil once the
// snapshot is gone (204), or the 202's PendingRequest.
func (s *SandboxService) StartDeleteSnapshot(ctx context.Context, snapshotID string) (*PendingRequest, error) {
	path, err := snapshotPath(snapshotID)
	if err != nil {
		return nil, err
	}
	// No body: the route takes none.
	return s.noContent(ctx, http.MethodDelete, path, "the snapshot's delete")
}

// Fork sends POST /v1/sandboxes/{id}/fork: a NEW sandbox that is a running copy of a running or paused one as it
// is now (its files, memory and running programs), at its template and size, returned once it runs (201). The
// original goes on, pausing a moment while its memory is copied. The copy has its own id (ForkedFrom names the
// original), lifetime and spend cap, the original's egress rules, and only the Env given here; it is public when
// the original is, with no public names yet. Programs run on in the copy, so what they do outside happens twice.
// A 202 is waited on; StartFork does not wait.
//
// 409 CodeForkNotNow while a command or a file transfer runs in it, CodeForkUnsupported, sandbox_not_running;
// 503 CodeForkNoRoom (the original's server is full: try again in a few minutes). A fork whose answer was lost is
// never sent again by this client: it may still make its copy.
func (s *SandboxService) Fork(ctx context.Context, id string, in ForkInput, opts *CreateOptions) (*Sandbox, error) {
	sb, p, err := s.StartFork(ctx, id, in, opts)
	if err != nil || sb != nil {
		return sb, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.wait().timeout())
	if err != nil {
		return nil, err
	}
	if st.Sandbox == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the fork without a sandbox."}
	}
	if !strings.EqualFold(st.Sandbox.ForkedFrom, id) {
		return nil, endedNotThisCall(p.WorkflowID, "the fork", notACopy(id, st.Sandbox))
	}
	return st.Sandbox, nil
}

// StartFork sends POST /v1/sandboxes/{id}/fork and does not wait: the copy (201), or the 202's PendingRequest.
func (s *SandboxService) StartFork(ctx context.Context, id string, in ForkInput, opts *CreateOptions) (*Sandbox, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/fork"
	a, err := s.t.request(ctx, http.MethodPost, path, in, opts.headers())
	if err != nil {
		return nil, nil, err
	}
	// Only a copy of this sandbox is this call's: the stored answer of an earlier request with the same
	// Idempotency-Key can be a create's sandbox (the original itself, which a caller would then delete as its
	// copy), another sandbox's copy, or another kind of request's 202 (notThisCall).
	if sb, ok := decodeSandbox(a, http.StatusCreated); ok {
		if !strings.EqualFold(sb.ForkedFrom, id) {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the fork", notACopy(id, sb))
		}
		return sb, nil, nil
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestFork {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the fork", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the fork")
}

// notACopy says what a sandbox answered to a fork of id is, when it is not a copy of id.
func notACopy(id string, sb *Sandbox) string {
	return fmt.Sprintf("a sandbox that is not a copy of %s (forked_from %q)", id, sb.ForkedFrom)
}
