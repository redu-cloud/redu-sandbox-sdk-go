package redu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// SSH into a sandbox through the platform (GET /v1/sandboxes/{id}/ssh, POST and DELETE /v1/sandboxes/{id}/ssh/keys,
// POST /v1/sandboxes/{id}/ssh). They need the API version of 27 Nov 2026; an API
// from before answers them 404 not_found, and a platform without the way in answers 409 ssh_unavailable.
//
// A session's answer carries its one-time token: this client never copies that answer into an error.

func decodeSSH(a *answer) (*SandboxSSH, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return nil, false
	}
	var keys []json.RawMessage
	if json.Unmarshal(m["keys"], &keys) != nil || keys == nil {
		return nil, false
	}
	var x SandboxSSH
	if json.Unmarshal(a.body, &x) != nil {
		return nil, false
	}
	return &x, true
}

// isSession: a session through the platform's websocket carries kind "websocket", its url and its one-time token.
func isSession(a *answer) bool {
	m := object(a.body)
	if m == nil || !hasString(m, "url") || !hasString(m, "token") {
		return false
	}
	k, _ := stringFieldOK(m, "kind")
	return k == TerminalKindWebsocket
}

// GetSSH reads GET /v1/sandboxes/{id}/ssh: whether the sandbox's SSH server runs, its authorized keys (type,
// fingerprint, comment), its host keys with the known_hosts lines that pin them, and how to connect (Connect: an
// ssh_config block and the ssh command). A read: a 202 or a lost answer is read again. 409 ssh_unavailable.
func (s *SandboxService) GetSSH(ctx context.Context, id string) (*SandboxSSH, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + pid + "/ssh"
	a, err := s.read(ctx, path, "the sandbox's SSH")
	if err != nil {
		return nil, err
	}
	x, ok := decodeSSH(a)
	if a.status != http.StatusOK || !ok {
		return nil, unexpected(a, http.MethodGet, path, "the sandbox's SSH")
	}
	return x, nil
}

// AddSSHKey sends POST /v1/sandboxes/{id}/ssh/keys: one public key (the one line of a .pub file) added, and the
// sandbox's SSH server started with it (keys only, root). It returns the sandbox's SSH; a key already there is
// answered as it is. A 202 is waited on through GET /v1/sandboxes/requests/sandbox-ssh-keys-{id}; StartAddSSHKey does
// not wait. An API key needs sandbox:ssh. 409 ssh_keys_busy, ssh_unavailable, ssh_unsupported (its template has no
// SSH server), ssh_keys_revoked; 400 ssh_key_refused; 403 denied_by_sandbox_rules; 502 ssh_failed,
// ssh_outcome_unknown (GetSSH, then add it again).
func (s *SandboxService) AddSSHKey(ctx context.Context, id, key string, opts *WaitOptions) (*SandboxSSH, error) {
	x, p, err := s.StartAddSSHKey(ctx, id, key)
	return s.sshEnd(ctx, x, p, err, opts)
}

// StartAddSSHKey sends POST /v1/sandboxes/{id}/ssh/keys and does not wait: the sandbox's SSH (200), or the 202's
// PendingRequest, whose WorkflowID (sandbox-ssh-keys-{id}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartAddSSHKey(ctx context.Context, id, key string) (*SandboxSSH, *PendingRequest, error) {
	if key == "" {
		return nil, nil, errors.New("redu: AddSSHKey needs a key: the one line of a .pub file")
	}
	return s.changeSSH(ctx, http.MethodPost, id, "", map[string]string{"key": key})
}

// RemoveSSHKey sends DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint=: one key removed by its SHA256 fingerprint (as
// GetSSH lists it, or ssh-keygen -lf prints it). A key already gone is answered as it is. It always works, whatever
// the account's billing state. Answered and waited on as AddSSHKey; StartRemoveSSHKey does not wait.
func (s *SandboxService) RemoveSSHKey(ctx context.Context, id, fingerprint string, opts *WaitOptions) (*SandboxSSH, error) {
	x, p, err := s.StartRemoveSSHKey(ctx, id, fingerprint)
	return s.sshEnd(ctx, x, p, err, opts)
}

// StartRemoveSSHKey sends DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint= and does not wait: see StartAddSSHKey.
func (s *SandboxService) StartRemoveSSHKey(ctx context.Context, id, fingerprint string) (*SandboxSSH, *PendingRequest, error) {
	if fingerprint == "" {
		return nil, nil, errors.New("redu: RemoveSSHKey needs a key's fingerprint (SHA256:...), as GetSSH lists it")
	}
	// the fingerprint's + and / are sent encoded, so that they arrive as they are
	return s.changeSSH(ctx, http.MethodDelete, id, "?fingerprint="+url.QueryEscape(fingerprint), nil)
}

// RemoveAllSSHKeys sends DELETE /v1/sandboxes/{id}/ssh/keys?all=true: every key removed and the SSH server stopped,
// which also ends the SSH sessions open through the platform. It never waits behind another change of the keys. A
// 202 is waited on through GET /v1/sandboxes/requests/sandbox-ssh-revoke-{id}; StartRemoveAllSSHKeys does not wait.
func (s *SandboxService) RemoveAllSSHKeys(ctx context.Context, id string, opts *WaitOptions) (*SandboxSSH, error) {
	x, p, err := s.StartRemoveAllSSHKeys(ctx, id)
	return s.sshEnd(ctx, x, p, err, opts)
}

// StartRemoveAllSSHKeys sends DELETE /v1/sandboxes/{id}/ssh/keys?all=true and does not wait: see StartAddSSHKey.
func (s *SandboxService) StartRemoveAllSSHKeys(ctx context.Context, id string) (*SandboxSSH, *PendingRequest, error) {
	return s.changeSSH(ctx, http.MethodDelete, id, "?all=true", nil)
}

func (s *SandboxService) sshEnd(ctx context.Context, x *SandboxSSH, p *PendingRequest, err error, opts *WaitOptions) (*SandboxSSH, error) {
	if err != nil || x != nil {
		return x, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.SSH == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the change of SSH keys without the sandbox's SSH."}
	}
	return st.SSH, nil
}

func (s *SandboxService) changeSSH(ctx context.Context, method, id, query string, body any) (*SandboxSSH, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/ssh/keys" + query
	a, err := s.t.request(ctx, method, path, body, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if x, ok := decodeSSH(a); ok {
			return x, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestSSHKeys {
			return nil, nil, notThisCall(a, method, path, "the change of SSH keys", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, method, path, "the change of SSH keys")
}

// OpenSSH sends POST /v1/sandboxes/{id}/ssh: ONE SSH connection to the sandbox through the platform, any live sandbox
// of yours, private ones included: a websocket URL and a one-time Token (60 seconds, once), the KnownHosts lines to
// pin, and a ready SSH command for that one connection (it needs websocat). The sandbox's SSH server still asks for
// one of its keys (AddSSHKey). in.IdleTimeoutS is 60 to 3600 seconds with no byte either way before it closes.
//
// When redu answers 202 (a suspended sandbox is woken first), it keeps no token for later, so the client asks again
// after the poll interval, up to SessionOpenAttempts requests in all, then returns CodeStillPending (Status 202, with
// the last WorkflowID): open it again in a moment. StartOpenSSH sends one request and hands the 202 back. An API key
// needs sandbox:ssh_connect. The token is never put in an error by this client. 409 ssh_unavailable,
// sandbox_not_running; 403 denied_by_sandbox_rules.
func (s *SandboxService) OpenSSH(ctx context.Context, id string, in SSHSessionInput) (*SSHSession, error) {
	for attempt := 1; ; attempt++ {
		x, p, err := s.StartOpenSSH(ctx, id, in)
		if err != nil || x != nil {
			return x, err
		}
		if attempt >= SessionOpenAttempts {
			return nil, sessionStillPending("/v1/sandboxes/"+url.PathEscape(id)+"/ssh", p.WorkflowID, "an SSH connection")
		}
		if err := sleep(ctx, s.t.c.pollInterval); err != nil {
			e := canceledError(err, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/ssh")
			e.WorkflowID = p.WorkflowID
			return nil, e
		}
	}
}

// StartOpenSSH sends POST /v1/sandboxes/{id}/ssh once: the session (201), or the 202's PendingRequest (its WorkflowID
// is not read at /v1/sandboxes/requests: the token is not kept, so open it again).
func (s *SandboxService) StartOpenSSH(ctx context.Context, id string, in SSHSessionInput) (*SSHSession, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/ssh"
	// strict, and no body is fine. No Idempotency-Key: redu never stores this route's answer.
	var body any
	if in != (SSHSessionInput{}) {
		body = in
	}
	a, err := s.t.request(ctx, http.MethodPost, path, body, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusCreated && isSession(a) {
		var x SSHSession
		if json.Unmarshal(a.body, &x) == nil {
			return &x, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	// Never unexpected(a): a 201 carries the session's token, and an error's Details go to logs.
	return nil, nil, noSecret(a, http.MethodPost, path, "the SSH connection's open")
}

// sessionStillPending is the error of a session through the platform that was not ready after SessionOpenAttempts
// requests.
func sessionStillPending(path, workflowID, what string) *Error {
	return &Error{
		Status: http.StatusAccepted, Code: CodeStillPending, Method: http.MethodPost, Path: path, WorkflowID: workflowID,
		Message: fmt.Sprintf("redu had no %s ready after %d tries.", what, SessionOpenAttempts),
		Hint:    "A suspended sandbox is woken first, which can take a minute or two: open it again in a moment.",
	}
}
