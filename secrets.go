package redu

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Secrets bound to hosts: CreateSandboxInput.Secrets at create, and PUT and DELETE /v1/sandboxes/{id}/secrets on a
// living sandbox. The sandbox sees a placeholder in each secret's env variable, and the platform puts the real value
// into requests to its hosts only. They need the API version of 27 Nov 2026; an API
// from before refuses the create's field (400 validation_error) and answers the routes 404 not_found.
//
// A value is never shown back: every read and answer lists names and hosts only. It lives in the sandbox's own
// memory; to keep the sandbox through the platform's maintenance (an update or a planned restart) it is written into
// the sandbox's saved state on the server it runs on, readable by the platform only, and removed when the sandbox is
// brought back. A value is never put in an error by this client: a refusal of its own names the secret by its place
// and name.

// Format prints the secret with its value as [redacted], whatever the verb, so that a log of the input never holds
// it.
func (s SecretInput) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		fmt.Fprintf(f, "redu.SecretInput{Name:%q, Value:\"[redacted]\", Hosts:%#v}", s.Name, s.Hosts)
		return
	}
	fmt.Fprintf(f, "{Name:%s Value:[redacted] Hosts:%v}", s.Name, s.Hosts)
}

// String is the secret with its value as [redacted].
func (s SecretInput) String() string { return fmt.Sprint(s) }

// checkSecrets refuses a secret with no name, no value or no host before anything is sent, naming it by its place and
// name, never its value. The server checks the rest (the name's form, the value's length, the hosts).
func checkSecrets(secrets []SecretInput, what string) error {
	for i, x := range secrets {
		if x.Name == "" || x.Value == "" || len(x.Hosts) == 0 {
			return fmt.Errorf("redu: %s[%d] (name %q) needs a Name, a Value and at least one host in Hosts", what, i, x.Name)
		}
	}
	return nil
}

func decodeSecrets(a *answer) (*SandboxSecrets, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return nil, false
	}
	var list []json.RawMessage
	if json.Unmarshal(m["secrets"], &list) != nil || list == nil {
		return nil, false
	}
	var x SandboxSecrets
	if json.Unmarshal(a.body, &x) != nil {
		return nil, false
	}
	return &x, true
}

// SetSecrets sends PUT /v1/sandboxes/{id}/secrets: the sandbox's secrets bound to hosts replaced by secrets, values
// included (a value is never shown back, so a change sends them all; an empty list removes them). It returns the
// secrets it has now, names and hosts only. A 202 is waited on through GET /v1/sandboxes/requests/sandbox-secrets-{id};
// StartSetSecrets does not wait.
//
// Sending the same list again is safe; the client never sends it twice by itself, and never with an Idempotency-Key.
// One change at a time: 409 secrets_change_busy. 409 secrets_unavailable, secrets_unsupported (the sandbox started
// before it could have secrets), secrets_need_egress_filtering, sandbox_not_running; 400 secrets_refused; 502
// secrets_failed, secrets_outcome_unknown (send the same list again).
func (s *SandboxService) SetSecrets(ctx context.Context, id string, secrets []SecretInput, opts *WaitOptions) (*SandboxSecrets, error) {
	x, p, err := s.StartSetSecrets(ctx, id, secrets)
	return s.secretsEnd(ctx, x, p, err, opts)
}

// StartSetSecrets sends PUT /v1/sandboxes/{id}/secrets and does not wait: the secrets it has now (200), or the 202's
// PendingRequest, whose WorkflowID (sandbox-secrets-{id}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartSetSecrets(ctx context.Context, id string, secrets []SecretInput) (*SandboxSecrets, *PendingRequest, error) {
	if err := checkSecrets(secrets, "secrets"); err != nil {
		return nil, nil, err
	}
	if secrets == nil {
		secrets = []SecretInput{} // [] removes them; null would be refused
	}
	return s.changeSecrets(ctx, http.MethodPut, id, map[string]any{"secrets": secrets})
}

// RemoveSecrets sends DELETE /v1/sandboxes/{id}/secrets: every secret of the sandbox removed. It always works,
// whatever the account's billing state. Answered and waited on as SetSecrets; StartRemoveSecrets does not wait.
func (s *SandboxService) RemoveSecrets(ctx context.Context, id string, opts *WaitOptions) (*SandboxSecrets, error) {
	x, p, err := s.StartRemoveSecrets(ctx, id)
	return s.secretsEnd(ctx, x, p, err, opts)
}

// StartRemoveSecrets sends DELETE /v1/sandboxes/{id}/secrets and does not wait: see StartSetSecrets.
func (s *SandboxService) StartRemoveSecrets(ctx context.Context, id string) (*SandboxSecrets, *PendingRequest, error) {
	// No body: the route takes none.
	return s.changeSecrets(ctx, http.MethodDelete, id, nil)
}

func (s *SandboxService) secretsEnd(ctx context.Context, x *SandboxSecrets, p *PendingRequest, err error, opts *WaitOptions) (*SandboxSecrets, error) {
	if err != nil || x != nil {
		return x, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.Secrets == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the change of secrets without the sandbox's secrets."}
	}
	return st.Secrets, nil
}

func (s *SandboxService) changeSecrets(ctx context.Context, method, id string, body any) (*SandboxSecrets, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/secrets"
	a, err := s.t.request(ctx, method, path, body, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if x, ok := decodeSecrets(a); ok {
			return x, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestSecrets {
			return nil, nil, notThisCall(a, method, path, "the change of secrets", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, method, path, "the change of secrets")
}
