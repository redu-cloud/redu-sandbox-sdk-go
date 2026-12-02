package redu

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// A root shell in a sandbox. Where the platform offers terminals over its websocket (the API version of
// the API of 27 Nov 2026), any live sandbox gets one: a TerminalSession with a one-time token. Elsewhere, the
// web terminal of a public sandbox: a root shell in the browser, behind HTTP basic auth, at a public name of the
// sandbox's port 7681. Its password is made by redu for each open and answered ONCE: it is not kept anywhere, so a
// lost one is replaced by opening the terminal again (the old one stops working, the URL stays).
//
// The answers of these routes carry the password or the token, so this client never copies their body into an
// error's Details.

// TerminalPort is the terminal's port in the sandbox, the port its public name forwards to.
const TerminalPort = 7681

func decodeTerminal(a *answer) (*Terminal, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "url") {
		return nil, false
	}
	var t Terminal
	if json.Unmarshal(a.body, &t) != nil {
		return nil, false
	}
	return &t, true
}

func decodeTerminalClosed(a *answer) (*TerminalClosed, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "terminal") {
		return nil, false
	}
	var c TerminalClosed
	if json.Unmarshal(a.body, &c) != nil {
		return nil, false
	}
	return &c, true
}

// noSecret is the error of a terminal answer this client does not recognise, without the body (it may hold
// the password).
func noSecret(a *answer, method, path, what string) *Error {
	return &Error{
		Status: a.status, Code: CodeUnexpectedAnswer, Method: method, Path: path,
		Message: fmt.Sprintf("redu answered HTTP %d to %s with a body this client does not recognise.", a.status, what),
	}
}

// OpenTerminal sends POST /v1/sandboxes/{id}/terminal: a root shell in the sandbox.
//
// Where the platform offers terminals over its websocket (the API version of 27 Nov 2026), any live sandbox
// gets one, private ones included: Kind TerminalKindWebsocket, with Session's URL and one-time Token, good for 60
// seconds and one session. Connect with a websocket client of your own: open URL offering Subprotocols (or with Token
// as a bearer token). in sets its size (Cols, Rows, 1 to 1000) and how long it may sit idle (IdleTimeoutS, 60 to
// 3600 s). When redu answers 202 (a suspended sandbox is woken first), it keeps no token for later and says to open it
// again, so the client does after the poll interval, up to SessionOpenAttempts requests in all, then returns
// CodeStillPending (Status 202). The token is never put in an error by this client.
//
// Elsewhere, a sandbox made with Public gets the web terminal: Kind TerminalKindWeb, with Web's URL, Username and
// Password once it serves (201). When redu answers 202, the request is waited on and the password from the 202 is
// kept in the Terminal returned. Opened again, the web terminal restarts with a new password and keeps its URL. 409
// sandbox_not_public for a sandbox made without Public, 409 terminal_busy while its terminal is being opened or
// closed. If the wait fails (CodeWaitTimeout), the password the 202 carried is lost with it, and the terminal may
// still open with it: use StartOpenTerminal to keep the password across a long wait, or open it again.
func (s *SandboxService) OpenTerminal(ctx context.Context, id string, in TerminalInput, opts *WaitOptions) (*OpenedTerminal, error) {
	for attempt := 1; ; attempt++ {
		t, p, err := s.StartOpenTerminal(ctx, id, in)
		if err != nil || t != nil {
			return t, err
		}
		if p.Kind == TerminalKindWeb || p.Password != "" {
			// the web terminal: its password now, its URL at the request's end
			return s.joinWebTerminal(ctx, p, opts)
		}
		// a terminal over the websocket that was not ready within redu's wait: its token is not kept, open it again
		if attempt >= SessionOpenAttempts {
			return nil, sessionStillPending("/v1/sandboxes/"+url.PathEscape(id)+"/terminal", p.WorkflowID, "terminal")
		}
		if err := sleep(ctx, s.t.c.pollInterval); err != nil {
			e := canceledError(err, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/terminal")
			e.WorkflowID = p.WorkflowID
			return nil, e
		}
	}
}

// joinWebTerminal waits for a web terminal's open that answered 202, and joins the password of the 202 to the
// terminal its request ends with.
func (s *SandboxService) joinWebTerminal(ctx context.Context, p *PendingRequest, opts *WaitOptions) (*OpenedTerminal, error) {
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.Terminal == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the terminal's open without a terminal."}
	}
	out := *st.Terminal
	out.Password = p.Password
	if out.Username == "" {
		out.Username = p.Username
	}
	if out.Note == "" {
		out.Note = p.Note
	}
	out.Kind = TerminalKindWeb
	return &OpenedTerminal{Kind: TerminalKindWeb, Web: &out}, nil
}

// StartOpenTerminal sends POST /v1/sandboxes/{id}/terminal once and does not wait: the terminal (201), or the 202's
// PendingRequest. A web terminal's 202 carries the Username and the Password (answered only there), while the URL is
// read with GetRequest or WaitForRequest. A websocket terminal's 202 carries neither: its WorkflowID is not read at
// /v1/sandboxes/requests, and the terminal is opened again instead.
//
// A lost answer is never sent again by this client: a second open makes a new password or token, which only that
// second answer carries.
func (s *SandboxService) StartOpenTerminal(ctx context.Context, id string, in TerminalInput) (*OpenedTerminal, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/terminal"
	// sandboxTerminalBodySchema: strict, and no body is fine (the web terminal takes none of its fields). No
	// Idempotency-Key: redu never stores this route's answer.
	var body any
	if in != (TerminalInput{}) {
		body = in
	}
	a, err := s.t.request(ctx, http.MethodPost, path, body, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusCreated && isSession(a) {
		var x TerminalSession
		if json.Unmarshal(a.body, &x) == nil {
			return &OpenedTerminal{Kind: TerminalKindWebsocket, Session: &x}, nil, nil
		}
	}
	if a.status == http.StatusCreated {
		if t, ok := decodeTerminal(a); ok && (t.Kind == "" || t.Kind == TerminalKindWeb) {
			t.Kind = TerminalKindWeb
			return &OpenedTerminal{Kind: TerminalKindWeb, Web: t}, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	// Never unexpected(a): this route's 201 and 202 carry the terminal's password or token, and an error's Details go
	// to logs.
	return nil, nil, noSecret(a, http.MethodPost, path, "the terminal's open")
}

// CloseTerminal sends DELETE /v1/sandboxes/{id}/terminal: the web terminal stopped and its public name removed,
// answered with what the stop found (TerminalClosed.Terminal is TerminalStopped, TerminalNone or
// TerminalNotStopped). A 202 is waited on. A sandbox with no terminal is closed all the same. From the API version of
// the API of 27 Nov 2026 it also ends the terminals opened over the platform's websocket where it can
// (TerminalClosed.PlatformTerminals is TerminalsEnded or TerminalsNotClosed).
func (s *SandboxService) CloseTerminal(ctx context.Context, id string, opts *WaitOptions) (*TerminalClosed, error) {
	c, p, err := s.StartCloseTerminal(ctx, id)
	if err != nil || c != nil {
		return c, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.TerminalClosed == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the terminal's close without saying what it found."}
	}
	return st.TerminalClosed, nil
}

// StartCloseTerminal sends DELETE /v1/sandboxes/{id}/terminal and does not wait: what the close found (200),
// or the 202's PendingRequest.
func (s *SandboxService) StartCloseTerminal(ctx context.Context, id string) (*TerminalClosed, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/terminal"
	a, err := s.t.request(ctx, http.MethodDelete, path, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if c, ok := decodeTerminalClosed(a); ok {
			return c, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodDelete, path, "the terminal's close")
}
