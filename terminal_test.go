package redu_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func publicSandbox(f *fakeRedu) string {
	return f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true }).ID
}

// webTerminal takes OpenTerminal's answer and returns its web terminal, failing the test on any other answer.
func webTerminal(t *testing.T) func(*redu.OpenedTerminal, error) *redu.Terminal {
	return func(o *redu.OpenedTerminal, err error) *redu.Terminal {
		t.Helper()
		ok(t, err)
		if o == nil || o.Kind != redu.TerminalKindWeb || o.Web == nil || o.Session != nil {
			t.Fatalf("expected the web terminal, got %+v", o)
		}
		eq(t, o.Web.Kind, redu.TerminalKindWeb, "kind")
		return o.Web
	}
}

func TestOpenTerminal(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	term := webTerminal(t)(c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil))
	eq(t, term.Port, redu.TerminalPort, "port")
	eq(t, term.Username, "redu", "username")
	eq(t, term.Password, f.passwords[0], "password")
	eq(t, term.URL, "https://"+term.Domain, "url")
	eq(t, term.Note, terminalNote, "note")
	r := f.last()
	eq(t, r.method, "POST", "method")
	eq(t, r.path, "/v1/sandboxes/"+id+"/terminal", "path")
	eq(t, r.raw, "", "no body for a zero TerminalInput (sandboxTerminalBodySchema: no body is fine)")
	eq(t, r.header.Get("Idempotency-Key"), "", "no Idempotency-Key (the API never caches this route)")

	// opened again: a new password, the same URL and name
	again := webTerminal(t)(c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil))
	eq(t, again.URL, term.URL, "url")
	eq(t, again.DNSID, term.DNSID, "dns id")
	if again.Password == term.Password {
		t.Fatal("the same password after a second open")
	}
}

func TestOpenTerminalPendingKeepsThePasswordOfThe202(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	f.pendingRead.termOpen = 2
	term := webTerminal(t)(c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil))
	eq(t, term.Password, f.passwords[0], "password from the 202")
	eq(t, term.Username, "redu", "username")
	if term.URL == "" || term.DNSID == "" {
		t.Fatal("no url from the request")
	}
	reads := f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/sandbox-terminal-`))
	eq(t, len(reads), 3, "request reads")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/terminal$`))), 1, "opens")
}

func TestStartOpenTerminalHandsBackPasswordAndWorkflowID(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	f.pendingRead.termOpen = 1
	term, p, err := c.Sandboxes.StartOpenTerminal(bg, id, redu.TerminalInput{})
	ok(t, err)
	if term != nil || p == nil {
		t.Fatal("expected the 202")
	}
	eq(t, p.WorkflowID, "sandbox-terminal-"+id, "workflow id")
	eq(t, redu.RequestKindOf(p.WorkflowID), redu.RequestTerminal, "kind")
	eq(t, p.Kind, redu.TerminalKindWeb, "a web terminal's 202")
	eq(t, p.Password, f.passwords[0], "password")
	eq(t, p.Username, "redu", "username")
	eq(t, p.Note, terminalNote, "note")
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if st.Terminal == nil || st.TerminalClosed != nil {
		t.Fatal("an open's request ends with the terminal")
	}
	eq(t, st.Terminal.Password, "", "the request never carries the password")
}

func TestOpenTerminalRefusals(t *testing.T) {
	f, c := setup(t)
	private := f.addSandbox("proj-a", nil).ID
	_, err := c.Sandboxes.OpenTerminal(bg, private, redu.TerminalInput{}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_public", "code")

	id := publicSandbox(f)
	f.pendingRead.termOpen = 5
	_, _, err = c.Sandboxes.StartOpenTerminal(bg, id, redu.TerminalInput{})
	ok(t, err)
	_, err = c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "terminal_busy", "code")
	eq(t, e.Status, 409, "status")
	_, err = c.Sandboxes.CloseTerminal(bg, id, nil)
	eq(t, refusal(t, err).Code, "terminal_busy", "code")

	_, err = c.Sandboxes.OpenTerminal(bg, randomUUID(), redu.TerminalInput{}, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "code")
}

func TestOpenTerminalFailureAfter202(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	f.pendingRead.termOpen = 1
	a := ansTerminalNotStarted
	f.nextTerminalFailure = &a
	_, err := c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Code, "terminal_not_started", "code")
	eq(t, e.Status, 502, "status")
	eq(t, e.WorkflowID, "sandbox-terminal-"+id, "workflow id")
	if strings.Contains(e.Error(), f.passwords[0]) || strings.Contains(string(e.Details), f.passwords[0]) {
		t.Fatal("the password is in the error")
	}
}

func TestTerminalUnexpectedAnswerHoldsNoPassword(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	f.inject(injection{method: "POST", respond: &fakeResp{status: 200, json: map[string]any{"password": "secret-pw"}}})
	_, err := c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "code")
	if e.Details != nil || strings.Contains(e.Error(), "secret-pw") {
		t.Fatal("the body is in the error")
	}
}

func TestCloseTerminal(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	term := webTerminal(t)(c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil))
	closed, err := c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalStopped, "terminal")
	eq(t, closed.Stopped, true, "stopped")
	eq(t, *closed.DNSID, term.DNSID, "dns id")
	eq(t, closed.Note, closeNote["stopped"], "note")
	eq(t, f.last().method, "DELETE", "method")
	eq(t, f.last().raw, "", "no body")

	// a sandbox with no terminal is closed all the same
	closed, err = c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalNone, "terminal")
	eq(t, closed.Stopped, false, "stopped")
	if closed.DNSID != nil {
		t.Fatal("a name removed twice")
	}
}

func TestCloseTerminalPending(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	_, err := c.Sandboxes.OpenTerminal(bg, id, redu.TerminalInput{}, nil)
	ok(t, err)
	f.pendingRead.termClose = 2
	closed, err := c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalStopped, "terminal")

	f.pendingRead.termClose = 1
	c2, p, err := c.Sandboxes.StartCloseTerminal(bg, id)
	ok(t, err)
	if c2 != nil || p == nil {
		t.Fatal("expected the 202")
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if st.TerminalClosed == nil || st.Terminal != nil {
		t.Fatal("a close's request ends with what it found")
	}
	eq(t, st.TerminalClosed.Terminal, redu.TerminalNone, "terminal")
}

func TestCloseTerminalNotStoppedCarriesItsHint(t *testing.T) {
	f, c := setup(t)
	id := publicSandbox(f)
	f.inject(injection{method: "DELETE", respond: &fakeResp{status: 200, json: closeAnswer(map[string]any{"id": id, "terminal": "not_stopped", "dns_id": "5243"})}})
	closed, err := c.Sandboxes.CloseTerminal(bg, id, nil)
	ok(t, err)
	eq(t, closed.Terminal, redu.TerminalNotStopped, "terminal")
	eq(t, closed.Stopped, false, "stopped")
	eq(t, closed.Hint, closeHint, "hint")
}

func TestRequestKindOf(t *testing.T) {
	cases := map[string]redu.RequestKind{
		"sandbox-create-x": redu.RequestCreate, "SANDBOX-DELETE-x": redu.RequestDelete, "sandbox-dns-add-x": redu.RequestAddPublicName,
		"sandbox-dns-remove-x": redu.RequestRemovePublicName, "sandbox-terminal-x": redu.RequestTerminal, "sandbox-list-x": "",
	}
	for id, want := range cases {
		eq(t, redu.RequestKindOf(id), want, id)
	}
	for _, k := range []redu.RequestKind{redu.RequestCreate, redu.RequestDelete, redu.RequestAddPublicName, redu.RequestRemovePublicName, redu.RequestTerminal} {
		if redu.RequestLimits[k] == 0 {
			t.Fatalf("no limit for %s", k)
		}
	}
	// Each one is its workflow's execution timeout in create "40m", delete "30m", a name's
	// add a name add's time limit (20) minutes, a name's removal "15m", and a terminal's open a name add's time limit
	// + 10 = 30 minutes (its close, which shares the id, "15m": the longer one). A shorter wait gives up on a
	// request that can still succeed. (Before this check, any of them could change with every test passing.)
	want := map[redu.RequestKind]time.Duration{
		redu.RequestCreate: 40 * time.Minute, redu.RequestDelete: 30 * time.Minute, redu.RequestAddPublicName: 20 * time.Minute,
		redu.RequestRemovePublicName: 15 * time.Minute, redu.RequestTerminal: 30 * time.Minute,
	}
	for k, d := range want {
		eq(t, redu.RequestLimits[k], d, string(k))
	}
}
