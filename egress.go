package redu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Egress rules (CreateSandboxInput.Egress, Sandbox.Egress) and a sandbox's connection log
// (GET /v1/sandboxes/{id}/egress/log). They need the redu API version that adds them (20 Nov 2026); an API from
// before refuses the create's field and answers the log 404 not_found. A change of a running sandbox's rules
// (PUT /v1/sandboxes/{id}/egress) needs the API version of 21 Nov 2026; an API from before answers 404
// not_found.

func decodeEgressChanged(a *answer) (*EgressChanged, bool) {
	m := object(a.body)
	if m == nil || !hasString(m, "id") || object(m["egress"]) == nil {
		return nil, false
	}
	var x EgressChanged
	if json.Unmarshal(a.body, &x) != nil {
		return nil, false
	}
	return &x, true
}

// ChangeEgress sends PUT /v1/sandboxes/{id}/egress: it replaces the egress rules of a running or paused sandbox,
// live, with the same policy, rules and limits as CreateSandboxInput.Egress. Nothing restarts; the open
// connections the new rules refuse are closed. EgressPolicy{DefaultAction: EgressAllow} removes every rule. It
// returns the sandbox's id, its Egress as every read shows it from now on, and ConnectionsClosed. A 202 is
// waited on through GET /v1/sandboxes/requests/sandbox-egress-rules-{id}; StartChangeEgress does not wait.
//
// Sending the same rules again is safe, but the client never sends them twice by itself. One change of a
// sandbox's rules runs at a time: 409 egress_change_busy. 409 egress_change_unavailable (the platform cannot
// change a running sandbox's rules yet: create one with the rules you need), egress_change_unsupported (it
// started before its rules could be changed), egress_not_filtered, sandbox_suspended (resume it first),
// sandbox_changing (another change of it is under way: try again in a moment), sandbox_ending,
// sandbox_not_running; 400 egress_rules_refused; 502 egress_change_outcome_unknown (the change may have been
// made: send the same rules again).
func (s *SandboxService) ChangeEgress(ctx context.Context, id string, policy EgressPolicy, opts *WaitOptions) (*EgressChanged, error) {
	x, p, err := s.StartChangeEgress(ctx, id, policy)
	if err != nil || x != nil {
		return x, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	if err != nil {
		return nil, err
	}
	if st.EgressChanged == nil {
		return nil, &Error{Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the change of egress rules without the sandbox's rules."}
	}
	return st.EgressChanged, nil
}

// StartChangeEgress sends PUT /v1/sandboxes/{id}/egress and does not wait: the sandbox's new rules (200), or the
// 202's PendingRequest, whose WorkflowID (sandbox-egress-rules-{id}) is read with GetRequest or WaitForRequest.
func (s *SandboxService) StartChangeEgress(ctx context.Context, id string, policy EgressPolicy) (*EgressChanged, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	if policy.DefaultAction == "" {
		return nil, nil, errors.New("redu: ChangeEgress needs a DefaultAction (EgressAllow or EgressDeny)")
	}
	path := "/v1/sandboxes/" + pid + "/egress"
	a, err := s.t.request(ctx, http.MethodPut, path, policy, nil)
	if err != nil {
		return nil, nil, err
	}
	if a.status == http.StatusOK {
		if x, ok := decodeEgressChanged(a); ok {
			return x, nil, nil
		}
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestChangeEgress {
			return nil, nil, notThisCall(a, http.MethodPut, path, "the change of egress rules", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPut, path, "the change of egress rules")
}

// EgressPort is a TCP port of an egress rule, or a range of them (From to To, both included). redu takes and
// answers a single port as a number and a range as "from-to".
type EgressPort struct {
	From int
	To   int
}

// Port is one TCP port of an egress rule.
func Port(p int) EgressPort { return EgressPort{From: p, To: p} }

// PortRange is the TCP ports from from to to, both included.
func PortRange(from, to int) EgressPort { return EgressPort{From: from, To: to} }

// String is the port ("443") or the range ("8000-8999").
func (p EgressPort) String() string {
	if p.From == p.To {
		return strconv.Itoa(p.From)
	}
	return strconv.Itoa(p.From) + "-" + strconv.Itoa(p.To)
}

// MarshalJSON sends a single port as a number and a range as "from-to".
func (p EgressPort) MarshalJSON() ([]byte, error) {
	if p.From == p.To {
		return []byte(strconv.Itoa(p.From)), nil
	}
	return json.Marshal(p.String())
}

// UnmarshalJSON reads a number, or a string "port" or "from-to".
func (p *EgressPort) UnmarshalJSON(b []byte) error {
	var n int
	if json.Unmarshal(b, &n) == nil {
		*p = EgressPort{From: n, To: n}
		return nil
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		lo, hi, isRange := strings.Cut(s, "-")
		if !isRange {
			hi = lo
		}
		from, err1 := strconv.Atoi(strings.TrimSpace(lo))
		to, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 == nil && err2 == nil {
			*p = EgressPort{From: from, To: to}
			return nil
		}
	}
	return fmt.Errorf("redu: a port is a number or a range \"from-to\", got %s", b)
}

// EgressRuleRef is the rule that denied a connection: Number is its place in the sandbox's rules (1 for the
// first), or Default is true when no rule matched and the policy's default action denied it. redu answers it as
// a number or "default".
type EgressRuleRef struct {
	Number  int
	Default bool
}

// MarshalJSON writes the number, or "default".
func (r EgressRuleRef) MarshalJSON() ([]byte, error) {
	if r.Default {
		return []byte(`"default"`), nil
	}
	return []byte(strconv.Itoa(r.Number)), nil
}

// UnmarshalJSON reads a number or "default".
func (r *EgressRuleRef) UnmarshalJSON(b []byte) error {
	var n int
	if json.Unmarshal(b, &n) == nil {
		*r = EgressRuleRef{Number: n}
		return nil
	}
	var s string
	if json.Unmarshal(b, &s) == nil && s == "default" {
		*r = EgressRuleRef{Default: true}
		return nil
	}
	return fmt.Errorf("redu: a denying rule is its number or \"default\", got %s", b)
}

func egressLogPath(id string, since int64, limit int) (string, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return "", err
	}
	if since < 0 || limit < 0 {
		return "", errors.New("redu: Since and Limit cannot be negative")
	}
	q := url.Values{}
	if since > 0 {
		q.Set("since", strconv.FormatInt(since, 10))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/sandboxes/" + pid + "/egress/log"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return path, nil
}

// EgressLog reads GET /v1/sandboxes/{id}/egress/log once: the sandbox's outbound connections after
// opts.Since, at most opts.Limit of them (200 by default, 500 at most). Read on from the page's NextSince while
// More is true, or use EachEgressEvent. A read that gets no answer, or 202 (the read still runs), is read again,
// up to three times in all (a read changes nothing).
func (s *SandboxService) EgressLog(ctx context.Context, id string, opts *EgressLogOptions) (*EgressLogPage, error) {
	var o EgressLogOptions
	if opts != nil {
		o = *opts
	}
	path, err := egressLogPath(id, o.Since, o.Limit)
	if err != nil {
		return nil, err
	}
	a, err := s.read(ctx, path, "the egress log")
	if err != nil {
		return nil, err
	}
	m := object(a.body)
	var page EgressLogPage
	if a.status != http.StatusOK || m == nil || m["events"] == nil || m["next_since"] == nil ||
		json.Unmarshal(a.body, &page) != nil || page.Events == nil {
		return nil, unexpected(a, http.MethodGet, path, "the egress log")
	}
	return &page, nil
}

// EachEgressEvent reads a sandbox's connection log page after page from opts.Since, handing fn each event in
// order, and returns where to read on from later (the last page's NextSince). It follows NextSince while redu
// says More: a page can come back empty with More true when the records it scanned held no connection, and the
// connections after them are still read. It ends at a page with More false, and never asks again for a
// NextSince that did not move on: a page whose NextSince is not past the Since it was read from, with events or
// with More, is redu misbehaving, and ends the read with CodeUnexpectedAnswer instead. On fn's first error it
// stops and returns that error, with the Seq of the last event fn took, to read on from there.
func (s *SandboxService) EachEgressEvent(ctx context.Context, id string, opts *EgressLogOptions, fn func(*EgressEvent) error) (int64, error) {
	var o EgressLogOptions
	if opts != nil {
		o = *opts
	}
	if _, err := egressLogPath(id, o.Since, o.Limit); err != nil {
		return o.Since, err
	}
	since := o.Since
	for {
		page, err := s.EgressLog(ctx, id, &EgressLogOptions{Since: since, Limit: o.Limit})
		if err != nil {
			return since, err
		}
		if page.NextSince <= since {
			if len(page.Events) == 0 && !page.More {
				return since, nil
			}
			path, _ := egressLogPath(id, since, o.Limit)
			return since, &Error{
				Status: http.StatusOK, Code: CodeUnexpectedAnswer, Method: http.MethodGet, Path: path,
				Message: fmt.Sprintf("redu answered next_since %d to a read after %d: the log did not move on.", page.NextSince, since),
				Hint:    fmt.Sprintf("Read it again later from Since %d.", since),
			}
		}
		for i := range page.Events {
			if err := fn(&page.Events[i]); err != nil {
				return since, err
			}
			if page.Events[i].Seq > since {
				since = page.Events[i].Seq
			}
		}
		since = page.NextSince
		if !page.More {
			return since, nil
		}
	}
}
