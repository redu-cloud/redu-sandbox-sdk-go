package redu_test

// Egress rules at create and a sandbox's connection log, against the fake redu
// (fake_test.go says where each answer comes from).

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func TestCreateWithEgressRules(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{
		Template: "ubuntu-node",
		Egress: &redu.EgressPolicy{
			DefaultAction: redu.EgressDeny,
			Rules: []redu.EgressRule{
				{Action: redu.EgressAllow, Hosts: []string{"PyPI.org.", "*.example.com"}, Ports: []redu.EgressPort{redu.Port(443), redu.PortRange(8000, 8999)}},
				{Action: redu.EgressDeny, CIDRs: []string{"192.0.2.0/24"}},
				{Action: redu.EgressAllow, Ports: []redu.EgressPort{redu.Port(22)}},
			},
		},
	}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"template":"ubuntu-node","egress":{"default_action":"deny","rules":[`+
		`{"action":"allow","hosts":["PyPI.org.","*.example.com"],"ports":[443,"8000-8999"]},`+
		`{"action":"deny","cidrs":["192.0.2.0/24"]},{"action":"allow","ports":[22]}]}}`, "body")

	e := sb.Egress
	if e == nil || e.UpdatedAt == nil {
		t.Fatalf("egress %+v", e)
	}
	eq(t, e.DefaultAction, redu.EgressDeny, "default_action")
	eq(t, len(e.Rules), 3, "rules")
	eq(t, strings.Join(e.Rules[0].Hosts, ","), "pypi.org,*.example.com", "hosts as redu normalized them")
	eq(t, e.Rules[0].Ports[0], redu.Port(443), "a port")
	eq(t, e.Rules[0].Ports[1], redu.PortRange(8000, 8999), "a range")
	eq(t, e.Rules[0].Ports[1].String(), "8000-8999", "a range's text")
	eq(t, e.Rules[1].CIDRs[0], "192.0.2.0/24", "cidr")
	eq(t, e.Rules[2].Ports[0].String(), "22", "a port's text")

	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, got.Egress.DefaultAction, redu.EgressDeny, "read back")
	eq(t, len(got.Egress.Rules), 3, "rules read back")
}

func TestEgressLeftOutAllowsEverything(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	if _, has := bodyOf(t, f.last())["egress"]; has {
		t.Fatal("egress sent though none was given")
	}
	if sb.Egress == nil {
		t.Fatal("no egress in the answer")
	}
	eq(t, sb.Egress.DefaultAction, redu.EgressAllow, "allow")
	eq(t, len(sb.Egress.Rules), 0, "no rules")
	if sb.Egress.UpdatedAt != nil {
		t.Fatalf("updated_at %v", *sb.Egress.UpdatedAt)
	}

	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Egress: &redu.EgressPolicy{DefaultAction: redu.EgressDeny}}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"template":"ubuntu-node","egress":{"default_action":"deny"}}`, "a policy without rules sends none")
}

func TestEgressRefusedAsWrittenIsRedusValidationError(t *testing.T) {
	_, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Egress: &redu.EgressPolicy{
		DefaultAction: redu.EgressDeny,
		Rules:         []redu.EgressRule{{Action: redu.EgressAllow, Hosts: []string{"pypi.org"}, CIDRs: []string{"192.0.2.0/24"}}},
	}}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 400, "status")
	eq(t, e.Code, "validation_error", "code")
	if !strings.Contains(e.Message, "not both") {
		t.Fatalf("message %q", e.Message)
	}
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Egress: &redu.EgressPolicy{DefaultAction: "block"}}, nil)
	eq(t, refusal(t, err).Code, "validation_error", "an unknown default action")
}

func TestEgressPortAndRuleRefJSON(t *testing.T) {
	var ports []redu.EgressPort
	ok(t, json.Unmarshal([]byte(`[443, "8000-8999", "22", " 1 - 2 "]`), &ports))
	eq(t, ports[0], redu.Port(443), "a number")
	eq(t, ports[1], redu.PortRange(8000, 8999), "a range")
	eq(t, ports[2], redu.Port(22), "a port as text")
	eq(t, ports[3], redu.PortRange(1, 2), "spaces")
	b, err := json.Marshal(ports)
	ok(t, err)
	eq(t, string(b), `[443,"8000-8999",22,"1-2"]`, "sent as redu takes them")
	for _, bad := range []string{`"http"`, `true`, `"8000-"`, `{}`} {
		var p redu.EgressPort
		if json.Unmarshal([]byte(bad), &p) == nil {
			t.Fatalf("%s was read as a port", bad)
		}
	}

	var refs []redu.EgressRuleRef
	ok(t, json.Unmarshal([]byte(`[3, "default"]`), &refs))
	eq(t, refs[0], redu.EgressRuleRef{Number: 3}, "a rule's number")
	eq(t, refs[1], redu.EgressRuleRef{Default: true}, "the default")
	b, err = json.Marshal(refs)
	ok(t, err)
	eq(t, string(b), `[3,"default"]`, "written back")
	var ref redu.EgressRuleRef
	if json.Unmarshal([]byte(`"first"`), &ref) == nil {
		t.Fatal("a word was read as a rule")
	}
}

func TestForkKeepsTheOriginalsEgressRules(t *testing.T) {
	_, c := setup(t)
	parent, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Egress: &redu.EgressPolicy{
		DefaultAction: redu.EgressDeny,
		Rules:         []redu.EgressRule{{Action: redu.EgressAllow, Hosts: []string{"pypi.org"}}},
	}}, nil)
	ok(t, err)
	cp, err := c.Sandboxes.Fork(bg, parent.ID, redu.ForkInput{}, nil)
	ok(t, err)
	eq(t, cp.Egress.DefaultAction, redu.EgressDeny, "default_action")
	eq(t, cp.Egress.Rules[0].Hosts[0], "pypi.org", "the rule")
}

// -- the connection log ------------------------------------------------------------------------------------------

// oneOfEach is one event of each type, as the API answers them (without seq).
func oneOfEach() []map[string]any {
	at := "2026-11-20T21:00:00.123Z"
	return []map[string]any{
		{"type": "connect", "at": at, "host": "pypi.org", "claimed_host": nil, "address": "151.101.0.223",
			"requested_address": nil, "port": 443, "protocol": "tls"},
		{"type": "denied", "at": at, "connect_seq": 1, "rule": 2},
		{"type": "denied", "at": at, "connect_seq": 1, "rule": "default"},
		{"type": "closed", "at": at, "connect_seq": 1, "bytes_out": 517, "bytes_in": 4096, "duration_ms": 12.5},
		{"type": "failed", "at": nil, "connect_seq": 1},
		{"type": "refused", "at": at, "reason": "too_fast", "counts": map[string]any{"too_many_open": 0, "too_fast": 3, "local_address": 1},
			"address": "192.0.2.1", "port": 80},
	}
}

func TestEgressLogPage(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.logEgress(sb.ID, oneOfEach()...)
	page, err := c.Sandboxes.EgressLog(bg, sb.ID, nil)
	ok(t, err)
	r := f.last()
	eq(t, r.path, "/v1/sandboxes/"+sb.ID+"/egress/log", "path")
	eq(t, len(r.query), 0, "no query: redu's defaults")
	eq(t, len(page.Events), 6, "events")
	eq(t, page.NextSince, int64(6), "next_since")
	eq(t, page.More, false, "more")

	conn := page.Events[0]
	eq(t, conn.Type, redu.EgressConnect, "type")
	eq(t, conn.Seq, int64(1), "seq")
	eq(t, *conn.At, "2026-11-20T21:00:00.123Z", "at")
	eq(t, *conn.Host, "pypi.org", "host")
	eq(t, *conn.Address, "151.101.0.223", "address")
	eq(t, *conn.Port, 443, "port")
	eq(t, *conn.Protocol, "tls", "protocol")
	if conn.ClaimedHost != nil || conn.RequestedAddress != nil {
		t.Fatalf("nulls read as values: %+v", conn)
	}
	eq(t, page.Events[1].Type, redu.EgressDenied, "denied")
	eq(t, *page.Events[1].ConnectSeq, int64(1), "connect_seq")
	eq(t, *page.Events[1].Rule, redu.EgressRuleRef{Number: 2}, "denied by rule 2")
	eq(t, *page.Events[2].Rule, redu.EgressRuleRef{Default: true}, "denied by the default")
	closed := page.Events[3]
	eq(t, closed.Type, redu.EgressClosed, "closed")
	eq(t, *closed.BytesOut, int64(517), "bytes_out")
	eq(t, *closed.BytesIn, int64(4096), "bytes_in")
	eq(t, *closed.DurationMs, 12.5, "duration_ms with a fraction")
	eq(t, page.Events[4].Type, redu.EgressFailed, "failed")
	if page.Events[4].At != nil {
		t.Fatal("a null at was read as a time")
	}
	refused := page.Events[5]
	eq(t, refused.Type, redu.EgressRefused, "refused")
	eq(t, refused.Reason, redu.EgressTooFast, "reason")
	eq(t, *refused.Counts, redu.EgressRefusals{TooFast: 3, LocalAddress: 1}, "counts")
	eq(t, *refused.Address, "192.0.2.1", "address")

	page, err = c.Sandboxes.EgressLog(bg, sb.ID, &redu.EgressLogOptions{Since: 2, Limit: 3})
	ok(t, err)
	r = f.last()
	eq(t, r.query.Get("since"), "2", "since")
	eq(t, r.query.Get("limit"), "3", "limit")
	eq(t, len(page.Events), 3, "a page of the limit")
	eq(t, page.Events[0].Seq, int64(3), "after since")
	eq(t, page.NextSince, int64(5), "next_since")
	eq(t, page.More, true, "more")
}

func TestEgressLogRefusalsAndARead202(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.egressLog = 2
	page, err := c.Sandboxes.EgressLog(bg, sb.ID, nil)
	ok(t, err)
	eq(t, len(page.Events), 0, "an empty log")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 3, "a 202 is asked again")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/requests/`))), 0, "never through the requests route")

	theirs := f.addSandbox("proj-b", nil)
	_, err = c.Sandboxes.EgressLog(bg, theirs.ID, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "another account's")
	_, err = c.Sandboxes.EgressLog(bg, sb.ID, &redu.EgressLogOptions{Limit: 501})
	eq(t, refusal(t, err).Code, "validation_error", "a limit over 500")
	n := f.seenCount()
	if _, err := c.Sandboxes.EgressLog(bg, sb.ID, &redu.EgressLogOptions{Since: -1}); err == nil {
		t.Fatal("a negative since was taken")
	}
	if _, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, &redu.EgressLogOptions{Limit: -1}, func(*redu.EgressEvent) error { return nil }); err == nil {
		t.Fatal("a negative limit was taken")
	}
	eq(t, f.seenCount(), n, "nothing sent")
}

func TestEachEgressEventFollowsNextSinceToTheEnd(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	var evs []map[string]any
	for i := 0; i < 5; i++ {
		evs = append(evs, map[string]any{"type": "connect", "at": nil, "address": "203.0.113.7", "port": 443})
	}
	f.logEgress(sb.ID, evs...)
	var seqs []int64
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, &redu.EgressLogOptions{Limit: 2}, func(e *redu.EgressEvent) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	ok(t, err)
	eq(t, next, int64(5), "where to read on from")
	eq(t, len(seqs), 5, "every event once")
	for i, s := range seqs {
		eq(t, s, int64(i+1), "in order")
	}
	var sinces []string
	for _, r := range f.requestsTo("GET", regexp.MustCompile(`/egress/log$`)) {
		sinces = append(sinces, r.query.Get("since")+"/"+r.query.Get("limit"))
	}
	eq(t, strings.Join(sinces, " "), "/2 2/2 4/2", "pages read until one said no more")

	// read on later from where it ended: only what came since
	f.logEgress(sb.ID, map[string]any{"type": "failed", "at": nil, "connect_seq": 5})
	seqs = nil
	next, err = c.Sandboxes.EachEgressEvent(bg, sb.ID, &redu.EgressLogOptions{Since: next}, func(e *redu.EgressEvent) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	ok(t, err)
	eq(t, len(seqs), 1, "the new event only")
	eq(t, seqs[0], int64(6), "its seq")
	eq(t, next, int64(6), "next")
}

// next_since is the last record a read scanned, which can lie past the
// last connection event (the records after it were a command's). Where to read on from is that next_since, so the
// next read never scans those records again.
func TestEachEgressEventReadsOnFromThePagesEndNotItsLastEvent(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.logEgress(sb.ID, map[string]any{"type": "connect", "at": nil, "port": 443}, nil, nil)
	var seqs []int64
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, nil, func(e *redu.EgressEvent) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	ok(t, err)
	eq(t, len(seqs), 1, "the one connection")
	eq(t, seqs[0], int64(1), "its seq")
	eq(t, next, int64(3), "read on after the records the page scanned, not after its last event")
}

func TestEachEgressEventOnAnEmptyLogReadsOnce(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	calls := 0
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, nil, func(*redu.EgressEvent) error { calls++; return nil })
	ok(t, err)
	eq(t, next, int64(0), "nothing read")
	eq(t, calls, 0, "no events")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 1, "one read")
}

// A read scans a bounded number of the service's records (three pages), so a page can hold no connection at all
// while the log goes on: it answers no events, more true and a later next_since, and the connections after it
// must still be read.
func TestEachEgressEventGoesOnPastAnEmptyPageThatSaysMore(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.egressScan = 2
	f.logEgress(sb.ID, nil, nil, nil, nil, nil, map[string]any{"type": "connect", "at": nil, "port": 443}, nil,
		map[string]any{"type": "failed", "at": nil, "connect_seq": 6})
	var seqs []int64
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, nil, func(e *redu.EgressEvent) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	ok(t, err)
	eq(t, len(seqs), 2, "both connections, past the empty pages")
	eq(t, seqs[0], int64(6), "the connect")
	eq(t, seqs[1], int64(8), "its failure")
	eq(t, next, int64(8), "next")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 4, "pages: two empty, then the rest")
}

// A page whose next_since did not move on is never asked for again: a broken answer cannot make the read loop.
func TestEachEgressEventNeverLoopsOnARepeatedNextSince(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	stuck := &fakeResp{status: 200, json: map[string]any{
		"events": []any{map[string]any{"type": "connect", "seq": 5, "at": nil, "port": 443}}, "next_since": 5, "more": true}}
	f.inject(injection{method: "GET", path: regexp.MustCompile(`/egress/log$`), times: 50, respond: stuck})
	calls := 0
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, nil, func(*redu.EgressEvent) error { calls++; return nil })
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeUnexpectedAnswer, "code")
	if !strings.Contains(e.Message, "did not move on") {
		t.Fatalf("message %q", e.Message)
	}
	eq(t, calls, 1, "the first page's event once, never its repeat")
	eq(t, next, int64(5), "where to read on from")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 2, "the page, and its repeat: then it stops")

	// more true with no events and a next_since that does not move on
	f2, c2 := setup(t)
	sb2 := f2.addSandbox("proj-a", nil)
	f2.inject(injection{method: "GET", path: regexp.MustCompile(`/egress/log$`), times: 50,
		respond: &fakeResp{status: 200, json: map[string]any{"events": []any{}, "next_since": 0, "more": true}}})
	_, err = c2.Sandboxes.EachEgressEvent(bg, sb2.ID, nil, func(*redu.EgressEvent) error { return nil })
	eq(t, refusal(t, err).Code, redu.CodeUnexpectedAnswer, "an empty page that says more without moving on")
	eq(t, len(f2.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 1, "read once")
}

func TestEachEgressEventStopsAtFnsError(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.logEgress(sb.ID, oneOfEach()...)
	stop := errors.New("enough")
	seen := 0
	next, err := c.Sandboxes.EachEgressEvent(bg, sb.ID, nil, func(e *redu.EgressEvent) error {
		seen++
		if seen == 3 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("fn's error not returned: %v", err)
	}
	eq(t, next, int64(2), "read on after the last event fn took")
	var rest []int64
	_, err = c.Sandboxes.EachEgressEvent(bg, sb.ID, &redu.EgressLogOptions{Since: next}, func(e *redu.EgressEvent) error {
		rest = append(rest, e.Seq)
		return nil
	})
	ok(t, err)
	eq(t, len(rest), 4, "the rest")
	eq(t, rest[0], int64(3), "from the event fn refused")
}
