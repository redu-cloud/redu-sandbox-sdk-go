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

// A sandbox's own event log (GET /v1/sandboxes/{id}/audit, the API of 21 Nov 2026): each command and file
// read or write sent to it through the API, its outbound connections, the programs started and ended inside it,
// the rule decisions that refuse something, and the machine's own life, each record as the sandbox service wrote
// it, with its hash chain fields (VerifyAuditChain). It needs the redu API version of 21 Nov 2026; an API from
// before answers 404 not_found.

func auditLogPath(id string, o AuditLogOptions) (string, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return "", err
	}
	if o.Since < 0 || o.Limit < 0 {
		return "", errors.New("redu: Since and Limit cannot be negative")
	}
	q := url.Values{}
	if o.Since > 0 {
		q.Set("since", strconv.FormatInt(o.Since, 10))
	}
	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	if len(o.Kinds) > 0 {
		for _, k := range o.Kinds {
			if k == "" {
				return "", errors.New("redu: a kind cannot be empty")
			}
		}
		// one value, the kinds comma-separated: a repeated kind is refused
		q.Set("kind", strings.Join(o.Kinds, ","))
	}
	path := "/v1/sandboxes/" + pid + "/audit"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return path, nil
}

// AuditLog reads GET /v1/sandboxes/{id}/audit once: the sandbox's own event log after opts.Since, oldest first, at
// most opts.Limit records (200 by default, 500 at most), of opts.Kinds only when given. Each event is passed
// through unchanged: its fields, and Raw, its own text byte for byte, which VerifyAuditChain checks. A record redu
// cannot answer whole comes withheld in its place. Read on from the page's NextSince while More is true, or use
// EachAuditEvent. A read that gets no answer, 202 (the read still runs) or 429 too_many_log_reads (after its
// Retry-After) is read again, up to three times in all (a read changes nothing). 502 event_log_unreadable: the log
// cannot be read past that Since.
func (s *SandboxService) AuditLog(ctx context.Context, id string, opts *AuditLogOptions) (*AuditLogPage, error) {
	var o AuditLogOptions
	if opts != nil {
		o = *opts
	}
	path, err := auditLogPath(id, o)
	if err != nil {
		return nil, err
	}
	a, err := s.read(ctx, path, "the audit log")
	if err != nil {
		return nil, err
	}
	// each event's own bytes, as redu wrote them into the answer (it never parses and writes a record again)
	var body struct {
		Events    []json.RawMessage `json:"events"`
		NextSince *int64            `json:"next_since"`
		More      bool              `json:"more"`
	}
	if a.status != http.StatusOK || json.Unmarshal(a.body, &body) != nil || body.Events == nil || body.NextSince == nil {
		return nil, unexpected(a, http.MethodGet, path, "the audit log")
	}
	page := &AuditLogPage{Events: make([]AuditEvent, 0, len(body.Events)), NextSince: *body.NextSince, More: body.More}
	for _, raw := range body.Events {
		var e AuditEvent
		if json.Unmarshal(raw, &e) != nil {
			return nil, unexpected(a, http.MethodGet, path, "the audit log")
		}
		e.Raw = raw
		page.Events = append(page.Events, e)
	}
	return page, nil
}

// EachAuditEvent reads a sandbox's audit log page after page from opts.Since, handing fn each event in order, and
// returns where to read on from later (the last page's NextSince). It follows NextSince while redu says More: a
// page can come back empty with More true when the records it scanned were of other kinds. It ends at a page with
// More false, and never asks again for a NextSince that did not move on: a page whose NextSince is not past the
// Since it was read from, with events or with More, is redu misbehaving, and ends the read with
// CodeUnexpectedAnswer instead. On fn's first error it stops and returns that error, with the Seq of the last event
// fn took, to read on from there.
func (s *SandboxService) EachAuditEvent(ctx context.Context, id string, opts *AuditLogOptions, fn func(*AuditEvent) error) (int64, error) {
	var o AuditLogOptions
	if opts != nil {
		o = *opts
	}
	if _, err := auditLogPath(id, o); err != nil {
		return o.Since, err
	}
	since := o.Since
	for {
		page, err := s.AuditLog(ctx, id, &AuditLogOptions{Since: since, Limit: o.Limit, Kinds: o.Kinds})
		if err != nil {
			return since, err
		}
		if page.NextSince <= since {
			if len(page.Events) == 0 && !page.More {
				return since, nil
			}
			path, _ := auditLogPath(id, AuditLogOptions{Since: since, Limit: o.Limit, Kinds: o.Kinds})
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
