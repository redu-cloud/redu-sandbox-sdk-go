package redu

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

// The account's sandbox limits (GET /v1/sandboxes/limits) and its ended sandboxes (GET /v1/sandboxes?state=ended,
// GET /v1/sandboxes/{id}?state=ended). They need the API version of 27 Nov 2026:
// an API from before answers the limits 404 not_found. An answer to an ended read without the fields of an ended
// sandbox (a live list or a live sandbox, from an API that does not know state) is refused as CodeUnexpectedAnswer,
// never handed back as ended sandboxes.

// Limits reads GET /v1/sandboxes/limits: the account's sandbox limits (sandboxes, vCPUs, memory, disk, snapshots),
// what counts against them now and what is left; from the API of 1 Dec 2026 also how long its sandboxes may live
// (MaxLifetimeS), whether it may ask for a sandbox with no end (NoEnd), and its free sandbox (FreeSandbox: its hours
// and its own longest life). Each of these, and each field of FreeSandbox, may be absent: it is then left zero or nil.
// A read: a 202 or a lost answer is read again.
func (s *SandboxService) Limits(ctx context.Context) (*SandboxLimits, error) {
	const path = "/v1/sandboxes/limits"
	a, err := s.read(ctx, path, "the sandbox limits")
	if err != nil {
		return nil, err
	}
	m := object(a.body)
	var l SandboxLimits
	if a.status != http.StatusOK || m == nil || object(m["limits"]) == nil || object(m["used"]) == nil || json.Unmarshal(a.body, &l) != nil {
		return nil, unexpected(a, http.MethodGet, path, "the sandbox limits")
	}
	return &l, nil
}

// ListEnded reads GET /v1/sandboxes?state=ended: one page of the sandboxes that ended in the last 7 days, newest end
// first, from redu's own record: each with when and why it ended and what it cost. opts.Limit is 1 to
// EndedPageMaxLimit (50 by default); opts.Cursor is the last page's NextCursor, which is empty on the last page. A
// limit above EndedPageMaxLimit is refused by redu (400 validation_error).
func (s *SandboxService) ListEnded(ctx context.Context, opts *EndedListOptions) (*EndedSandboxPage, error) {
	var o EndedListOptions
	if opts != nil {
		o = *opts
	}
	if o.Limit < 0 {
		return nil, errors.New("redu: Limit cannot be negative")
	}
	q := url.Values{}
	q.Set("state", "ended")
	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}
	path := "/v1/sandboxes?" + q.Encode()
	a, err := s.read(ctx, path, "the ended sandboxes")
	if err != nil {
		return nil, err
	}
	m := object(a.body)
	var page EndedSandboxPage
	// next_cursor is in every page (null on the last one): a live list has none
	if a.status != http.StatusOK || m == nil || m["sandboxes"] == nil || m["next_cursor"] == nil ||
		json.Unmarshal(a.body, &page) != nil || page.Sandboxes == nil {
		return nil, unexpected(a, http.MethodGet, path, "the ended sandboxes")
	}
	return &page, nil
}

// GetEnded reads GET /v1/sandboxes/{id}?state=ended: one sandbox that ended in the last 7 days. 404
// sandbox_not_found otherwise, also for a sandbox that still lives (Get reads that one).
func (s *SandboxService) GetEnded(ctx context.Context, id string) (*EndedSandbox, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + pid + "?state=ended"
	a, err := s.read(ctx, path, "the ended sandbox")
	if err != nil {
		return nil, err
	}
	m := object(a.body)
	var e EndedSandbox
	// ended_at is in every ended sandbox (null when not recorded): a live one has none
	if a.status != http.StatusOK || m == nil || !hasString(m, "id") || m["ended_at"] == nil || json.Unmarshal(a.body, &e) != nil {
		return nil, unexpected(a, http.MethodGet, path, "the ended sandbox")
	}
	return &e, nil
}
