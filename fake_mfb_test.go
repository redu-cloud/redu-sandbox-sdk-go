package redu_test

// The routes of the API of 27 Nov 2026 in the fake redu (fake_test.go): a sandbox's lifecycle, the account's limits,
// ended sandboxes, templates built from container images, secrets bound to hosts, SSH, and the sessions through the
// platform's websocket. The same as redu-sandbox-sdk-ts test/fake-redu.ts. Memory sizes start at 1024 MB. The
// platform's own protocol names are placeholders here (fake.terminal.v1, fake.ssh.v1).

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 0 (never) to 86400 seconds.
const idlePauseText = "idle_pause_s is a whole number of seconds from 0 (never) to 86400"

func idlePauseOK(v any) bool {
	n, ok := v.(float64)
	return ok && n == float64(int(n)) && n >= 0 && n <= 86400
}

func intOr(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}

// pendingChangeOf keeps a change that ran past redu's wait as a request, read at GET /v1/sandboxes/requests/{wf}:
// running for *reads more reads, then apply's value or the failure.
func (f *fakeRedu) pendingChangeOf(c *ctx, wf string, reads *int, typ string, failure *changeFailure, apply func() any, shows string) {
	w := &fakeWorkflow{project: c.who.project, reads: *reads, typ: typ}
	*reads = 0
	if failure != nil {
		a := failure.answer
		w.failure, w.extra = &a, failure.extra
	} else {
		w.onDone = func() { w.value = apply() }
	}
	f.workflows[wf] = w
	c.send(202, pendingBody(wf, shows))
}

// -- a sandbox's lifecycle ----------

func (f *fakeRedu) lifecycleView(r *fakeRow) map[string]any {
	s := r.sb
	var idle, maxSpend any
	if s.IdlePauseS != nil {
		idle = *s.IdlePauseS
	}
	if s.MaxSpend != nil {
		maxSpend = *s.MaxSpend
	}
	spend := 0.0
	if s.Spend != nil {
		spend = *s.Spend
	}
	return map[string]any{
		"id": s.ID, "status": s.Status, "idle_pause_s": idle, "idle_pause_changeable": f.idlePauseChangeable,
		// both null for a sandbox with no end, max_expires_at also where the platform has no longest life
		"created_at": s.CreatedAt, "expires_at": endOf(s.ExpiresAt), "max_expires_at": f.maxExpiresAt(s),
		"spend": spend, "max_spend": maxSpend, "spend_updated_at": nil, "key_spend_cap": nil,
	}
}

func (f *fakeRedu) getLifecycle(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if f.pendingChange.lifecycleRead > 0 {
		f.pendingChange.lifecycleRead--
		c.send(202, pendingBody("sandbox-get-"+id+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	c.send(200, f.lifecycleView(r))
}

func (f *fakeRedu) putLifecycle(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	// a lifecycle change's body (strict): timeout_s the extend's, max_spend the create's or null, idle_pause_s
	b, isObj := c.body.(map[string]any)
	if !isObj {
		c.validationError("Expected object, received undefined")
		return
	}
	if u := unknownKeys(b, "timeout_s", "max_spend", "idle_pause_s"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	// a fork's or a lifecycle change's timeout_s (no end is given by an extend only); the caller's own
	// longest life is the handler's, once it has read the sandbox (below)
	t, hasT := b["timeout_s"]
	if hasT {
		if issue := f.lifetimeFieldIssue(t, true); issue != "" {
			c.validationError(issue, "timeout_s")
			return
		}
	}
	m, hasM := b["max_spend"]
	if hasM && m != nil {
		n, isNum := m.(float64)
		switch {
		case !isNum:
			c.validationError("Expected number", "max_spend")
			return
		case n < 0.1:
			c.validationError("A spend cap is at least GBP 0.10", "max_spend")
			return
		case n > 1000:
			c.validationError("A spend cap is at most GBP 1000", "max_spend")
			return
		}
	}
	idle, hasI := b["idle_pause_s"]
	if hasI && !idlePauseOK(idle) {
		c.validationError(idlePauseText, "idle_pause_s")
		return
	}
	if !hasT && !hasM && !hasI {
		c.validationError("Send timeout_s, max_spend or idle_pause_s (a field left out stays as it is)")
		return
	}
	if hasI && !f.idlePauseChangeable {
		c.answer(ansIdlePauseNotChangeable)
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansDeleting)
		return
	}
	// the free sandbox costs nothing, so it takes no max_spend, a cap or null; then the lifetime by the extend's finite
	// rule for this caller and this sandbox (the free sandbox's own 30 days, any other this caller's account's)
	if hasM && r.sb.Free {
		c.answer(ansFreeNoMaxSpend)
		return
	}
	if hasT {
		if issue, _ := f.lifetimeRefusal(c.who, r.sb.Free, int(t.(float64)), len(r.sb.Volumes) > 0); issue != "" {
			c.validationError(issue, "timeout_s")
			return
		}
	}
	if n, isNum := m.(float64); hasM && isNum {
		spend := 0.0
		if r.sb.Spend != nil {
			spend = *r.sb.Spend
		}
		if n <= spend {
			a := ansMaxSpendBelowSpend
			a.Message = fmt.Sprintf("That max_spend (GBP %v) is not above what the sandbox has cost so far (GBP %v), so it would be deleted at once. Nothing changed.", n, spend)
			c.answer(a)
			return
		}
	}
	wf := "sandbox-lifecycle-" + id // one change per sandbox at a time
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansChangeBusy("lifecycle_busy", "A change of this sandbox's lifecycle is already under way.", wf))
		return
	}
	failure := f.nextChangeFailure.lifecycle
	f.nextChangeFailure.lifecycle = nil
	apply := func() any {
		s := r.sb
		changed := map[string]any{}
		if v, ok := idle.(float64); hasI && ok {
			var from any
			if s.IdlePauseS != nil {
				from = *s.IdlePauseS
			}
			n := int(v)
			changed["idle_pause_s"] = map[string]any{"from": from, "to": n}
			s.IdlePauseS = &n
		}
		if hasM {
			var from any
			if s.MaxSpend != nil {
				from = *s.MaxSpend
			}
			changed["max_spend"] = map[string]any{"from": from, "to": m}
			if n, ok := m.(float64); ok {
				s.MaxSpend = &n
			} else {
				s.MaxSpend = nil
			}
		}
		if v, ok := t.(float64); hasT && ok && s.ExpiresAt == "" {
			// a sandbox with no end keeps it (the extend's own rule), and nothing changes
			changed["expires_at"] = map[string]any{"from": nil, "to": nil, "capped": false, "extended": false}
		} else if hasT && ok {
			// the extend's own rule: never shorter, never past the caller's longest life after its start (the
			// platform's, or 30 days for an account with no card and for the free sandbox; none: no cut)
			from := s.ExpiresAt
			prev, _ := time.Parse(time.RFC3339Nano, from)
			want := time.Now().Add(time.Duration(v) * time.Second)
			to, capped := want, false
			if prev.After(to) {
				to = prev
			}
			if lifeS, _, _ := f.lifePolicy(c.who, s.Free); lifeS > 0 {
				created, _ := time.Parse(time.RFC3339Nano, s.CreatedAt)
				if limit := created.Add(time.Duration(lifeS) * time.Second); to.After(limit) {
					to, capped = limit, want.After(limit)
				}
			}
			s.ExpiresAt = to.UTC().Format(time.RFC3339Nano)
			changed["expires_at"] = map[string]any{"from": from, "to": s.ExpiresAt, "capped": capped, "extended": to.After(prev)}
		}
		out := f.lifecycleView(r)
		out["changed"] = changed
		return out
	}
	if f.pendingChange.lifecycle > 0 {
		f.pendingChangeOf(c, wf, &f.pendingChange.lifecycle, "lifecycle", failure, apply,
			"GET "+requestPath(wf)+" answers 200 with the sandbox's lifecycle once the change is made, or why it failed. Do not send another change of it meanwhile (409 lifecycle_busy).")
		return
	}
	if failure != nil {
		c.answerWith(failure.answer, failure.extra)
		return
	}
	c.send(200, apply())
}

// -- the account's limits ----------------------------------

func (f *fakeRedu) getLimits(c *ctx) {
	if f.pendingChange.limits > 0 {
		f.pendingChange.limits--
		c.send(202, pendingBody("sandbox-limits-"+c.who.project+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	used := map[string]int{"sandboxes": 0, "vcpus": 0, "memory_mb": 0, "disk_gb": 0}
	by := map[string]int{"starting": 0, "running": 0, "paused": 0, "suspended": 0}
	for _, r := range f.rows {
		if r.project != c.who.project || r.deleted {
			continue
		}
		used["sandboxes"]++
		used["vcpus"] += intOr(r.sb.VCPUs, 1)
		used["memory_mb"] += intOr(r.sb.MemoryMB, 1024)
		used["disk_gb"] += intOr(r.sb.DiskGB, 4)
		if _, counted := by[r.sb.Status]; counted {
			by[r.sb.Status]++
		}
	}
	available := map[string]int{}
	for k, l := range f.limitsOf {
		available[k] = max(0, l-used[k])
	}
	snapshots := 0
	for _, sn := range f.snapshots {
		if sn.project == c.who.project && !sn.deleted {
			snapshots++
		}
	}
	view := map[string]any{
		"limits": f.limitsOf, "used": used, "available": available, "by_status": by,
		"snapshots": map[string]any{"limit": f.snapshotMax, "used": snapshots},
		"counted": "Every sandbox of your account that is starting, running, paused or suspended counts against these limits, with its vCPUs, memory and disk; " +
			"a sandbox that has ended or been deleted does not. A sandbox asleep (idle_pause_s) still counts.",
		"raise": "To raise a limit, write to support@redu.cloud with your account's email and the limits you need.",
	}
	// how long the account's sandboxes may live, and its free sandbox (left out when its read
	// fails, as it is by an API from before)
	if !f.limitsBefore1Dec {
		for k, v := range f.limitsLife(c.who) {
			view[k] = v
		}
		if f.freeSandbox != nil {
			view["free_sandbox"] = f.freeSandbox
		}
	}
	c.send(200, view)
}

// -- ended sandboxes (a sandbox's read with state=ended) -------------

// addEnded is a sandbox of the project that ended ago before now, as redu's record keeps it.
func (f *fakeRedu) addEnded(project string, ago time.Duration, edit func(map[string]any)) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	end := time.Now().UTC().Add(-ago)
	sb := map[string]any{
		"id": randomUUID(), "name": nil, "template": "ubuntu-node", "status": "ended", "vcpus": 1, "memory_mb": 1024, "disk_gb": 4,
		"created_at": end.Add(-time.Hour).Format(time.RFC3339Nano), "ended_at": end.Format(time.RFC3339Nano), "end_reason": "deleted",
		"spend": 0.01, "max_spend": nil, "readable_until": end.Add(7 * 24 * time.Hour).Format(time.RFC3339Nano),
	}
	if edit != nil {
		edit(sb)
	}
	f.ended[sb["id"].(string)] = &fakeEnded{sb: sb, project: project}
	return sb
}

// endedCursor is a next_cursor: the last ended sandbox of a page.
func endedCursor(sb map[string]any) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprint(sb["ended_at"]) + "|" + fmt.Sprint(sb["id"])))
}

var endedLimitRe = regexp.MustCompile(`^\d{1,3}$`)

func (f *fakeRedu) listEnded(c *ctx) {
	limit := 50
	if c.query.Has("limit") {
		text := c.query.Get("limit")
		n, err := strconv.Atoi(text)
		if !endedLimitRe.MatchString(text) || err != nil || n < 1 || n > 100 {
			c.validationError("limit is a whole number from 1 to 100", "limit")
			return
		}
		limit = n
	}
	// newest end first, then by id
	var all []map[string]any
	for _, e := range f.ended {
		if e.project == c.who.project {
			all = append(all, e.sb)
		}
	}
	endOf := func(sb map[string]any) time.Time {
		t, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(sb["ended_at"]))
		return t
	}
	sort.Slice(all, func(i, j int) bool {
		ti, tj := endOf(all[i]), endOf(all[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return fmt.Sprint(all[i]["id"]) > fmt.Sprint(all[j]["id"])
	})
	start := 0
	if c.query.Has("cursor") {
		at := -1
		for i, sb := range all {
			if endedCursor(sb) == c.query.Get("cursor") {
				at = i
			}
		}
		if at < 0 {
			c.validationError("cursor is the next_cursor of the last page of GET /v1/sandboxes?state=ended", "cursor")
			return
		}
		start = at + 1
	}
	end := min(start+limit, len(all))
	page := append([]map[string]any{}, all[start:end]...)
	var next any
	if len(all) > end && len(page) > 0 {
		next = endedCursor(page[len(page)-1])
	}
	c.send(200, map[string]any{"sandboxes": page, "next_cursor": next})
}

// -- templates built from container images (a template build and the routes after it) --

// buildActive is the active build states.
var buildActive = map[string]bool{"queued": true, "pulling": true, "unpacking": true, "building": true, "uploading": true, "registering": true}

var (
	templateNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	imageRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-/:]*(@sha256:[0-9a-f]{64})?$`)
)

func (f *fakeRedu) buildView(x *fakeBuild, withLog bool) map[string]any {
	raw, _ := json.Marshal(x)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["price"] = fakeSnapshotPrice(x.SizeBytes)
	if withLog {
		m["log"] = x.log
	}
	return m
}

func (f *fakeRedu) postBuild(c *ctx) {
	// a template build's body (strict)
	b, isObj := c.body.(map[string]any)
	if !isObj {
		c.validationError("Expected object, received undefined")
		return
	}
	if u := unknownKeys(b, "name", "image", "vcpus", "memory_mb", "disk_gb", "registry_auth"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	name, _ := b["name"].(string)
	if !templateNameRe.MatchString(name) {
		c.validationError("name is 1 to 100 letters, digits, '.', '_' and '-', starting with a letter or a digit", "name")
		return
	}
	image, _ := b["image"].(string)
	if len(image) > 512 || !imageRe.MatchString(image) || strings.Contains(image, "..") {
		c.validationError("image is a container image reference, such as python:3.12, ghcr.io/owner/app:1.0 or one with @sha256:<digest>; registry credentials go in registry_auth, never in image", "image")
		return
	}
	whole := func(k string, lo, hi float64) bool {
		v, given := b[k]
		if !given {
			return true
		}
		x, isNum := v.(float64)
		return isNum && x == float64(int(x)) && x >= lo && x <= hi
	}
	if !whole("vcpus", 1, 4) {
		c.validationError("vcpus is 1 to 4", "vcpus")
		return
	}
	if mm, given := b["memory_mb"]; given && (!whole("memory_mb", 1024, 8192) || !contains([]string{"1024", "2048", "4096", "8192"}, fmt.Sprint(mm))) {
		c.validationError("memory_mb is one of 1024, 2048, 4096, 8192", "memory_mb")
		return
	}
	if !whole("disk_gb", 1, 10) {
		c.validationError("disk_gb is 1 to 10", "disk_gb")
		return
	}
	if raw, given := b["registry_auth"]; given {
		ra, ok := raw.(map[string]any)
		okText := func(v any) bool {
			s, isStr := v.(string)
			return isStr && len(s) >= 1 && len(s) <= 4096
		}
		// never the credentials in a refusal: the schema's fixed words
		if !ok || len(unknownKeys(ra, "username", "password")) > 0 || !okText(ra["username"]) || !okText(ra["password"]) {
			c.validationError("registry_auth is { username, password }, each 1 to 4096 characters", "registry_auth")
			return
		}
	}
	// one build at a time per account, and a name the account has once
	for _, x := range f.builds {
		if x.project == c.who.project && buildActive[x.Status] {
			c.answer(ansTemplateBuildInProgress)
			return
		}
	}
	for _, t := range f.privateTemplates {
		if t.project == c.who.project && t.name == name {
			c.answer(ansTemplateNameTaken)
			return
		}
	}
	failure := f.nextChangeFailure.build
	f.nextChangeFailure.build = nil
	wf := "sandbox-template-build-" + randomUUID()
	accept := func() any {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		mem := 1024 // at least the smallest size, as a create asks
		if v, ok := b["memory_mb"].(float64); ok {
			mem = int(v)
		}
		x := &fakeBuild{ID: randomUUID(), Name: name, Image: image, Status: "queued", MemoryMB: &mem, CreatedAt: &now, project: c.who.project}
		if v, ok := b["vcpus"].(float64); ok {
			n := int(v)
			x.VCPUs = &n
		}
		if v, ok := b["disk_gb"].(float64); ok {
			n := int(v)
			x.DiskGB = &n
		}
		f.builds[x.ID] = x
		f.buildOrder = append(f.buildOrder, x.ID)
		return f.buildView(x, false)
	}
	if f.pendingChange.build > 0 {
		f.pendingChangeOf(c, wf, &f.pendingChange.build, "", failure, accept,
			"GET "+requestPath(wf)+" answers 201 with the build once the platform has accepted it, or why it did not. GET /v1/sandboxes/templates/builds lists it then.")
		return
	}
	if failure != nil {
		c.answerWith(failure.answer, failure.extra)
		return
	}
	c.send(201, accept())
}

// finishBuild ends a build: done, with a template of its account's (a create can name it by its id or name), failed,
// or registering (too late to cancel).
func (f *fakeRedu) finishBuild(buildID, status string) *fakeBuild {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.finishBuildLocked(buildID, status)
}

func (f *fakeRedu) finishBuildLocked(buildID, status string) *fakeBuild {
	x := f.builds[buildID]
	now := time.Now().UTC().Format(time.RFC3339Nano)
	x.Status = status
	if x.StartedAt == nil {
		x.StartedAt = &now
	}
	if status == "registering" {
		x.log += "pulling\nunpacking\nbuilding\nuploading\nregistering\n"
		return x
	}
	x.FinishedAt = &now
	if status == "done" {
		tid, digest, size := randomUUID(), "sha256:"+strings.Repeat("a", 64), int64(600<<20)
		x.TemplateID, x.Digest, x.SizeBytes = &tid, &digest, &size
		f.privateTemplates[tid] = &fakePrivateTemplate{project: x.project, name: x.Name}
		f.templates = append(f.templates, map[string]any{"id": tid, "name": x.Name, "vcpus": intOr(x.VCPUs, 1), "memory_mb": intOr(x.MemoryMB, 1024), "disk_gb": intOr(x.DiskGB, 4)})
		x.log += "pulling\nunpacking\nbuilding\nuploading\nregistering\ndone\n"
	} else {
		e := "The image could not be pulled: no such image."
		x.Error = &e
		x.log += "pulling\nfailed\n"
	}
	return x
}

func (f *fakeRedu) getBuilds(c *ctx) {
	out := []map[string]any{}
	for i := len(f.buildOrder) - 1; i >= 0; i-- { // newest first
		if x := f.builds[f.buildOrder[i]]; x != nil && x.project == c.who.project {
			out = append(out, f.buildView(x, false))
		}
	}
	c.send(200, map[string]any{"builds": out})
}

func (f *fakeRedu) getBuild(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A build id is a UUID (see GET /v1/sandboxes/templates/builds)", "build_id")
		return
	}
	x := f.builds[id]
	if x == nil || x.project != c.who.project {
		c.answer(ansTemplateBuildNotFound)
		return
	}
	if f.autoFinishBuilds && buildActive[x.Status] {
		f.finishBuildLocked(id, "done")
	}
	c.send(200, f.buildView(x, true))
}

func (f *fakeRedu) deleteBuild(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A build id is a UUID (see GET /v1/sandboxes/templates/builds)", "build_id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
		return
	}
	x := f.builds[id]
	if x == nil || x.project != c.who.project {
		c.answer(ansTemplateBuildNotFound)
		return
	}
	if f.pendingChange.buildCancel > 0 {
		// no answer within its wait; its id is not read at /requests
		f.pendingChange.buildCancel--
		c.send(202, pendingBody("sandbox-template-build-delete-"+id+"-"+randomUUID(), "Ask again in a moment: GET /v1/sandboxes/templates/builds shows the build until it is forgotten."))
		return
	}
	switch {
	case x.Status == "registering":
		c.send(202, map[string]any{
			"id": id, "status": "finishing",
			"message": "The build was registering its template, which a cancel no longer stops: it will be done in a moment, and its template is billed as stored data until you delete it.",
			"hint":    "Read it at GET /v1/sandboxes/templates/builds/:build_id, then delete its template with DELETE /v1/sandboxes/templates/:template_id.",
		})
	case buildActive[x.Status]:
		x.CancelRequested = true
		c.send(202, map[string]any{"id": id, "status": "cancelling", "message": "The build stops at its next step and cleans up after itself; it then reads failed. Delete it again to forget it."})
	default:
		delete(f.builds, id)
		c.send(204, nil)
	}
}

func (f *fakeRedu) deletePrivateTemplate(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A template id is a UUID: the template_id of one of your builds (see GET /v1/sandboxes/templates/builds)", "template_id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
		return
	}
	t := f.privateTemplates[id]
	if t == nil || t.project != c.who.project {
		c.answer(ansPrivateTemplateNotFound)
		return
	}
	var failure *changeFailure
	if len(t.snapshots) > 0 { // the route names the snapshots that need it
		failure = &changeFailure{answer: ansTemplateInUse, extra: map[string]any{"snapshots": append([]map[string]any{}, t.snapshots...)}}
	}
	del := func() any {
		delete(f.privateTemplates, id)
		var keep []map[string]any
		for _, x := range f.templates {
			if x["id"] != id {
				keep = append(keep, x)
			}
		}
		f.templates = keep
		return nil
	}
	wf := "sandbox-template-delete-" + id + "-" + randomUUID()
	if f.pendingChange.templateDelete > 0 {
		f.pendingChangeOf(c, wf, &f.pendingChange.templateDelete, "", failure, del,
			"GET "+requestPath(wf)+" answers 204 once the template is gone, or why the delete failed.")
		return
	}
	if failure != nil {
		c.answerWith(failure.answer, failure.extra)
		return
	}
	del()
	c.send(204, nil)
}

// -- secrets bound to hosts ---------------------------

var (
	secretNameRe  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	secretValueRe = regexp.MustCompile(`^[\x20-\x7e]+$`) // 1 to 8192 of them: the length is checked beside it
	hostNameRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	digitsDotsRe  = regexp.MustCompile(`^[\d.]+$`)
)

// fakeSecrets is the secrets list: at most 16 (at least 1 at create, where allowEmpty is false), each
// { name, value, hosts }, each name once, hosts lowercased without a final dot and each once. It returns the schema's
// fixed words and the issue's path, never a value.
func fakeSecrets(raw any, allowEmpty bool) ([]map[string]any, string, []any) {
	list, ok := raw.([]any)
	if !ok {
		return nil, "Expected array", nil
	}
	if !allowEmpty && len(list) == 0 {
		return nil, "secrets lists at least one secret, or is left out", nil
	}
	if len(list) > 16 {
		return nil, "At most 16 secrets", nil
	}
	seen := map[string]bool{}
	out := []map[string]any{}
	for i, x := range list {
		m, ok := x.(map[string]any)
		if !ok || len(unknownKeys(m, "name", "value", "hosts")) > 0 {
			return nil, "A secret is { name, value, hosts }", []any{i}
		}
		name, _ := m["name"].(string)
		if !secretNameRe.MatchString(name) {
			return nil, "A secret's name is an env variable name: capitals, digits and _, not starting with a digit, at most 64", []any{i, "name"}
		}
		if v, isStr := m["value"].(string); !isStr || len(v) > 8192 || !secretValueRe.MatchString(v) {
			return nil, "A secret's value is 1 to 8192 printable ASCII characters (it goes into a request header)", []any{i, "value"}
		}
		hs, _ := m["hosts"].([]any)
		if len(hs) < 1 || len(hs) > 16 {
			return nil, "A secret lists 1 to 16 hosts", []any{i, "hosts"}
		}
		hosts := []string{}
		for _, h := range hs {
			s, _ := h.(string)
			s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
			if len(s) > 253 || !hostNameRe.MatchString(s) || digitsDotsRe.MatchString(s) {
				return nil, "A secret's host is a host name such as api.anthropic.com: no wildcards", []any{i, "hosts"}
			}
			if !contains(hosts, s) {
				hosts = append(hosts, s)
			}
		}
		if seen[name] {
			return nil, "Each secret's name may be given once", []any{i, "name"}
		}
		seen[name] = true
		out = append(out, map[string]any{"name": name, "value": m["value"], "hosts": hosts})
	}
	return out, "", nil
}

func (f *fakeRedu) changeSecrets(c *ctx, id, method string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	var list []map[string]any
	if method == "PUT" {
		b, isObj := c.body.(map[string]any)
		if !isObj {
			c.validationError("Required", "secrets")
			return
		}
		if u := unknownKeys(b, "secrets"); len(u) > 0 {
			c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
			return
		}
		l, problem, at := fakeSecrets(b["secrets"], true)
		if problem != "" {
			c.validationError(problem, append([]any{"secrets"}, at...)...)
			return
		}
		list = l
	} else if !f.emptyBodyOrRefuse(c) {
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansNotRunning)
		return
	}
	wf := "sandbox-secrets-" + id
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansChangeBusy("secrets_change_busy", "A change of this sandbox's secrets is already under way.", wf))
		return
	}
	failure := f.nextChangeFailure.secrets
	f.nextChangeFailure.secrets = nil
	// the names and hosts only: a value is never answered (it goes to the sandbox, which holds it in its memory and, for
	// the platform's maintenance, in its saved state: the API's text on where a secret's value is kept)
	apply := func() any {
		views := []map[string]any{}
		for _, x := range list {
			views = append(views, map[string]any{"name": x["name"], "hosts": x["hosts"]})
		}
		r.sb.Secrets = views
		return map[string]any{"id": id, "secrets": views}
	}
	if f.pendingChange.secrets > 0 {
		f.pendingChangeOf(c, wf, &f.pendingChange.secrets, "secrets", failure, apply,
			"GET "+requestPath(wf)+" answers 200 with the sandbox's secrets (names and hosts) once they are changed, or why the change failed. Do not send another change of them meanwhile (409 secrets_change_busy).")
		return
	}
	if failure != nil {
		c.answerWith(failure.answer, failure.extra)
		return
	}
	c.send(200, apply())
}

// -- SSH --------------------------------

// The notes of the terminal note (shortened), and a host
// key of the fake's.
const (
	sshConnectNote     = "To connect: add your public key (POST /v1/sandboxes/:id/ssh/keys), add the lines of known_hosts to ~/.ssh/known_hosts, add ssh_config to ~/.ssh/config, and run ssh."
	engineSSHNote      = "One SSH connection to the sandbox's SSH server, over a websocket: open url within 60 seconds, once."
	engineTerminalNote = "A root shell in the sandbox, over a websocket: open url within 60 seconds, once."
	fakeHostKey        = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyOfTheSandbox"
)

var (
	fingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	publicKeyRe   = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) +([A-Za-z0-9+/]+={0,3})(?: +(.*))?$`)
)

// parsePublicKey is one line of a .pub file: its type, SHA256 fingerprint (as ssh-keygen -lf) and comment; nil when it
// is not one.
func parsePublicKey(v any) map[string]any {
	line, ok := v.(string)
	if !ok {
		return nil
	}
	m := publicKeyRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(raw)
	return map[string]any{"type": m[1], "fingerprint": "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), "comment": m[3]}
}

func (f *fakeRedu) sshView(r *fakeRow) map[string]any {
	id := r.sb.ID
	server, keys := "stopped", []map[string]any{}
	if r.ssh != nil {
		server = r.ssh.server
		keys = append(keys, r.ssh.keys...)
	}
	hostKey := map[string]any{"type": "ssh-ed25519", "fingerprint": "SHA256:" + strings.Repeat("H", 43), "key": fakeHostKey}
	return map[string]any{
		"id": id, "server": server, "keys": keys, "host_keys": []any{hostKey}, "known_hosts": []string{id + " " + fakeHostKey},
		"connect": map[string]any{
			"user": "root", "host_key_alias": id, "ssh": "ssh -a -x " + id,
			"ssh_config": "Host " + id + "\n  User root\n  HostKeyAlias " + id + "\n", "note": sshConnectNote,
		},
	}
}

func (f *fakeRedu) getSSH(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if !f.streams {
		c.answer(ansSSHUnavailable)
		return
	}
	if f.pendingChange.sshRead > 0 {
		f.pendingChange.sshRead--
		c.send(202, pendingBody("sandbox-ssh-get-"+id+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	c.send(200, f.sshView(r))
}

func (f *fakeRedu) changeSSHKeys(c *ctx, id, method string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	var add map[string]any
	remove, all := "", false
	if method == "POST" {
		// one line of a .pub file; a refusal never echoes the line
		b, isObj := c.body.(map[string]any)
		if !isObj {
			c.validationError("key is one public key: the one line of a .pub file", "key")
			return
		}
		if u := unknownKeys(b, "key"); len(u) > 0 {
			c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
			return
		}
		if add = parsePublicKey(b["key"]); add == nil {
			c.validationError("key is one public key: the one line of a .pub file, such as ssh-ed25519 AAAA... me@laptop", "key")
			return
		}
	} else {
		// fingerprint=SHA256:... or all=true, exactly one
		if !f.emptyBodyOrRefuse(c) {
			return
		}
		for k := range c.query {
			if k != "fingerprint" && k != "all" {
				c.validationError("Unrecognized key(s) in object: '" + k + "'")
				return
			}
		}
		_, hasFP := c.query["fingerprint"]
		_, hasAll := c.query["all"]
		if hasFP == hasAll {
			c.validationError("Send fingerprint=SHA256:... to remove one key, or all=true to remove every key")
			return
		}
		if hasAll && c.query.Get("all") != "true" {
			c.validationError("all=true removes every key", "all")
			return
		}
		if hasFP {
			fp := strings.ReplaceAll(c.query.Get("fingerprint"), " ", "+")
			if !fingerprintRe.MatchString(fp) {
				c.validationError("fingerprint is a key's SHA256 fingerprint (SHA256: and 43 characters), as GET /v1/sandboxes/:id/ssh lists it", "fingerprint")
				return
			}
			remove = fp
		}
		all = hasAll
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansNotRunning)
		return
	}
	if add != nil && !f.streams {
		c.answer(ansSSHUnavailable)
		return
	}
	wf := "sandbox-ssh-keys-" + id
	if all {
		wf = "sandbox-ssh-revoke-" + id
	}
	if w := f.workflows[wf]; !all && w != nil && w.reads > 0 {
		c.answer(ansChangeBusy("ssh_keys_busy", "A change of this sandbox's SSH keys is already under way.", wf))
		return
	}
	failure := f.nextChangeFailure.ssh
	f.nextChangeFailure.ssh = nil
	apply := func() any {
		if r.ssh == nil {
			r.ssh = &fakeSSH{server: "stopped"}
		}
		switch {
		case add != nil:
			there := false
			for _, k := range r.ssh.keys {
				there = there || k["fingerprint"] == add["fingerprint"]
			}
			if !there {
				r.ssh.keys = append(r.ssh.keys, add)
			}
			r.ssh.server = "running"
		case remove != "":
			var keep []map[string]any
			for _, k := range r.ssh.keys {
				if k["fingerprint"] != remove {
					keep = append(keep, k)
				}
			}
			r.ssh.keys = keep
			if len(keep) == 0 {
				r.ssh.server = "stopped"
			}
		default:
			// every key removed and the server stopped, which ends the SSH sessions through the platform
			r.ssh.keys, r.ssh.server = nil, "stopped"
			var still []fakeSession
			for _, x := range f.openSessions {
				if !(x.sandbox == id && x.kind == "ssh") {
					still = append(still, x)
				}
			}
			f.openSessions = still
		}
		return f.sshView(r)
	}
	if f.pendingChange.ssh > 0 {
		f.pendingChangeOf(c, wf, &f.pendingChange.ssh, "ssh", failure, apply,
			"GET "+requestPath(wf)+" answers 200 with the sandbox's SSH once its keys are changed, or why the change failed. Do not send another change of them meanwhile (409 ssh_keys_busy).")
		return
	}
	if failure != nil {
		c.answerWith(failure.answer, failure.extra)
		return
	}
	c.send(200, apply())
}

// checkStreamBody is sandboxTerminalBodySchema and an SSH session's body: strict, and no body is fine. It
// returns the problem and its path, or "".
func checkStreamBody(body any, allowed ...string) (string, []any) {
	if body == nil {
		return "", nil
	}
	b, ok := body.(map[string]any)
	if !ok {
		return "Expected object", nil
	}
	if u := unknownKeys(b, allowed...); len(u) > 0 {
		return "Unrecognized key(s) in object: " + strings.Join(u, ", "), nil
	}
	for _, k := range []string{"cols", "rows"} {
		if v, given := b[k]; given {
			n, isNum := v.(float64)
			if !isNum || n != float64(int(n)) || n < 1 || n > 1000 {
				return k + " is 1 to 1000", []any{k}
			}
		}
	}
	if v, given := b["idle_timeout_s"]; given {
		n, isNum := v.(float64)
		if !isNum || n != float64(int(n)) || n < 60 || n > 3600 {
			return "idle_timeout_s is 60 to 3600 seconds", []any{"idle_timeout_s"}
		}
	}
	return "", nil
}

func (f *fakeRedu) postSSH(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	// idle_timeout_s 60 to 3600 (strict; no body is fine)
	if problem, at := checkStreamBody(c.body, "idle_timeout_s"); problem != "" {
		c.validationError(problem, at...)
		return
	}
	c.w.Header().Set("Cache-Control", "no-store")
	r := f.liveRow(id, c.who.project)
	switch {
	case r == nil:
		c.answer(ansNotFound)
	case r.deleting:
		c.answer(ansNotRunning)
	case !f.streams:
		c.answer(ansSSHUnavailable)
	default:
		f.openStream(c, id, "ssh")
	}
}

// openStream is a session's open: a session through the platform's websocket, its one-time token answered
// once (no-store), or a 202 that says to open it again (the token is not kept for later).
func (f *fakeRedu) openStream(c *ctx, id, kind string) {
	wf := "sandbox-stream-" + kind + "-" + id + "-" + randomUUID()
	if f.pendingSessions > 0 {
		f.pendingSessions--
		c.send(202, pendingBody(wf, "Its token is good for a minute and opens one session, so it is not kept for you: open it again in a moment (POST /v1/sandboxes/"+
			id+"/"+kind+" again). A suspended sandbox is woken first, which can take a minute or two."))
		return
	}
	token := strings.ReplaceAll(randomUUID()+randomUUID(), "-", "")
	f.sessionTokens = append(f.sessionTokens, token)
	f.openSessions = append(f.openSessions, fakeSession{sandbox: id, token: token, kind: kind})
	b, _ := c.body.(map[string]any)
	idle := 900
	if v, ok := b["idle_timeout_s"].(float64); ok {
		idle = int(v)
	}
	// the platform's own protocol names, placeholders here
	protocol, sessionID := "fake."+kind+".v1", randomUUID()
	wsURL := "wss://streams.example.test/v1/sessions/" + sessionID
	out := map[string]any{
		"id": id, "kind": "websocket", "session_id": sessionID, "url": wsURL, "token": token, "protocol": protocol,
		"subprotocols": []string{protocol, "fake.token." + token}, "expires_at": time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
		"idle_timeout_s": idle,
	}
	if kind == "terminal" {
		out["note"] = engineTerminalNote
	} else {
		out["user"], out["host_key_alias"], out["known_hosts"] = "root", id, []string{id + " " + fakeHostKey}
		out["ssh"] = fmt.Sprintf(`ssh -a -x -o HostKeyAlias=%s -o ProxyCommand="websocat --binary --protocol %s -H='Authorization: Bearer %s' %s" root@%s`, id, protocol, token, wsURL, id)
		out["note"] = engineSSHNote
	}
	c.send(201, out)
}
