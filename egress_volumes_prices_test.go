package redu_test

// The routes and fields of the API of 21 Nov 2026, against the fake
// redu: a running sandbox's egress change, volumes at create, a sandbox's own resize range, and the storage prices
// of templates and snapshots.

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

// -- ChangeEgress -------------------------------------------------------------------------------------------------

func TestChangeEgress(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.connectionsClosed = 3
	x, err := c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny, Rules: []redu.EgressRule{
		{Action: redu.EgressAllow, Hosts: []string{"PyPI.org."}, Ports: []redu.EgressPort{redu.Port(443)}},
		{Action: redu.EgressAllow, CIDRs: []string{"203.0.113.7"}},
	}}, nil)
	ok(t, err)
	last := f.last()
	eq(t, last.method+" "+last.path, "PUT /v1/sandboxes/"+sb.ID+"/egress", "route")
	eq(t, last.header.Get("Idempotency-Key"), "", "no Idempotency-Key")
	eq(t, last.raw, `{"default_action":"deny","rules":[{"action":"allow","hosts":["PyPI.org."],"ports":[443]},{"action":"allow","cidrs":["203.0.113.7"]}]}`, "body")
	eq(t, x.ID, sb.ID, "id")
	eq(t, *x.ConnectionsClosed, 3, "connections closed")
	eq(t, x.Egress.DefaultAction, redu.EgressDeny, "default action")
	eq(t, x.Egress.Rules[0].Hosts[0], "pypi.org", "names normalized")
	eq(t, x.Egress.Rules[1].CIDRs[0], "203.0.113.7/32", "an address as /32")
	if x.Egress.UpdatedAt == nil {
		t.Fatal("no updated_at")
	}
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, got.Egress.DefaultAction, redu.EgressDeny, "every read shows the new rules")
	eq(t, len(got.Egress.Rules), 2, "rules read back")
}

func TestChangeEgressAllowRemovesEveryRuleAndConnectionsClosedMayBeNull(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) {
		s.Egress = map[string]any{"default_action": "deny", "rules": []any{map[string]any{"action": "allow", "ports": []any{443}}}, "updated_at": "2026-11-21T00:00:00Z"}
	})
	f.connectionsClosed = nil
	x, err := c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressAllow}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"default_action":"allow"}`, "only the default action")
	eq(t, x.Egress.DefaultAction, redu.EgressAllow, "allow")
	eq(t, len(x.Egress.Rules), 0, "no rules")
	if x.ConnectionsClosed != nil {
		t.Fatalf("connections closed %v", *x.ConnectionsClosed)
	}
}

func TestChangeEgressPendingIsWaitedOnAndStartChangeEgressHandsItBack(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	wf := "sandbox-egress-rules-" + sb.ID
	eq(t, redu.RequestKindOf(wf), redu.RequestChangeEgress, "kind")
	eq(t, redu.RequestLimits[redu.RequestChangeEgress], 15*time.Minute, "limit")
	f.pendingRead.egress = 2
	x, err := c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny}, nil)
	ok(t, err)
	eq(t, x.Egress.DefaultAction, redu.EgressDeny, "changed")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`+wf+`$`))), 3, "two 202s, then the end")
	f.pendingRead.egress = 1
	x, p, err := c.Sandboxes.StartChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressAllow})
	ok(t, err)
	if x != nil || p == nil || p.WorkflowID != wf {
		t.Fatalf("got %+v %+v", x, p)
	}
	st, err := c.Sandboxes.WaitForRequest(bg, p.WorkflowID, 0)
	ok(t, err)
	if !st.Done || st.Kind != redu.RequestChangeEgress || st.EgressChanged == nil || st.EgressChanged.Egress.DefaultAction != redu.EgressAllow {
		t.Fatalf("state %+v", st)
	}
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/egress$`))), 2, "each change sent once")
}

func TestChangeEgressNeedsADefaultAction(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.ChangeEgress(bg, randomUUID(), redu.EgressPolicy{}, nil)
	if err == nil || !strings.Contains(err.Error(), "DefaultAction") {
		t.Fatalf("got %v", err)
	}
	eq(t, f.seenCount(), 0, "nothing sent")
}

func TestChangeEgressRefusals(t *testing.T) {
	f, c := setup(t)
	deny := redu.EgressPolicy{DefaultAction: redu.EgressDeny}
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.egress = 5
	_, _, err := c.Sandboxes.StartChangeEgress(bg, sb.ID, deny)
	ok(t, err)
	_, err = c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressAllow}, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeEgressChangeBusy, "busy")
	if !strings.Contains(e.Hint, "sandbox-egress-rules-"+sb.ID) {
		t.Fatalf("hint %q", e.Hint)
	}
	f.egressChangeOff = true
	_, err = c.Sandboxes.ChangeEgress(bg, f.addSandbox("proj-a", nil).ID, deny, nil)
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeEgressChangeUnavailable, "unavailable")
	eq(t, e.Hint, ansEgressChangeUnavailable.Hint, "its hint")
	f.egressChangeOff = false
	_, err = c.Sandboxes.ChangeEgress(bg, f.addSandbox("proj-a", func(s *fakeSandbox) { s.Status = "suspended" }).ID, deny, nil)
	e = refusal(t, err)
	eq(t, e.Status, 409, "suspended status")
	eq(t, e.Code, "sandbox_suspended", "suspended")
	ending := f.addSandbox("proj-a", nil)
	f.row(ending.ID).deleting = true
	_, err = c.Sandboxes.ChangeEgress(bg, ending.ID, deny, nil)
	eq(t, refusal(t, err).Code, "sandbox_ending", "ending")
	_, err = c.Sandboxes.ChangeEgress(bg, f.addSandbox("proj-b", nil).ID, deny, nil)
	eq(t, refusal(t, err).Code, "sandbox_not_found", "not the caller's")
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/egress$`))), 6, "each sent once")
	_, err = c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny, Rules: []redu.EgressRule{
		{Action: redu.EgressAllow, Hosts: []string{"a.example.com"}, CIDRs: []string{"192.0.2.0/24"}},
	}}, nil)
	e = refusal(t, err)
	eq(t, e.Code, "validation_error", "the schema's refusal")
	if !strings.Contains(e.Message, "hosts or cidrs, not both") {
		t.Fatalf("message %q", e.Message)
	}
	for _, a := range []fakeAnswer{ansEgressChangeUnsupported, ansEgressNotFiltered, ansSandboxChanging, ansEgressRefused} {
		a := a
		f.nextEgressFailure = &a
		_, err = c.Sandboxes.ChangeEgress(bg, f.addSandbox("proj-a", nil).ID, deny, nil)
		e = refusal(t, err)
		eq(t, e.Status, a.Status, "status")
		eq(t, e.Code, a.Code, "code")
		eq(t, e.Message, a.Message, "message")
		eq(t, e.Hint, a.Hint, "hint")
	}
}

func TestChangeEgressOutcomeUnknownIsRedusAnswerReturnedAtOnce(t *testing.T) {
	f, c := setup(t)
	a := ansEgressOutcomeUnknown
	sb := f.addSandbox("proj-a", nil)
	f.nextEgressFailure = &a
	_, err := c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny}, nil)
	e := refusal(t, err)
	eq(t, e.Status, 502, "status")
	eq(t, e.Code, redu.CodeEgressChangeOutcomeUnknown, "at once")
	f.nextEgressFailure = &a
	f.pendingRead.egress = 1
	before := len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))
	// a short wait: a 502 taken for a lost answer would be read again until the wait's end
	_, err = c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny}, &redu.WaitOptions{WaitTimeout: 2 * time.Second})
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeEgressChangeOutcomeUnknown, "at the request's end")
	eq(t, e.WorkflowID, "sandbox-egress-rules-"+sb.ID, "workflow id")
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))-before, 2, "the 202, then the failure: never read again")
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/egress$`))), 2, "never sent again")
}

func TestChangeEgressWaitTimeoutSaysNotToChangeThemAgain(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	f.pendingRead.egress = 100000
	_, err := c.Sandboxes.ChangeEgress(bg, sb.ID, redu.EgressPolicy{DefaultAction: redu.EgressDeny}, &redu.WaitOptions{WaitTimeout: 30 * time.Millisecond})
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeWaitTimeout, "code")
	if !strings.Contains(e.Hint, "egress_change_busy") {
		t.Fatalf("hint %q", e.Hint)
	}
}

// -- volumes at create --------------------------------------------------------------------------------------------

func TestCreateWithVolumes(t *testing.T) {
	f, c := setup(t)
	eq(t, redu.SandboxVolumesMax, 2, "the most volumes")
	a, b := f.addVolume("proj-a", nil), f.addVolume("proj-a", nil)
	no := false
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: []redu.VolumeInput{
		{ID: strings.ToUpper(a.id), MountPath: "/work/", Format: &no}, {ID: b.id},
	}}, nil)
	ok(t, err)
	eq(t, f.last().raw, `{"template":"ubuntu-node","volumes":[{"id":"`+strings.ToUpper(a.id)+`","mount_path":"/work/","format":false},{"id":"`+b.id+`"}]}`, "body")
	eq(t, len(sb.Volumes), 2, "volumes read back")
	eq(t, sb.Volumes[0].VolumeID, a.id, "first id, lowercased")
	eq(t, *sb.Volumes[0].MountPath, "/work", "where asked, normalized")
	eq(t, sb.Volumes[0].Status, "attached", "status")
	eq(t, *sb.Volumes[1].MountPath, "/mnt/volumes/"+b.id, "the default place")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, got.Volumes[1].VolumeID, b.id, "every read shows them")
	// deleted, the sandbox lets go of them: a new sandbox can attach them
	ok(t, c.Sandboxes.Delete(bg, sb.ID, nil))
	again, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: []redu.VolumeInput{{ID: a.id}}}, nil)
	ok(t, err)
	eq(t, again.Volumes[0].VolumeID, a.id, "attached again")
}

func TestCreateRefusesVolumesWithASnapshotBeforeSending(t *testing.T) {
	f, c := setup(t)
	_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Snapshot: randomUUID(), Volumes: []redu.VolumeInput{{ID: randomUUID()}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot be given volumes") {
		t.Fatalf("got %v", err)
	}
	eq(t, f.seenCount(), 0, "nothing sent")
}

func TestCreateVolumesTheSchemaRefuses(t *testing.T) {
	f, c := setup(t)
	ids := []string{f.addVolume("proj-a", nil).id, f.addVolume("proj-a", nil).id, f.addVolume("proj-a", nil).id}
	for _, tc := range []struct {
		volumes []redu.VolumeInput
		message string
	}{
		{[]redu.VolumeInput{{ID: ids[0]}, {ID: ids[1]}, {ID: ids[2]}}, "At most 2 volumes"},
		{[]redu.VolumeInput{}, ""}, // an empty list is left out: nothing more is sent
		{[]redu.VolumeInput{{ID: ids[0], MountPath: "/etc/app"}}, "mount_path must be outside the system's own directories (/proc, /sys, /dev, /run, /etc, /usr, /bin, /sbin, /lib, /lib64, /boot, /var, /tmp) and not /"},
		{[]redu.VolumeInput{{ID: ids[0]}, {ID: strings.ToUpper(ids[0])}}, "Each volume may be given once"},
		{[]redu.VolumeInput{{ID: ids[0], MountPath: "/data"}, {ID: ids[1], MountPath: "/data/b"}}, "Two volumes cannot be mounted at the same place, or one inside the other"},
	} {
		_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: tc.volumes}, nil)
		if tc.message == "" {
			ok(t, err)
			eq(t, f.last().raw, `{"template":"ubuntu-node"}`, "an empty list is not sent")
			continue
		}
		e := refusal(t, err)
		eq(t, e.Status, 400, "status")
		eq(t, e.Code, "validation_error", "code")
		eq(t, e.Message, tc.message, "the schema's sentence")
	}
}

func TestCreateVolumeCodes(t *testing.T) {
	f, c := setup(t)
	create := func(ids ...string) error {
		var vs []redu.VolumeInput
		for _, id := range ids {
			vs = append(vs, redu.VolumeInput{ID: id})
		}
		_, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: vs}, nil)
		return err
	}
	for _, tc := range []struct {
		vol *fakeVolume
		ans fakeAnswer
	}{
		{f.addVolume("proj-b", nil), ansVolumeNotFound},
		{f.addVolume("proj-a", func(v *fakeVolume) { v.status = "in-use" }), ansVolumeInUse},
		{f.addVolume("proj-a", func(v *fakeVolume) { v.status = "creating" }), ansVolumeNotAvailable},
		{f.addVolume("proj-a", func(v *fakeVolume) { v.encrypted = true }), ansVolumeUnsupported},
	} {
		e := refusal(t, create(tc.vol.id))
		eq(t, e.Status, tc.ans.Status, "status")
		eq(t, e.Code, tc.ans.Code, "code")
		eq(t, e.Hint, tc.ans.Hint, "hint")
	}
	f.templateVolumesMax = 1
	e := refusal(t, create(f.addVolume("proj-a", nil).id, f.addVolume("proj-a", nil).id))
	eq(t, e.Code, redu.CodeTooManyVolumes, "too many")
	f.templateVolumesMax = 2
	f.volumesOff = true
	e = refusal(t, create(f.addVolume("proj-a", nil).id))
	eq(t, e.Status, 409, "unavailable status")
	eq(t, e.Code, redu.CodeVolumesUnavailable, "unavailable")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))), 6, "each create sent once")
	eq(t, len(f.rows), 0, "nothing made")
}

func TestCreateVolumeAttachFailedIsRedusAnswerAtOnceAndAtTheCreatesEnd(t *testing.T) {
	f, c := setup(t)
	v := f.addVolume("proj-a", nil)
	in := redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: []redu.VolumeInput{{ID: v.id}}}
	f.volumeAttachFails = true
	_, err := c.Sandboxes.Create(bg, in, nil)
	e := refusal(t, err)
	eq(t, e.Status, 502, "status")
	eq(t, e.Code, redu.CodeVolumeAttachFailed, "at once")
	f.volumeAttachFails = true
	f.pendingRead.create = 1
	before := len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))
	_, err = c.Sandboxes.Create(bg, in, &redu.CreateOptions{WaitOptions: redu.WaitOptions{WaitTimeout: 2 * time.Second}})
	e = refusal(t, err)
	eq(t, e.Code, redu.CodeVolumeAttachFailed, "at the create's end")
	if !strings.HasPrefix(e.WorkflowID, "sandbox-create-") {
		t.Fatalf("workflow id %q", e.WorkflowID)
	}
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/requests/`)))-before, 2, "the 202, then the failure: never read again")
	eq(t, len(f.rows), 0, "no sandbox made")
	eq(t, v.status, "available", "the volume stays available")
}

func TestASandboxWithVolumesCannotBeSnapshottedForkedOrSuspended(t *testing.T) {
	f, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node", Volumes: []redu.VolumeInput{{ID: f.addVolume("proj-a", nil).id}}}, nil)
	ok(t, err)
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSandboxHasVolumes, "snapshot")
	_, err = c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{}, nil)
	eq(t, refusal(t, err).Code, redu.CodeSandboxHasVolumes, "fork")
	_, err = c.Sandboxes.Suspend(bg, sb.ID, nil)
	e := refusal(t, err)
	eq(t, e.Code, redu.CodeSandboxHasVolumes, "suspend")
	eq(t, e.Hint, ansSandboxHasVolumes.Hint, "its hint")
	st, err := c.Sandboxes.Pause(bg, sb.ID, nil)
	ok(t, err)
	eq(t, st.Status, "paused", "a pause is fine")
}

// -- the resize range ---------------------------------------------------------------------------------------------

func TestResizeRangeIsReadAndAResizeOutsideItIsRefused(t *testing.T) {
	f, c := setup(t)
	f.resizeRange = map[string]int{"min_vcpus": 1, "max_vcpus": 2, "min_memory_mb": 1024, "max_memory_mb": 2048, "memory_step_mb": 256}
	want := redu.SandboxResizeRange{MinVCPUs: 1, MaxVCPUs: 2, MinMemoryMB: 1024, MaxMemoryMB: 2048, MemoryStepMB: 256}
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	eq(t, *sb.ResizeRange, want, "on create")
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	eq(t, *got.ResizeRange, want, "on get")
	for _, in := range []redu.ResizeInput{{VCPUs: 3}, {MemoryMB: 4096}, {MemoryMB: 1100}} {
		_, err = c.Sandboxes.Resize(bg, sb.ID, in, nil)
		e := refusal(t, err)
		eq(t, e.Status, 400, "status")
		eq(t, e.Code, redu.CodeResizeOutOfRange, "outside the range")
	}
	r, err := c.Sandboxes.Resize(bg, sb.ID, redu.ResizeInput{VCPUs: 2, MemoryMB: 1280}, nil)
	ok(t, err)
	eq(t, r.Resize.To, redu.SandboxSize{VCPUs: 2, MemoryMB: 1280}, "inside it")
}

func TestAResizeRangeOfNullDecodesAsNil(t *testing.T) {
	// "resize_range": null is the platform saying this sandbox cannot be resized; absent is it saying nothing
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.ResizeRange = json.RawMessage("null") })
	if v, present := f.shown(f.row(sb.ID))["resize_range"]; !present || v != nil {
		t.Fatalf("the fake answers resize_range %v (present %v), not null", v, present)
	}
	got, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	if got.ResizeRange != nil {
		t.Fatalf("range %+v", got.ResizeRange)
	}
}

func TestWithoutAResizeRangeItIsNil(t *testing.T) {
	_, c := setup(t)
	sb, err := c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
	ok(t, err)
	if sb.ResizeRange != nil {
		t.Fatalf("range %+v", sb.ResizeRange)
	}
}

// -- the storage prices -------------------------------------------------------------------------------------------

func TestTemplatePriceHasTheStorageRateAndThePausedOrSuspendedPrices(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	ts, err := c.Sandboxes.Templates(bg)
	ok(t, err)
	p := ts[0].Price
	// a 1024 MB sandbox paused or suspended: 1 GB at GBP 0.07 per GB-month, a month of 730 hours
	eq(t, p.StoragePerGBMonth, 0.07, "storage rate")
	eq(t, p.PausedOrSuspendedPerHour, 0.000095, "an hour paused or suspended")
	eq(t, p.PausedOrSuspendedPerMonth, 0.07, "a month paused or suspended")
	r, err := c.Sandboxes.Resize(bg, f.addSandbox("proj-a", func(s *fakeSandbox) { s.VCPUs, s.MemoryMB = intp(1), intp(1024) }).ID, redu.ResizeInput{MemoryMB: 2048}, nil)
	ok(t, err)
	eq(t, r.Price.PausedOrSuspendedPerHour, 0.000191, "at the new size, an hour")
	eq(t, r.Price.PausedOrSuspendedPerMonth, 0.14, "at the new size, a month")
}

func TestSnapshotPrice(t *testing.T) {
	f, c := setup(t)
	f.spendCaps = true
	sb := f.addSandbox("proj-a", nil)
	sn, err := c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, nil)
	ok(t, err)
	// the fake keeps 1027 MiB: a month of it at GBP 0.07 per GB-month
	eq(t, sn.Price.Currency, "GBP", "currency")
	eq(t, sn.Price.PerGBMonth, 0.07, "rate")
	eq(t, *sn.Price.PerMonth, 0.070205, "a month at its size")
	one, err := c.Sandboxes.GetSnapshot(bg, sn.ID)
	ok(t, err)
	eq(t, *one.Price.PerMonth, 0.070205, "read")
	f.snapshotSizeUnknown = true
	unknown := f.addSnapshot("proj-a", sb.ID, "available")
	all, err := c.Sandboxes.ListSnapshots(bg)
	ok(t, err)
	for _, s := range all {
		if s.ID == unknown.ID && (s.Price == nil || s.Price.PerMonth != nil) {
			t.Fatalf("a snapshot of unknown size: %+v", s.Price)
		}
	}
	f.spendCaps = false
	one, err = c.Sandboxes.GetSnapshot(bg, sn.ID)
	ok(t, err)
	if one.Price != nil {
		t.Fatalf("an API without prices: %+v", one.Price)
	}
}

func TestEveryNewCodeIsOneOfRedusOwnAnswers(t *testing.T) {
	// a 5xx with a code of redu's own is its answer about the request: the two 502s are returned at once, which
	// TestChangeEgressOutcomeUnknownIsRedusAnswerReturnedAtOnce and the volume attach test show; the rest are 4xx
	for _, code := range []string{redu.CodeEgressChangeUnavailable, redu.CodeEgressChangeUnsupported, redu.CodeEgressNotFiltered,
		redu.CodeSandboxChanging, redu.CodeEgressChangeBusy, redu.CodeEgressRulesRefused, redu.CodeEgressChangeOutcomeUnknown,
		redu.CodeVolumeNotFound, redu.CodeVolumeInUse, redu.CodeVolumeNotAvailable, redu.CodeVolumeUnsupported,
		redu.CodeTooManyVolumes, redu.CodeVolumesUnavailable, redu.CodeVolumeAttachFailed, redu.CodeSandboxHasVolumes} {
		if code == "" || strings.ToLower(code) != code {
			t.Fatalf("code %q", code)
		}
	}
}
