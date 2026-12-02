package redu

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SandboxService is every /v1/sandboxes route, answered as
// answers them. Where sandboxes are not available for an
// account, every route answers it 403 sandboxes_not_available.
type SandboxService struct {
	t *transport
}

// sandboxAnswerCodes are the codes the sandbox routes answer a failure of their own with
// (the bind layer's refusals of a name, and the terminal's
// refusals). A 5xx with one of these is redu's answer about the request; a 5xx without one (a proxy's page, a
// gateway timeout) says nothing about it.
var sandboxAnswerCodes = map[string]bool{
	"sandboxes_not_available": true, "sandbox_not_found": true, "template_not_found": true, "template_unavailable": true,
	"sandbox_not_running": true, "sandbox_deleting": true, "quota_exceeded": true, "sandbox_busy": true,
	"invalid_request": true, "sandboxes_unavailable": true, "exec_outcome_unknown": true, "exec_not_started": true,
	"exec_result_lost": true, "sandbox_not_public": true, "address_quota_exceeded": true, "sandbox_ending": true,
	"name_in_use": true, "sandbox_request_failed": true, "DOMAIN_TAKEN": true, "DOMAIN_UNVERIFIED": true,
	"TARGET_NOT_ALLOWED": true, "domain_check_failed": true, "terminal_busy": true, "terminal_download_failed": true,
	"terminal_checksum_mismatch": true, "terminal_port_in_use": true, "terminal_unsupported": true,
	"terminal_not_started": true,
	// pause, suspend, resume, extend, files and background commands
	"sandbox_suspended": true, "sandbox_cannot_suspend": true, "sandbox_resume_unavailable": true,
	"sandbox_state_busy": true, "max_spend_reached": true, "file_not_found": true, "file_too_large": true,
	"range_not_satisfiable": true, "command_not_found": true,
	// snapshots, a create from one, and forks (20 Nov 2026)
	CodeSnapshotNotFound: true, CodeSnapshotLimitReached: true, CodeSnapshotInProgress: true,
	CodeSnapshotSandboxBusy: true, CodeSnapshotNotPossible: true, CodeSnapshotNotTaken: true,
	CodeSnapshotOutcomeUnknown: true, CodeSnapshotUnavailable: true, CodeSnapshotServerUnavailable: true,
	CodeSnapshotDeleting: true, CodeForkNotNow: true, CodeForkUnsupported: true, CodeForkNoRoom: true,
	// a create's size and private network, resize and the logs (21 Nov 2026). Four of them are 502s: without
	// them here a resize's 502 resize_failed would be read again as a lost answer until the wait's end, and a 502
	// event_log_unreadable read again three times
	CodeSizeUnsupported: true, CodeNetworkNotFound: true, CodeNetworkUnusable: true, CodeSecurityGroupQuotaExceeded: true,
	CodeResizeNotAvailable: true, CodeResizeOutOfRange: true, CodeResizeRefused: true, CodeResizeBusy: true,
	CodeResizeLimitReached: true, CodeResizeFailed: true, CodeResizeIncomplete: true, CodeResizeOutcomeUnknown: true,
	CodeEventLogUnreadable: true, CodeTooManyLogReads: true,
	// a change of egress rules and volumes at create (21 Nov 2026). Two of them are 502s: without them here a
	// 502 egress_change_outcome_unknown or volume_attach_failed at a request's end would be read again as a lost
	// answer until the wait's end
	CodeEgressChangeUnavailable: true, CodeEgressChangeUnsupported: true, CodeEgressNotFiltered: true,
	CodeSandboxChanging: true, CodeEgressChangeBusy: true, CodeEgressRulesRefused: true,
	CodeEgressChangeOutcomeUnknown: true, CodeVolumeNotFound: true, CodeVolumeInUse: true, CodeVolumeNotAvailable: true,
	CodeVolumeUnsupported: true, CodeTooManyVolumes: true, CodeVolumesUnavailable: true, CodeVolumeAttachFailed: true,
	CodeSandboxHasVolumes: true,
	// a sandbox's lifecycle and the account's limits (27 Nov 2026). idle_pause_outcome_unknown is a 502 and
	// usage_not_current a 503: without them here they would be read again as a lost answer
	CodeLifecycleBusy: true, CodeIdlePauseNotChangeable: true, CodeIdlePauseChangeUnsupported: true,
	CodeIdlePauseOutcomeUnknown: true, CodeMaxSpendBelowSpend: true, CodeUsageNotCurrent: true, CodeSpendCapReached: true,
	// templates built from container images
	CodeTemplateBuildInProgress: true, CodeTemplateBuildNotFound: true, CodeTemplateBuildRateLimited: true,
	CodeTemplateBuildRefused: true, CodeTemplateBuildsUnavailable: true, CodeTemplateInUse: true,
	CodeTemplateLimitReached: true, CodeTemplateNameTaken: true,
	// secrets bound to hosts: two of them are 502s
	CodeSecretsChangeBusy: true, CodeSecretsUnavailable: true, CodeSecretsUnsupported: true, CodeSecretsRefused: true,
	CodeSecretsNeedEgressFiltering: true, CodeSecretsFailed: true, CodeSecretsOutcomeUnknown: true,
	// SSH and the terminals through the platform: three of them are 502s
	CodeSSHKeysBusy: true, CodeSSHUnavailable: true, CodeSSHUnsupported: true, CodeSSHKeysRevoked: true,
	CodeSSHKeyRefused: true, CodeSSHFailed: true, CodeSSHOutcomeUnknown: true, CodeDeniedBySandboxRules: true,
	CodeTerminalUnavailable: true, CodeSessionsNotClosable: true, CodeCommandStopUnconfirmed: true,
	// a sandbox with no end and the free sandbox (1 Dec 2026), all nine. no_end_unavailable is a 503: without it here a
	// create or an extend that ends with it would be read again as a lost answer until the wait's end
	CodeNoEndNeedsCard: true, CodeNoEndUnavailable: true, CodeFreeSandboxOptions: true, CodeFreeSandboxMCPOnly: true,
	CodeFreeSandboxExists: true, CodeFreeSandboxCreating: true, CodeFreeSandboxHoursUsed: true, CodeFreeSandboxSize: true,
	CodeFreeSandboxUnavailable: true,
}

// IsSandboxAnswerCode tells whether code is one redu's sandbox routes answer a failure of their own with. A 5xx with
// such a code is redu's answer about the request, never read again as a lost answer; a 5xx without one (a proxy's
// page, a gateway timeout) says nothing about it.
func IsSandboxAnswerCode(code string) bool { return sandboxAnswerCodes[code] }

// RequestLimits is how long each kind of request can run at most: its workflow's execution timeout in
// (create 40 m, delete 30 m, a name's add 20 m, a name's removal 15 m, a terminal's open
// 30 m and its close 15 m, an extend 10 m, a pause 10 m and a suspend or a resume 35 m, a snapshot's take 40 m
// and its delete 30 m, a fork 45 m, a resize 20 m, a change of egress rules 15 m, a lifecycle change 25 m, a change of
// secrets 55 m, a change of SSH keys 55 m and a removal of every key 170 m (one kind for both: the longer one), a
// template build's start 12 m, a template's delete 10 m). Waiting longer cannot help: the workflow has ended by then.
var RequestLimits = map[RequestKind]time.Duration{
	RequestCreate:           40 * time.Minute,
	RequestDelete:           30 * time.Minute,
	RequestAddPublicName:    20 * time.Minute,
	RequestRemovePublicName: 15 * time.Minute,
	RequestTerminal:         30 * time.Minute,
	RequestExtend:           10 * time.Minute,
	RequestStateChange:      35 * time.Minute,
	RequestSnapshot:         40 * time.Minute,
	RequestDeleteSnapshot:   30 * time.Minute,
	RequestFork:             45 * time.Minute,
	RequestResize:           20 * time.Minute,
	RequestChangeEgress:     15 * time.Minute,
	RequestLifecycle:        25 * time.Minute,
	RequestSecrets:          55 * time.Minute,
	RequestSSHKeys:          170 * time.Minute,
	RequestTemplateBuild:    12 * time.Minute,
	RequestDeleteTemplate:   10 * time.Minute,
}

// snapshotTakeID is a snapshot's take: "sandbox-snapshot-" and the sandbox's id, by its whole shape, as
// tells it from a snapshot's delete ("sandbox-snapshot-delete-...").
var snapshotTakeID = regexp.MustCompile(`^sandbox-snapshot-[0-9a-f-]{36}$`)

// templateBuildID is a template build's start, by its whole shape: a build's read (sandbox-template-build-get-...)
// and its cancel (sandbox-template-build-delete-...) share the prefix and are not requests read at /requests.
// templateDeleteID is a template's delete: sandbox-template-delete-{template_id}-{uuid}.
var (
	templateBuildID  = regexp.MustCompile(`^sandbox-template-build-[0-9a-f-]{36}$`)
	templateDeleteID = regexp.MustCompile(`^sandbox-template-delete-[0-9a-f-]{36}-[0-9a-f-]{36}$`)
)

// RequestKindOf tells what a request is from its workflow id (the shapes gives them),
// or "" for an id of another shape.
func RequestKindOf(workflowID string) RequestKind {
	id := strings.ToLower(workflowID)
	switch {
	case strings.HasPrefix(id, "sandbox-create-"):
		return RequestCreate
	case strings.HasPrefix(id, "sandbox-fork-"):
		return RequestFork
	case strings.HasPrefix(id, "sandbox-snapshot-delete-"):
		return RequestDeleteSnapshot
	case snapshotTakeID.MatchString(id):
		return RequestSnapshot
	case strings.HasPrefix(id, "sandbox-delete-"):
		return RequestDelete
	case strings.HasPrefix(id, "sandbox-dns-add-"):
		return RequestAddPublicName
	case strings.HasPrefix(id, "sandbox-dns-remove-"):
		return RequestRemovePublicName
	case strings.HasPrefix(id, "sandbox-terminal-"):
		return RequestTerminal
	case strings.HasPrefix(id, "sandbox-extend-"):
		return RequestExtend
	case strings.HasPrefix(id, "sandbox-state-"):
		return RequestStateChange
	case strings.HasPrefix(id, "sandbox-resize-"):
		return RequestResize
	case strings.HasPrefix(id, "sandbox-egress-rules-"):
		return RequestChangeEgress
	case strings.HasPrefix(id, "sandbox-lifecycle-"):
		return RequestLifecycle
	case strings.HasPrefix(id, "sandbox-secrets-"):
		return RequestSecrets
	case strings.HasPrefix(id, "sandbox-ssh-keys-") || strings.HasPrefix(id, "sandbox-ssh-revoke-"):
		return RequestSSHKeys
	case templateBuildID.MatchString(id):
		return RequestTemplateBuild
	case templateDeleteID.MatchString(id):
		return RequestDeleteTemplate
	}
	return ""
}

// WaitOptions control how a request that redu has not finished within its wait (about 40 s, a 202) is
// waited on. A nil *WaitOptions is the defaults.
type WaitOptions struct {
	// WaitTimeout is how long to wait for a 202's request to end. 0: the longest the request can run
	// (RequestLimits).
	WaitTimeout time.Duration
}

func (o *WaitOptions) timeout() time.Duration {
	if o == nil {
		return 0
	}
	return o.WaitTimeout
}

// CreateOptions are the options of Create, AddPublicName, TakeSnapshot and Fork.
type CreateOptions struct {
	WaitOptions
	// IdempotencyKey is sent as Idempotency-Key. redu stores the first 2xx answer (201, or its 202 with the
	// workflow id) under the key and the credential for 24 hours, so repeating the call with the same key
	// AFTER it answered gets that answer again instead of a second sandbox, snapshot or copy. A repeat while
	// the first is still waiting for its answer is not covered. This client never repeats a create, a take or a
	// fork by itself. redu keeps one answer per key whatever the route, so a key used before for another
	// request gets that request's answer and does nothing: Create, TakeSnapshot and Fork refuse such an answer
	// as CodeUnexpectedAnswer (a create's sandbox is never handed back as a fork's copy). Give each call its own
	// key.
	IdempotencyKey string
}

func (o *CreateOptions) wait() *WaitOptions {
	if o == nil {
		return nil
	}
	return &o.WaitOptions
}

func (o *CreateOptions) headers() map[string]string {
	if o == nil || o.IdempotencyKey == "" {
		return nil
	}
	return map[string]string{"Idempotency-Key": o.IdempotencyKey}
}

// seg is one path segment, escaped.
func seg(v, what string) (string, error) {
	if v == "" {
		return "", fmt.Errorf("redu: %s must be a non-empty string", what)
	}
	return url.PathEscape(v), nil
}

// isNoAnswer: no HTTP answer at all, or a 5xx whose body was not redu's own answer.
func isNoAnswer(e *Error) bool {
	if e.Code == CodeCanceled {
		return false
	}
	if e.Status == 0 {
		return true
	}
	return e.Status >= 500 && !sandboxAnswerCodes[e.Code]
}

// object decodes a JSON object answer, or nil when the body is not one.
func object(b []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

// pendingOf is the 202 of redu's: no answer within its wait. A sandbox carries an id and a command's result
// an exit code, so neither is mistaken for one.
func pendingOf(a *answer) *PendingRequest {
	if a.status != http.StatusAccepted {
		return nil
	}
	m := object(a.body)
	if m == nil {
		return nil
	}
	if _, ok := m["id"]; ok {
		return nil
	}
	if _, ok := m["exit_code"]; ok {
		return nil
	}
	var p PendingRequest
	if json.Unmarshal(a.body, &p) != nil || p.Status != "pending" || p.WorkflowID == "" {
		return nil
	}
	return &p
}

// hasString tells whether the object has this field as a non-empty string.
func hasString(m map[string]json.RawMessage, k string) bool {
	s, ok := stringFieldOK(m, k)
	return ok && s != ""
}

// isBusyRead says a read was refused 429 sandbox_busy: too many of the account's commands are running or
// being waited on at once (a read with wait_ms counts as one, by the sandbox service's own rule), and redu's
// hint is to retry in a moment. A read changes nothing, so read reads it again, as it does an answer
// that never came.
func isBusyRead(e *Error) bool {
	return e.Status == http.StatusTooManyRequests && e.Code == "sandbox_busy"
}

// isLogReadsBusy says a log read was refused 429 too_many_log_reads: at most 2 reads of the account's logs run at
// once, connection logs and audit logs together. Nothing started, so read reads it again after its
// Retry-After (5 s).
func isLogReadsBusy(e *Error) bool {
	return e.Status == http.StatusTooManyRequests && e.Code == CodeTooManyLogReads
}

// read is a GET of templates, the list or one sandbox, a background command, the snapshots or one of them, a page
// of the egress log or the audit log, a sandbox's lifecycle or SSH, the account's limits, ended sandboxes, or template
// builds. Its 202 has a workflow id that GET /v1/sandboxes/requests does not
// read, and says "Ask again in a moment", so a 202 is asked again, and so is an answer that never came (a read
// changes nothing) or a busy one (isBusyRead, isLogReadsBusy: the latter after its Retry-After), up to three times
// in all.
func (s *SandboxService) read(ctx context.Context, path, what string) (*answer, error) {
	const attempts = 3
	var last error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			wait := s.t.c.pollInterval
			if e, ok := AsError(last); ok && isLogReadsBusy(e) && e.HasRetryAfter && e.RetryAfter > wait {
				wait = e.RetryAfter
			}
			if err := sleep(ctx, wait); err != nil {
				return nil, canceledError(err, http.MethodGet, path)
			}
		}
		a, err := s.t.request(ctx, http.MethodGet, path, nil, nil)
		if err != nil {
			if e, ok := AsError(err); ok && (isNoAnswer(e) || isBusyRead(e) || isLogReadsBusy(e)) {
				last = err
				continue
			}
			return nil, err
		}
		if p := pendingOf(a); p != nil {
			last = &Error{
				Status: http.StatusAccepted, Code: CodeStillPending, Method: http.MethodGet, Path: path, WorkflowID: p.WorkflowID,
				Message: fmt.Sprintf("redu had no answer for %s after %d tries.", what, attempts),
				Hint:    "The sandbox service is slow right now. Try again in a minute.",
			}
			continue
		}
		return a, nil
	}
	return nil, last
}

// Templates reads GET /v1/sandboxes/templates: the templates a sandbox can be made from, each with the size
// its sandboxes get.
func (s *SandboxService) Templates(ctx context.Context) ([]Template, error) {
	const path = "/v1/sandboxes/templates"
	a, err := s.read(ctx, path, "the templates")
	if err != nil {
		return nil, err
	}
	var out struct {
		Templates []Template `json:"templates"`
	}
	m := object(a.body)
	if a.status != http.StatusOK || m == nil || m["templates"] == nil || json.Unmarshal(a.body, &out) != nil || out.Templates == nil {
		return nil, unexpected(a, http.MethodGet, path, "the templates")
	}
	return out.Templates, nil
}

// List reads GET /v1/sandboxes: the caller's live sandboxes.
func (s *SandboxService) List(ctx context.Context) ([]Sandbox, error) {
	const path = "/v1/sandboxes"
	a, err := s.read(ctx, path, "the list of sandboxes")
	if err != nil {
		return nil, err
	}
	var out struct {
		Sandboxes []Sandbox `json:"sandboxes"`
	}
	m := object(a.body)
	if a.status != http.StatusOK || m == nil || json.Unmarshal(a.body, &out) != nil || out.Sandboxes == nil {
		return nil, unexpected(a, http.MethodGet, path, "the list")
	}
	return out.Sandboxes, nil
}

// Get reads GET /v1/sandboxes/{id}: one sandbox. 404 sandbox_not_found once it is deleted or has ended.
func (s *SandboxService) Get(ctx context.Context, id string) (*Sandbox, error) {
	p, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + p
	a, err := s.read(ctx, path, "the sandbox")
	if err != nil {
		return nil, err
	}
	sb, ok := decodeSandbox(a, http.StatusOK)
	if !ok {
		return nil, unexpected(a, http.MethodGet, path, "the sandbox")
	}
	return sb, nil
}

func decodeSandbox(a *answer, status int) (*Sandbox, bool) {
	if a.status != status {
		return nil, false
	}
	m := object(a.body)
	if m == nil || !hasString(m, "id") {
		return nil, false
	}
	var sb Sandbox
	if json.Unmarshal(a.body, &sb) != nil {
		return nil, false
	}
	return &sb, true
}

func decodeName(a *answer, status int) (*PublicName, bool) {
	if a.status != status {
		return nil, false
	}
	m := object(a.body)
	if m == nil || !hasString(m, "domain") {
		return nil, false
	}
	var n PublicName
	if json.Unmarshal(a.body, &n) != nil {
		return nil, false
	}
	return &n, true
}

// Create sends POST /v1/sandboxes and returns the sandbox once it is running (201). When redu answers 202
// (still being made after about 40 s), the request is waited on through
// GET /v1/sandboxes/requests/{workflow_id}. StartCreate does not wait.
//
// It is made from a template, or from a snapshot of yours (in.Snapshot): exactly one of the two. A create from a
// snapshot is refused 404 snapshot_not_found, 409 snapshot_unavailable (not available yet, or being deleted), or
// 503 snapshot_server_unavailable (the server that keeps it cannot start one now). in.Egress limits what it may
// connect out to. From a template, in.VCPUs, in.MemoryMB and in.DiskGB set its size; in.NetworkID puts it on one
// of your private networks (not with in.Public). in.IdlePauseS pauses it by itself after that many seconds without
// activity, and in.Secrets binds secrets to hosts (a value is never put in an error by this client). A template's
// name or id may be one your account built (BuildTemplate).
//
// in.TimeoutS is its lifetime in seconds, up to the account's longest life (Limits: MaxLifetimeS); in.NoEnd asks for a
// sandbox with no end instead, where Limits says NoEnd (403 no_end_needs_card for an account with no card, 503
// no_end_unavailable when it cannot be given now). in.Free asks for the account's free sandbox, or a paid one: the
// free sandbox never has no end (403 free_sandbox_options) and lives at most 30 days after its create (a longer
// TimeoutS for it is a 400 validation_error on timeout_s). The client sends TimeoutS, NoEnd and Free as given: redu
// checks them.
//
// A create whose answer was lost is never sent again by this client: it may still be running, and a second
// one makes a second sandbox (List shows the first once it is ready). See CreateOptions.IdempotencyKey.
func (s *SandboxService) Create(ctx context.Context, in CreateSandboxInput, opts *CreateOptions) (*Sandbox, error) {
	sb, p, err := s.StartCreate(ctx, in, opts)
	if err != nil || sb != nil {
		return sb, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.wait().timeout())
	if err != nil {
		return nil, err
	}
	if st.Sandbox == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the create without a sandbox."}
	}
	if why, mine := madeAsAsked(st.Sandbox, in); !mine {
		return nil, endedNotThisCall(p.WorkflowID, "the create", why)
	}
	return st.Sandbox, nil
}

// StartCreate sends POST /v1/sandboxes and does not wait: it returns the running sandbox (201), or the 202's
// PendingRequest, whose WorkflowID is read with GetRequest or WaitForRequest. Exactly one of the two is
// non-nil when err is nil.
func (s *SandboxService) StartCreate(ctx context.Context, in CreateSandboxInput, opts *CreateOptions) (*Sandbox, *PendingRequest, error) {
	if (in.Template == "") == (in.Snapshot == "") {
		return nil, nil, fmt.Errorf("redu: Create needs exactly one of a template (Templates) and a snapshot (ListSnapshots)")
	}
	// a create's other combinations: a snapshot's size is its own, and Public and NetworkID exclude each other
	if in.Snapshot != "" && (in.VCPUs != 0 || in.MemoryMB != 0 || in.DiskGB != 0) {
		return nil, nil, fmt.Errorf("redu: a sandbox made from a snapshot has the snapshot's size: leave out VCPUs, MemoryMB and DiskGB")
	}
	if in.Public && in.NetworkID != "" {
		return nil, nil, fmt.Errorf("redu: give Public or NetworkID, not both: Public puts the sandbox on your default network")
	}
	if in.Snapshot != "" && in.Volumes != nil {
		return nil, nil, fmt.Errorf("redu: a sandbox made from a snapshot cannot be given volumes at its create: create it from a template")
	}
	// NoEnd is timeout_s 0, so it and TimeoutS are one field: which one was meant cannot be told
	if in.NoEnd && in.TimeoutS != 0 {
		return nil, nil, fmt.Errorf("redu: give TimeoutS or NoEnd, not both: NoEnd sends timeout_s 0, a sandbox with no end")
	}
	if err := checkSecrets(in.Secrets, "Secrets"); err != nil {
		return nil, nil, err
	}
	const path = "/v1/sandboxes"
	a, err := s.t.request(ctx, http.MethodPost, path, in, opts.headers())
	if err != nil {
		return nil, nil, err
	}
	if sb, ok := decodeSandbox(a, http.StatusCreated); ok {
		if why := notASandbox(a); why != "" {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the create", why)
		}
		if why, mine := madeAsAsked(sb, in); !mine {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the create", why)
		}
		return sb, nil, nil
	}
	if p := pendingOf(a); p != nil {
		if RequestKindOf(p.WorkflowID) != RequestCreate {
			return nil, nil, notThisCall(a, http.MethodPost, path, "the create", "the workflow id of another kind of request ("+p.WorkflowID+")")
		}
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the create")
}

// MarshalJSON sends the fields given, as their tags say, and timeout_s 0 for NoEnd (a zero TimeoutS is left out).
func (in CreateSandboxInput) MarshalJSON() ([]byte, error) {
	type fields CreateSandboxInput // the same fields, without this method
	f := fields(in)
	if !in.NoEnd {
		return json.Marshal(f)
	}
	f.TimeoutS = 0
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	m["timeout_s"] = json.RawMessage("0") // no end
	return json.Marshal(m)
}

// notASandbox says what a 201 to a create is when it is another resource that also carries an id, so that
// decodeSandbox takes it: a snapshot (it has a sandbox_id) or a public name (it has a domain), the stored answer of
// a take or a name's add that sent the same Idempotency-Key. Neither is made from a snapshot or a fork, so
// madeAsAsked would take either as a sandbox made from a template. "" for a sandbox, which has neither field.
func notASandbox(a *answer) string {
	m := object(a.body)
	switch {
	case m["sandbox_id"] != nil:
		return "a snapshot (it has a sandbox_id), not a sandbox"
	case m["domain"] != nil:
		return "a public name (it has a domain), not a sandbox"
	}
	return ""
}

// madeAsAsked tells whether a sandbox a create answered is this create's: made from the snapshot asked for, or,
// from a template, neither made from a snapshot nor a fork's copy (both answer a sandbox too); why says what it is
// instead.
func madeAsAsked(sb *Sandbox, in CreateSandboxInput) (why string, mine bool) {
	if in.Snapshot != "" {
		if !strings.EqualFold(sb.FromSnapshot, in.Snapshot) {
			return fmt.Sprintf("a sandbox not made from snapshot %s (from_snapshot %q)", in.Snapshot, sb.FromSnapshot), false
		}
		return "", true
	}
	if sb.FromSnapshot != "" || sb.ForkedFrom != "" {
		return fmt.Sprintf("a sandbox made from a snapshot or a fork, not from a template (from_snapshot %q, forked_from %q)",
			sb.FromSnapshot, sb.ForkedFrom), false
	}
	return "", true
}

// The hints of an answer that is not this call's. redu keeps the first 2xx answer per Idempotency-Key and
// credential for 24 hours, whatever the route or the body, and answers it again,
// marked "Idempotent-Replayed: true", to a POST that repeats the key, without running the route.
const (
	hintStoredAnswer = "It is the stored answer of an earlier request that sent the same Idempotency-Key (redu keeps one " +
		"answer per key for 24 hours, whatever the route), so this call did nothing. Send it again with a new key."
	hintNotThisCall = "A call that repeats an Idempotency-Key used before for another request gets that request's stored " +
		"answer (redu keeps one per key for 24 hours, whatever the route): give each call its own key."
)

// notThisCall is the error of a 2xx answer to a POST that is not this call's (why says what it is), such as the
// stored answer of an earlier request with the same Idempotency-Key. Details hold the answer.
func notThisCall(a *answer, method, path, what, why string) *Error {
	e := unexpected(a, method, path, what)
	e.Message = fmt.Sprintf("redu answered %s with %s.", what, why)
	e.Hint = hintNotThisCall
	if strings.EqualFold(a.header.Get("Idempotent-Replayed"), "true") {
		e.Hint = hintStoredAnswer
	}
	return e
}

// endedNotThisCall is the error of a request followed from a 202 that ended with a value that is not this call's:
// the 202 was the stored answer of an earlier request with the same Idempotency-Key.
func endedNotThisCall(workflowID, what, why string) *Error {
	return &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: workflowID,
		Message: fmt.Sprintf("redu ended %s with %s.", what, why), Hint: hintNotThisCall}
}

// Delete sends DELETE /v1/sandboxes/{id} and returns once the sandbox is gone (204). A 202 is waited on
// through GET /v1/sandboxes/requests/{workflow_id}. StartDelete does not wait.
func (s *SandboxService) Delete(ctx context.Context, id string, opts *WaitOptions) error {
	p, err := s.StartDelete(ctx, id)
	if err != nil || p == nil {
		return err
	}
	_, err = s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	return err
}

// StartDelete sends DELETE /v1/sandboxes/{id} and does not wait: nil once the sandbox is gone (204), or the
// 202's PendingRequest.
func (s *SandboxService) StartDelete(ctx context.Context, id string) (*PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/" + pid
	// No body: the API refuses any field.
	return s.noContent(ctx, http.MethodDelete, path, "the delete")
}

// noContent sends a request answered 204 when done, or 202 while it runs.
func (s *SandboxService) noContent(ctx context.Context, method, path, what string) (*PendingRequest, error) {
	a, err := s.t.request(ctx, method, path, nil, nil)
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusNoContent {
		return nil, nil
	}
	if p := pendingOf(a); p != nil {
		return p, nil
	}
	return nil, unexpected(a, method, path, what)
}

// AddPublicName sends POST /v1/sandboxes/{id}/dns: a public https name for one port of a sandbox made with
// Public (201 with its id, domain, port and url, once it serves). The program must listen on 0.0.0.0:<port>.
// A 202 is waited on. 409 sandbox_not_public for a sandbox made without Public, 409 port_already_named for a
// port that has one or is getting one.
func (s *SandboxService) AddPublicName(ctx context.Context, id string, in PublicNameInput, opts *CreateOptions) (*PublicName, error) {
	n, p, err := s.StartAddPublicName(ctx, id, in, opts)
	if err != nil || n != nil {
		return n, err
	}
	st, err := s.WaitForRequest(ctx, p.WorkflowID, opts.wait().timeout())
	if err != nil {
		return nil, err
	}
	if st.Name == nil {
		return nil, &Error{Status: http.StatusCreated, Code: CodeUnexpectedAnswer, Method: http.MethodGet, WorkflowID: p.WorkflowID,
			Message: "redu ended the public name's add without a name."}
	}
	return st.Name, nil
}

// StartAddPublicName sends POST /v1/sandboxes/{id}/dns and does not wait: the name (201), or the 202's
// PendingRequest.
func (s *SandboxService) StartAddPublicName(ctx context.Context, id string, in PublicNameInput, opts *CreateOptions) (*PublicName, *PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/sandboxes/" + pid + "/dns"
	a, err := s.t.request(ctx, http.MethodPost, path, in, opts.headers())
	if err != nil {
		return nil, nil, err
	}
	if n, ok := decodeName(a, http.StatusCreated); ok {
		return n, nil, nil
	}
	if p := pendingOf(a); p != nil {
		return nil, p, nil
	}
	return nil, nil, unexpected(a, http.MethodPost, path, "the public name")
}

// RemovePublicName sends DELETE /v1/sandboxes/{id}/dns/{dns_id} (dnsID is a PublicName's ID) and returns
// once the name no longer serves. A 202 is waited on. It also works on a deleted sandbox that kept a name.
func (s *SandboxService) RemovePublicName(ctx context.Context, id, dnsID string, opts *WaitOptions) error {
	p, err := s.StartRemovePublicName(ctx, id, dnsID)
	if err != nil || p == nil {
		return err
	}
	_, err = s.WaitForRequest(ctx, p.WorkflowID, opts.timeout())
	return err
}

// StartRemovePublicName sends DELETE /v1/sandboxes/{id}/dns/{dns_id} and does not wait: nil once the name is
// gone (204), or the 202's PendingRequest.
func (s *SandboxService) StartRemovePublicName(ctx context.Context, id, dnsID string) (*PendingRequest, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return nil, err
	}
	pdns, err := seg(dnsID, "dnsID")
	if err != nil {
		return nil, err
	}
	return s.noContent(ctx, http.MethodDelete, "/v1/sandboxes/"+pid+"/dns/"+pdns, "the removal")
}

// GetRequest reads GET /v1/sandboxes/requests/{workflow_id} once: still running (Done false), or how it ended.
// A request that ended in a failure is returned as the *Error it ended with (redu answers it as the request
// itself would have been answered), with WorkflowID set. Only the caller's own requests are found.
func (s *SandboxService) GetRequest(ctx context.Context, workflowID string) (*RequestState, error) {
	p, err := seg(workflowID, "workflowID")
	if err != nil {
		return nil, err
	}
	path := "/v1/sandboxes/requests/" + p
	kind := RequestKindOf(workflowID)
	a, err := s.t.request(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		if e, ok := AsError(err); ok {
			c := e.clone()
			c.WorkflowID = workflowID
			return nil, c
		}
		return nil, err
	}
	st := &RequestState{Kind: kind, WorkflowID: workflowID}
	if pd := pendingOf(a); pd != nil {
		st.Message = pd.Message
		return st, nil
	}
	st.Done = true
	switch {
	case kind == RequestCreate || kind == RequestFork:
		if sb, ok := decodeSandbox(a, http.StatusCreated); ok {
			st.Sandbox = sb
			return st, nil
		}
	case kind == RequestSnapshot:
		if sn, ok := decodeSnapshot(a, http.StatusCreated); ok {
			st.Snapshot = sn
			return st, nil
		}
	case kind == RequestDeleteSnapshot && a.status == http.StatusNoContent:
		return st, nil
	case kind == RequestAddPublicName:
		if n, ok := decodeName(a, http.StatusCreated); ok {
			st.Name = n
			return st, nil
		}
	case (kind == RequestDelete || kind == RequestRemovePublicName) && a.status == http.StatusNoContent:
		return st, nil
	case kind == RequestTerminal && a.status == http.StatusCreated:
		if t, ok := decodeTerminal(a); ok {
			st.Terminal = t
			return st, nil
		}
	case kind == RequestTerminal && a.status == http.StatusOK:
		if c, ok := decodeTerminalClosed(a); ok {
			st.TerminalClosed = c
			return st, nil
		}
	case kind == RequestExtend && a.status == http.StatusOK:
		if x, ok := decodeExtended(a); ok {
			st.Extended = x
			return st, nil
		}
	case kind == RequestStateChange && a.status == http.StatusOK:
		if r, ok := decodeState(a); ok {
			st.State = r
			return st, nil
		}
	case kind == RequestResize && a.status == http.StatusOK:
		// a resize answers 200 with the sandbox at its new size, as the resize itself does
		if r, ok := decodeResized(a); ok {
			st.Resized = r
			return st, nil
		}
	case kind == RequestChangeEgress && a.status == http.StatusOK:
		// a change of egress rules answers 200 with the sandbox's rules, as the change itself does
		if x, ok := decodeEgressChanged(a); ok {
			st.EgressChanged = x
			return st, nil
		}
	// the API of 27 Nov 2026 the request read: a lifecycle change, a change of secrets and a change of SSH keys answer 200
	// as the change itself does; a template build's start 201 with the build; a template's delete 204
	case kind == RequestLifecycle && a.status == http.StatusOK:
		if l, ok := decodeLifecycleChanged(a); ok {
			st.Lifecycle = l
			return st, nil
		}
	case kind == RequestSecrets && a.status == http.StatusOK:
		if x, ok := decodeSecrets(a); ok {
			st.Secrets = x
			return st, nil
		}
	case kind == RequestSSHKeys && a.status == http.StatusOK:
		if x, ok := decodeSSH(a); ok {
			st.SSH = x
			return st, nil
		}
	case kind == RequestTemplateBuild && a.status == http.StatusCreated:
		if b, ok := decodeBuild(a); ok {
			st.Build = b
			return st, nil
		}
	case kind == RequestDeleteTemplate && a.status == http.StatusNoContent:
		return st, nil
	}
	if kind == RequestTerminal {
		// A terminal's answers may carry its password: never copied into an error's Details.
		e := noSecret(a, http.MethodGet, path, "the request")
		e.WorkflowID = workflowID
		return nil, e
	}
	e := unexpected(a, http.MethodGet, path, "the request")
	e.WorkflowID = workflowID
	return nil, e
}

// WaitForRequest reads GetRequest until the request has ended, every poll interval, for at most timeout (0:
// the longest the request can run, RequestLimits). A read that got no answer of redu's (a lost connection, a
// proxy's page, a rate limit) is read again within the wait. redu's own 500 sandbox_request_failed cannot say
// whether the read failed or the request did, so it is read once more, and a second one is the request's
// outcome. Any other error is how the request ended, or a refusal of the read (404 sandbox_request_not_found:
// not the caller's, or no longer kept), and is returned. redu holds a read of a request still running for up
// to about 10 s before it answers 202, so each read waits at most the time left of the wait: one still held when
// the wait ends is cut, and the wait ends with CodeWaitTimeout.
func (s *SandboxService) WaitForRequest(ctx context.Context, workflowID string, timeout time.Duration) (*RequestState, error) {
	kind := RequestKindOf(workflowID)
	limit := timeout
	if limit <= 0 {
		limit = RequestLimits[kind]
		if limit == 0 {
			limit = RequestLimits[RequestCreate]
		}
	}
	deadline := time.Now().Add(limit)
	poll := s.t.c.pollInterval
	failedOnce := false
	var last *Error
	for {
		// Never wait past the wait's own end: the read is cut when the time left runs out (redu holds it up to
		// about 10 s, the API of 20 Nov 2026 the API's wait). A GET changes nothing, so cutting it is safe.
		rctx, cancel := context.WithDeadline(ctx, deadline)
		st, err := s.GetRequest(rctx, workflowID)
		cancel()
		cut := false
		if err == nil {
			failedOnce, last = false, nil
			if st.Done {
				return st, nil
			}
		} else {
			e, ok := AsError(err)
			switch {
			case ok && e.Code == CodeCanceled && ctx.Err() == nil:
				// cut at the wait's end (rctx's deadline), not by the caller's context
				cut = true
			case !ok || e.Code == CodeCanceled:
				return nil, err
			case e.Code == "rate_limited" || isNoAnswer(e):
				last = e
			case e.Code == "sandbox_request_failed" && !failedOnce:
				failedOnce, last = true, e
			default:
				return nil, err
			}
		}
		if cut || time.Now().Add(poll).After(deadline) {
			hint := "Read it later with GetRequest or WaitForRequest."
			switch kind {
			case RequestCreate:
				hint = "Read it later with GetRequest or WaitForRequest. Do not create another sandbox meanwhile, or there will be two."
			case RequestFork:
				hint = "Read it later with GetRequest or WaitForRequest. Do not fork the sandbox again meanwhile, or there will be two copies."
			case RequestSnapshot:
				hint = "Read it later with GetRequest or WaitForRequest. The snapshot may still be taken: do not take another meanwhile."
			case RequestResize:
				hint = "Read it later with GetRequest or WaitForRequest. Do not resize it again meanwhile (409 resize_busy): Get shows its size once it is resized."
			case RequestChangeEgress:
				hint = "Read it later with GetRequest or WaitForRequest. Do not change its egress rules again meanwhile (409 egress_change_busy): Get shows its rules once they are changed."
			case RequestLifecycle:
				hint = "Read it later with GetRequest or WaitForRequest. Do not change its lifecycle again meanwhile (409 lifecycle_busy): GetLifecycle shows it once it is changed."
			case RequestSecrets:
				hint = "Read it later with GetRequest or WaitForRequest. Do not change its secrets again meanwhile (409 secrets_change_busy): Get lists them (names and hosts) once they are changed."
			case RequestSSHKeys:
				hint = "Read it later with GetRequest or WaitForRequest. Do not change its SSH keys again meanwhile (409 ssh_keys_busy): GetSSH shows its keys once they are changed."
			case RequestTemplateBuild:
				hint = "Read it later with GetRequest or WaitForRequest. Do not build it again meanwhile: ListTemplateBuilds lists it once it is accepted."
			}
			status := http.StatusAccepted
			var cause error
			if last != nil {
				status, cause = last.Status, last
			}
			return nil, &Error{
				Status: status, Code: CodeWaitTimeout, Method: http.MethodGet,
				Path: "/v1/sandboxes/requests/" + url.PathEscape(workflowID), WorkflowID: workflowID, Err: cause,
				Message: fmt.Sprintf("The request was still running after %s of waiting.", limit.Round(time.Millisecond)),
				Hint:    hint,
			}
		}
		if err := sleep(ctx, poll); err != nil {
			e := canceledError(err, http.MethodGet, "/v1/sandboxes/requests/"+url.PathEscape(workflowID))
			e.WorkflowID = workflowID
			return nil, e
		}
	}
}
