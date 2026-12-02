package redu

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Ran says whether a command ran, as far as its answer says. It is set only on errors of
// SandboxService.Exec; it is empty on every other error.
type Ran string

const (
	// RanYes: the command ran (502 exec_result_lost). Check its effects before running it again.
	RanYes Ran = "yes"
	// RanNo: nothing ran. Running it again is safe (with a new Idempotency-Key when the key was yours).
	RanNo Ran = "no"
	// RanUnknown: it may have run, or may still run. Repeat it only with the same Idempotency-Key, which never
	// runs it twice, or check its effects first.
	RanUnknown Ran = "unknown"
)

// The codes this client gives an error that did not come from redu's error envelope.
const (
	// CodeNetworkError: no HTTP answer at all. The connection failed, or the request was cut at the request
	// timeout (WithRequestTimeout). Status is 0.
	CodeNetworkError = "network_error"
	// CodeCanceled: the call's context ended (cancelled, or past its deadline) before the call finished.
	// Status is 0, and errors.Is(err, context.Canceled) or context.DeadlineExceeded tells which.
	CodeCanceled = "canceled"
	// CodeWaitTimeout: a request that answered 202 (a create, a delete, a public name's change, a terminal's open
	// or close, an extend, a pause, suspend or resume, a snapshot's take or delete, a fork, a resize, a change of
	// egress rules, a lifecycle change, a template build's start or a template's delete, a change of secrets or of SSH
	// keys) was still running when the client stopped waiting for it. WorkflowID says where to read it later.
	CodeWaitTimeout = "wait_timeout"
	// CodeStillPending: a read (templates, list, get, lifecycle, limits, a build, SSH) kept answering "pending" after
	// every retry, a command had no result after every attempt, or a session through the platform (OpenSSH,
	// OpenTerminal) was not ready after SessionOpenAttempts requests (Status 202: open it again in a moment).
	CodeStillPending = "still_pending"
	// CodeUnexpectedAnswer: redu answered 2xx with a body this client does not recognise.
	CodeUnexpectedAnswer = "unexpected_answer"
)

// redu's codes for snapshots and forks, to branch on with
// IsCode. Every other code of redu's is a plain string in Error.Code.
const (
	// CodeSnapshotNotTaken (503): the snapshot was not taken and nothing was kept. Taking it again is safe.
	CodeSnapshotNotTaken = "snapshot_not_taken"
	// CodeSnapshotOutcomeUnknown (503): the take's answer was lost and could not be confirmed, so the snapshot
	// MAY have been taken; then it counts against the account's limit without being listed. It is not
	// CodeSnapshotNotTaken: list the snapshots (ListSnapshots) and wait a few minutes before taking another.
	CodeSnapshotOutcomeUnknown = "snapshot_outcome_unknown"
	// CodeSnapshotNotFound (404): no such snapshot in the account.
	CodeSnapshotNotFound = "snapshot_not_found"
	// CodeSnapshotLimitReached (409): the account holds the most snapshots it can: delete one first.
	CodeSnapshotLimitReached = "snapshot_limit_reached"
	// CodeSnapshotInProgress (409): a snapshot of this sandbox is already being taken: wait for it.
	CodeSnapshotInProgress = "snapshot_in_progress"
	// CodeSnapshotSandboxBusy (409): a command or a file transfer runs in the sandbox: take it between them.
	CodeSnapshotSandboxBusy = "sandbox_busy_for_snapshot"
	// CodeSnapshotNotPossible (409): the sandbox is not running or paused, or its template takes no snapshots.
	CodeSnapshotNotPossible = "snapshot_not_possible"
	// CodeSnapshotUnavailable (409): a create from a snapshot that is still being taken, being deleted, or failed.
	CodeSnapshotUnavailable = "snapshot_unavailable"
	// CodeSnapshotServerUnavailable (503): the server that keeps the snapshot cannot start a sandbox from it now.
	CodeSnapshotServerUnavailable = "snapshot_server_unavailable"
	// CodeSnapshotDeleting (409): the snapshot is being taken or deleted right now: try again in a minute.
	CodeSnapshotDeleting = "snapshot_deleting"
	// CodeForkNotNow (409): a command or a file transfer runs in the sandbox: fork it between them.
	CodeForkNotNow = "fork_not_now"
	// CodeForkUnsupported (409): the sandbox cannot be copied (its template takes no copies).
	CodeForkUnsupported = "fork_unsupported"
	// CodeForkNoRoom (503): no room for a copy on the sandbox's server right now. Nothing was made.
	CodeForkNoRoom = "fork_no_room"
)

// redu's codes for a create's size and private network, resize and the logs (as of
// 21 Nov 2026), to branch on with IsCode.
const (
	// CodeSizeUnsupported (400): the template cannot be made at that size. Nothing was made.
	CodeSizeUnsupported = "size_unsupported"
	// CodeNetworkNotFound (404): no such private network in the account. Nothing was made.
	CodeNetworkNotFound = "network_not_found"
	// CodeNetworkUnusable (409): the private network has no IPv4 subnet. Nothing was made.
	CodeNetworkUnusable = "network_unusable"
	// CodeSecurityGroupQuotaExceeded (409): the account has no security group left for the sandbox's own.
	CodeSecurityGroupQuotaExceeded = "security_group_quota_exceeded"
	// CodeResizeNotAvailable (409): its template cannot be resized: create a sandbox at the size you need.
	CodeResizeNotAvailable = "resize_not_available"
	// CodeResizeOutOfRange (400): outside what its template allows. Nothing changed.
	CodeResizeOutOfRange = "resize_out_of_range"
	// CodeResizeRefused (409): not possible right now (no room on its machine, or it was created a moment ago).
	// Nothing changed: try again in a minute.
	CodeResizeRefused = "resize_refused"
	// CodeResizeBusy (409): a resize of it is under way: wait for it.
	CodeResizeBusy = "resize_busy"
	// CodeResizeLimitReached (429): it has changed size the most times one sandbox can.
	CodeResizeLimitReached = "resize_limit_reached"
	// CodeResizeFailed (502): it did not take the new size, and nothing changed. Resizing again is safe.
	CodeResizeFailed = "resize_failed"
	// CodeResizeIncomplete (502): resized in part. Get shows the size it has, which is what it is billed at.
	CodeResizeIncomplete = "resize_incomplete"
	// CodeResizeOutcomeUnknown (502): its answer was lost. Get shows the size it has; the same size again is safe.
	CodeResizeOutcomeUnknown = "resize_outcome_unknown"
	// CodeEventLogUnreadable (502): the sandbox's log cannot be read past the Since asked with; asking again with
	// the same Since gets the same answer.
	CodeEventLogUnreadable = "event_log_unreadable"
	// CodeTooManyLogReads (429): at most 2 reads of the account's logs run at once, connection logs and audit logs
	// together. A read is read again after its Retry-After before this is returned.
	CodeTooManyLogReads = "too_many_log_reads"
)

// redu's codes for a change of a running sandbox's egress rules and for volumes at create (as
// of the later API of 21 Nov 2026), to branch on with IsCode.
const (
	// CodeEgressChangeUnavailable (409): a running sandbox's rules cannot be changed on this platform yet. It keeps
	// the rules it was created with: create a sandbox with the rules you need. Nothing changed.
	CodeEgressChangeUnavailable = "egress_change_unavailable"
	// CodeEgressChangeUnsupported (409): the sandbox started before its rules could be changed while it runs: it
	// keeps them until it ends. Nothing changed.
	CodeEgressChangeUnsupported = "egress_change_unsupported"
	// CodeEgressNotFiltered (409): the sandbox's connections are not filtered, so rules would never apply to it.
	CodeEgressNotFiltered = "egress_not_filtered"
	// CodeSandboxChanging (409): another change of the sandbox (a resize, a suspend, a resume) is under way: try
	// again in a moment. Nothing changed.
	CodeSandboxChanging = "sandbox_changing"
	// CodeEgressChangeBusy (409): a change of its rules is under way: wait for it, then send yours again.
	CodeEgressChangeBusy = "egress_change_busy"
	// CodeEgressRulesRefused (400): the rules were refused as written. Nothing changed.
	CodeEgressRulesRefused = "egress_rules_refused"
	// CodeEgressChangeOutcomeUnknown (502): the change's answer was lost, so the rules may have been changed. Send
	// the same rules again: the same rules twice are one change. Until then, Get shows the rules last confirmed.
	CodeEgressChangeOutcomeUnknown = "egress_change_outcome_unknown"
	// CodeVolumeNotFound (404): no such volume in the account. Nothing was made.
	CodeVolumeNotFound = "volume_not_found"
	// CodeVolumeInUse (409): the volume is attached to something else: a machine or another sandbox.
	CodeVolumeInUse = "volume_in_use"
	// CodeVolumeNotAvailable (409): the volume is being made, changed or deleted, or it failed.
	CodeVolumeNotAvailable = "volume_not_available"
	// CodeVolumeUnsupported (400): the volume is encrypted, or it can be attached to several machines at once.
	CodeVolumeUnsupported = "volume_unsupported"
	// CodeTooManyVolumes (400): the template takes fewer volumes.
	CodeTooManyVolumes = "too_many_volumes"
	// CodeVolumesUnavailable (409): volumes cannot be attached to sandboxes yet on this cloud.
	CodeVolumesUnavailable = "volumes_unavailable"
	// CodeVolumeAttachFailed (502): the volumes could not be attached, so no sandbox was made; they stay available.
	CodeVolumeAttachFailed = "volume_attach_failed"
	// CodeSandboxHasVolumes (409): a sandbox with volumes cannot be snapshotted, forked or suspended: pause it.
	CodeSandboxHasVolumes = "sandbox_has_volumes"
)

// redu's codes for a sandbox's lifecycle, the account's limits, templates built from container images, secrets bound
// to hosts, SSH and the terminals through the platform (at
// the API of 27 Nov 2026), to branch on with IsCode.
const (
	// CodeLifecycleBusy (409): a change of the sandbox's lifecycle is under way: wait for it, then send yours again.
	CodeLifecycleBusy = "lifecycle_busy"
	// CodeIdlePauseNotChangeable (409): its idle pause cannot be changed on this platform yet. Nothing changed.
	CodeIdlePauseNotChangeable = "idle_pause_not_changeable"
	// CodeIdlePauseChangeUnsupported (409): the sandbox started before its idle pause could be changed. Nothing changed.
	CodeIdlePauseChangeUnsupported = "idle_pause_change_unsupported"
	// CodeIdlePauseOutcomeUnknown (502): the idle pause may have been changed, but the answer was lost. Sending the
	// same change again is safe.
	CodeIdlePauseOutcomeUnknown = "idle_pause_outcome_unknown"
	// CodeMaxSpendBelowSpend (409): the new cap is not above what the sandbox has cost so far. Nothing changed.
	CodeMaxSpendBelowSpend = "max_spend_below_spend"
	// CodeUsageNotCurrent (503): the sandbox's usage was not reported recently enough to change its cap safely.
	// Nothing changed: try again in a few minutes.
	CodeUsageNotCurrent = "usage_not_current"
	// CodeSpendCapReached (402): the API key's monthly sandbox spend cap is reached.
	CodeSpendCapReached = "spend_cap_reached"
	// CodeTemplateBuildInProgress (409): another template build of the account runs: one at a time.
	CodeTemplateBuildInProgress = "template_build_in_progress"
	// CodeTemplateBuildNotFound (404): no such template build in the account.
	CodeTemplateBuildNotFound = "template_build_not_found"
	// CodeTemplateBuildRateLimited (429): the account started as many builds in the last 24 hours as it can. Never
	// sent again by the client: it is not the generic rate_limited.
	CodeTemplateBuildRateLimited = "template_build_rate_limited"
	// CodeTemplateBuildRefused (400): the build was refused as written (an image reference that cannot be read, a
	// registry the platform does not build from, or a size outside what a template can have).
	CodeTemplateBuildRefused = "template_build_refused"
	// CodeTemplateBuildsUnavailable (409): templates cannot be built from images on this platform yet.
	CodeTemplateBuildsUnavailable = "template_builds_unavailable"
	// CodeTemplateInUse (409): snapshots need the template; TemplateInUseSnapshots names them. Nothing was deleted.
	CodeTemplateInUse = "template_in_use"
	// CodeTemplateLimitReached (409): the account keeps the most built templates it can: delete one first.
	CodeTemplateLimitReached = "template_limit_reached"
	// CodeTemplateNameTaken (409): the account already has a template with that name.
	CodeTemplateNameTaken = "template_name_taken"
	// CodeSecretsChangeBusy (409): a change of the sandbox's secrets is under way: wait for it.
	CodeSecretsChangeBusy = "secrets_change_busy"
	// CodeSecretsUnavailable (409): secrets bound to hosts are not available on this platform yet.
	CodeSecretsUnavailable = "secrets_unavailable"
	// CodeSecretsUnsupported (409): the sandbox started before it could have secrets: create a new one with them.
	CodeSecretsUnsupported = "secrets_unsupported"
	// CodeSecretsRefused (400): the secrets were refused as written. Nothing was set.
	CodeSecretsRefused = "secrets_refused"
	// CodeSecretsNeedEgressFiltering (409): the sandbox's connections are not filtered, so secrets could not be bound.
	CodeSecretsNeedEgressFiltering = "secrets_need_egress_filtering"
	// CodeSecretsFailed (502): the secrets were not changed.
	CodeSecretsFailed = "secrets_failed"
	// CodeSecretsOutcomeUnknown (502): the secrets may have been changed, but the answer was lost: send the same list
	// again.
	CodeSecretsOutcomeUnknown = "secrets_outcome_unknown"
	// CodeSSHKeysBusy (409): a change of the sandbox's SSH keys is under way: wait for it.
	CodeSSHKeysBusy = "ssh_keys_busy"
	// CodeSSHUnavailable (409): SSH into sandboxes is not available on this platform yet.
	CodeSSHUnavailable = "ssh_unavailable"
	// CodeSSHUnsupported (409): the sandbox cannot take SSH keys (its template has no SSH server).
	CodeSSHUnsupported = "ssh_unsupported"
	// CodeSSHKeysRevoked (409): every key was removed while this add ran, so it was taken away again.
	CodeSSHKeysRevoked = "ssh_keys_revoked"
	// CodeSSHKeyRefused (400): the key was refused.
	CodeSSHKeyRefused = "ssh_key_refused"
	// CodeSSHFailed (502): the sandbox could not set its SSH server up: GetSSH shows its keys.
	CodeSSHFailed = "ssh_failed"
	// CodeSSHOutcomeUnknown (502): the keys may have been changed, but the answer was lost: GetSSH shows them.
	CodeSSHOutcomeUnknown = "ssh_outcome_unknown"
	// CodeDeniedBySandboxRules (403): the sandbox's own rules refused the connection.
	CodeDeniedBySandboxRules = "denied_by_sandbox_rules"
	// CodeTerminalUnavailable (409): a terminal for this sandbox is not available on this platform yet.
	CodeTerminalUnavailable = "terminal_unavailable"
	// CodeSessionsNotClosable (409): the sandbox's sessions through the platform cannot be ended on demand yet.
	CodeSessionsNotClosable = "sessions_not_closable"
	// CodeCommandStopUnconfirmed (502): the signal may have been sent to the background command, but its answer was
	// lost: GetCommand shows whether it ended.
	CodeCommandStopUnconfirmed = "command_stop_unconfirmed"
)

// redu's codes for a sandbox with no end and for the account's free sandbox (as of
// 1 Dec 2026), to branch on with IsCode. All nine are redu's own answers
// (IsSandboxAnswerCode): none is sent again or read again as a lost answer.
const (
	// CodeNoEndNeedsCard (403): a sandbox with no end (CreateSandboxInput.NoEnd, Extend with 0) needs a card on the
	// account. Nothing was made or changed: add a payment method, or give a lifetime in seconds.
	CodeNoEndNeedsCard = "no_end_needs_card"
	// CodeNoEndUnavailable (503): a sandbox with no end cannot be made or kept right now. No sandbox was kept, and an
	// existing one keeps the end it had: try again in a few minutes, or give a lifetime in seconds and extend it later.
	// A create or an extend that ends with it returns it at once: the client never sends it again by itself.
	CodeNoEndUnavailable = "no_end_unavailable"
	// CodeFreeSandboxOptions (403): what the free sandbox does not take. At its create: a snapshot, other vCPUs or
	// memory, disk, public, a private network, volumes, a spend cap, or no end (NoEnd). After it: an Extend of it with 0
	// (it never has no end), or a spend cap for it in SetLifecycle (MaxSpend or RemoveMaxSpend: it costs nothing).
	// Nothing was made or changed.
	CodeFreeSandboxOptions = "free_sandbox_options"
	// CodeFreeSandboxMCPOnly (403): the free sandbox is created through the redu MCP only. Nothing was made.
	CodeFreeSandboxMCPOnly = "free_sandbox_mcp_only"
	// CodeFreeSandboxExists (403): the account already has its free sandbox, one at a time: use it, or delete it to
	// make another.
	CodeFreeSandboxExists = "free_sandbox_exists"
	// CodeFreeSandboxCreating (409): the account's free sandbox is being created; its request says how it ends.
	CodeFreeSandboxCreating = "free_sandbox_creating"
	// CodeFreeSandboxHoursUsed (402): the free sandbox has used its hours for this calendar month (UTC): a new one can
	// be made from the 1st of the next month.
	CodeFreeSandboxHoursUsed = "free_sandbox_hours_used"
	// CodeFreeSandboxSize (403): a Resize of the free sandbox: it keeps its size, 1 vCPU and 1 GB of memory. A paid
	// sandbox, or a paid fork of it, can be any size. Nothing changed.
	CodeFreeSandboxSize = "free_sandbox_size"
	// CodeFreeSandboxUnavailable (403): the account has no free sandbox now: its setup is not complete. Nothing was made.
	// SandboxLimits.FreeSandbox.Reason may carry it too.
	CodeFreeSandboxUnavailable = "free_sandbox_unavailable"
)

// Error is every refusal or failure of a redu call. Branch on Code: it is redu's stable code
// (sandbox_not_found, quota_exceeded, ...) or one of the client's own (CodeNetworkError, CodeCanceled,
// CodeWaitTimeout, CodeStillPending, CodeUnexpectedAnswer). Message and Hint are redu's own sentences,
// for a person or an agent to read.
//
// redu answers every /v1 error as {"error": {"code", "message", "hint"?}}. A few answers come from in front
// of that envelope and are not JSON (a refused session token is a plain-text 403 "Access denied" from the
// auth layer, a proxy's 502 or 504 is an HTML page): those get a code from their status (CodeForStatus).
type Error struct {
	// Status is the HTTP status, or 0 when no answer came back.
	Status int
	// Code is redu's stable code, or one of the client's own.
	Code string
	// Message and Hint are redu's sentences, unchanged. Hint may be empty.
	Message string
	Hint    string
	// Details is the rest of redu's error object, as JSON: a validation error's issues, a scope error's
	// required_scope and granted_scopes. Nil when there is none.
	Details json.RawMessage
	// RetryAfter is the answer's Retry-After, when HasRetryAfter is true.
	RetryAfter    time.Duration
	HasRetryAfter bool
	// WorkflowID is set when the error is how a request that answered 202 ended, or a wait for one.
	WorkflowID string
	// Ran and IdempotencyKey are set on errors of SandboxService.Exec: whether running the command again is
	// safe, and under which key it was tried.
	Ran            Ran
	IdempotencyKey string
	// Method and Path are the request's.
	Method string
	Path   string
	// Err is the underlying cause (a network error, the context's error), or nil.
	Err error
}

// Error returns the message with its code and status.
func (e *Error) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("redu: %s (%s)", e.Message, e.Code)
	}
	return fmt.Sprintf("redu: %s (%s, HTTP %d)", e.Message, e.Code, e.Status)
}

// Unwrap returns the underlying cause, so that errors.Is(err, context.Canceled) works.
func (e *Error) Unwrap() error { return e.Err }

func (e *Error) clone() *Error {
	c := *e
	return &c
}

// AsError returns the *Error inside err, if there is one.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// IsCode tells whether err is a redu *Error with this code.
func IsCode(err error, code string) bool {
	e, ok := AsError(err)
	return ok && e.Code == code
}

// StatusCodeNames is what redu's error envelope calls a bare status (its the names of bare statuses), used for an
// answer that has no envelope of its own.
var StatusCodeNames = map[int]string{
	400: "bad_request",
	401: "unauthorized",
	402: "payment_required",
	403: "forbidden",
	404: "not_found",
	405: "method_not_allowed",
	409: "conflict",
	413: "payload_too_large",
	422: "validation_error",
	429: "rate_limited",
	500: "internal_error",
	502: "bad_gateway",
	503: "service_unavailable",
	504: "gateway_timeout",
}

// CodeForStatus is the code of an answer with this status and no envelope: StatusCodeNames, else "error".
func CodeForStatus(status int) string {
	if c, ok := StatusCodeNames[status]; ok {
		return c
	}
	return "error"
}

// retryAfterOf reads Retry-After: seconds (redu's limiters send seconds), or an HTTP date.
func retryAfterOf(h http.Header) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseFloat(v, 64); err == nil && n >= 0 {
		return time.Duration(n * float64(time.Second)), true
	}
	if at, err := http.ParseTime(v); err == nil {
		d := time.Until(at)
		if d < 0 {
			d = 0
		}
		return d.Round(time.Second), true
	}
	return 0, false
}

// errorFromAnswer is the error of a non-2xx answer. redu's envelope is read as it is; an "error" that is a
// bare string gets its code from the status; an answer that is not JSON (the auth layer's plain-text 403, a
// proxy's page) gets its code from the status and a sentence of ours, with a short plain text kept as the
// message.
func errorFromAnswer(status int, body []byte, h http.Header, method, path string) *Error {
	e := &Error{Status: status, Method: method, Path: path}
	e.RetryAfter, e.HasRetryAfter = retryAfterOf(h)
	var outer map[string]json.RawMessage
	if len(body) > 0 && json.Unmarshal(body, &outer) == nil {
		if raw, ok := outer["error"]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				e.Code = CodeForStatus(status)
				e.Message = s
				return e
			}
			var obj map[string]json.RawMessage
			if json.Unmarshal(raw, &obj) == nil && obj != nil {
				e.Code = stringField(obj, "code")
				if e.Code == "" {
					e.Code = CodeForStatus(status)
				}
				if m, ok := stringFieldOK(obj, "message"); ok {
					e.Message = m
				} else {
					e.Message = fmt.Sprintf("redu answered HTTP %d.", status)
				}
				e.Hint = stringField(obj, "hint")
				if d, ok := obj["details"]; ok {
					e.Details = d
				} else {
					rest := map[string]json.RawMessage{}
					for k, v := range obj {
						if k != "code" && k != "message" && k != "hint" {
							rest[k] = v
						}
					}
					if len(rest) > 0 {
						e.Details, _ = json.Marshal(rest)
					}
				}
				return e
			}
		}
	}
	e.Code = CodeForStatus(status)
	ct := strings.ToLower(h.Get("Content-Type"))
	text := strings.TrimSpace(string(body))
	if !json.Valid(body) && strings.HasPrefix(ct, "text/plain") && len(body) > 0 && len(body) <= 200 && text != "" {
		e.Message = text
	} else {
		e.Message = fmt.Sprintf("redu answered HTTP %d without its own error body (for example a proxy's error page).", status)
	}
	return e
}

func stringFieldOK(m map[string]json.RawMessage, k string) (string, bool) {
	raw, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func stringField(m map[string]json.RawMessage, k string) string {
	s, _ := stringFieldOK(m, k)
	return s
}
