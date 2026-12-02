package redu_test

// A local HTTP server that answers /v1/sandboxes as the redu API does, for the tests. It is a Go port of
// redu-sandbox-sdk-ts test/fake-redu.ts, with the routes that SDK does not cover added (the web terminal). Its answers
// follow the redu API: each route with its checks in their order, the shapes of its answers, its error codes, messages
// and hints, and the requests that answer 202 and are read again until they end. Files and background commands answer
// as the sandbox service's own API does, since redu forwards those. The same routes are in redu-sandbox-sdk-ts
// test/fake-redu.ts and redu-sandbox-sdk-python tests/fake_redu.py.
//
// What the fake does NOT model: how the platform runs a request (a request is "running" for a number of reads the test
// chooses), the sandbox service, billing gates other than an injected answer, and the real wait of about 40 s (a 202
// comes at once).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAnswer struct {
	Status  int
	Code    string
	Message string
	Hint    string
}

const execRerun = "A command is sent to its sandbox within 30 seconds of its request or never, " +
	"and one already sent may still start later: check its effects with another command before running it again."

// The answers of the API of 21 Nov 2026: the sandbox answers of a create's size and network, resize and the logs,
// and the account's log reads (answered with Retry-After: 5).
var (
	ansResizeNotAvailable = fakeAnswer{409, "resize_not_available", "This sandbox cannot be resized: its template does not allow resizing. Nothing changed.",
		"Its size was set when it was created: its template's, or the size its create asked for. Create a new sandbox at the size you need (POST /v1/sandboxes takes vcpus and memory_mb; GET /v1/sandboxes/templates lists each template's own vcpus and memory_mb)."}
	ansResizeOutOfRange = fakeAnswer{400, "resize_out_of_range", "That size is outside what this sandbox can be resized to. Nothing changed.",
		"Its template sets the range: vCPUs from 1 up to a maximum, memory from a floor up to a maximum in 2 MB steps."}
	ansResizeRefused = fakeAnswer{409, "resize_refused", "The sandbox could not be resized right now, and nothing changed.",
		"The machine it runs on may have no room, or it was created a moment ago. Try again in a minute; if it keeps answering this, create a new sandbox at the size you need."}
	ansResizeFailed = fakeAnswer{502, "resize_failed", "The sandbox did not take the new size, and nothing changed.",
		"Try again in a moment. Resizing again to the same size is safe."}
	ansResizeIncomplete = fakeAnswer{502, "resize_incomplete", "The sandbox was resized only in part.",
		"GET /v1/sandboxes/:id shows the size it has now, which is what it is billed at. Memory is given back only as far as the sandbox can free it: free some, then resize again."}
	ansResizeOutcomeUnknown = fakeAnswer{502, "resize_outcome_unknown", "The resize may not have finished: its answer was lost.",
		"GET /v1/sandboxes/:id shows the size it has now, which is what it is billed at. Resizing again to the same size is safe."}
	ansResizeLimit = fakeAnswer{429, "resize_limit_reached", "This sandbox has changed size 100 times, the most one sandbox can.",
		"Create a new sandbox at the size you need; it can be resized again."}
	ansSizeUnsupported = fakeAnswer{400, "size_unsupported", "This template cannot be made at that size.",
		"Leave out vcpus, memory_mb and disk_gb for the template's own size (GET /v1/sandboxes/templates), or ask for another size. Nothing was made."}
	ansNetworkNotFound = fakeAnswer{404, "network_not_found", "No such private network in your account.",
		"GET /v1/private_networks lists your private networks: give the id of one of them as network_id. Nothing was made."}
	ansNetworkUnusable = fakeAnswer{409, "network_unusable", "That private network has no IPv4 subnet, so a sandbox on it would have no connection.",
		"Add an IPv4 subnet to it, or pick another of your private networks (GET /v1/private_networks). Nothing was made."}
	ansEventLogUnreadable = fakeAnswer{502, "event_log_unreadable", "The sandbox's log cannot be read past this point.",
		"Asking again with the same since gets the same answer. Write to support@redu.cloud with the sandbox id and the since you asked with."}
	ansAuditLogReads = fakeAnswer{429, "too_many_log_reads", "Too many logs of your sandboxes are being read at once: at most 2 reads at a time, connection logs and audit logs together.",
		"Wait for one of them to finish, then try again. Asking again with the same since, limit and kind waits on that read and does not count again."}
)

// The answers of the API of 21 Nov 2026: the sandbox answers of a change of egress rules and of volumes at create,
// and a change already under way and a sandbox ending.
var (
	ansEgressChangeUnavailable = fakeAnswer{409, "egress_change_unavailable", "A sandbox's egress rules cannot be changed while it runs on this platform yet: that needs a platform update. Nothing changed.",
		"The sandbox keeps the rules it was created with. To use other rules now, create a sandbox with them (POST /v1/sandboxes with \"egress\")."}
	ansEgressChangeUnsupported = fakeAnswer{409, "egress_change_unsupported", "This sandbox started before its egress rules could be changed while it runs, so it keeps them until it ends. Nothing changed.",
		"A sandbox created from now on can have its rules changed: create one with the rules you need (POST /v1/sandboxes with \"egress\")."}
	ansEgressNotFiltered = fakeAnswer{409, "egress_not_filtered", "This sandbox's outbound connections are not filtered, so egress rules would never apply to it. Nothing changed.",
		"Write to support@redu.cloud with the sandbox id if it needs egress rules."}
	ansEgressSuspended = fakeAnswer{409, "sandbox_suspended", "The sandbox is suspended to disk, so its egress rules cannot be changed now. Nothing changed.",
		"Resume it (POST /v1/sandboxes/:id/resume), then change them: a running or paused sandbox's egress rules can be changed."}
	ansSandboxChanging = fakeAnswer{409, "sandbox_changing", "Another change of this sandbox is under way (a resize, a suspend, a resume or a change of its egress rules), so its egress rules were not changed.",
		"Try again in a moment."}
	ansEgressRefused = fakeAnswer{400, "egress_rules_refused", "These egress rules were refused as written. Nothing changed.",
		"Keep within the limits: 32 rules, 256 host names and 128 address ranges in all, 32 ports or port ranges per rule. If they are within them, write to support@redu.cloud with the sandbox id."}
	ansEgressOutcomeUnknown = fakeAnswer{502, "egress_change_outcome_unknown", "The egress rules may have been changed, but the answer was lost.",
		"Send the same rules again: the same rules twice are one change. Until then, GET /v1/sandboxes/:id shows the rules last confirmed."}
	ansEgressEnding = fakeAnswer{409, "sandbox_ending", "The sandbox is being deleted or has ended, so its egress rules cannot be changed.",
		"Create a new sandbox with the egress rules you need (POST /v1/sandboxes with \"egress\")."}
	ansVolumeNotFound = fakeAnswer{404, "volume_not_found", "No such volume in your account.",
		"GET /v1/volumes/list lists your volumes: give the id of one of them in volumes. Nothing was made."}
	ansVolumeInUse = fakeAnswer{409, "volume_in_use", "That volume is attached to something else: a machine or another sandbox.",
		"Detach it there first (a sandbox lets go of its volumes when it is deleted), or give another volume. Nothing was made."}
	ansVolumeNotAvailable = fakeAnswer{409, "volume_not_available", "That volume cannot be attached right now: it is being made, changed or deleted, or it failed.",
		"GET /v1/volumes/:id shows its status: only an available volume can be attached. Nothing was made."}
	ansVolumeUnsupported = fakeAnswer{400, "volume_unsupported", "That volume cannot be attached to a sandbox: it is encrypted, or it can be attached to several machines at once.",
		"Give a plain volume (POST /v1/volumes/create makes one). Nothing was made."}
	ansTooManyVolumes = fakeAnswer{400, "too_many_volumes", "This sandbox's template cannot take that many volumes.",
		"Give fewer volumes, or create the sandbox without them. Nothing was made."}
	ansVolumesUnavailable = fakeAnswer{409, "volumes_unavailable", "Volumes cannot be attached to sandboxes yet.",
		"Create the sandbox without volumes, and copy files in with PUT /v1/sandboxes/:id/files. Nothing was made."}
	ansVolumeAttachFailed = fakeAnswer{502, "volume_attach_failed", "The volumes could not be attached to the new sandbox, so no sandbox was made.",
		"Your volumes are not changed (except that one with no filesystem or other signature may have been formatted, as format: true does) and stay available for a new sandbox or a machine: GET /v1/volumes/:id shows each one's status. Try again in a few minutes, or create the sandbox without volumes and copy files in with PUT /v1/sandboxes/:id/files."}
	ansSandboxHasVolumes = fakeAnswer{409, "sandbox_has_volumes", "This sandbox has volumes attached, so it cannot be snapshotted, forked or suspended: a snapshot, a copy or a suspended sandbox would not keep them.",
		"Pause it instead of suspending it (POST /v1/sandboxes/:id/pause). Its volumes keep their data when it is deleted, and a new sandbox can attach them."}
)

// The answers of the API of 27 Nov 2026: the sandbox answers of a sandbox's lifecycle, ended sandboxes,
// template builds, secrets and SSH, and the not-found answer.
var (
	ansIdlePauseNotChangeable = fakeAnswer{409, "idle_pause_not_changeable",
		"A sandbox's idle pause cannot be changed while it lives on this platform yet: that needs a platform update. Nothing changed.",
		"Leave idle_pause_s out to change the rest. For another idle pause now, create a sandbox with it (POST /v1/sandboxes with \"idle_pause_s\"), or fork this one with it (POST /v1/sandboxes/:id/fork with \"idle_pause_s\")."}
	ansIdlePauseOutcomeUnknown = fakeAnswer{502, "idle_pause_outcome_unknown", "The idle pause may have been changed, but the answer was lost.",
		"Send the same change again: it is safe. GET /v1/sandboxes/:id/lifecycle shows the idle pause the sandbox has."}
	ansMaxSpendBelowSpend = fakeAnswer{409, "max_spend_below_spend", // the route says both amounts
		"That max_spend is not above what the sandbox has cost so far, with a small margin for the usage not yet reported, so it would be deleted at once. Nothing changed.",
		"GET /v1/sandboxes/:id/lifecycle shows its spend: give a max_spend comfortably above it, or null for no cap. To stop the sandbox now, delete it (DELETE /v1/sandboxes/:id)."}
	ansEndedNotFound = fakeAnswer{404, "sandbox_not_found", "No sandbox of your account by this id ended in the last 7 days.",
		"GET /v1/sandboxes?state=ended lists the sandboxes that ended in the last 7 days; GET /v1/sandboxes lists the live ones."}
	ansTemplateBuildInProgress = fakeAnswer{409, "template_build_in_progress",
		"Another template build of your account is still running: one runs at a time. Nothing was built.",
		"GET /v1/sandboxes/templates/builds shows it: wait for it to finish, or cancel it (DELETE /v1/sandboxes/templates/builds/:build_id), then build again."}
	ansTemplateNameTaken = fakeAnswer{409, "template_name_taken", "Your account already has a template with that name. Nothing was built.",
		"Pick another name, or delete that template first (DELETE /v1/sandboxes/templates/:template_id)."}
	ansTemplateBuildRateLimited = fakeAnswer{429, "template_build_rate_limited", "Your account has started as many template builds in the last 24 hours as it can. Nothing was started.",
		"Try again later: builds started in the last 24 hours count, finished, failed or cancelled."}
	ansTemplateBuildNotFound = fakeAnswer{404, "template_build_not_found", "No such template build in your account.",
		"GET /v1/sandboxes/templates/builds lists your builds."}
	ansPrivateTemplateNotFound = fakeAnswer{404, "template_not_found", "No such template of yours: only a template your account built can be deleted.",
		"GET /v1/sandboxes/templates/builds lists your builds, each with the template_id of the template it made."}
	ansTemplateInUse = fakeAnswer{409, "template_in_use", "Snapshots of your account were made from sandboxes of this template, and need it. Nothing was deleted.", // the route adds the snapshots
		"Delete those snapshots first (DELETE /v1/sandboxes/snapshots/:snapshot_id; snapshots names them), then delete the template."}
	ansSecretsUnsupported = fakeAnswer{409, "secrets_unsupported", "This sandbox started before it could have secrets bound to hosts. Nothing was set.",
		"Create a new sandbox with its secrets (POST /v1/sandboxes with \"secrets\")."}
	ansSecretsOutcomeUnknown = fakeAnswer{502, "secrets_outcome_unknown", "The sandbox's secrets may have been changed, but the answer was lost.",
		"Send the same secrets again: the same list twice is one change. GET /v1/sandboxes/:id lists the names it has."}
	ansSSHUnavailable = fakeAnswer{409, "ssh_unavailable", "SSH into sandboxes is not available on this platform yet. Nothing changed.",
		"Run commands with POST /v1/sandboxes/:id/exec, or open a terminal with POST /v1/sandboxes/:id/terminal."}
	ansSSHUnsupported = fakeAnswer{409, "ssh_unsupported", "This sandbox cannot take SSH keys: its template has no SSH server, or the machine it runs on cannot set keys yet. Nothing changed.",
		"Open a terminal instead (POST /v1/sandboxes/:id/terminal), or create a sandbox from a template with an SSH server (openssh-server)."}
)

// changeFailure is how the next change of a kind ends, with the fields its error has beyond code, message and hint
// (a template delete's snapshots, a lifecycle change's applied).
type changeFailure struct {
	answer fakeAnswer
	extra  map[string]any
}

// one change of each per sandbox at a time.
func ansChangeBusy(code, message, wf string) fakeAnswer {
	return fakeAnswer{409, code, message, "Wait for it (GET /v1/sandboxes/requests/" + wf + "), then send yours again."}
}

// ansEgressChangeBusy is a change already under way: one change of a sandbox's rules at a time.
func ansEgressChangeBusy(wf string) fakeAnswer {
	return fakeAnswer{409, "egress_change_busy", "A change of this sandbox's egress rules is already under way.",
		"Wait for it (GET /v1/sandboxes/requests/" + wf + "), then send yours again."}
}

// the ones the fake answers with.
var (
	ansNotFound = fakeAnswer{404, "sandbox_not_found", "No such sandbox in your account.",
		"GET /v1/sandboxes lists your sandboxes. A sandbox is deleted by itself when its timeout_s runs out."}
	ansTemplateNotFound = fakeAnswer{400, "template_not_found", "No such sandbox template.",
		"GET /v1/sandboxes/templates lists the templates you can use."}
	ansNotRunning = fakeAnswer{409, "sandbox_not_running", "The sandbox is not running.",
		"GET /v1/sandboxes/:id shows its status. Create a new sandbox if this one has ended."}
	ansQuota = fakeAnswer{409, "quota_exceeded", "Your account has reached its sandbox limits (sandboxes, vCPUs, memory or disk).",
		"Delete a sandbox you no longer need (DELETE /v1/sandboxes/:id), then try again."}
	ansBusy = fakeAnswer{429, "sandbox_busy", "Too many commands are running in your sandboxes at once.",
		"Retry in a moment, or run fewer commands at the same time."}
	ansOutcomeUnknown = fakeAnswer{502, "exec_outcome_unknown", "The command may have run, or may still run, but its result was lost.", execRerun}
	ansNotStarted     = fakeAnswer{503, "exec_not_started", "The command was not run: it was never sent to its sandbox.",
		"Nothing ran, so it is safe to run it again. If this keeps happening, try again in a few minutes."}
	ansResultLost = fakeAnswer{502, "exec_result_lost", "The command ran, but the sandbox could not return its result.",
		"It ran: check its effects with another command before running it again."}
	ansNotPublic = fakeAnswer{409, "sandbox_not_public", "This sandbox cannot have a public name: it was created without \"public\": true.",
		"Create a sandbox with \"public\": true (POST /v1/sandboxes), then give it a name with POST /v1/sandboxes/:id/dns."}
	ansEnding = fakeAnswer{409, "sandbox_ending", "The sandbox is being deleted or has ended, so it cannot have a new public name.",
		"Create a new public sandbox (POST /v1/sandboxes with \"public\": true) and name that one."}
	ansFailed = fakeAnswer{500, "sandbox_request_failed", "The sandbox request failed.",
		"Try again in a moment. If it keeps failing, write to support@redu.cloud."}
	ansTerminalNotStarted = fakeAnswer{502, "terminal_not_started", "The terminal did not start in the sandbox.", ""}
	ansDeleting           = fakeAnswer{409, "sandbox_deleting", "The sandbox is being deleted.", "GET /v1/sandboxes/:id shows it until it is gone."}
	ansSuspended          = fakeAnswer{409, "sandbox_suspended", "The sandbox is suspended to disk, so it cannot be paused.",
		"It is not charged for memory while suspended. POST /v1/sandboxes/:id/resume runs it again."}
	ansCannotSuspend = fakeAnswer{409, "sandbox_cannot_suspend", "The sandbox cannot be suspended right now.",
		"A command or a file transfer may be running in it, it may be changing state, or it was created a moment ago: try again in a minute. If it keeps answering this, it cannot be suspended: pause it instead (POST /v1/sandboxes/:id/pause)."}
	ansResumeUnavailable = fakeAnswer{409, "sandbox_resume_unavailable", "The sandbox cannot be resumed right now. It stays suspended, with its memory and files kept.",
		"Try again in a few minutes."}
	ansFileNotFound    = fakeAnswer{404, "file_not_found", "No such file in the sandbox.", ""}
	ansCommandNotFound = fakeAnswer{404, "command_not_found", "No such command in this sandbox.",
		"GET /v1/sandboxes/:id/commands lists the running commands and the last 32 that ended."}
	ansCommandsBusy = fakeAnswer{429, "sandbox_busy", "16 commands are running in this sandbox already.",
		"Wait for one to end, or stop one (DELETE /v1/sandboxes/:id/commands/:command_id)."}
	// snapshots, a create from one, and forks
	ansSnapshotNotFound = fakeAnswer{404, "snapshot_not_found", "No such snapshot in your account.",
		"GET /v1/sandboxes/snapshots lists your snapshots."}
	ansSnapshotLimit = fakeAnswer{409, "snapshot_limit_reached", "Your account holds the most snapshots it can.",
		"Delete a snapshot you no longer need (DELETE /v1/sandboxes/snapshots/:snapshot_id), then take this one again."}
	ansSnapshotSandboxBusy = fakeAnswer{409, "sandbox_busy_for_snapshot", "A snapshot cannot be taken while a command runs in the sandbox.",
		"Take it when its commands and file transfers have ended (GET /v1/sandboxes/:id/commands lists the ones in the background). Nothing was taken."}
	ansSnapshotNotPossible = fakeAnswer{409, "snapshot_not_possible", "This sandbox cannot be snapshotted now: it is not running, or its template does not support snapshots.",
		"A snapshot is taken of a running or paused sandbox: resume a suspended one first (POST /v1/sandboxes/:id/resume). GET /v1/sandboxes/:id shows its status."}
	ansSnapshotNotTaken = fakeAnswer{503, "snapshot_not_taken", "The snapshot was not taken. Nothing was kept.",
		"It is safe to try again."}
	ansSnapshotOutcomeUnknown = fakeAnswer{503, "snapshot_outcome_unknown", "The snapshot may have been taken, but its answer was lost and it could not be confirmed.",
		"Wait a few minutes before you take another. If it was taken, it counts against your account's snapshot limit without being listed: if snapshot_limit_reached answers while fewer snapshots are listed, write to support@redu.cloud."}
	ansSnapshotUnavailable = fakeAnswer{409, "snapshot_unavailable", "That snapshot cannot be used now: it is being taken, deleted, or failed.",
		"GET /v1/sandboxes/snapshots shows its status: a sandbox is created from an available one."}
	ansSnapshotServerUnavailable = fakeAnswer{503, "snapshot_server_unavailable", "The server that keeps this snapshot cannot start a sandbox from it right now.",
		"Nothing was made. Try again in a few minutes, or create the sandbox from a template."}
	ansSnapshotDeleting = fakeAnswer{409, "snapshot_deleting", "The snapshot is being taken or deleted right now.",
		"Try again in a minute. GET /v1/sandboxes/snapshots shows its status."}
	ansForkNotNow = fakeAnswer{409, "fork_not_now", "The sandbox cannot be copied right now: a command or a file transfer is running in it.",
		"Fork it again once that has ended: a sandbox is copied between commands."}
	ansForkUnsupported = fakeAnswer{409, "fork_unsupported", "This sandbox cannot be copied.",
		"Its template does not take copies, or no longer takes new sandboxes. Create a new sandbox from GET /v1/sandboxes/templates."}
	ansForkNoRoom = fakeAnswer{503, "fork_no_room", "There is no room for a copy of this sandbox right now.",
		"A copy starts on the same machine as its sandbox, which is full at the moment. Try again in a few minutes, or create a new sandbox."}
)

// one take per sandbox at a time
func ansSnapshotInProgress(wf string) fakeAnswer {
	return fakeAnswer{409, "snapshot_in_progress", "A snapshot of this sandbox is already being taken.",
		"Wait for it (GET " + requestPath(wf) + "), then try again."}
}

func ansStateBusy(wf string) fakeAnswer {
	return fakeAnswer{409, "sandbox_state_busy", "A pause, suspend or resume of this sandbox is already under way.",
		"Wait for it (GET " + requestPath(wf) + "), then try again."}
}

var signalNumbers = map[string]int{"TERM": 15, "KILL": 9, "INT": 2, "HUP": 1, "QUIT": 3, "USR1": 10, "USR2": 12}

// the hint of a keyed run's failure that ran nothing.
const execKeyedRanNothingHint = "Nothing ran, so it is safe to run it again with a new Idempotency-Key: this key keeps this answer for about a day."

// for the codes the fake can end a run with.
var ranNothing = map[string]bool{"sandbox_not_found": true, "sandbox_not_running": true, "sandbox_busy": true,
	"sandboxes_unavailable": true, "exec_not_started": true, "sandbox_request_failed": true}

var (
	ansRequestNotFound = fakeAnswer{404, "sandbox_request_not_found", "No such sandbox request in your account.",
		"Use the workflow_id that a create or a delete answered with 202."}
	ansKeyReused = fakeAnswer{409, "idempotency_key_reused", "This Idempotency-Key was already used for a different command.",
		"Send a new Idempotency-Key with each new command. A retry repeats its first request exactly: the same sandbox, command and options."}
	ansPortNamed = fakeAnswer{409, "port_already_named", "That port of the sandbox already has a public name, or one is being added.",
		"GET /v1/sandboxes/:id lists its names (dns). Remove one with DELETE /v1/sandboxes/:id/dns/:dns_id."}
	ansNameNotFound = fakeAnswer{404, "sandbox_dns_not_found", "No such public name on this sandbox.",
		"GET /v1/sandboxes/:id lists its names (dns), each with its id."}
)

func ansTerminalBusy(wf string) fakeAnswer {
	return fakeAnswer{409, "terminal_busy", "The terminal of this sandbox is being opened or closed already.",
		"Wait for that request to finish (GET " + requestPath(wf) + "), then try again."}
}

const terminalNote = "Open the url in a browser and sign in with username and password: a root shell in the sandbox. " +
	"The password is shown only now and is not kept anywhere: to get a new one, open the terminal again (the old one stops working, the url stays). " +
	"Anyone with the url and the password has the shell. DELETE /v1/sandboxes/:id/terminal closes it."

var closeNote = map[string]string{
	"stopped":     "The terminal was running and is stopped. Its public name is removed, so its url no longer answers.",
	"none":        "No terminal was running in the sandbox, so none was stopped. Its public name for port 7681, if it had one, is removed.",
	"not_stopped": "The terminal could NOT be stopped: the sandbox is paused or not running, or the stop failed. Its public name is removed, so its url no longer answers, but the terminal may run again with its old password when the sandbox runs.",
}

const closeHint = "Close it again once the sandbox runs (GET /v1/sandboxes/:id shows its status), or delete the sandbox: that ends the terminal for certain."

// the 202 of a request still running.
func pendingBody(wf, shows string) map[string]any {
	return map[string]any{"status": "pending", "workflow_id": wf, "message": "Still running. " + shows}
}

// the 202 of a command with no result within the wait.
func execPendingBody(wf string) map[string]any {
	return map[string]any{"status": "pending", "workflow_id": wf,
		"message": "No result yet. " + execRerun + " Its output cannot be fetched later in this version, so run long work in the background inside the sandbox."}
}

func requestPath(wf string) string { return "/v1/sandboxes/requests/" + wf }

const uuidPat = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

var (
	uuidRe = regexp.MustCompile("(?i)^" + uuidPat + "$")
	// a create's, a delete's, a name's, a name removal's, or a terminal's.
	requestIDRe = regexp.MustCompile("(?i)^sandbox-(create-" + uuidPat + "|delete-" + uuidPat + "-" + uuidPat +
		"|dns-add-" + uuidPat + `-\d{1,5}|dns-remove-` + uuidPat + `-\d{1,10}-` + uuidPat + "|terminal-" + uuidPat +
		"|extend-" + uuidPat + "-" + uuidPat + "|state-" + uuidPat + "|snapshot-" + uuidPat +
		"|snapshot-delete-" + uuidPat + "-" + uuidPat + "|fork-" + uuidPat + "|resize-" + uuidPat + "|egress-rules-" + uuidPat +
		// a lifecycle change, a template build's start and a template's delete, a
		// change of secrets, and a change of SSH keys or a removal of every key
		"|lifecycle-" + uuidPat + "|template-build-" + uuidPat + "|template-delete-" + uuidPat + "-" + uuidPat +
		"|secrets-" + uuidPat + "|ssh-keys-" + uuidPat + "|ssh-revoke-" + uuidPat + ")$")
	// a take's id by its whole shape, never a prefix (a delete's starts the same)
	snapshotTakeRe = regexp.MustCompile("(?i)^sandbox-snapshot-[0-9a-f-]{36}$")
	hex64          = regexp.MustCompile("(?i)^[0-9a-f]{64}$")
)

// The fake's API keys: 64 hex characters, as redu makes them (randomBytes(32).toString("hex")).
var (
	keyOK     = strings.Repeat("a", 64)
	keyOther  = strings.Repeat("b", 64)
	keyStar   = strings.Repeat("c", 64)
	keyClosed = strings.Repeat("d", 64)
	keyNope   = strings.Repeat("e", 64)
	// keyNoCard: an account with sandboxes and no card
	keyNoCard = strings.Repeat("f", 64)
)

func randomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

type fakeAccount struct {
	project string
	allowed bool
	scopes  []string
	// card: the account has a card (billing_customers.tier "carded"), so it may have a sandbox with no end where
	// the platform offers it, and lifetimes past 30 days; without one, every create that does not say "free": false is
	// its free sandbox
	card bool
}

type fakeName struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Port   int    `json:"port"`
	URL    string `json:"url"`
}

// fakeSandbox is a sandbox as the fake keeps it. Its ExpiresAt is empty for a sandbox with no end: a read
// answers null there (shown, endOf).
type fakeSandbox struct {
	ID            string     `json:"id"`
	Name          *string    `json:"name"`
	Template      string     `json:"template"`
	Status        string     `json:"status"`
	CreatedAt     string     `json:"created_at"`
	ExpiresAt     string     `json:"expires_at"`
	Public        bool       `json:"public,omitempty"`
	PublicAddress string     `json:"public_address,omitempty"`
	DNS           []fakeName `json:"dns,omitempty"`
	MaxSpend      *float64   `json:"max_spend,omitempty"`
	Spend         *float64   `json:"spend,omitempty"`
	FromSnapshot  string     `json:"from_snapshot,omitempty"`
	ForkedFrom    string     `json:"forked_from,omitempty"`
	// every read shows it, allow-all with updated_at null for a sandbox made without rules
	Egress map[string]any `json:"egress"`
	// its size, and the private network it was created on
	VCPUs     *int   `json:"vcpus,omitempty"`
	MemoryMB  *int   `json:"memory_mb,omitempty"`
	DiskGB    *int   `json:"disk_gb,omitempty"`
	NetworkID string `json:"network_id,omitempty"`
	// its volumes as the platform reports them, and its own resize range
	// ResizeRange is a map[string]int, or json.RawMessage("null") for a sandbox that cannot be resized; nil: absent
	Volumes     []map[string]any `json:"volumes,omitempty"`
	ResizeRange any              `json:"resize_range,omitempty"`
	// its idle pause, and its secrets' names and hosts (never a value)
	IdlePauseS *int             `json:"idle_pause_s,omitempty"`
	Secrets    []map[string]any `json:"secrets,omitempty"`
	// the account's free sandbox says so
	Free bool `json:"free,omitempty"`
}

// fakeSSH is a sandbox's SSH server and its authorized keys.
type fakeSSH struct {
	server string
	keys   []map[string]any
}

// fakeBuild is as the platform keeps a build, with the project that owns it and its log.
type fakeBuild struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Image           string  `json:"image"`
	Status          string  `json:"status"`
	TemplateID      *string `json:"template_id"`
	Digest          *string `json:"digest"`
	Error           *string `json:"error"`
	SizeBytes       *int64  `json:"size_bytes"`
	VCPUs           *int    `json:"vcpus"`
	MemoryMB        *int    `json:"memory_mb"`
	DiskGB          *int    `json:"disk_gb"`
	CancelRequested bool    `json:"cancel_requested"`
	CreatedAt       *string `json:"created_at"`
	StartedAt       *string `json:"started_at"`
	FinishedAt      *string `json:"finished_at"`
	project, log    string
}

// fakePrivateTemplate is a template a build made: its project and name, and the snapshots that need it.
type fakePrivateTemplate struct {
	project, name string
	snapshots     []map[string]any
}

// fakeSession is a session through the platform's websocket, still open.
type fakeSession struct {
	sandbox, token, kind string
}

// fakeVolume is a volume of a project's (GET /v1/volumes/list), as a create's volumes are checked against it.
type fakeVolume struct {
	id, project, status    string
	encrypted, multiattach bool
}

// fakeNetwork is a private network of a project's, with or without an IPv4 subnet.
type fakeNetwork struct {
	id, project string
	ipv4        bool
}

// fakeSnapshot is a snapshot as the snapshot list workflow answers it, with
// the project that owns it.
type fakeSnapshot struct {
	ID        string  `json:"id"`
	Name      *string `json:"name"`
	SandboxID string  `json:"sandbox_id"`
	Template  string  `json:"template"`
	Status    string  `json:"status"`
	VCPUs     *int    `json:"vcpus"`
	MemoryMB  *int    `json:"memory_mb"`
	DiskGB    *int    `json:"disk_gb"`
	SizeBytes *int64  `json:"size_bytes"`
	CreatedAt string  `json:"created_at"`
	project   string
	deleted   bool
}

// egressRecord is one record of a sandbox's event log at the sandbox service: a connection event as redu
// answers it, or nil for any other record (a command's, which redu never answers: the connection log's events).
type egressRecord struct {
	seq   int64
	event map[string]any
}

type fakeFile struct {
	data []byte
	mode string
}

// commandStep is one step of a background command's life, applied at each read of it: output, then perhaps
// its end.
type commandStep struct {
	stdout, stderr string
	exit           *int
	lost           string
}

// startStep is what each request that reaches a command's start is answered with; the last one repeats.
type startStep struct {
	pending bool
	answer  *fakeAnswer
}

type fakeCommand struct {
	id, sandbox, cmdline string
	status               string
	pid, exitCode, sig   *int
	errText              *string
	startedAt            string
	endedAt              *string
	durationMs           *float64
	out, base            map[string][]byte
	dropped              map[string]int64
	script               []commandStep
}

func (x *fakeCommand) view() map[string]any {
	return map[string]any{
		"id": x.id, "status": x.status, "cmdline": x.cmdline, "pid": x.pid, "exit_code": x.exitCode, "signal": x.sig,
		"error": x.errText, "started_at": x.startedAt, "ended_at": x.endedAt, "duration_ms": x.durationMs,
		"stdout_bytes": x.dropped["stdout"] + int64(len(x.out["stdout"])), "stderr_bytes": x.dropped["stderr"] + int64(len(x.out["stderr"])),
	}
}

type startRun struct {
	project, digest string
	steps           []startStep
	served          int
	command         *fakeCommand
}

type fakeRow struct {
	sb       *fakeSandbox
	project  string
	deleted  bool
	deleting bool
	terminal bool // a terminal server runs in it
	ssh      *fakeSSH
}

// fakeWorkflow is a request the fake keeps: running for `reads` more reads, then its
// value or its failure.
type fakeWorkflow struct {
	project string
	reads   int
	value   any
	failure *fakeAnswer
	// extra is the failure's error fields beyond code, message and hint (a template delete's snapshots, a
	// lifecycle change's applied)
	extra  map[string]any
	onDone func()
	typ    string // "open" or "close" for a terminal's, "extend", "state", "resize", "egress", "lifecycle", "secrets", "ssh"
}

// execStep is what each request that reaches a command's run is answered with, in order; the last repeats.
type execStep struct {
	pending bool
	result  map[string]any
	answer  *fakeAnswer
}

type execRun struct {
	project string
	digest  string
	steps   []execStep
	served  int
}

type fakeResp struct {
	status      int
	json        any
	text        string
	contentType string
	headers     map[string]string
}

// injection is a one-off answer placed in front of the routes: a dropped connection, a proxy's page, a rate
// limit, a billing gate, a slow answer.
type injection struct {
	method string
	path   *regexp.Regexp
	times  int
	// respond answers this instead of the route.
	respond *fakeResp
	// drop closes the connection with no answer, before the route runs.
	drop bool
	// dropAfter lets the route run (its effects happen), then closes the connection instead of answering.
	dropAfter bool
	// replaceAfter lets the route run, then answers this instead (a proxy that garbles it).
	replaceAfter *fakeResp
	// delay holds the request this long before anything else.
	delay time.Duration
}

type seenRequest struct {
	method string
	path   string
	header http.Header
	body   any
	raw    string
	query  url.Values
}

type fakeRedu struct {
	mu          sync.Mutex
	srv         *httptest.Server
	accounts    map[string]*fakeAccount
	tokens      map[string]*fakeAccount
	templates   []map[string]any
	rows        map[string]*fakeRow
	workflows   map[string]*fakeWorkflow
	runs        map[string]*execRun
	seen        []seenRequest
	injections  []*injection
	spendCaps   bool
	pendingRead struct {
		create, delete, dnsAdd, dnsRemove, templates, list, get, termOpen, termClose int
		// a take, a snapshot's delete and a fork stay running for this many reads of their
		// request; the snapshot list, a snapshot's read and an egress log read answer this many 202s first
		snapshot, snapshotDelete, fork, snapshots, snapshotGet, egressLog int
		// the API of 21 Nov 2026: a resize stays running for this many reads; an audit log read answers this many 202s first
		resize, auditLog int
		// the API of 21 Nov 2026: a change of egress rules stays running for this many reads
		egress int
	}
	// the API of 21 Nov 2026: egressChangeOff answers every change of egress rules 409 egress_change_unavailable;
	// nextEgressFailure is how the next one ends; connectionsClosed is what a change reports it closed (nil: null)
	egressChangeOff   bool
	nextEgressFailure *fakeAnswer
	connectionsClosed any
	// volumes of each project by id (lowercase); volumesOff answers a create with volumes 409 volumes_unavailable;
	// templateVolumesMax is how many the template takes (more: 400 too_many_volumes); volumeAttachFails fails the
	// next create's attach (502 volume_attach_failed); resizeRange is the range the platform reports for a sandbox it
	// makes (nil: none)
	volumes            map[string]*fakeVolume
	volumesOff         bool
	templateVolumesMax int
	volumeAttachFails  bool
	resizeRange        map[string]int
	// networks: the private networks, by id; sizeUnsupported refuses the next create from a template 400
	// size_unsupported; resizeOff answers every resize 409 resize_not_available; nextResizeFailure is how the next
	// resize ends; sizeChanges counts each sandbox's size changes (429 at 100)
	networks          map[string]*fakeNetwork
	sizeUnsupported   bool
	resizeOff         bool
	nextResizeFailure *fakeAnswer
	sizeChanges       map[string]int
	// auditLogs: each sandbox's own event log, each record's text as the service wrote it; auditScan: how many
	// records one read scans at most
	auditLogs map[string][][]byte
	auditScan int
	// snapshots by id, in the order they were taken; snapshotMax is the most a project keeps (the service's
	// max_snapshots_per_project, 10)
	snapshots     map[string]*fakeSnapshot
	snapshotOrder []string
	snapshotMax   int
	// snapshotSizeUnknown: snapshots are recorded with size_bytes null
	snapshotSizeUnknown bool
	// nextSnapshotFailure and nextForkFailure: how the next take or fork ends (at once, or after its 202)
	nextSnapshotFailure, nextForkFailure *fakeAnswer
	// egressLogs: each sandbox's event log; egressScan: how many records one read scans at most (the egress log
	// activity's three pages of the service's log)
	egressLogs map[string][]egressRecord
	egressScan int
	// nextCreateFailure is how the next create ends when it does not answer at once.
	nextCreateFailure *fakeAnswer
	// nextTerminalFailure is how the next terminal open ends when it does not answer at once.
	nextTerminalFailure *fakeAnswer
	execPlans           [][]execStep
	runsStarted         int
	nextNameID          int
	passwords           []string
	// pendingState: how many reads the next extend, or pause, suspend or resume, stays running for.
	pendingState struct{ extend, state int }
	// cannotSuspend refuses the next suspend; resumeUnavailable finds no room for the next resume.
	cannotSuspend, resumeUnavailable bool
	// files of each sandbox, by path; fileReadMax is the most one read answers with (8 MiB in the API);
	// unknownSize answers a ranged read with a Content-Range size of "*".
	files       map[string]map[string]*fakeFile
	fileReadMax int
	unknownSize bool
	// background commands by id, the start runs by workflow id, the steps of the next starts and the scripts
	// of the next commands; the most one read answers with per stream, and the most of each stream kept.
	commands        map[string]*fakeCommand
	commandOrder    []string
	startRuns       map[string]*startRun
	startPlans      [][]startStep
	commandScripts  [][]commandStep
	commandsStarted int
	maxOutputBytes  int
	keepBytes       int

	// -- lifecycle, limits, ended sandboxes, template builds, secrets, SSH, sessions through the platform --
	// pendingChange: how many reads the next change of each kind stays running for (0: it answers at once), and how
	// many 202s a lifecycle read, a limits read, an SSH read and a build's cancel answer first
	pendingChange struct {
		lifecycle, secrets, ssh, build, templateDelete, lifecycleRead, limits, sshRead, buildCancel int
	}
	// nextChangeFailure: how the next change of each kind ends (at once, or at its request's end), else it succeeds
	nextChangeFailure struct{ lifecycle, secrets, ssh, build *changeFailure }
	// idlePauseChangeable is whether the idle pause can change
	idlePauseChangeable bool
	// limitsOf is the account's limits as the identity service has them
	limitsOf map[string]int
	// ended: sandboxes that ended, by id, as redu's record keeps them, with their project
	ended map[string]*fakeEnded
	// builds: template builds, by id, in the order they were started; privateTemplates: the templates they made, by id
	builds           map[string]*fakeBuild
	buildOrder       []string
	privateTemplates map[string]*fakePrivateTemplate
	// autoFinishBuilds: a build read while it runs is done at that read
	autoFinishBuilds bool
	// streams: whether the platform offers sessions through its websocket: terminals for any
	// sandbox, and SSH. pendingSessions: how many 202s the next session opens answer before one is ready
	streams         bool
	pendingSessions int
	// sessionTokens: the one-time tokens handed out, in order; openSessions: the sessions still open (a close of the
	// terminal ends its own)
	sessionTokens []string
	openSessions  []fakeSession

	// -- no end, each account's own longest life, the free sandbox --
	// lifeDays is the platform's SANDBOX_MAX_LIFETIME_DAYS: 30 (unset), up to 365, or 0 for no cap, where an account
	// with a card may ask for a sandbox with no end
	lifeDays int
	// noEndUnavailable: the next create or extend with timeout_s 0 that is let through answers 503 no_end_unavailable
	noEndUnavailable bool
	// limitsBefore1Dec: GET /v1/sandboxes/limits answers as an API from before (no max_lifetime_s, no_end or
	// free_sandbox); freeSandbox: its free_sandbox, when set
	limitsBefore1Dec bool
	freeSandbox      map[string]any
	// freeThroughMCP: a free create carries the redu MCP's signature; freeCreating: the workflow id of a free create
	// still running ("" for none); freeHoursUsed: the month's hours are used; freeUnavailable: the account has no free
	// sandbox, its setup not complete (the free sandbox's account check's UNAVAILABLE)
	freeThroughMCP  bool
	freeCreating    string
	freeHoursUsed   bool
	freeUnavailable bool
}

// fakeEnded is an ended sandbox as redu's record keeps it, with the project that owned it.
type fakeEnded struct {
	sb      map[string]any
	project string
}

func newFake(t *testing.T) *fakeRedu {
	t.Helper()
	f := &fakeRedu{
		accounts: map[string]*fakeAccount{
			keyOK:     {project: "proj-a", allowed: true, scopes: []string{"sandbox:*"}, card: true},
			keyOther:  {project: "proj-b", allowed: true, scopes: []string{"sandbox:*"}, card: true},
			keyStar:   {project: "proj-a", allowed: true, scopes: []string{"*"}, card: true},
			keyClosed: {project: "proj-c", allowed: false, scopes: []string{"sandbox:*"}},
			keyNoCard: {project: "proj-d", allowed: true, scopes: []string{"sandbox:*"}},
		},
		tokens: map[string]*fakeAccount{"session-token": {project: "proj-a", allowed: true, card: true}},
		templates: []map[string]any{
			{"id": "11111111-1111-4111-8111-111111111111", "name": "ubuntu-node", "vcpus": 1, "memory_mb": 1024, "disk_gb": 4},
		},
		rows:           map[string]*fakeRow{},
		workflows:      map[string]*fakeWorkflow{},
		runs:           map[string]*execRun{},
		nextNameID:     5243,
		files:          map[string]map[string]*fakeFile{},
		fileReadMax:    8 << 20,
		commands:       map[string]*fakeCommand{},
		startRuns:      map[string]*startRun{},
		maxOutputBytes: 1 << 20,
		keepBytes:      1 << 20,
		snapshots:      map[string]*fakeSnapshot{},
		snapshotMax:    10,
		egressLogs:     map[string][]egressRecord{},
		egressScan:     3000,
		networks:       map[string]*fakeNetwork{},
		sizeChanges:    map[string]int{},
		auditLogs:      map[string][][]byte{},
		auditScan:      3000,
		volumes:        map[string]*fakeVolume{},
	}
	f.connectionsClosed = 0
	f.templateVolumesMax = 2
	f.idlePauseChangeable = true
	f.limitsOf = map[string]int{"sandboxes": 10, "vcpus": 16, "memory_mb": 32768, "disk_gb": 100}
	f.ended = map[string]*fakeEnded{}
	f.builds = map[string]*fakeBuild{}
	f.privateTemplates = map[string]*fakePrivateTemplate{}
	f.lifeDays = 30
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRedu) URL() string { return f.srv.URL }

func (f *fakeRedu) inject(i injection) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i.times == 0 {
		i.times = 1
	}
	f.injections = append(f.injections, &i)
}

// addSandbox is a running sandbox of the project, as the create workflow records it.
func (f *fakeRedu) addSandbox(project string, edit func(*fakeSandbox)) *fakeSandbox {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addSandboxLocked(project, edit)
}

func (f *fakeRedu) addSandboxLocked(project string, edit func(*fakeSandbox)) *fakeSandbox {
	now := time.Now().UTC()
	sb := &fakeSandbox{
		ID: randomUUID(), Template: "ubuntu-node", Status: "running",
		CreatedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano),
		Egress: map[string]any{"default_action": "allow", "rules": []any{}, "updated_at": nil},
	}
	if edit != nil {
		edit(sb)
	}
	f.rows[sb.ID] = &fakeRow{sb: sb, project: project}
	return sb
}

// addVolume is a volume of the project's, available unless edit says otherwise.
func (f *fakeRedu) addVolume(project string, edit func(*fakeVolume)) *fakeVolume {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := &fakeVolume{id: randomUUID(), project: project, status: "available"}
	if edit != nil {
		edit(v)
	}
	f.volumes[strings.ToLower(v.id)] = v
	return v
}

func (f *fakeRedu) requestsTo(method string, path *regexp.Regexp) []seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []seenRequest
	for _, r := range f.seen {
		if r.method == method && path.MatchString(r.path) {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeRedu) last() seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[len(f.seen)-1]
}

func (f *fakeRedu) seenCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func (f *fakeRedu) row(id string) *fakeRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rows[id]
}

// -- plumbing ------------------------------------------------------------------------------------------------

type ctx struct {
	w        http.ResponseWriter
	r        *http.Request
	who      *fakeAccount
	body     any
	idemKey  string
	dropAft  bool
	replAft  *fakeResp
	answered bool
	query    url.Values
	raw      []byte
}

func (c *ctx) send(status int, v any) {
	c.answered = true
	if c.dropAft {
		hijackClose(c.w)
		return
	}
	if c.replAft != nil {
		writeResp(c.w, c.replAft)
		return
	}
	if v == nil {
		c.w.WriteHeader(status)
		return
	}
	if b, ok := v.([]byte); ok {
		c.w.Header().Set("Content-Type", "application/octet-stream")
		c.w.WriteHeader(status)
		_, _ = c.w.Write(b)
		return
	}
	c.w.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.w.WriteHeader(status)
	_ = json.NewEncoder(c.w).Encode(v)
}

// answer is an answer's body: {error: {code, message, hint?}}.
func (c *ctx) answer(a fakeAnswer) {
	e := map[string]any{"code": a.Code, "message": a.Message}
	if a.Hint != "" {
		e["hint"] = a.Hint
	}
	c.send(a.Status, map[string]any{"error": e})
}

// answerWith is answer with the error's fields beyond code, message and hint (a template delete's snapshots, a
// lifecycle change's applied).
func (c *ctx) answerWith(a fakeAnswer, extra map[string]any) {
	e := map[string]any{"code": a.Code, "message": a.Message}
	if a.Hint != "" {
		e["hint"] = a.Hint
	}
	for k, v := range extra {
		e[k] = v
	}
	c.send(a.Status, map[string]any{"error": e})
}

// validationError is validate(): a zod issue is validation_error, with every issue in details.
func (c *ctx) validationError(message string, path ...any) {
	if path == nil {
		path = []any{}
	}
	c.send(400, map[string]any{"error": map[string]any{"code": "validation_error", "message": message,
		"details": []any{map[string]any{"code": "custom", "message": message, "path": path}}}})
}

func hijackClose(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic("the fake needs a hijackable connection")
	}
	conn, _, err := hj.Hijack()
	if err == nil {
		conn.Close()
	}
}

func writeResp(w http.ResponseWriter, r *fakeResp) {
	for k, v := range r.headers {
		w.Header().Set(k, v)
	}
	if r.json != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(r.status)
		_ = json.NewEncoder(w).Encode(r.json)
		return
	}
	ct := r.contentType
	if ct == "" {
		ct = "text/html"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(r.status)
	_, _ = io.WriteString(w, r.text)
}

func (f *fakeRedu) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body any
	badJSON := false
	// express.json() reads a JSON body; the files route reads a raw one (application/octet-stream)
	octet := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/octet-stream")
	if len(raw) > 0 && !octet {
		if json.Unmarshal(raw, &body) != nil {
			badJSON = true
		}
	}
	path := r.URL.EscapedPath()
	query := r.URL.Query()

	f.mu.Lock()
	f.seen = append(f.seen, seenRequest{method: r.Method, path: path, header: r.Header.Clone(), body: body, raw: string(raw), query: query})
	var inj *injection
	for _, i := range f.injections {
		if (i.method == "" || i.method == r.Method) && (i.path == nil || i.path.MatchString(path)) && i.times > 0 {
			inj = i
			i.times--
			break
		}
	}
	f.mu.Unlock()

	c := &ctx{w: w, r: r, body: body, query: query, raw: raw}
	if inj != nil {
		if inj.delay > 0 {
			select {
			case <-time.After(inj.delay):
			case <-r.Context().Done():
				return
			}
		}
		if inj.drop {
			hijackClose(w)
			return
		}
		if inj.respond != nil {
			writeResp(w, inj.respond)
			return
		}
		c.dropAft, c.replAft = inj.dropAfter, inj.replaceAfter
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if badJSON { // the API body error handler
		c.send(400, map[string]any{"error": map[string]any{"code": "bad_json", "message": "The request body is not valid JSON."}})
		return
	}

	// -- auth, as the API checks it: the API key (x-api-key, else "Authorization: Bearer <64 hex>") or token, the
	// key's scopes, then each route's own check --
	key := r.Header.Get("X-Api-Key")
	auth := r.Header.Get("Authorization")
	bearer := ""
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		bearer = strings.TrimSpace(auth[7:])
	}
	if key == "" && hex64.MatchString(bearer) {
		key = bearer
	}
	if path == "/v1/capabilities" && r.Method == http.MethodGet {
		f.capabilities(c, key)
		return
	}
	if key != "" {
		c.who = f.accounts[key]
		if c.who == nil {
			// res.status(401).json({ error: "Invalid API Key" }): a bare string
			c.send(401, map[string]any{"error": "Invalid API Key"})
			return
		}
		if !contains(c.who.scopes, "sandbox:*") {
			// the sandbox rows are explicitScope
			c.send(403, map[string]any{"error": map[string]any{
				"code": "insufficient_scope", "message": "This API key lacks the 'sandbox:list' scope required for this request.",
				"required_scope": "sandbox:list", "granted_scopes": c.who.scopes,
				"hint": "Sandboxes are a preview open to some accounts only, and need a key granted 'sandbox:list' or 'sandbox:*': a full-access '*' key does not include them.",
			}})
			return
		}
	} else {
		c.who = f.tokens[bearer]
		if c.who == nil {
			// a refused session token: a plain-text 403 from the auth layer
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(403)
			_, _ = io.WriteString(w, "Access denied")
			return
		}
	}
	if !strings.HasPrefix(path, "/v1/sandboxes") {
		c.send(404, map[string]any{"error": map[string]any{"code": "not_found", "message": "Not found"}})
		return
	}
	// every sandbox route, after the token check
	if !c.who.allowed {
		c.send(403, map[string]any{"error": map[string]any{"code": "sandboxes_not_available", "message": "Sandboxes are not available for this account yet."}})
		return
	}
	c.idemKey = r.Header.Get("Idempotency-Key")
	rest := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/sandboxes"), "/")
	var parts []string
	for _, p := range strings.Split(rest, "/") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	m, n := r.Method, len(parts)
	// in its order
	switch {
	case m == "GET" && n == 1 && parts[0] == "templates":
		f.getTemplates(c)
	case m == "GET" && n == 1 && parts[0] == "snapshots":
		f.getSnapshots(c)
	case m == "GET" && n == 2 && parts[0] == "snapshots":
		f.getSnapshot(c, parts[1])
	case m == "DELETE" && n == 2 && parts[0] == "snapshots":
		f.deleteSnapshot(c, parts[1])
	case m == "GET" && n == 2 && parts[0] == "requests":
		f.getRequest(c, parts[1])
	// /limits, /templates/builds and /templates/:template_id before /:id
	case m == "GET" && n == 1 && parts[0] == "limits":
		f.getLimits(c)
	case m == "POST" && n == 2 && parts[0] == "templates" && parts[1] == "builds":
		f.postBuild(c)
	case m == "GET" && n == 2 && parts[0] == "templates" && parts[1] == "builds":
		f.getBuilds(c)
	case m == "GET" && n == 3 && parts[0] == "templates" && parts[1] == "builds":
		f.getBuild(c, parts[2])
	case m == "DELETE" && n == 3 && parts[0] == "templates" && parts[1] == "builds":
		f.deleteBuild(c, parts[2])
	case m == "DELETE" && n == 2 && parts[0] == "templates":
		f.deletePrivateTemplate(c, parts[1])
	case m == "GET" && n == 2 && parts[1] == "lifecycle":
		f.getLifecycle(c, parts[0])
	case m == "PUT" && n == 2 && parts[1] == "lifecycle":
		f.putLifecycle(c, parts[0])
	case (m == "PUT" || m == "DELETE") && n == 2 && parts[1] == "secrets":
		f.changeSecrets(c, parts[0], m)
	case m == "GET" && n == 2 && parts[1] == "ssh":
		f.getSSH(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "ssh":
		f.postSSH(c, parts[0])
	case (m == "POST" || m == "DELETE") && n == 3 && parts[1] == "ssh" && parts[2] == "keys":
		f.changeSSHKeys(c, parts[0], m)
	case m == "GET" && n == 0:
		f.getList(c)
	case m == "POST" && n == 0:
		f.postCreate(c)
	case m == "GET" && n == 1:
		f.getOne(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "exec":
		f.postExec(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "fork":
		f.postFork(c, parts[0])
	case m == "GET" && n == 3 && parts[1] == "egress" && parts[2] == "log":
		f.getEgressLog(c, parts[0])
	case m == "GET" && n == 2 && parts[1] == "audit":
		f.getAuditLog(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "resize":
		f.postResize(c, parts[0])
	case m == "PUT" && n == 2 && parts[1] == "egress":
		f.putEgress(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "snapshots":
		f.postSnapshot(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "dns":
		f.postDNS(c, parts[0])
	case m == "DELETE" && n == 3 && parts[1] == "dns":
		f.deleteDNS(c, parts[0], parts[2])
	case m == "POST" && n == 2 && parts[1] == "terminal":
		f.postTerminal(c, parts[0])
	case m == "DELETE" && n == 2 && parts[1] == "terminal":
		f.deleteTerminal(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "extend":
		f.postExtend(c, parts[0])
	case m == "POST" && n == 2 && (parts[1] == "pause" || parts[1] == "resume" || parts[1] == "suspend"):
		f.postState(c, parts[0], parts[1])
	case m == "GET" && n == 2 && parts[1] == "files":
		f.getFile(c, parts[0])
	case m == "PUT" && n == 2 && parts[1] == "files":
		f.putFile(c, parts[0])
	case m == "POST" && n == 2 && parts[1] == "commands":
		f.postCommand(c, parts[0])
	case m == "GET" && n == 2 && parts[1] == "commands":
		f.listCommands(c, parts[0])
	case m == "GET" && n == 3 && parts[1] == "commands":
		f.getCommand(c, parts[0], parts[2])
	case m == "DELETE" && n == 3 && parts[1] == "commands":
		f.deleteCommand(c, parts[0], parts[2])
	case m == "DELETE" && n == 1:
		f.deleteOne(c, parts[0])
	default:
		c.send(404, map[string]any{"error": map[string]any{"code": "not_found", "message": "Not found"}})
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func (f *fakeRedu) capabilities(c *ctx, key string) {
	who := f.accounts[key]
	sb := map[string]any{"enabled": false}
	if who != nil && who.allowed {
		sb = map[string]any{"enabled": true, "routes": []string{"GET /v1/sandboxes"}}
	}
	c.send(200, map[string]any{"service": "redu.cloud", "base_url": "/v1", "sandboxes": sb})
}

func (f *fakeRedu) liveRow(id, project string) *fakeRow {
	// the project's row, not deleted
	r := f.rows[id]
	if r != nil && r.project == project && !r.deleted {
		return r
	}
	return nil
}

// shown is the sandbox as the API answers it: with spend fields only once the API has spend caps, and
// expires_at and max_expires_at null for a sandbox with no end.
func (f *fakeRedu) shown(r *fakeRow) map[string]any {
	b, _ := json.Marshal(r.sb)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["expires_at"] = endOf(r.sb.ExpiresAt)
	m["max_expires_at"] = f.maxExpiresAt(r.sb)
	if !f.spendCaps {
		delete(m, "spend")
		delete(m, "max_spend")
		return m
	}
	for k, v := range map[string]any{"spend": 0, "max_spend": nil, "spend_updated_at": nil} {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	return m
}

// -- routes --------------------------------------------------------------------------------------------------

func (f *fakeRedu) getTemplates(c *ctx) {
	// 200 {templates}, or 202 under a sandbox-templates-... id
	if f.pendingRead.templates > 0 {
		f.pendingRead.templates--
		c.send(202, pendingBody("sandbox-templates-"+c.who.project+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	if !f.spendCaps {
		c.send(200, map[string]any{"templates": f.templates})
		return
	}
	// billing: adds a template's price to each template
	var out []map[string]any
	for _, t := range f.templates {
		x := map[string]any{}
		for k, v := range t {
			x[k] = v
		}
		x["price"] = fakeTemplatePrice(t["vcpus"].(int), t["memory_mb"].(int))
		out = append(out, x)
	}
	c.send(200, map[string]any{"templates": out})
}

func (f *fakeRedu) getList(c *ctx) {
	// state live (the default) or ended; limit and cursor with state=ended only
	state := c.query.Get("state")
	if state == "" {
		state = "live"
	}
	if state != "live" && state != "ended" {
		c.validationError("state is live (the default) or ended", "state")
		return
	}
	if state != "ended" && (c.query.Has("limit") || c.query.Has("cursor")) {
		c.validationError("limit and cursor page through ended sandboxes: send them with state=ended", "state")
		return
	}
	if state == "ended" {
		f.listEnded(c)
		return
	}
	// 200 {sandboxes}, the caller's live sandboxes
	if f.pendingRead.list > 0 {
		f.pendingRead.list--
		c.send(202, pendingBody("sandbox-list-"+c.who.project+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	out := []map[string]any{}
	for _, r := range f.rows {
		if r.project == c.who.project && !r.deleted {
			out = append(out, f.shown(r))
		}
	}
	c.send(200, map[string]any{"sandboxes": out})
}

func (f *fakeRedu) getOne(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	// state=ended reads redu's own record of an ended sandbox
	switch c.query.Get("state") {
	case "", "live":
	case "ended":
		e := f.ended[strings.ToLower(id)]
		if e == nil || e.project != c.who.project {
			c.answer(ansEndedNotFound)
			return
		}
		c.send(200, e.sb)
		return
	default:
		c.validationError("state is live (the default) or ended", "state")
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if f.pendingRead.get > 0 {
		f.pendingRead.get--
		c.send(202, pendingBody("sandbox-get-"+id+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	c.send(200, f.shown(r))
}

func unknownKeys(b map[string]any, known ...string) []string {
	var out []string
	for k := range b {
		if !contains(known, k) {
			out = append(out, "'"+k+"'")
		}
	}
	return out
}

func (f *fakeRedu) postCreate(c *ctx) {
	// a create's body (strict), plus max_spend once the API has spend caps
	b, ok := c.body.(map[string]any)
	if !ok {
		c.validationError("Expected object, received undefined")
		return
	}
	known := []string{"template", "snapshot", "name", "timeout_s", "env", "public", "egress", "vcpus", "memory_mb", "disk_gb", "network_id", "volumes", "idle_pause_s", "secrets", "free"}
	if f.spendCaps {
		known = append(known, "max_spend")
	}
	if u := unknownKeys(b, known...); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	tmpl, _ := b["template"].(string)
	snapID, hasSnap := b["snapshot"].(string)
	if _, given := b["template"]; given && strings.TrimSpace(tmpl) == "" {
		c.validationError("String must contain at least 1 character(s)", "template")
		return
	}
	if hasSnap && !uuidRe.MatchString(snapID) {
		c.validationError("snapshot is a snapshot id (see GET /v1/sandboxes/snapshots)", "snapshot")
		return
	}
	if (tmpl == "") == !hasSnap {
		c.validationError("Give exactly one of template (see GET /v1/sandboxes/templates) or snapshot (see GET /v1/sandboxes/snapshots)")
		return
	}
	// network_id (a UUID,
	// lowercased), and a create's checks
	whole := func(k string, lo, hi float64) (bool, bool) {
		v, given := b[k]
		if !given {
			return false, true
		}
		x, isNum := v.(float64)
		return true, isNum && x == float64(int(x)) && x >= lo && x <= hi
	}
	if given, good := whole("vcpus", 1, 4); given && !good {
		c.validationError("vcpus is 1 to 4", "vcpus")
		return
	}
	if given, good := whole("memory_mb", 1024, 8192); given && (!good || !contains([]string{"1024", "2048", "4096", "8192"}, fmt.Sprint(b["memory_mb"]))) {
		c.validationError("memory_mb is one of 1024, 2048, 4096, 8192", "memory_mb")
		return
	}
	// idle_pause_s and the secrets list (1 to 16 at create, each name once, not in env)
	if v, given := b["idle_pause_s"]; given && !idlePauseOK(v) {
		c.validationError(idlePauseText, "idle_pause_s")
		return
	}
	var secrets []map[string]any
	if raw, given := b["secrets"]; given {
		list, problem, at := fakeSecrets(raw, false)
		if problem != "" {
			c.validationError(problem, append([]any{"secrets"}, at...)...)
			return
		}
		env, _ := b["env"].(map[string]any)
		for i, x := range list {
			if _, clash := env[x["name"].(string)]; clash {
				c.validationError("A secret's name is its own env variable: leave it out of env", "secrets", i, "name")
				return
			}
		}
		secrets = list
	}
	if given, good := whole("disk_gb", 1, 10); given && !good {
		c.validationError("disk_gb is 1 to 10", "disk_gb")
		return
	}
	netID, hasNet := b["network_id"].(string)
	if _, given := b["network_id"]; given && (!hasNet || !uuidRe.MatchString(netID)) {
		c.validationError("network_id is the id of one of your private networks (see GET /v1/private_networks)", "network_id")
		return
	}
	_, v1 := b["vcpus"]
	_, v2 := b["memory_mb"]
	_, v3 := b["disk_gb"]
	if hasSnap && (v1 || v2 || v3) {
		c.validationError("A sandbox made from a snapshot has the snapshot's size: leave out vcpus, memory_mb and disk_gb", "snapshot")
		return
	}
	if b["public"] == true && hasNet {
		c.validationError("Give public or network_id, not both: public puts the sandbox on your default network, where your machines are", "network_id")
		return
	}
	// 1 to 2 volumes, from a template only
	var volumes []map[string]any
	if raw, given := b["volumes"]; given {
		vs, problem, at := fakeVolumes(raw)
		if problem != "" {
			c.validationError(problem, append([]any{"volumes"}, at...)...)
			return
		}
		volumes = vs
	}
	if _, given := b["volumes"]; given && hasSnap {
		c.validationError("A sandbox made from a snapshot cannot be given volumes at its create: create it from a template", "volumes")
		return
	}
	// volumes only while they are on, before anything is started
	if volumes != nil && f.volumesOff {
		c.answer(ansVolumesUnavailable)
		return
	}
	netID = strings.ToLower(netID)
	var egress map[string]any
	if raw, given := b["egress"]; given {
		p, problem := fakeEgressPolicy(raw)
		if problem != "" {
			c.validationError(problem, "egress")
			return
		}
		egress = p
	}
	// 60 up to the platform's longest life, or 0 (no end) where the platform offers it;
	// no end and volumes do not go together
	timeoutS := 3600
	if t, given := b["timeout_s"]; given {
		if issue := f.lifetimeFieldIssue(t, false); issue != "" {
			c.validationError(issue, "timeout_s")
			return
		}
		timeoutS = int(t.(float64))
		if timeoutS == 0 && volumes != nil {
			c.validationError(noEndWithVolumesText, "timeout_s")
			return
		}
	}
	// a create's body free: a boolean
	if v, given := b["free"]; given {
		if _, isBool := v.(bool); !isBool {
			c.validationError("Expected boolean", "free")
			return
		}
	}
	// at least GBP 0.10, at most 1000, with the schema's own messages
	if ms, ok := b["max_spend"]; ok && f.spendCaps {
		n, isNum := ms.(float64)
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
	// the free sandbox's gate before the handler, on a body the schema took
	free, freeRefusal := f.freeGate(c, b)
	if freeRefusal != nil {
		c.answer(*freeRefusal)
		return
	}
	// the lifetime for this caller, before anything is started: the
	// free sandbox's own (30 days), or this caller's account's
	if issue, a := f.lifetimeRefusal(c.who, free, timeoutS, volumes != nil); a != nil {
		c.answer(*a)
		return
	} else if issue != "" {
		c.validationError(issue, "timeout_s")
		return
	}
	if timeoutS == 0 && f.noEndUnavailable {
		f.noEndUnavailable = false
		c.answer(ansNoEndUnavailable)
		return
	}
	if hasSnap {
		// the caller's live snapshot row (404), available only (409), and the sandbox is
		// recorded with the snapshot's template
		sn := f.liveSnapshot(snapID, c.who.project)
		if sn == nil {
			c.answer(ansSnapshotNotFound)
			return
		}
		if sn.Status != "available" {
			c.answer(ansSnapshotUnavailable)
			return
		}
		tmpl = sn.Template
	}
	var template map[string]any
	for _, t := range f.templates {
		if t["name"] == tmpl || t["id"] == tmpl {
			template = t
		}
	}
	// the create refuses a network that is not the caller's or has no IPv4 subnet, and
	// a size its template cannot be made at, before anything is made
	if hasNet {
		net := f.networks[netID]
		if net == nil || net.project != c.who.project {
			c.answer(ansNetworkNotFound)
			return
		}
		if !net.ipv4 {
			c.answer(ansNetworkUnusable)
			return
		}
	}
	if f.sizeUnsupported && template != nil && !hasSnap {
		f.sizeUnsupported = false
		c.answer(ansSizeUnsupported)
		return
	}
	// the create's workflow checks each volume with the caller's token; nothing is made
	var volumeFailure *fakeAnswer
	if volumes != nil {
		volumeFailure = f.volumeRefusal(c.who.project, volumes)
	}
	wf := "sandbox-create-" + randomUUID() // sandbox-create-<op>
	makeSB := func() *fakeSandbox {
		return f.addSandboxLocked(c.who.project, func(s *fakeSandbox) {
			if name, ok := b["name"].(string); ok {
				s.Name = &name
			}
			// its end timeout_s after its create, or none (no end: timeout_s 0)
			s.ExpiresAt = ""
			if timeoutS != 0 {
				created, _ := time.Parse(time.RFC3339Nano, s.CreatedAt)
				s.ExpiresAt = created.Add(time.Duration(timeoutS) * time.Second).Format(time.RFC3339Nano)
			}
			if template != nil {
				s.Template = template["name"].(string)
			} else {
				s.Template = tmpl
			}
			if b["public"] == true {
				s.Public = true
			}
			if ms, ok := b["max_spend"].(float64); ok && f.spendCaps {
				zero := 0.0
				s.MaxSpend, s.Spend = &ms, &zero
			}
			if hasSnap {
				s.FromSnapshot = snapID
			}
			if egress != nil {
				s.Egress = egress
			}
			if template != nil && !hasSnap { // the template's size, or what the create asked for (disk_gb at least)
				size := func(k string) *int {
					n := template[k].(int)
					if x, given := b[k].(float64); given && (k != "disk_gb" || int(x) > n) {
						n = int(x)
					}
					return &n
				}
				s.VCPUs, s.MemoryMB, s.DiskGB = size("vcpus"), size("memory_mb"), size("disk_gb")
			}
			if free { // the free sandbox's size whatever the template's, and every read says it is the free one
				s.VCPUs, s.MemoryMB, s.Free = intp(1), intp(1024), true
			}
			if hasNet {
				s.NetworkID = netID
			}
			// its volumes as the platform reports them, and its own range
			for _, v := range volumes {
				mp, _ := v["mount_path"].(string)
				if mp == "" {
					mp = "/mnt/volumes/" + v["id"].(string)
				}
				s.Volumes = append(s.Volumes, map[string]any{"volume_id": v["id"], "mount_path": mp, "status": "attached"})
				f.volumes[v["id"].(string)].status = "in-use"
			}
			if f.resizeRange != nil && template != nil && !hasSnap {
				rr := map[string]int{}
				for k, n := range f.resizeRange {
					rr[k] = n
				}
				s.ResizeRange = rr
			}
			// its idle pause, and its secrets' names and hosts (the values go to the sandbox, never into a read)
			if v, given := b["idle_pause_s"].(float64); given {
				n := int(v)
				s.IdlePauseS = &n
			}
			for _, x := range secrets {
				s.Secrets = append(s.Secrets, map[string]any{"name": x["name"], "hosts": x["hosts"]})
			}
		})
	}
	if f.pendingRead.create > 0 {
		// 202 with where its outcome shows; the workflow runs on and ends with the sandbox or a failure
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.create}
		f.pendingRead.create = 0
		w.failure = f.nextCreateFailure
		f.nextCreateFailure = nil
		if w.failure == nil {
			w.failure = volumeFailure
		}
		if w.failure == nil && template == nil {
			w.failure = &ansTemplateNotFound
		}
		if w.failure == nil {
			w.onDone = func() { w.value = f.shown(f.rows[makeSB().ID]) }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 201 with the sandbox once it is running, or why the create failed. The sandbox also shows up in GET /v1/sandboxes when it is ready."))
		return
	}
	if template == nil {
		c.answer(ansTemplateNotFound)
		return
	}
	if volumeFailure != nil {
		c.answer(*volumeFailure)
		return
	}
	s := makeSB()
	c.send(201, f.shown(f.rows[s.ID]))
}

// volumeRefusal is why the create's workflow refuses these volumes, or nil.
func (f *fakeRedu) volumeRefusal(project string, asks []map[string]any) *fakeAnswer {
	if len(asks) > f.templateVolumesMax {
		return &ansTooManyVolumes
	}
	for _, a := range asks {
		v := f.volumes[a["id"].(string)]
		switch {
		case v == nil || v.project != project:
			return &ansVolumeNotFound
		case v.encrypted || v.multiattach:
			return &ansVolumeUnsupported
		case v.status == "in-use":
			return &ansVolumeInUse
		case v.status != "available":
			return &ansVolumeNotAvailable
		}
	}
	if f.volumeAttachFails {
		f.volumeAttachFails = false
		return &ansVolumeAttachFailed
	}
	return nil
}

func (f *fakeRedu) postExec(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, _ := c.body.(map[string]any)
	if b == nil {
		b = map[string]any{}
	}
	if u := unknownKeys(b, "argv", "command", "env", "cwd", "stdin", "timeout_ms"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	_, hasArgv := b["argv"]
	_, hasCommand := b["command"]
	if hasArgv == hasCommand {
		c.validationError("Send either argv (a program and its arguments) or command (run by /bin/sh -c), not both")
		return
	}
	row := f.liveRow(id, c.who.project)
	if row == nil {
		c.answer(ansNotFound)
		return
	}
	// a paused sandbox refuses a command; a suspended one is resumed by it (resumed: true)
	if row.sb.Status == "paused" {
		c.answer(ansNotRunning)
		return
	}
	resumed := row.sb.Status == "suspended"
	if resumed {
		row.sb.Status = "running"
	}
	timeoutMs := any(30000.0) // default
	if t, ok := b["timeout_ms"]; ok {
		timeoutMs = t
	}
	dig, _ := json.Marshal([]any{id, b["argv"], b["command"], b["env"], b["cwd"], b["stdin"], timeoutMs})
	digest := fmt.Sprintf("%x", sha256.Sum256(dig))
	keyed := c.idemKey != ""
	var wf string
	if keyed { // or a random id per request
		k, _ := json.Marshal([]any{c.who.project, c.idemKey})
		wf = fmt.Sprintf("sandbox-exec-key-%x", sha256.Sum256(k))
	} else {
		wf = "sandbox-exec-" + id + "-" + randomUUID()
	}
	run := f.runs[wf]
	if run != nil {
		// another project's run, or another command's, is never answered from
		if run.project != c.who.project || run.digest != digest {
			if keyed {
				c.answer(ansKeyReused)
			} else {
				c.answer(ansOutcomeUnknown)
			}
			return
		}
	} else {
		// the command runs once per id
		f.runsStarted++
		command := ""
		if argv, ok := b["argv"].([]any); ok {
			var ss []string
			for _, a := range argv {
				ss = append(ss, fmt.Sprint(a))
			}
			command = strings.Join(ss, " ")
		} else {
			command = fmt.Sprint(b["command"])
		}
		steps := []execStep{{result: map[string]any{}}}
		if len(f.execPlans) > 0 {
			steps, f.execPlans = f.execPlans[0], f.execPlans[1:]
		}
		out := make([]execStep, len(steps))
		for i, s := range steps {
			if s.result != nil {
				res := map[string]any{"stdout": "ran: " + command + "\n"}
				for k, v := range s.result {
					res[k] = v
				}
				s.result = res
			}
			out[i] = s
		}
		run = &execRun{project: c.who.project, digest: digest, steps: out}
		f.runs[wf] = run
	}
	idx := run.served
	if idx > len(run.steps)-1 {
		idx = len(run.steps) - 1
	}
	step := run.steps[idx]
	run.served++
	switch {
	case step.pending:
		c.send(202, execPendingBody(wf))
	case step.answer != nil:
		// the run's own failure; a keyed failure that ran nothing carries the keyed hint
		a := *step.answer
		if keyed && ranNothing[a.Code] {
			a.Hint = execKeyedRanNothingHint
		}
		c.answer(a)
	default:
		// duration_ms carries a fraction, as production's does: the API passes the engine's figure through untruncated
		// (the sandbox service client's num()). A whole-number field made every exec an unexpected answer in the 20 Nov live test.
		res := map[string]any{"exit_code": 0, "signal": nil, "stdout": "", "stderr": "", "stdout_truncated": false, "stderr_truncated": false, "duration_ms": 12.5}
		if resumed {
			res["resumed"] = true
		}
		for k, v := range step.result {
			res[k] = v
		}
		c.send(200, res)
	}
}

func (f *fakeRedu) emptyBodyOrRefuse(c *ctx) bool {
	// no field allowed
	if c.body == nil {
		return true
	}
	if m, ok := c.body.(map[string]any); ok && len(m) == 0 {
		return true
	}
	c.validationError("Unrecognized key(s) in object")
	return false
}

func (f *fakeRedu) deleteOne(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	wf := "sandbox-delete-" + id + "-" + randomUUID()
	gone := func() {
		r.deleted, r.deleting = true, false
		// the API of 21 Nov 2026: a deleted sandbox's volumes are unmounted and detached, and keep their data
		for _, v := range r.sb.Volumes {
			if vol := f.volumes[v["volume_id"].(string)]; vol != nil {
				vol.status = "available"
			}
		}
	}
	if f.pendingRead.delete > 0 {
		r.deleting = true
		f.workflows[wf] = &fakeWorkflow{project: c.who.project, reads: f.pendingRead.delete, onDone: gone}
		f.pendingRead.delete = 0
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 204 once the sandbox is gone, or why the delete failed. The sandbox disappears from GET /v1/sandboxes when it is gone."))
		return
	}
	gone()
	c.send(204, nil)
}

func (f *fakeRedu) getRequest(c *ctx, wf string) {
	if !requestIDRe.MatchString(wf) {
		c.validationError("A request id is the workflow_id that a create, a delete, a name's or a terminal's request answered with 202", "workflow_id")
		return
	}
	w := f.workflows[wf]
	if w == nil || w.project != c.who.project {
		c.answer(ansRequestNotFound)
		return
	}
	if w.reads > 0 { // still RUNNING
		w.reads--
		c.send(202, pendingBody(wf, "Ask again in a moment: GET "+requestPath(wf)+"."))
		return
	}
	if w.onDone != nil && w.failure == nil {
		w.onDone()
		w.onDone = nil
	}
	if w.failure != nil {
		// the failure as the request itself would have been answered (with a template delete's snapshots,
		// a lifecycle change's applied)
		c.answerWith(*w.failure, w.extra)
		return
	}
	id := strings.ToLower(wf)
	switch {
	case w.typ == "close":
		c.send(200, closeAnswer(w.value.(map[string]any)))
	case w.typ == "open":
		// the web terminal's open as the route answers it (kind web), without its password
		v := map[string]any{"kind": "web"}
		for k, x := range w.value.(map[string]any) {
			v[k] = x
		}
		c.send(201, v)
	case w.typ == "extend" || w.typ == "state" || w.typ == "resize" || w.typ == "egress": // the API of 21 Nov 2026: 200
		c.send(200, w.value)
	case w.typ == "lifecycle" || w.typ == "secrets" || w.typ == "ssh": // 200 as the change itself answers
		c.send(200, w.value)
	case strings.HasPrefix(id, "sandbox-create-") || strings.HasPrefix(id, "sandbox-dns-add-") ||
		strings.HasPrefix(id, "sandbox-fork-") || snapshotTakeRe.MatchString(id) ||
		strings.HasPrefix(id, "sandbox-template-build-"): // a fork and a take, and a template build's start: 201 with the value
		c.send(201, w.value)
	default:
		c.send(204, nil)
	}
}

func (f *fakeRedu) addName(r *fakeRow, port int, domain string) fakeName {
	n := fakeName{ID: strconv.Itoa(f.nextNameID), Domain: domain, Port: port, URL: "https://" + domain}
	f.nextNameID++
	r.sb.DNS = append(r.sb.DNS, n)
	if r.sb.PublicAddress == "" {
		r.sb.PublicAddress = "203.0.113.20"
	}
	return n
}

func (f *fakeRedu) postDNS(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, _ := c.body.(map[string]any)
	if b == nil {
		b = map[string]any{}
	}
	if u := unknownKeys(b, "port", "domain"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	pf, ok := b["port"].(float64)
	if !ok || pf != float64(int(pf)) || pf < 1 || pf > 65535 {
		c.validationError("Number must be less than or equal to 65535", "port")
		return
	}
	port := int(pf)
	r := f.liveRow(id, c.who.project)
	switch {
	case r == nil:
		c.answer(ansNotFound)
		return
	case !r.sb.Public:
		c.answer(ansNotPublic)
		return
	case r.deleting:
		c.answer(ansEnding)
		return
	}
	wf := fmt.Sprintf("sandbox-dns-add-%s-%d", id, port)
	for _, n := range r.sb.DNS {
		if n.Port == port {
			c.answer(ansPortNamed)
			return
		}
	}
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansPortNamed)
		return
	}
	domain, _ := b["domain"].(string)
	if domain == "" {
		prefix := "sandbox"
		if r.sb.Name != nil {
			prefix = *r.sb.Name
		}
		domain = fmt.Sprintf("%s-%d-x1.redu.cloud", prefix, port)
	}
	if f.pendingRead.dnsAdd > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.dnsAdd}
		w.onDone = func() { w.value = f.addName(r, port, domain) }
		f.workflows[wf] = w
		f.pendingRead.dnsAdd = 0
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 201 with the name once it serves, or why it failed. It also shows in GET /v1/sandboxes/"+id+" (dns)."))
		return
	}
	c.send(201, f.addName(r, port, domain))
}

func (f *fakeRedu) deleteDNS(c *ctx, id, dnsID string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	if !regexp.MustCompile(`^\d{1,10}$`).MatchString(dnsID) {
		c.validationError("A name's id is the `id` GET /v1/sandboxes/:id lists in `dns`", "dns_id")
		return
	}
	r := f.rows[id]
	if r == nil || r.project != c.who.project { // a deleted sandbox's names too
		c.answer(ansNotFound)
		return
	}
	n, _ := strconv.Atoi(dnsID)
	nid := strconv.Itoa(n)
	found := false
	for _, x := range r.sb.DNS {
		found = found || x.ID == nid
	}
	if !found {
		c.answer(ansNameNotFound)
		return
	}
	remove := func() {
		var keep []fakeName
		for _, x := range r.sb.DNS {
			if x.ID != nid {
				keep = append(keep, x)
			}
		}
		r.sb.DNS = keep
	}
	wf := "sandbox-dns-remove-" + id + "-" + nid + "-" + randomUUID()
	if f.pendingRead.dnsRemove > 0 {
		f.workflows[wf] = &fakeWorkflow{project: c.who.project, reads: f.pendingRead.dnsRemove, onDone: remove}
		f.pendingRead.dnsRemove = 0
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 204 once the name is gone, or why the removal failed."))
		return
	}
	remove()
	c.send(204, nil)
}

func (f *fakeRedu) terminalBusy(c *ctx, wf string) bool {
	// one workflow id per sandbox's terminal; a second request while one runs is refused
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansTerminalBusy(wf))
		return true
	}
	return false
}

func (f *fakeRedu) postTerminal(c *ctx, id string) {
	// the checks of a public name's, then a terminal's request
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	// cols and rows 1 to 1000, idle_timeout_s 60 to 3600 (strict; no body is fine)
	if problem, at := checkStreamBody(c.body, "cols", "rows", "idle_timeout_s"); problem != "" {
		c.validationError(problem, at...)
		return
	}
	c.w.Header().Set("Cache-Control", "no-store")
	r := f.liveRow(id, c.who.project)
	if r != nil && f.streams {
		// through the platform's websocket first, any live sandbox, private ones included
		if r.deleting {
			c.answer(ansNotRunning)
			return
		}
		f.openStream(c, id, "terminal")
		return
	}
	switch {
	case r == nil:
		c.answer(ansNotFound)
		return
	case !r.sb.Public:
		c.answer(ansNotPublic)
		return
	case r.deleting:
		c.answer(ansEnding)
		return
	}
	wf := "sandbox-terminal-" + id
	if f.terminalBusy(c, wf) {
		return
	}
	var pw [24]byte
	_, _ = rand.Read(pw[:])
	password := base64.RawURLEncoding.EncodeToString(pw[:])
	f.passwords = append(f.passwords, password)
	open := func() map[string]any {
		// the name for port 7681 (kept when the terminal is opened again)
		var name *fakeName
		for i := range r.sb.DNS {
			if r.sb.DNS[i].Port == 7681 {
				name = &r.sb.DNS[i]
			}
		}
		if name == nil {
			prefix := "terminal"
			if r.sb.Name != nil {
				prefix = *r.sb.Name + "-terminal"
			}
			n := f.addName(r, 7681, prefix+"-x2.redu.cloud")
			name = &n
		}
		r.terminal = true
		return map[string]any{"dns_id": name.ID, "domain": name.Domain, "port": 7681, "url": name.URL, "username": "redu"}
	}
	if f.pendingRead.termOpen > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.termOpen, typ: "open", failure: f.nextTerminalFailure}
		f.nextTerminalFailure = nil
		f.pendingRead.termOpen = 0
		if w.failure == nil {
			w.onDone = func() { w.value = open() }
		}
		f.workflows[wf] = w
		body := pendingBody(wf, "GET "+requestPath(wf)+" answers 201 with the terminal's url once it serves, or why it failed. The username and password are here, and only here.")
		body["kind"], body["username"], body["password"], body["note"] = "web", "redu", password, terminalNote
		c.send(202, body)
		return
	}
	v := open()
	v["kind"], v["password"], v["note"] = "web", password, terminalNote
	c.send(201, v)
}

// closeAnswer is closeAnswer: what the stop found, with its note.
func closeAnswer(v map[string]any) map[string]any {
	term, _ := v["terminal"].(string)
	if term != "stopped" && term != "none" {
		term = "not_stopped"
	}
	out := map[string]any{"id": v["id"], "terminal": term, "stopped": term == "stopped", "dns_id": v["dns_id"], "note": closeNote[term]}
	// what the close did to the terminals through the platform
	if ended, ok := v["engine_ended"].(int); ok {
		out["platform_terminals"], out["platform_terminals_ended"] = "ended", ended
		if ended == 0 {
			out["platform_terminals_note"] = "No terminal through the platform was open: none was ended. A token handed out before this no longer opens one."
		} else {
			out["platform_terminals_note"] = fmt.Sprintf("%d terminal(s) through the platform ended now; a token handed out before this no longer opens one.", ended)
		}
	} else {
		out["platform_terminals"], out["platform_terminals_note"] = "not_closed", engineTerminalsNotClosed
	}
	if term == "not_stopped" {
		out["hint"] = closeHint
	}
	return out
}

const engineTerminalsNotClosed = "This closes the web terminal only. A terminal opened through the platform (kind websocket) is not ended by it: " +
	"it ends when its connection closes, after its idle_timeout_s with no byte either way (at most 3600 seconds), or when the sandbox is deleted. " +
	"To end every session for certain, delete the sandbox."

func (f *fakeRedu) deleteTerminal(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	wf := "sandbox-terminal-" + id
	if f.terminalBusy(c, wf) {
		return
	}
	closeIt := func() map[string]any {
		term := "none"
		if r.sb.Status != "running" {
			term = "not_stopped"
		} else if r.terminal {
			term = "stopped"
		}
		r.terminal = false
		var dnsID any
		var keep []fakeName
		for _, n := range r.sb.DNS {
			if n.Port == 7681 {
				dnsID = n.ID
			} else {
				keep = append(keep, n)
			}
		}
		r.sb.DNS = keep
		out := map[string]any{"id": id, "terminal": term, "dns_id": dnsID}
		if f.streams {
			// a terminal's close answer.engine: the sessions through the platform it ended
			ended := 0
			var still []fakeSession
			for _, x := range f.openSessions {
				if x.sandbox == id && x.kind == "terminal" {
					ended++
				} else {
					still = append(still, x)
				}
			}
			f.openSessions = still
			out["engine_ended"] = ended
		}
		return out
	}
	if f.pendingRead.termClose > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.termClose, typ: "close"}
		f.pendingRead.termClose = 0
		w.onDone = func() { w.value = closeIt() }
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 200 once the terminal is closed, saying whether a terminal was stopped, or why the close failed."))
		return
	}
	c.send(200, closeAnswer(closeIt()))
}

// fakeTemplatePrice is a template's price with billing on: GBP 0.038 per busy vCPU-hour, GBP 0.012 per
// GB-hour of memory, 10 GB of disk included.
func fakeTemplatePrice(vcpus, memoryMB int) map[string]any {
	mem := (12000 * memoryMB) / 1024
	// paused or suspended, its memory at the storage rate (GBP 0.07 per GB-month, a
	// month 730 hours)
	stoppedHour := (70_000 * memoryMB) / (1024 * 730)
	stoppedMonth := (70_000 * memoryMB) / 1024
	return map[string]any{
		"currency": "GBP", "cpu_per_vcpu_hour_busy": 0.038, "memory_per_gb_hour": 0.012, "included_disk_gb": 10,
		"idle_per_hour": float64(mem) / 1e6, "busy_per_hour": float64(38000*vcpus+mem) / 1e6,
		"storage_per_gb_month": 0.07, "paused_or_suspended_per_hour": float64(stoppedHour) / 1e6,
		"paused_or_suspended_per_month": float64(stoppedMonth) / 1e6,
	}
}

// fakeSnapshotPrice is the API of 21 Nov 2026 a snapshot's price: the storage rate, and a month of it at its size (nil
// while the size is not known).
func fakeSnapshotPrice(sizeBytes *int64) map[string]any {
	var perMonth any
	if sizeBytes != nil && *sizeBytes > 0 {
		perMonth = float64(*sizeBytes*70_000/(1<<30)) / 1e6
	}
	return map[string]any{"currency": "GBP", "per_gb_month": 0.07, "per_month": perMonth}
}

var mountSystemDirs = []string{"/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/tmp"}

// normalMountPath is the API of 21 Nov 2026 normalMountPath: //work, /work/ and /./work are /work.
func normalMountPath(p string) string {
	var keep []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			keep = append(keep, s)
		}
	}
	return "/" + strings.Join(keep, "/")
}

var mountPathBadChars = regexp.MustCompile(`[\x00-\x1f\x7f\\]`)

// mountPathProblem is the API of 21 Nov 2026 mountPathProblem: why a mount path is refused, or "".
func mountPathProblem(p string) string {
	switch {
	case len(p) > 255:
		return "mount_path is at most 255 characters"
	case mountPathBadChars.MatchString(p):
		return "mount_path cannot contain control characters or backslashes"
	case !strings.HasPrefix(p, "/"):
		return "mount_path is an absolute path (it starts with /)"
	case contains(strings.Split(p, "/"), ".."):
		return "mount_path cannot contain .."
	}
	norm := normalMountPath(p)
	system := norm == "/"
	for _, d := range mountSystemDirs {
		system = system || norm == d || strings.HasPrefix(norm, d+"/")
	}
	if system {
		return "mount_path must be outside the system's own directories (" + strings.Join(mountSystemDirs, ", ") + ") and not /"
	}
	return ""
}

// fakeVolumes is the API of 21 Nov 2026 A create's volumes: 1 to 2 strict items (the id lowercased, the mount
// path normalized), each id once, no two mount paths that meet. It returns the schema's words and the issue's path.
func fakeVolumes(raw any) ([]map[string]any, string, []any) {
	list, isList := raw.([]any)
	switch {
	case !isList:
		return nil, "Expected array", nil
	case len(list) < 1:
		return nil, "volumes lists at least one volume, or is left out", nil
	case len(list) > 2:
		return nil, "At most 2 volumes", nil
	}
	var out []map[string]any
	for i, item := range list {
		v, isObj := item.(map[string]any)
		if !isObj {
			return nil, "Expected object", []any{i}
		}
		if u := unknownKeys(v, "id", "mount_path", "format"); len(u) > 0 {
			return nil, "Unrecognized key(s) in object: " + strings.Join(u, ", "), []any{i}
		}
		id, isStr := v["id"].(string)
		if !isStr || !uuidRe.MatchString(id) {
			return nil, "Volume ID must be a valid UUID", []any{i, "id"}
		}
		ask := map[string]any{"id": strings.ToLower(id)}
		if mp, given := v["mount_path"]; given {
			s, isStr := mp.(string)
			if !isStr {
				return nil, "Expected string", []any{i, "mount_path"}
			}
			if why := mountPathProblem(s); why != "" {
				return nil, why, []any{i, "mount_path"}
			}
			ask["mount_path"] = normalMountPath(s)
		}
		if fm, given := v["format"]; given {
			b, isBool := fm.(bool)
			if !isBool {
				return nil, "Expected boolean", []any{i, "format"}
			}
			ask["format"] = b
		}
		where := func(m map[string]any) string {
			if s, ok := m["mount_path"].(string); ok {
				return s
			}
			return "/mnt/volumes/" + m["id"].(string)
		}
		for _, o := range out {
			if o["id"] == ask["id"] {
				return nil, "Each volume may be given once", []any{i, "id"}
			}
			a, b := where(ask), where(o)
			if a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
				return nil, "Two volumes cannot be mounted at the same place, or one inside the other", []any{i, "mount_path"}
			}
		}
		out = append(out, ask)
	}
	return out, "", nil
}

// -- extend --------------------------------------------------------------------------------------

func (f *fakeRedu) postExtend(c *ctx, id string) {
	// the sandbox id, then the body: strict, timeout_s required
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, ok := c.body.(map[string]any)
	if !ok {
		c.validationError("Required", "timeout_s")
		return
	}
	if u := unknownKeys(b, "timeout_s"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	// where 0 asks for no end
	if issue := f.lifetimeFieldIssue(b["timeout_s"], false); issue != "" {
		c.validationError(issue, "timeout_s")
		return
	}
	t := int(b["timeout_s"].(float64))
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansDeleting)
		return
	}
	// the lifetime for this caller and this sandbox (its volumes), before anything starts: the
	// account's free sandbox its own (403 free_sandbox_options for 0, at
	// most 30 days), any other this caller's account's
	if issue, a := f.lifetimeRefusal(c.who, r.sb.Free, t, len(r.sb.Volumes) > 0); a != nil {
		c.answer(*a)
		return
	} else if issue != "" {
		c.validationError(issue, "timeout_s")
		return
	}
	var failure *fakeAnswer
	if t == 0 && f.noEndUnavailable {
		f.noEndUnavailable, failure = false, &ansNoEndUnavailable
	}
	lifeS, _, _ := f.lifePolicy(c.who, r.sb.Free)
	wf := "sandbox-extend-" + id + "-" + randomUUID()
	apply := func() map[string]any {
		before := r.sb.ExpiresAt
		capped, extended := false, false
		switch {
		case before == "":
			// a sandbox with no end keeps it, and nothing changes
		case t == 0:
			r.sb.ExpiresAt, extended = "", true
		default:
			// the sandbox service's _extend: the later of the current end and now + timeout_s, cut at the caller's
			// longest life after it began (the platform's, or 30 days for an account with no card; none: no cut)
			old, _ := time.Parse(time.RFC3339Nano, before)
			end := time.Now().UTC().Add(time.Duration(t) * time.Second)
			if lifeS > 0 {
				began, _ := time.Parse(time.RFC3339Nano, r.sb.CreatedAt)
				if most := began.Add(time.Duration(lifeS) * time.Second); end.After(most) {
					end, capped = most, true
				}
			}
			if old.After(end) {
				end = old
			}
			r.sb.ExpiresAt = end.Format(time.RFC3339Nano)
			extended = end.After(old)
		}
		v := f.shown(r)
		v["previous_expires_at"] = endOf(before)
		v["capped"] = capped
		v["extended"] = extended
		return v
	}
	if f.pendingState.extend > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingState.extend, typ: "extend", failure: failure}
		f.pendingState.extend = 0
		if failure == nil {
			w.onDone = func() { w.value = apply() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 200 with the sandbox and its new expires_at once the extend is applied, or why it failed. Sending the same extend again is safe: it never shortens the sandbox's life."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(200, apply())
}

// -- pause, resume, suspend ---------------------------------------------------------------

func (f *fakeRedu) postState(c *ctx, id, action string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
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
	wf := "sandbox-state-" + id // one id per sandbox
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansStateBusy(wf))
		return
	}
	before := r.sb.Status
	var failure *fakeAnswer
	switch {
	case action == "pause" && before == "suspended":
		failure = &ansSuspended
	case action == "suspend" && f.cannotSuspend:
		failure, f.cannotSuspend = &ansCannotSuspend, false
	case action == "resume" && before == "suspended" && f.resumeUnavailable:
		failure, f.resumeUnavailable = &ansResumeUnavailable, false
	case action == "suspend" && len(r.sb.Volumes) > 0:
		failure = &ansSandboxHasVolumes
	}
	target := map[string]string{"pause": "paused", "suspend": "suspended", "resume": "running"}[action]
	apply := func() map[string]any {
		r.sb.Status = target
		v := map[string]any{"id": id, "action": action, "status": target, "expires_at": endOf(r.sb.ExpiresAt)}
		if before == target {
			v["already"] = true
		}
		if action == "resume" && before == "suspended" {
			v["from"] = "disk"
		}
		return v
	}
	if f.pendingState.state > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingState.state, typ: "state", failure: failure}
		f.pendingState.state = 0
		if failure == nil {
			w.onDone = func() { w.value = apply() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 200 with the sandbox's state once it is done, or why it failed. GET /v1/sandboxes/"+id+" shows its status meanwhile."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(200, apply())
}

// -- files ---------------------------------------------------------------------------------------------------

// putFileOf is a file the test puts in a sandbox.
func (f *fakeRedu) putFileOf(sandboxID, path string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.files[sandboxID] == nil {
		f.files[sandboxID] = map[string]*fakeFile{}
	}
	f.files[sandboxID][path] = &fakeFile{data: data}
}

func (f *fakeRedu) fileOf(sandboxID, path string) *fakeFile {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.files[sandboxID][path]
}

func (f *fakeRedu) fileTarget(c *ctx, id string) (*fakeRow, string, bool) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return nil, "", false
	}
	path, has := c.query["path"]
	if !has || len(path[0]) > 4096 || !strings.HasPrefix(path[0], "/") || strings.ContainsRune(path[0], 0) {
		c.validationError("path is an absolute path of at most 4096 characters", "path")
		return nil, "", false
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return nil, "", false
	}
	if r.sb.Status == "paused" {
		c.answer(ansNotRunning)
		return nil, "", false
	}
	if r.sb.Status == "suspended" { // a file call wakes it, as a command does
		r.sb.Status = "running"
	}
	return r, path[0], true
}

var rangeRe = regexp.MustCompile(`^bytes=(\d+)-(\d*)$`)

func (f *fakeRedu) getFile(c *ctx, id string) {
	_, path, ok := f.fileTarget(c, id)
	if !ok {
		return
	}
	file := f.files[id][path]
	if file == nil {
		c.answer(ansFileNotFound)
		return
	}
	size := len(file.data)
	c.w.Header().Set("Accept-Ranges", "bytes")
	rng := c.r.Header.Get("Range")
	if rng == "" {
		if size > f.fileReadMax {
			c.send(413, map[string]any{"error": map[string]any{"code": "file_too_large",
				"message": fmt.Sprintf("The file is %d bytes, more than one read answers (%d).", size, f.fileReadMax),
				"hint":    "Read it in ranges: send a Range header (bytes=0-8388607, then on)."}})
			return
		}
		c.send(200, append([]byte{}, file.data...))
		return
	}
	m := rangeRe.FindStringSubmatch(rng)
	if m == nil {
		c.validationError("Range is one range: bytes=start-end or bytes=start-", "range")
		return
	}
	first, _ := strconv.Atoi(m[1])
	askedLast := size - 1
	if m[2] != "" {
		askedLast, _ = strconv.Atoi(m[2])
	}
	if first >= size || askedLast < first {
		c.w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		c.send(416, map[string]any{"error": map[string]any{"code": "range_not_satisfiable",
			"message": fmt.Sprintf("The range starts at or after the end of the file (%d bytes).", size)}})
		return
	}
	last := askedLast
	if last > size-1 {
		last = size - 1
	}
	if last > first+f.fileReadMax-1 {
		last = first + f.fileReadMax - 1
	}
	total := strconv.Itoa(size)
	if f.unknownSize {
		total = "*"
	}
	c.w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%s", first, last, total))
	c.send(206, append([]byte{}, file.data[first:last+1]...))
}

func (f *fakeRedu) putFile(c *ctx, id string) {
	_, path, ok := f.fileTarget(c, id)
	if !ok {
		return
	}
	mode := c.query.Get("mode")
	if _, has := c.query["mode"]; has && !regexp.MustCompile(`^[0-7]{3,4}$`).MatchString(mode) {
		c.validationError("mode is 3 or 4 octal digits", "mode")
		return
	}
	if len(c.raw) > 12517376 {
		c.send(413, map[string]any{"error": map[string]any{"code": "file_too_large", "message": "A file is at most 12517376 bytes."}})
		return
	}
	if f.files[id] == nil {
		f.files[id] = map[string]*fakeFile{}
	}
	f.files[id][path] = &fakeFile{data: append([]byte{}, c.raw...), mode: mode}
	c.send(200, map[string]any{"path": path, "bytes": len(c.raw)})
}

// -- background commands -------------------------------------------------------------------------------------

func intp(v int) *int { return &v }

func (f *fakeRedu) postCommand(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, _ := c.body.(map[string]any)
	if b == nil {
		b = map[string]any{}
	}
	if u := unknownKeys(b, "argv", "command", "env", "cwd", "stdin", "timeout_ms"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	_, hasArgv := b["argv"]
	_, hasCommand := b["command"]
	if hasArgv == hasCommand {
		c.validationError("Send either argv (a program and its arguments) or command (run by /bin/sh -c), not both")
		return
	}
	timeoutMs := 3600000.0
	if t, has := b["timeout_ms"]; has {
		n, isNum := t.(float64)
		if !isNum || n != float64(int(n)) || n < 1000 || n > 3600000 {
			c.validationError("Number must be less than or equal to 3600000", "timeout_ms")
			return
		}
		timeoutMs = n
	}
	row := f.liveRow(id, c.who.project)
	if row == nil {
		c.answer(ansNotFound)
		return
	}
	if row.sb.Status == "paused" {
		c.answer(ansNotRunning)
		return
	}
	dig, _ := json.Marshal([]any{id, b["argv"], b["command"], b["env"], b["cwd"], b["stdin"], timeoutMs})
	digest := fmt.Sprintf("%x", sha256.Sum256(dig))
	keyed := c.idemKey != ""
	var wf string
	if keyed {
		k, _ := json.Marshal([]any{c.who.project, c.idemKey})
		wf = fmt.Sprintf("sandbox-command-key-%x", sha256.Sum256(k))
	} else {
		wf = "sandbox-command-" + id + "-" + randomUUID()
	}
	run := f.startRuns[wf]
	if run != nil {
		if run.project != c.who.project || run.digest != digest {
			if keyed {
				c.answer(ansKeyReused)
			} else {
				c.answer(ansOutcomeUnknown)
			}
			return
		}
	} else {
		steps := []startStep{{}}
		if len(f.startPlans) > 0 {
			steps, f.startPlans = f.startPlans[0], f.startPlans[1:]
		}
		run = &startRun{project: c.who.project, digest: digest, steps: steps}
		f.startRuns[wf] = run
	}
	idx := run.served
	if idx > len(run.steps)-1 {
		idx = len(run.steps) - 1
	}
	step := run.steps[idx]
	run.served++
	switch {
	case step.pending:
		c.send(202, execPendingBody(wf))
		return
	case step.answer != nil:
		a := *step.answer
		if keyed && ranNothing[a.Code] {
			a.Hint = execKeyedRanNothingHint
		}
		c.answer(a)
		return
	}
	if run.command == nil {
		// the command starts once per id; 16 running per sandbox at most
		running := 0
		for _, x := range f.commands {
			if x.sandbox == id && x.status == "running" {
				running++
			}
		}
		if running >= 16 {
			c.answer(ansCommandsBusy)
			return
		}
		if row.sb.Status == "suspended" {
			row.sb.Status = "running"
		}
		f.commandsStarted++
		cmdline := fmt.Sprint(b["command"])
		if argv, ok := b["argv"].([]any); ok {
			var ss []string
			for _, a := range argv {
				ss = append(ss, fmt.Sprint(a))
			}
			cmdline = strings.Join(ss, " ")
		}
		script := []commandStep{{stdout: "ran: " + cmdline + "\n", exit: intp(0)}}
		if len(f.commandScripts) > 0 {
			script, f.commandScripts = f.commandScripts[0], f.commandScripts[1:]
		}
		run.command = &fakeCommand{
			id: randomUUID(), sandbox: id, cmdline: cmdline, status: "running", startedAt: time.Now().UTC().Format(time.RFC3339),
			out: map[string][]byte{"stdout": {}, "stderr": {}}, dropped: map[string]int64{}, script: append([]commandStep{}, script...),
		}
		f.commands[run.command.id] = run.command
		f.commandOrder = append(f.commandOrder, run.command.id)
	}
	c.send(202, map[string]any{"command": run.command.view()})
}

func (f *fakeRedu) commandRow(c *ctx, id string) bool {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return false
	}
	if f.liveRow(id, c.who.project) == nil {
		c.answer(ansNotFound)
		return false
	}
	return true
}

func (f *fakeRedu) listCommands(c *ctx, id string) {
	if !f.commandRow(c, id) {
		return
	}
	out := []map[string]any{}
	for _, cid := range f.commandOrder {
		if x := f.commands[cid]; x.sandbox == id {
			out = append(out, x.view())
		}
	}
	c.send(200, map[string]any{"commands": out})
}

// advance is one step of the command's script: its output so far, and perhaps its end.
func (f *fakeRedu) advance(x *fakeCommand) {
	if x.status != "running" {
		return
	}
	if x.pid == nil {
		x.pid = intp(4242)
	}
	if len(x.script) == 0 {
		return
	}
	step := x.script[0]
	x.script = x.script[1:]
	for k, add := range map[string]string{"stdout": step.stdout, "stderr": step.stderr} {
		buf := append(append([]byte{}, x.out[k]...), add...)
		if len(buf) > f.keepBytes { // only the last keepBytes are kept: what goes before is lost
			drop := len(buf) - f.keepBytes
			x.dropped[k] += int64(drop)
			buf = buf[drop:]
		}
		x.out[k] = buf
	}
	if step.lost != "" {
		x.status = "lost"
		x.errText = &step.lost
	}
	if step.exit != nil {
		x.status, x.exitCode = "exited", step.exit
	}
	if x.status != "running" {
		now := time.Now().UTC().Format(time.RFC3339)
		d := 1234.5
		x.endedAt, x.durationMs = &now, &d
	}
}

func (f *fakeRedu) getCommand(c *ctx, id, cid string) {
	if !f.commandRow(c, id) {
		return
	}
	x := f.commands[cid]
	if x == nil || x.sandbox != id {
		c.answer(ansCommandNotFound)
		return
	}
	nums := map[string]int64{}
	for k, most := range map[string]int64{"stdout_offset": 1 << 53, "stderr_offset": 1 << 53, "wait_ms": 20000} {
		v := c.query.Get(k)
		if v == "" {
			v = "0"
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > most {
			c.validationError("An offset is a whole number, wait_ms 0 to 20000", "query")
			return
		}
		nums[k] = n
	}
	f.advance(x)
	out := map[string]any{"command": x.view()}
	for _, k := range []string{"stdout", "stderr"} {
		asked := nums[k+"_offset"]
		base := x.dropped[k]
		end := base + int64(len(x.out[k]))
		from := asked
		if from < base {
			from = base
		}
		if from > end {
			from = end
		}
		upto := from + int64(f.maxOutputBytes)
		if upto > end {
			upto = end
		}
		lost := int64(0)
		if asked < base {
			lost = base - asked
		}
		out[k] = string(bytes.Clone(x.out[k][from-base : upto-base]))
		out[k+"_offset"], out[k+"_next"], out[k+"_lost"], out[k+"_more"] = from, upto, lost, upto < end
	}
	c.send(200, out)
}

func (f *fakeRedu) deleteCommand(c *ctx, id, cid string) {
	if !f.commandRow(c, id) {
		return
	}
	sig := strings.ToUpper(c.query.Get("signal"))
	if sig == "" {
		sig = "TERM"
	}
	sig = strings.TrimPrefix(sig, "SIG")
	n, known := signalNumbers[sig]
	if !known {
		c.validationError("signal is one of TERM, KILL, INT, HUP, QUIT, USR1, USR2", "signal")
		return
	}
	x := f.commands[cid]
	if x == nil || x.sandbox != id {
		c.answer(ansCommandNotFound)
		return
	}
	if x.status == "running" {
		now := time.Now().UTC().Format(time.RFC3339)
		d := 25.4
		x.status, x.sig, x.endedAt, x.durationMs, x.script = "exited", intp(n), &now, &d, nil
	}
	c.send(202, map[string]any{"command": x.view()})
}

// -- snapshots -------------------------------------------------------------------------------

func (f *fakeRedu) liveSnapshot(id, project string) *fakeSnapshot {
	// the project's row, not deleted
	sn := f.snapshots[id]
	if sn != nil && sn.project == project && !sn.deleted {
		return sn
	}
	return nil
}

// addSnapshotLocked records a snapshot of a sandbox, as the take workflow does once the service answers.
func (f *fakeRedu) addSnapshotLocked(project string, r *fakeRow, name *string, status string) *fakeSnapshot {
	size := int64(1024<<20 + 3<<20)
	sn := &fakeSnapshot{
		ID: randomUUID(), Name: name, SandboxID: r.sb.ID, Template: r.sb.Template, Status: status,
		VCPUs: intp(1), MemoryMB: intp(1024), DiskGB: intp(4), SizeBytes: &size,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), project: project,
	}
	if f.snapshotSizeUnknown {
		sn.SizeBytes = nil // the service's snapshots.size_bytes is nullable: size_bytes: number | null
	}
	f.snapshots[sn.ID] = sn
	f.snapshotOrder = append(f.snapshotOrder, sn.ID)
	return sn
}

// addSnapshot is a snapshot the test puts in a project, of one of its sandboxes.
func (f *fakeRedu) addSnapshot(project, sandboxID, status string) *fakeSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addSnapshotLocked(project, f.rows[sandboxID], nil, status)
}

func (f *fakeRedu) snapshotView(sn *fakeSnapshot) map[string]any {
	b, _ := json.Marshal(sn)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if f.spendCaps { // its price
		m["price"] = fakeSnapshotPrice(sn.SizeBytes)
	}
	return m
}

func (f *fakeRedu) getSnapshots(c *ctx) {
	// 200 {snapshots}, oldest first; 202 under a sandbox-snapshots-... id
	if f.pendingRead.snapshots > 0 {
		f.pendingRead.snapshots--
		c.send(202, pendingBody("sandbox-snapshots-"+c.who.project+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	out := []map[string]any{}
	for _, id := range f.snapshotOrder {
		if sn := f.liveSnapshot(id, c.who.project); sn != nil {
			out = append(out, f.snapshotView(sn))
		}
	}
	c.send(200, map[string]any{"snapshots": out})
}

func (f *fakeRedu) getSnapshot(c *ctx, sid string) {
	if !uuidRe.MatchString(sid) {
		c.validationError("A snapshot id is a UUID (see GET /v1/sandboxes/snapshots)", "snapshot_id")
		return
	}
	sn := f.liveSnapshot(sid, c.who.project)
	if sn == nil {
		c.answer(ansSnapshotNotFound)
		return
	}
	if f.pendingRead.snapshotGet > 0 {
		f.pendingRead.snapshotGet--
		c.send(202, pendingBody("sandbox-snapshot-get-"+sid+"-"+randomUUID(), "Ask again in a moment."))
		return
	}
	c.send(200, f.snapshotView(sn))
}

func (f *fakeRedu) deleteSnapshot(c *ctx, sid string) {
	// no body, the live row (404), then the delete's workflow, which the service
	// refuses 409 while the snapshot is still being taken (the sandbox service client: SNAPSHOT_DELETING)
	if !uuidRe.MatchString(sid) {
		c.validationError("A snapshot id is a UUID (see GET /v1/sandboxes/snapshots)", "snapshot_id")
		return
	}
	if !f.emptyBodyOrRefuse(c) {
		return
	}
	sn := f.liveSnapshot(sid, c.who.project)
	if sn == nil {
		c.answer(ansSnapshotNotFound)
		return
	}
	var failure *fakeAnswer
	if sn.Status == "creating" {
		failure = &ansSnapshotDeleting
	}
	wf := "sandbox-snapshot-delete-" + sid + "-" + randomUUID()
	gone := func() { sn.deleted = true }
	if f.pendingRead.snapshotDelete > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.snapshotDelete, failure: failure}
		f.pendingRead.snapshotDelete = 0
		if failure == nil {
			w.onDone = gone
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 204 once the snapshot is gone, or why the delete failed. It disappears from GET /v1/sandboxes/snapshots when it is gone."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	gone()
	c.send(204, nil)
}

func (f *fakeRedu) postSnapshot(c *ctx, id string) {
	// a take's body (strict, name optional, no body is fine)
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	var name *string
	if c.body != nil {
		b, isObj := c.body.(map[string]any)
		if !isObj {
			c.validationError(fmt.Sprintf("Expected object, received %T", c.body))
			return
		}
		if u := unknownKeys(b, "name"); len(u) > 0 {
			c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
			return
		}
		if raw, given := b["name"]; given {
			s, isStr := raw.(string)
			s = strings.TrimSpace(s)
			if !isStr || s == "" || len(s) > 255 {
				c.validationError("String must contain at least 1 character(s)", "name")
				return
			}
			name = &s
		}
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansSnapshotNotPossible)
		return
	}
	wf := "sandbox-snapshot-" + id // one take per sandbox at a time
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansSnapshotInProgress(wf))
		return
	}
	failure := f.nextSnapshotFailure
	f.nextSnapshotFailure = nil
	if failure == nil {
		live := 0
		for _, sn := range f.snapshots {
			if sn.project == c.who.project && !sn.deleted {
				live++
			}
		}
		switch {
		case r.sb.Status != "running" && r.sb.Status != "paused": // the sandbox service client's a snapshot's states
			failure = &ansSnapshotNotPossible
		case len(r.sb.Volumes) > 0:
			failure = &ansSandboxHasVolumes
		case live >= f.snapshotMax: // the service's 413: SNAPSHOT_LIMIT
			failure = &ansSnapshotLimit
		}
	}
	take := func() map[string]any { return f.snapshotView(f.addSnapshotLocked(c.who.project, r, name, "available")) }
	if f.pendingRead.snapshot > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.snapshot, failure: failure}
		f.pendingRead.snapshot = 0
		if failure == nil {
			w.onDone = func() { w.value = take() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 201 with the snapshot once it is taken, or why it was not. It also shows in GET /v1/sandboxes/snapshots once it is taken."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(201, take())
}

// -- fork ------------------------------------------------------------------------------------

func (f *fakeRedu) postFork(c *ctx, id string) {
	// a fork's body (strict: name, timeout_s, env, max_spend; no body is fine)
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, _ := c.body.(map[string]any)
	if b == nil {
		b = map[string]any{}
	}
	if u := unknownKeys(b, "name", "timeout_s", "env", "max_spend", "idle_pause_s"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	// a fork's or a lifecycle change's timeout_s (a copy never starts with no end), and the caller's own
	// longest life (the account's, also for a fork of the free sandbox, whose copy is paid)
	if t, given := b["timeout_s"]; given {
		issue := f.lifetimeFieldIssue(t, true)
		if issue == "" {
			issue, _ = f.lifetimeRefusal(c.who, false, int(t.(float64)), false)
		}
		if issue != "" {
			c.validationError(issue, "timeout_s")
			return
		}
	}
	if ms, given := b["max_spend"]; given {
		n, isNum := ms.(float64)
		if !isNum || n < 0.1 || n > 1000 {
			c.validationError("A spend cap is at least GBP 0.10", "max_spend")
			return
		}
	}
	// the copy's own idle pause
	if v, given := b["idle_pause_s"]; given && !idlePauseOK(v) {
		c.validationError(idlePauseText, "idle_pause_s")
		return
	}
	parent := f.liveRow(id, c.who.project)
	if parent == nil {
		c.answer(ansNotFound)
		return
	}
	if parent.deleting {
		c.answer(ansNotRunning)
		return
	}
	failure := f.nextForkFailure
	f.nextForkFailure = nil
	if failure == nil && parent.sb.Status != "running" && parent.sb.Status != "paused" { // the sandbox service client's a fork's states
		failure = &ansNotRunning
	}
	if failure == nil && len(parent.sb.Volumes) > 0 {
		failure = &ansSandboxHasVolumes
	}
	wf := "sandbox-fork-" + randomUUID() // sandbox-fork-<op>
	fork := func() map[string]any {
		s := f.addSandboxLocked(c.who.project, func(s *fakeSandbox) {
			if name, ok := b["name"].(string); ok {
				s.Name = &name
			}
			s.Template, s.Public, s.ForkedFrom = parent.sb.Template, parent.sb.Public, parent.sb.ID
			// the copy keeps the original's egress rules (the service copies them)
			s.Egress = parent.sb.Egress
			if ms, ok := b["max_spend"].(float64); ok {
				zero := 0.0
				s.MaxSpend, s.Spend = &ms, &zero
			}
			// the copy's own idle pause, else the original's
			if v, ok := b["idle_pause_s"].(float64); ok {
				n := int(v)
				s.IdlePauseS = &n
			} else if parent.sb.IdlePauseS != nil {
				n := *parent.sb.IdlePauseS
				s.IdlePauseS = &n
			}
		})
		return f.shown(f.rows[s.ID])
	}
	if f.pendingRead.fork > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.fork, failure: failure}
		f.pendingRead.fork = 0
		if failure == nil {
			w.onDone = func() { w.value = fork() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 201 with the new sandbox once it is running, or why the fork failed. It also shows up in GET /v1/sandboxes when it is ready."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(201, fork())
}

// -- egress rules and the connection log -----------------------------------------------------

var (
	egressLabelRe = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	egressCidrRe  = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$`)
	egressPortRe  = regexp.MustCompile(`^\s*(\d{1,5})\s*(?:-\s*(\d{1,5})\s*)?$`)
)

// fakeEgressPolicy is the egress policy: the policy normalized (names lowercased, networks canonical,
// ports a number or "a-b", duplicates dropped), with updated_at as every read shows it, or the first problem. It
// checks what the client's encoding reaches; the size limits and the never-reachable networks are left out.
func fakeEgressPolicy(raw any) (map[string]any, string) {
	p, isObj := raw.(map[string]any)
	if !isObj {
		return nil, "Expected object"
	}
	if u := unknownKeys(p, "default_action", "rules"); len(u) > 0 {
		return nil, "Unrecognized key(s) in object: " + strings.Join(u, ", ")
	}
	def, _ := p["default_action"].(string)
	if def != "allow" && def != "deny" {
		return nil, `default_action is "allow" or "deny": what happens to a connection no rule matches`
	}
	rules := []any{}
	if rr, given := p["rules"]; given {
		list, isList := rr.([]any)
		if !isList {
			return nil, "Expected array"
		}
		if len(list) > 32 {
			return nil, "At most 32 rules"
		}
		for _, x := range list {
			r, isObj := x.(map[string]any)
			if !isObj {
				return nil, "Expected object"
			}
			if u := unknownKeys(r, "action", "hosts", "cidrs", "ports"); len(u) > 0 {
				return nil, "Unrecognized key(s) in object: " + strings.Join(u, ", ")
			}
			action, _ := r["action"].(string)
			if action != "allow" && action != "deny" {
				return nil, `A rule's action is "allow" or "deny"`
			}
			out := map[string]any{"action": action}
			_, hasHosts := r["hosts"]
			_, hasCidrs := r["cidrs"]
			_, hasPorts := r["ports"]
			if !hasHosts && !hasCidrs && !hasPorts {
				return nil, "A rule matches something: give hosts, cidrs or ports"
			}
			if hasHosts && hasCidrs {
				return nil, "A rule gives hosts or cidrs, not both: write two rules"
			}
			for _, field := range []string{"hosts", "cidrs", "ports"} {
				v, given := r[field]
				if !given {
					continue
				}
				items, isList := v.([]any)
				if !isList || len(items) == 0 {
					return nil, field + ", when given, lists at least one"
				}
				var norm []any
				seen := map[string]bool{}
				for _, it := range items {
					n, problem := egressItem(field, it)
					if problem != "" {
						return nil, problem
					}
					if k := fmt.Sprint(n); !seen[k] {
						seen[k] = true
						norm = append(norm, n)
					}
				}
				out[field] = norm
			}
			rules = append(rules, out)
		}
	}
	return map[string]any{"default_action": def, "rules": rules, "updated_at": time.Now().UTC().Format(time.RFC3339Nano)}, ""
}

// egressItem is one host, network or port, normalized as an egress address range and an egress port do.
func egressItem(field string, v any) (any, string) {
	switch field {
	case "hosts":
		s, _ := v.(string)
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if strings.Contains(h, "://") || strings.Contains(h, "/") {
			return nil, s + " is a URL: give only its host name, for example pypi.org"
		}
		if strings.Contains(h, ":") {
			return nil, s + " has a port: give only the host name, and put the port in ports"
		}
		labels := strings.Split(strings.TrimPrefix(h, "*."), ".")
		for _, l := range labels {
			if !egressLabelRe.MatchString(l) {
				return nil, s + " is not a host name"
			}
		}
		if len(labels) < 2 {
			return nil, s + " is not a full host name: give at least two labels, for example example.com"
		}
		return h, ""
	case "cidrs":
		s, _ := v.(string)
		m := egressCidrRe.FindStringSubmatch(strings.TrimSpace(s))
		if m == nil {
			return nil, s + " is not an IPv4 address or network: for example 203.0.113.7 or 198.51.100.0/24"
		}
		bits := 32
		if m[5] != "" {
			bits, _ = strconv.Atoi(m[5])
		}
		var ip uint32
		for _, o := range m[1:5] {
			n, _ := strconv.Atoi(o)
			if n > 255 {
				return nil, s + " is not an IPv4 address or network: for example 203.0.113.7 or 198.51.100.0/24"
			}
			ip = ip<<8 | uint32(n)
		}
		if bits > 32 {
			return nil, s + ": a prefix is 0 to 32"
		}
		mask := uint32(0)
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		if ip&mask != ip {
			return nil, s + " has bits set past its prefix"
		}
		return fmt.Sprintf("%d.%d.%d.%d/%d", ip>>24, ip>>16&255, ip>>8&255, ip&255, bits), ""
	default:
		if n, isNum := v.(float64); isNum {
			if n != float64(int(n)) || n < 1 || n > 65535 {
				return nil, fmt.Sprint(n) + " is not a port: a whole number 1 to 65535"
			}
			return int(n), ""
		}
		s, isStr := v.(string)
		m := egressPortRe.FindStringSubmatch(s)
		if !isStr || m == nil {
			return nil, `A port is a number 1 to 65535, or a range such as "8000-8999"`
		}
		lo, _ := strconv.Atoi(m[1])
		hi := lo
		if m[2] != "" {
			hi, _ = strconv.Atoi(m[2])
		}
		if lo < 1 || hi > 65535 || hi < lo {
			return nil, s + " is not a port range"
		}
		if lo == hi {
			return lo, ""
		}
		return fmt.Sprintf("%d-%d", lo, hi), ""
	}
}

// logEgress appends records to a sandbox's event log: each event as redu answers it (without seq: the log
// numbers them), or nil for a record that is not a connection's.
func (f *fakeRedu) logEgress(sandboxID string, events ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range events {
		seq := int64(len(f.egressLogs[sandboxID]) + 1)
		f.egressLogs[sandboxID] = append(f.egressLogs[sandboxID], egressRecord{seq: seq, event: e})
	}
}

var (
	egressSinceRe = regexp.MustCompile(`^\d{1,16}$`)
	egressLimitRe = regexp.MustCompile(`^\d{1,3}$`)
)

func (f *fakeRedu) getEgressLog(c *ctx, id string) {
	// the connection log's query (strict; since digits, 0 by default; limit 1 to
	// 500, 200 by default); the connection log's read: scan the records after since, keep the
	// connection events up to limit; next_since is the last record scanned, more whether the log goes on past it
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	for k := range c.query {
		if k != "since" && k != "limit" {
			c.validationError("Unrecognized key(s) in object: '" + k + "'")
			return
		}
	}
	since, limit := int64(0), 200
	if v, given := c.query["since"]; given {
		if !egressSinceRe.MatchString(v[0]) {
			c.validationError("since is a whole number: 0, or the next_since of the last answer", "since")
			return
		}
		since, _ = strconv.ParseInt(v[0], 10, 64)
	}
	if v, given := c.query["limit"]; given {
		n, err := strconv.Atoi(v[0])
		if !egressLimitRe.MatchString(v[0]) || err != nil || n < 1 || n > 500 {
			c.validationError("limit is a whole number from 1 to 500", "limit")
			return
		}
		limit = n
	}
	if f.liveRow(id, c.who.project) == nil {
		c.answer(ansNotFound)
		return
	}
	if f.pendingRead.egressLog > 0 {
		f.pendingRead.egressLog--
		c.send(202, pendingBody(fmt.Sprintf("sandbox-egress-log-%s-%d-%d", id, since, limit), "Ask again in a moment."))
		return
	}
	events := []map[string]any{}
	cursor, scanned, more := since, 0, false
	recs := f.egressLogs[id]
	for i, r := range recs {
		if r.seq <= since {
			continue
		}
		if scanned >= f.egressScan {
			more = true
			break
		}
		scanned++
		cursor = r.seq
		if r.event == nil {
			continue
		}
		e := map[string]any{"seq": r.seq}
		for k, v := range r.event {
			e[k] = v
		}
		events = append(events, e)
		if len(events) >= limit {
			more = i < len(recs)-1
			break
		}
	}
	c.send(200, map[string]any{"events": events, "next_since": cursor, "more": more})
}

// -- the API of 21 Nov 2026: resize and the audit log ----------------------------------------------------------------------

func (f *fakeRedu) addNetwork(project string, ipv4 bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := randomUUID()
	f.networks[id] = &fakeNetwork{id: id, project: project, ipv4: ipv4}
	return id
}

// logAudit appends records to a sandbox's audit log, each its own text as the sandbox service wrote it.
func (f *fakeRedu) logAudit(sandboxID string, texts ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range texts {
		f.auditLogs[sandboxID] = append(f.auditLogs[sandboxID], []byte(t))
	}
}

func (f *fakeRedu) postResize(c *ctx, id string) {
	// a resize's body (strict): vcpus 1 to 4, memory_mb 1024 to 8192, at least one
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	b, isObj := c.body.(map[string]any)
	if !isObj {
		c.validationError("Expected object, received undefined")
		return
	}
	if u := unknownKeys(b, "vcpus", "memory_mb"); len(u) > 0 {
		c.validationError("Unrecognized key(s) in object: " + strings.Join(u, ", "))
		return
	}
	num := func(k string, lo, hi float64) (int, bool, bool) {
		v, given := b[k]
		if !given {
			return 0, false, true
		}
		x, isNum := v.(float64)
		return int(x), true, isNum && x == float64(int(x)) && x >= lo && x <= hi
	}
	vc, hasV, goodV := num("vcpus", 1, 4)
	mem, hasM, goodM := num("memory_mb", 1024, 8192) // 1024 to 8192
	switch {
	case !goodV:
		c.validationError("vcpus is 1 to 4", "vcpus")
		return
	case !goodM:
		c.validationError("memory_mb is 1024 to 8192", "memory_mb")
		return
	case !hasV && !hasM:
		c.validationError("Send vcpus, memory_mb or both")
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.sb.Free { // the free sandbox keeps its size
		c.answer(ansFreeNotResizable)
		return
	}
	if r.deleting {
		c.answer(fakeAnswer{409, "sandbox_ending", "The sandbox is being deleted or has ended, so it cannot be resized.", "Create a new sandbox."})
		return
	}
	if f.resizeOff {
		c.answer(ansResizeNotAvailable)
		return
	}
	if f.sizeChanges[id] >= 100 {
		c.answer(ansResizeLimit)
		return
	}
	wf := "sandbox-resize-" + id
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(fakeAnswer{409, "resize_busy", "This sandbox is being resized already.", "Wait for it (GET " + requestPath(wf) + "), then try again."})
		return
	}
	failure := f.nextResizeFailure
	f.nextResizeFailure = nil
	sb := r.sb
	// the API of 21 Nov 2026: a sandbox with its own range refuses a size outside it (400 resize_out_of_range), nothing changed
	if rr, isRange := sb.ResizeRange.(map[string]int); failure == nil && isRange {
		if (hasV && (vc < rr["min_vcpus"] || vc > rr["max_vcpus"])) ||
			(hasM && (mem < rr["min_memory_mb"] || mem > rr["max_memory_mb"] || (mem-rr["min_memory_mb"])%rr["memory_step_mb"] != 0)) {
			failure = &ansResizeOutOfRange
		}
	}
	apply := func() map[string]any {
		from := map[string]any{"vcpus": 1, "memory_mb": 1024}
		if sb.VCPUs != nil {
			from["vcpus"] = *sb.VCPUs
		}
		if sb.MemoryMB != nil {
			from["memory_mb"] = *sb.MemoryMB
		}
		toV, toM := from["vcpus"].(int), from["memory_mb"].(int)
		if hasV {
			toV = vc
		}
		if hasM {
			toM = mem
		}
		sb.VCPUs, sb.MemoryMB = &toV, &toM
		f.sizeChanges[id]++
		// the sandbox as GET answers it, resize {from, to}, and price at the new size
		out := f.shown(r)
		out["resize"] = map[string]any{"from": from, "to": map[string]any{"vcpus": toV, "memory_mb": toM}}
		out["price"] = fakeTemplatePrice(toV, toM)
		return out
	}
	if f.pendingRead.resize > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.resize, typ: "resize", failure: failure}
		f.pendingRead.resize = 0
		if failure == nil {
			w.onDone = func() { w.value = apply() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 200 with the sandbox at its new size once it is resized, or why it failed. Do not send another resize of it meanwhile (409 resize_busy)."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(200, apply())
}

// -- a change of egress rules ----------------------------------

func (f *fakeRedu) putEgress(c *ctx, id string) {
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	// the create's own egress rule (strict, rules default to none)
	policy, problem := fakeEgressPolicy(c.body)
	if problem != "" {
		c.validationError(problem)
		return
	}
	r := f.liveRow(id, c.who.project)
	if r == nil {
		c.answer(ansNotFound)
		return
	}
	if r.deleting {
		c.answer(ansEgressEnding)
		return
	}
	wf := "sandbox-egress-rules-" + id // one change per sandbox at a time
	if w := f.workflows[wf]; w != nil && w.reads > 0 {
		c.answer(ansEgressChangeBusy(wf))
		return
	}
	// the change's own refusals: injected, not on this platform, or a suspended sandbox
	failure := f.nextEgressFailure
	f.nextEgressFailure = nil
	switch {
	case failure != nil:
	case f.egressChangeOff:
		failure = &ansEgressChangeUnavailable
	case r.sb.Status == "suspended":
		failure = &ansEgressSuspended
	}
	apply := func() map[string]any {
		// the rules every read shows from now on, and the connections closed
		eg := map[string]any{}
		for k, v := range policy {
			eg[k] = v
		}
		eg["updated_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		r.sb.Egress = eg
		return map[string]any{"id": id, "egress": eg, "connections_closed": f.connectionsClosed}
	}
	if f.pendingRead.egress > 0 {
		w := &fakeWorkflow{project: c.who.project, reads: f.pendingRead.egress, typ: "egress", failure: failure}
		f.pendingRead.egress = 0
		if failure == nil {
			w.onDone = func() { w.value = apply() }
		}
		f.workflows[wf] = w
		c.send(202, pendingBody(wf, "GET "+requestPath(wf)+" answers 200 with the sandbox's egress rules once they are changed, or why the change failed. Do not send another change of them meanwhile (409 egress_change_busy)."))
		return
	}
	if failure != nil {
		c.answer(*failure)
		return
	}
	c.send(200, apply())
}

var auditKindRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`)

func (f *fakeRedu) getAuditLog(c *ctx, id string) {
	// the audit log's query (strict: since and limit as the egress log's, kind one
	// value of up to 10 kinds or families, comma-separated); the event log's pager; audit the audit log's answer: each record's
	// own text written into the answer as it is
	if !uuidRe.MatchString(id) {
		c.validationError("A sandbox id is a UUID (see GET /v1/sandboxes)", "id")
		return
	}
	for k := range c.query {
		if k != "since" && k != "limit" && k != "kind" {
			c.validationError("Unrecognized key(s) in object: '" + k + "'")
			return
		}
	}
	since, limit := int64(0), 200
	if v, given := c.query["since"]; given {
		if !egressSinceRe.MatchString(v[0]) {
			c.validationError("since is a whole number: 0, or the next_since of the last answer", "since")
			return
		}
		since, _ = strconv.ParseInt(v[0], 10, 64)
	}
	if v, given := c.query["limit"]; given {
		n, err := strconv.Atoi(v[0])
		if !egressLimitRe.MatchString(v[0]) || err != nil || n < 1 || n > 500 {
			c.validationError("limit is a whole number from 1 to 500", "limit")
			return
		}
		limit = n
	}
	var kinds []string
	if v, given := c.query["kind"]; given {
		const kindText = "kind is an event kind or a family of kinds (exec, exec.request, file.write, egress, proc, vm.paused), or up to 10 of them comma-separated"
		if len(v) != 1 {
			c.validationError(kindText, "kind")
			return
		}
		seen := map[string]bool{}
		for _, k := range strings.Split(v[0], ",") {
			if k = strings.TrimSpace(k); k == "" || seen[k] {
				continue
			}
			if len(k) > 64 || !auditKindRe.MatchString(k) {
				c.validationError(kindText, "kind")
				return
			}
			seen[k] = true
			kinds = append(kinds, k)
		}
		if len(kinds) < 1 || len(kinds) > 10 {
			c.validationError(kindText, "kind")
			return
		}
	}
	if f.liveRow(id, c.who.project) == nil {
		c.answer(ansNotFound)
		return
	}
	if f.pendingRead.auditLog > 0 {
		f.pendingRead.auditLog--
		c.send(202, pendingBody(fmt.Sprintf("sandbox-audit-log-%s-%d-%d-all", id, since, limit), "Ask again in a moment."))
		return
	}
	matches := func(kind string) bool {
		if len(kinds) == 0 {
			return true
		}
		for _, k := range kinds {
			if kind == k || strings.HasPrefix(kind, k+".") {
				return true
			}
		}
		return false
	}
	var events []string
	cursor, scanned, more := since, 0, false
	recs := f.auditLogs[id]
	for i, raw := range recs {
		var rec struct {
			Seq  int64  `json:"seq"`
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(raw, &rec)
		if rec.Seq <= since {
			continue
		}
		if scanned >= f.auditScan {
			more = true
			break
		}
		scanned++
		cursor = rec.Seq
		if !matches(rec.Kind) {
			continue
		}
		events = append(events, string(raw))
		if len(events) >= limit {
			more = i < len(recs)-1
			break
		}
	}
	c.answered = true
	c.w.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.w.WriteHeader(200)
	_, _ = io.WriteString(c.w, fmt.Sprintf(`{"events":[%s],"next_since":%d,"more":%t}`, strings.Join(events, ","), cursor, more))
}
