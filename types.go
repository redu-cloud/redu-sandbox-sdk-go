package redu

import "encoding/json"

// The shapes /v1/sandboxes answers with and takes, as the redu API defines them. The limits in these comments are the
// server's; it checks them, this client does not repeat the checks. Times are ISO 8601 strings, as redu sends them.

// Template is a template a sandbox can be made from, with the size every sandbox made from it gets.
type Template struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	VCPUs    *int   `json:"vcpus"`
	MemoryMB *int   `json:"memory_mb"`
	DiskGB   *int   `json:"disk_gb"`
	// Price is what a sandbox of this size costs. Needs the redu API version that adds sandbox billing; nil
	// before it.
	Price *SandboxPrice `json:"price,omitempty"`
}

// SandboxPrice is what a template's size costs, in GBP.
type SandboxPrice struct {
	Currency string `json:"currency"`
	// CPUPerVCPUHourBusy is per vCPU-hour of busy CPU time: an idle CPU costs nothing.
	CPUPerVCPUHourBusy float64 `json:"cpu_per_vcpu_hour_busy"`
	// MemoryPerGBHour is per GB-hour of memory while the sandbox runs (a paused or suspended one costs storage only).
	MemoryPerGBHour float64 `json:"memory_per_gb_hour"`
	// IncludedDiskGB is the disk included in the price.
	IncludedDiskGB float64 `json:"included_disk_gb"`
	// IdlePerHour is an hour running with its CPU idle: its memory only.
	IdlePerHour float64 `json:"idle_per_hour"`
	// BusyPerHour is an hour with every vCPU busy all the time, and its memory.
	BusyPerHour float64 `json:"busy_per_hour"`
	// StoragePerGBMonth is the storage rate, GBP per GB-month (a GB is 2^30 bytes, a month 730 hours): what a
	// paused or suspended sandbox's memory, and a snapshot's size, cost. This and the two below need the API
	// version of the API of 21 Nov 2026 (0 before it).
	StoragePerGBMonth float64 `json:"storage_per_gb_month"`
	// PausedOrSuspendedPerHour is an hour paused or suspended: storage only, its memory at the storage rate.
	PausedOrSuspendedPerHour float64 `json:"paused_or_suspended_per_hour"`
	// PausedOrSuspendedPerMonth is a month (730 hours) paused or suspended, at the same rate.
	PausedOrSuspendedPerMonth float64 `json:"paused_or_suspended_per_month"`
}

// SnapshotPrice is what a snapshot costs to keep, in GBP.
type SnapshotPrice struct {
	Currency string `json:"currency"`
	// PerGBMonth is the storage rate: GBP per GB-month of its size (a GB is 2^30 bytes, a month 730 hours).
	PerGBMonth float64 `json:"per_gb_month"`
	// PerMonth is a month of keeping it at its size; nil while its size is not known (nothing is charged then).
	PerMonth *float64 `json:"per_month"`
}

// SandboxResizeRange is a sandbox's own resize range, set by the size it was created at and fixed while it
// lives: VCPUs from MinVCPUs to MaxVCPUs, MemoryMB from MinMemoryMB to MaxMemoryMB in steps of MemoryStepMB from
// MinMemoryMB. A resize outside it is 400 resize_out_of_range.
type SandboxResizeRange struct {
	MinVCPUs     int `json:"min_vcpus"`
	MaxVCPUs     int `json:"max_vcpus"`
	MinMemoryMB  int `json:"min_memory_mb"`
	MaxMemoryMB  int `json:"max_memory_mb"`
	MemoryStepMB int `json:"memory_step_mb"`
}

// SandboxVolume is a volume attached to a sandbox, as every read shows it.
type SandboxVolume struct {
	VolumeID string `json:"volume_id"`
	// MountPath is where it is mounted in the sandbox.
	MountPath *string `json:"mount_path"`
	// Status is "attaching", "attached", "detaching" or "error".
	Status string `json:"status"`
}

// SandboxVolumesMax is the most volumes a create attaches (CreateSandboxInput.Volumes): the server refuses more.
const SandboxVolumesMax = 2

// VolumeInput is one of your volumes to attach and mount at create. When the sandbox is deleted, or ends, its
// volumes are unmounted and detached and keep their data; a volume is never deleted with it.
type VolumeInput struct {
	// ID is a volume id from GET /v1/volumes/list.
	ID string `json:"id"`
	// MountPath is where it is mounted: an absolute path of at most 255 characters, with no "..", outside the
	// system's own directories (/proc, /sys, /dev, /run, /etc, /usr, /bin, /sbin, /lib, /lib64, /boot, /var, /tmp)
	// and not "/"; no two volumes at the same place or one inside the other. Empty: /mnt/volumes/<id>.
	MountPath string `json:"mount_path,omitempty"`
	// Format nil or true: a volume with no filesystem, partition table or other signature is formatted (its data
	// is gone), one with a signature is mounted as it is. False: a volume with none fails the create instead.
	Format *bool `json:"format,omitempty"`
}

// PublicName is a public https name of a sandbox: its id (for RemovePublicName), the name, and the port in
// the sandbox it reaches.
type PublicName struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Port   int    `json:"port"`
	URL    string `json:"url"`
}

// Sandbox is a sandbox as /v1/sandboxes answers it.
type Sandbox struct {
	ID       string  `json:"id"`
	Name     *string `json:"name"`
	Template string  `json:"template"`
	// Status is "running" once it can run commands; other values come from the sandbox service.
	Status    string  `json:"status"`
	CreatedAt *string `json:"created_at"`
	// ExpiresAt is when it is deleted by itself, unless it is extended. nil for a sandbox with no end
	// (CreateSandboxInput.NoEnd, or Extend with 0): it runs until it is deleted.
	ExpiresAt *string `json:"expires_at"`
	IPAddress string  `json:"ip_address,omitempty"`
	// Public is true for a sandbox made with Public: it can have public names.
	Public bool `json:"public,omitempty"`
	// PublicAddress is the address inside redu its names forward to, once it has a name. It is not
	// reachable from the internet.
	PublicAddress string `json:"public_address,omitempty"`
	// DNS is its public names, on a public sandbox.
	DNS []PublicName `json:"dns,omitempty"`
	// Spend is what the sandbox has cost so far, in GBP. Needs the redu API version that adds spend caps;
	// nil before it.
	Spend *float64 `json:"spend,omitempty"`
	// MaxSpend is the sandbox's own spend cap in GBP, when it was made with one.
	MaxSpend *float64 `json:"max_spend,omitempty"`
	// SpendUpdatedAt is when the usage Spend comes from was read, or nil before the first read. redu reads
	// usage about every minute and the sandbox service reports it at its own interval, so Spend can trail
	// what the sandbox has cost.
	SpendUpdatedAt *string `json:"spend_updated_at,omitempty"`
	// MaxExpiresAt is the latest it can live, however often it is extended: its start plus the platform's longest life
	// (30 days unless the platform allows more; an account with no card, and the free sandbox, are held to 30 days by
	// their extends). nil when there is none: a sandbox with no end, or a platform with no longest life. Needs the redu
	// API version that adds extend; nil before it.
	MaxExpiresAt *string `json:"max_expires_at,omitempty"`
	// FromSnapshot is the id of the snapshot it was created from, when it was (CreateSandboxInput.Snapshot).
	FromSnapshot string `json:"from_snapshot,omitempty"`
	// ForkedFrom is the id of the sandbox it is a copy of, when it is one (Fork).
	ForkedFrom string `json:"forked_from,omitempty"`
	// Egress is what it may connect out to. A sandbox created without rules reads DefaultAction "allow", no
	// rules and a nil UpdatedAt: everything is allowed. Needs the redu API version that adds egress rules; nil
	// before it.
	Egress *SandboxEgress `json:"egress,omitempty"`
	// VCPUs, MemoryMB and DiskGB are its size now, which is what it is billed at: its template's, or what its
	// create asked for; a resize changes VCPUs and MemoryMB. nil when the API does not report them (an API from
	// before 21 Nov 2026 reports none).
	VCPUs    *int `json:"vcpus,omitempty"`
	MemoryMB *int `json:"memory_mb,omitempty"`
	DiskGB   *int `json:"disk_gb,omitempty"`
	// NetworkID is the private network it was created on (CreateSandboxInput.NetworkID), when it was.
	NetworkID string `json:"network_id,omitempty"`
	// Volumes are the volumes attached to it (CreateSandboxInput.Volumes), when it has any. Needs the API version
	// of the API of 21 Nov 2026.
	Volumes []SandboxVolume `json:"volumes,omitempty"`
	// ResizeRange is the sizes a resize of it may ask, when the platform reports its own range. nil in two cases
	// this type does not tell apart: the platform reports nothing (the field is absent, as the API answers today:
	// the general bounds of Resize apply), or it reports null, which means this sandbox cannot be resized. Needs
	// the API version of 21 Nov 2026.
	ResizeRange *SandboxResizeRange `json:"resize_range,omitempty"`
	// IdlePauseS is how many seconds without activity it waits before it is paused by itself (0 never pauses it), as
	// the sandbox service reports it; nil when it reports none. Needs the API version of 27 Nov 2026.
	IdlePauseS *int `json:"idle_pause_s,omitempty"`
	// Secrets are its secrets bound to hosts: each one's name and hosts, never a value. Needs the API version of
	// the API of 27 Nov 2026.
	Secrets []SecretView `json:"secrets,omitempty"`
	// Free is true for the account's free sandbox (CreateSandboxInput.Free): never charged, its hours limited each
	// month, never with no end, at most 30 days after its create. False for any other sandbox, and from an API before 1
	// Dec 2026.
	Free bool `json:"free,omitempty"`
}

// Snapshot is a snapshot of a sandbox, as /v1/sandboxes/snapshots answers it: the sandbox's files, memory and
// running programs at one moment. It is kept until it is deleted, also after the sandbox is gone, on the server
// the sandbox ran on (it is not a backup).
type Snapshot struct {
	ID string `json:"id"`
	// Name is the name given at the take, or nil.
	Name *string `json:"name"`
	// SandboxID is the sandbox it was taken of.
	SandboxID string `json:"sandbox_id"`
	// Template is the sandbox's template: a sandbox created from the snapshot gets it.
	Template string `json:"template"`
	// Status is SnapshotCreating, SnapshotAvailable, SnapshotDeleting or SnapshotError.
	Status   string `json:"status"`
	VCPUs    *int   `json:"vcpus"`
	MemoryMB *int   `json:"memory_mb"`
	DiskGB   *int   `json:"disk_gb"`
	// SizeBytes is what it holds on its server: its memory, and the blocks of its disk it used.
	SizeBytes *int64  `json:"size_bytes"`
	CreatedAt *string `json:"created_at"`
	// Price is what it costs to keep: storage by its size, from when it is taken until it is deleted. nil from an
	// API before 21 Nov 2026.
	Price *SnapshotPrice `json:"price,omitempty"`
}

// The values of Snapshot.Status. A sandbox is created only from an available snapshot.
const (
	SnapshotCreating  = "creating"
	SnapshotAvailable = "available"
	SnapshotDeleting  = "deleting"
	SnapshotError     = "error"
)

// SnapshotInput is the body of POST /v1/sandboxes/{id}/snapshots. A zero value sends {}.
type SnapshotInput struct {
	// Name is 1 to 255 printable characters, kept by redu.
	Name string `json:"name,omitempty"`
}

// ForkInput is the body of POST /v1/sandboxes/{id}/fork. The schema is strict, and a zero value leaves its field
// out. A copy's template, size and placement are the original's; it is public when the original is.
type ForkInput struct {
	// Name is 1 to 255 printable characters.
	Name string `json:"name,omitempty"`
	// TimeoutS is the copy's own lifetime: 60 seconds or more, up to the account's longest life
	// (SandboxLimits.MaxLifetimeS), 3600 when left out. A copy never starts with no end: Extend it with 0 for that.
	TimeoutS int `json:"timeout_s,omitempty"`
	// Env is the only environment the copy's commands get: the original's is not copied.
	Env map[string]string `json:"env,omitempty"`
	// MaxSpend is the copy's own spend cap in GBP (0.10 to 1000): the original's is not copied.
	MaxSpend float64 `json:"max_spend,omitempty"`
	// IdlePauseS is the copy's own idle pause, 0 to 86400 seconds (0 never pauses it); nil keeps the original's.
	// Needs the API version of 27 Nov 2026.
	IdlePauseS *int `json:"idle_pause_s,omitempty"`
}

// The actions of an egress rule, and of a policy's default.
const (
	EgressAllow = "allow"
	EgressDeny  = "deny"
)

// EgressPolicy is what a sandbox may connect out to (TCP), set at its create (CreateSandboxInput.Egress): its
// rules, tried in order with the first match deciding, and DefaultAction for a connection no rule matches.
// Limits: 32 rules, 256 host names and 128 address ranges in all, 32 ports per rule.
type EgressPolicy struct {
	// DefaultAction is EgressAllow or EgressDeny.
	DefaultAction string `json:"default_action"`
	// Rules may be left out: then DefaultAction decides every connection.
	Rules []EgressRule `json:"rules,omitempty"`
}

// EgressRule is one rule: Action, and what it matches: Hosts or CIDRs (not both), with Ports or not, or Ports
// alone. redu answers the rules normalized: names lowercased, networks canonical, "443-443" as 443.
type EgressRule struct {
	// Action is EgressAllow or EgressDeny.
	Action string `json:"action"`
	// Hosts are exact names ("pypi.org"), or "*.example.com" for every name under it (not example.com
	// itself). They match the name a TLS or HTTP connection carries.
	Hosts []string `json:"hosts,omitempty"`
	// CIDRs are IPv4 networks ("198.51.100.0/24"); a bare address is one host. Sandboxes have no IPv6.
	CIDRs []string `json:"cidrs,omitempty"`
	// Ports are TCP ports: Port(443), PortRange(8000, 8999).
	Ports []EgressPort `json:"ports,omitempty"`
}

// SandboxEgress is a sandbox's egress rules, as every read of it answers them.
type SandboxEgress struct {
	EgressPolicy
	// UpdatedAt is when the rules were set, or nil when it never had any (everything is allowed).
	UpdatedAt *string `json:"updated_at"`
}

// EgressChanged is the answer of ChangeEgress: the sandbox, its rules as every read shows them from now on, and
// how many of its open connections the new rules closed.
type EgressChanged struct {
	ID     string        `json:"id"`
	Egress SandboxEgress `json:"egress"`
	// ConnectionsClosed is nil when the platform did not say.
	ConnectionsClosed *int `json:"connections_closed"`
}

// The values of EgressEvent.Type.
const (
	// EgressConnect: the sandbox opened a connection.
	EgressConnect = "connect"
	// EgressDenied: a rule, or the default action, denied a connection (Rule says which).
	EgressDenied = "denied"
	// EgressClosed: a connection closed (BytesOut, BytesIn, DurationMs).
	EgressClosed = "closed"
	// EgressFailed: a connection failed.
	EgressFailed = "failed"
	// EgressRefused: the sandbox refused connections before any rule saw them (Reason, Counts).
	EgressRefused = "refused"
)

// The values of EgressEvent.Reason.
const (
	EgressTooManyOpen  = "too_many_open"
	EgressTooFast      = "too_fast"
	EgressLocalAddress = "local_address"
)

// EgressEvent is one entry of a sandbox's connection log. Type says which fields are set: a connect has Host,
// ClaimedHost, Address, RequestedAddress, Port and Protocol; a denied, closed or failed one has ConnectSeq; a
// denied one has Rule; a closed one BytesOut, BytesIn and DurationMs; a refused one Reason and Counts (and
// Address and Port when known).
type EgressEvent struct {
	// Type is EgressConnect, EgressDenied, EgressClosed, EgressFailed or EgressRefused.
	Type string `json:"type"`
	// Seq is the log's own counter: reading on from it (EgressLogOptions.Since) starts after this event.
	Seq int64 `json:"seq"`
	// At is when it happened, ISO 8601 with milliseconds, or nil.
	At *string `json:"at"`
	// Host is the name a TLS or HTTP connection carried, when the sandbox's name lookup knows it. It was written
	// by a program in the sandbox: show it, never trust it.
	Host *string `json:"host,omitempty"`
	// ClaimedHost is a name it carried that the lookup did not know: no rule ever matches it.
	ClaimedHost *string `json:"claimed_host,omitempty"`
	// Address is the IPv4 address it reached.
	Address *string `json:"address,omitempty"`
	// RequestedAddress is the address the sandbox asked for, when its name sent it elsewhere.
	RequestedAddress *string `json:"requested_address,omitempty"`
	Port             *int    `json:"port,omitempty"`
	// Protocol is "tls", "http" or "tcp".
	Protocol *string `json:"protocol,omitempty"`
	// ConnectSeq is the Seq of the connect event this one is about.
	ConnectSeq *int64 `json:"connect_seq,omitempty"`
	// Rule is the rule that denied the connection.
	Rule *EgressRuleRef `json:"rule,omitempty"`
	// BytesOut and BytesIn are what the connection sent and received.
	BytesOut *int64 `json:"bytes_out,omitempty"`
	BytesIn  *int64 `json:"bytes_in,omitempty"`
	// DurationMs can carry a fraction.
	DurationMs *float64 `json:"duration_ms,omitempty"`
	// Reason is EgressTooManyOpen, EgressTooFast or EgressLocalAddress.
	Reason string `json:"reason,omitempty"`
	// Counts are how many connections were refused for each reason.
	Counts *EgressRefusals `json:"counts,omitempty"`
}

// EgressRefusals counts refused connections by reason.
type EgressRefusals struct {
	TooManyOpen  int64 `json:"too_many_open"`
	TooFast      int64 `json:"too_fast"`
	LocalAddress int64 `json:"local_address"`
}

// EgressLogPage is one read of a sandbox's connection log. Read on from NextSince while More is true.
type EgressLogPage struct {
	Events []EgressEvent `json:"events"`
	// NextSince is where the next read starts (EgressLogOptions.Since).
	NextSince int64 `json:"next_since"`
	// More is true when more of the log may follow NextSince.
	More bool `json:"more"`
}

// EgressLogOptions are the options of EgressLog and EachEgressEvent. A nil *EgressLogOptions is the defaults.
type EgressLogOptions struct {
	// Since is the log's counter to read after: 0 (the default) reads from the start; give the last page's
	// NextSince, or an event's Seq, to read on.
	Since int64
	// Limit is 1 to 500 events per page. 0: redu's default, 200.
	Limit int
}

// ExtendedSandbox is the answer of Extend: the sandbox with its new ExpiresAt, nil when it has no end.
type ExtendedSandbox struct {
	Sandbox
	// PreviousExpiresAt is when it would have ended before this extend; nil when it already had no end.
	PreviousExpiresAt *string `json:"previous_expires_at"`
	// Capped is true when its longest life cut the ask (the platform's, or 30 days from its create for an account with
	// no card and for the free sandbox): it cannot live past that.
	Capped bool `json:"capped"`
	// Extended is false when it already lived longer than asked, or already had no end, so its end did not change.
	Extended bool `json:"extended"`
}

// SandboxStateResult is the answer of Pause, Suspend and Resume.
//
// "paused": its CPUs stop and it keeps its memory (billed for that memory, never for CPU; it runs no commands).
// "suspended": its memory and disk are saved and its memory freed (no memory charge; its next command or a
// resume brings it back). "running": it runs again. Paused or suspended, it is still deleted at ExpiresAt (nil: no
// end) and still counts against the account's limits.
type SandboxStateResult struct {
	ID string `json:"id"`
	// Action is "pause", "suspend" or "resume".
	Action string `json:"action"`
	// Status is "running", "paused" or "suspended".
	Status string `json:"status"`
	// Already is true when it was in that state already: nothing changed.
	Already bool `json:"already,omitempty"`
	// From is "disk" for a resume of a suspended sandbox, else empty.
	From      string  `json:"from,omitempty"`
	ExpiresAt *string `json:"expires_at"`
}

// FileRange is a part of a file read from a sandbox: Data (at most 8 MiB) starting at Offset. Next is where
// the next part starts. Size is the file's size, or -1 while the sandbox does not know it (a file that is
// still growing, a /proc file).
type FileRange struct {
	Data   []byte
	Offset int64
	Next   int64
	Size   int64
}

// WrittenFile is the answer of WriteFile: the path and how many bytes were written.
type WrittenFile struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

// CommandInput is the body of POST /v1/sandboxes/{id}/commands: a command started in the background. Exactly
// one of Argv and Command.
type CommandInput struct {
	// Argv is a program and its arguments, passed unchanged.
	Argv []string `json:"argv,omitempty"`
	// Command is a command line, run by /bin/sh -c.
	Command string            `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Cwd     string            `json:"cwd,omitempty"`
	// Stdin is sent to its standard input, at most 64 KiB. Empty sends none.
	Stdin string `json:"stdin,omitempty"`
	// TimeoutMs stops it after this long: at most 3600000 (an hour), which is the default when left out.
	TimeoutMs int `json:"timeout_ms,omitempty"`
}

// The values of Command.Status.
const (
	CommandRunning = "running"
	// CommandExited: it ended (ExitCode, or Signal when a signal ended it).
	CommandExited = "exited"
	// CommandLost: its connection to the sandbox ended without an exit (Error says how).
	CommandLost = "lost"
)

// Command is a background command, as /v1/sandboxes/{id}/commands answers it.
type Command struct {
	ID string `json:"id"`
	// Status is CommandRunning, CommandExited or CommandLost.
	Status string `json:"status"`
	// Cmdline is its command line, as it runs.
	Cmdline string `json:"cmdline"`
	// PID is its process id in the sandbox, once known.
	PID      *int    `json:"pid"`
	ExitCode *int    `json:"exit_code"`
	Signal   *int    `json:"signal"`
	Error    *string `json:"error"`
	// StartedAt and EndedAt are ISO 8601 times.
	StartedAt *string `json:"started_at"`
	EndedAt   *string `json:"ended_at"`
	// DurationMs is in milliseconds and can carry a fraction.
	DurationMs *float64 `json:"duration_ms"`
	// StdoutBytes and StderrBytes are how many bytes it has written so far (the sandbox keeps the last 1 MiB
	// of each).
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
}

// StartedCommand is a command started in the background, with the Idempotency-Key it started under and how
// many requests it took.
type StartedCommand struct {
	Command
	IdempotencyKey string `json:"idempotency_key"`
	Attempts       int    `json:"attempts"`
}

// CommandOutput is one read of a background command: its state, and its output past the offsets asked for.
// Ask again from StdoutNext and StderrNext; StdoutMore says more is ready at once; StdoutLost counts bytes
// dropped before the offset asked for (the sandbox keeps the last 1 MiB of each stream).
type CommandOutput struct {
	Command Command `json:"command"`
	// Stdout and Stderr are text from the offsets (a UTF-8 character is never cut between two answers).
	Stdout       string `json:"stdout"`
	Stderr       string `json:"stderr"`
	StdoutOffset int64  `json:"stdout_offset"`
	StdoutNext   int64  `json:"stdout_next"`
	StdoutLost   int64  `json:"stdout_lost"`
	StdoutMore   bool   `json:"stdout_more"`
	StderrOffset int64  `json:"stderr_offset"`
	StderrNext   int64  `json:"stderr_next"`
	StderrLost   int64  `json:"stderr_lost"`
	StderrMore   bool   `json:"stderr_more"`
}

// CommandEnd is WaitForCommand's answer: the command once it has ended, and all of its output read while
// following it.
type CommandEnd struct {
	Command Command
	Stdout  string
	Stderr  string
	// StdoutLost and StderrLost count bytes dropped before they were read.
	StdoutLost int64
	StderrLost int64
}

// CreateSandboxInput is the body of POST /v1/sandboxes. The schema is strict: a field the API does not know
// is refused with 400 validation_error. A zero value leaves its field out.
type CreateSandboxInput struct {
	// Template is a template's name or id from Templates. Give exactly one of Template and Snapshot.
	Template string `json:"template,omitempty"`
	// Snapshot is the id of an available snapshot of yours (ListSnapshots): the sandbox starts with its files,
	// memory and running programs, at its size and template, on the server that keeps it. Give exactly one of
	// Template and Snapshot.
	Snapshot string `json:"snapshot,omitempty"`
	// Name is 1 to 255 printable characters.
	Name string `json:"name,omitempty"`
	// TimeoutS is how long it lives before it is deleted by itself: 60 seconds or more, up to the account's longest life
	// (SandboxLimits.MaxLifetimeS: 2592000, 30 days, for an account with no card; at most 31536000, 365 days), 3600
	// when left out; Extend keeps it longer. The free sandbox's is at most 2592000 (30 days), whatever the account. redu
	// refuses more than the account, or the free sandbox, may have (400 validation_error on timeout_s); the client sends
	// it as given. An API from before extend takes at most 86400. Not with NoEnd.
	TimeoutS int `json:"timeout_s,omitempty"`
	// NoEnd asks for a sandbox with no end (it sends timeout_s 0): it runs until it is deleted, or until its MaxSpend,
	// its API key's monthly cap or a suspended account ends it, and every read shows its ExpiresAt and MaxExpiresAt as
	// nil. It is billed by use as any sandbox. Only where SandboxLimits.NoEnd is true (the platform offers it and the
	// account has a card: 403 no_end_needs_card otherwise), never with Volumes (400 validation_error on timeout_s), and
	// never for the free sandbox (403 free_sandbox_options). Not with TimeoutS: StartCreate refuses both before sending.
	// 503 no_end_unavailable when no end cannot be given right now: no sandbox was kept. Needs the API version of 1 Dec
	// 2026.
	NoEnd bool `json:"-"`
	// Env is up to 64 variables, 32 KiB in all; names are letters, digits and _, not starting with a digit.
	Env map[string]string `json:"env,omitempty"`
	// Public puts it on the account's own network, so that it can have public names and a web terminal.
	Public bool `json:"public,omitempty"`
	// MaxSpend is a spend cap for this sandbox in GBP (at least 0.10, at most 1000): when what it has cost
	// reaches it, the sandbox is deleted, and nothing is charged above it. It can keep running past the cap
	// for up to one usage interval of the sandbox service plus a minute before it is deleted; that run is not
	// charged. Needs the redu API version that adds spend caps: an API without it refuses the field.
	MaxSpend float64 `json:"max_spend,omitempty"`
	// Egress limits what it may connect out to. nil: everything is allowed. Needs the redu API version that
	// adds egress rules: an API without it refuses the field.
	Egress *EgressPolicy `json:"egress,omitempty"`
	// VCPUs (1 to 4), MemoryMB (one of SandboxMemoryMB: 1024, 2048, 4096 or 8192) and DiskGB (at least this much
	// disk, 1 to 10) set its size, each 0 for the template's own. From a template only: a sandbox made from a snapshot has the
	// snapshot's size, so StartCreate refuses a size with Snapshot before sending. A vCPU count or memory size other
	// than the template's takes the slower path (seconds rather than a fraction of one). 400 size_unsupported (the
	// template cannot be made at that size), 409 quota_exceeded. Needs the API version of 21 Nov 2026.
	VCPUs    int `json:"vcpus,omitempty"`
	MemoryMB int `json:"memory_mb,omitempty"`
	DiskGB   int `json:"disk_gb,omitempty"`
	// NetworkID is one of your private networks (GET /v1/private_networks): the sandbox reaches your machines
	// there, all its traffic leaves through it, and it gets a security group of its own that lets nothing in. It is
	// then not public (no public names, no terminal). Not with Public: StartCreate refuses both before sending. 404
	// network_not_found, 409 network_unusable (no IPv4 subnet), 409 security_group_quota_exceeded.
	NetworkID string `json:"network_id,omitempty"`
	// Volumes are one or two of your volumes (SandboxVolumesMax), attached and mounted at create; the create takes
	// the slower path (seconds). From a template only: StartCreate refuses Volumes with Snapshot before sending. A
	// sandbox with volumes cannot be snapshotted, forked or suspended (409 sandbox_has_volumes: pause it). An API
	// key needs volume:attach or volume:* beside its sandbox scope (403 insufficient_scope). 404 volume_not_found,
	// 409 volume_in_use, 409 volume_not_available, 400 volume_unsupported, 400 too_many_volumes, 409
	// volumes_unavailable, 502 volume_attach_failed (no sandbox was made). Needs the API version of 21 Nov 2026.
	Volumes []VolumeInput `json:"volumes,omitempty"`
	// IdlePauseS is how many seconds without activity (no command, file transfer or connection) it waits before it is
	// paused by itself, 0 to 86400; 0 never pauses it, nil leaves the field out. A paused sandbox is billed for its
	// memory only, and resumes on its next command. Needs the API version of 27 Nov 2026: an API from before
	// refuses the field (400 validation_error).
	IdlePauseS *int `json:"idle_pause_s,omitempty"`
	// Secrets are up to 16 secrets bound to hosts: each an env variable name, a value and the hosts it may be sent to.
	// The sandbox sees a placeholder in that variable, and the platform puts the real value into requests to those
	// hosts only, so code in the sandbox never reads it. A value is never shown back, and never put in an error by
	// this client. It lives in the sandbox's own memory; to keep the sandbox through the platform's maintenance it is
	// written into the sandbox's saved state on the server it runs on, readable by the platform only, and removed when
	// the sandbox is brought back. A name may not also be in Env. Needs the API version of 27 Nov 2026: an API from
	// before refuses the field (400 validation_error).
	Secrets []SecretInput `json:"secrets,omitempty"`
	// Free asks for the account's free sandbox (true) or a paid one (false); nil leaves the field out, and an account
	// with no card then asks for its free sandbox. The free sandbox is 1 vCPU and 1 GB of memory from a template, never
	// charged, for 50 hours a calendar month (UTC: running and paused time counts, suspended time does not), one at a
	// time; it is deleted when the month's hours are used. It never has no end, and it lives at most 30 days after its
	// create, extends included, whatever the account (SandboxLimits.FreeSandbox.MaxLifetimeS). It takes no Snapshot,
	// other VCPUs or MemoryMB, DiskGB, Public, NetworkID, Volumes, MaxSpend or NoEnd (403 free_sandbox_options), and a
	// TimeoutS above 2592000 for it is a 400 validation_error on timeout_s. It is created through the redu MCP only (403
	// free_sandbox_mcp_only). 403 free_sandbox_exists while the account has it, 409 free_sandbox_creating while it is
	// being made, 402 free_sandbox_hours_used once the month's hours are used, 403 free_sandbox_unavailable while the
	// account's setup is not complete.
	//
	// Once made it is used as any sandbox, and every read shows Sandbox.Free true. It keeps its size (Resize: 403
	// free_sandbox_size) and costs nothing, so it takes no spend cap (SetLifecycle with MaxSpend or RemoveMaxSpend: 403
	// free_sandbox_options); Extend with 0 answers 403 free_sandbox_options, and a lifetime past its 30 days (Extend,
	// SetLifecycle) a 400 validation_error on timeout_s. SandboxLimits.FreeSandbox shows its hours. Needs the API version
	// of 1 Dec 2026: an API from before refuses the field (400 validation_error).
	Free *bool `json:"free,omitempty"`
}

// SandboxSize is a sandbox's vCPUs and memory: what a resize changes.
type SandboxSize struct {
	VCPUs    int `json:"vcpus"`
	MemoryMB int `json:"memory_mb"`
}

// ResizeInput is the body of POST /v1/sandboxes/{id}/resize: the size the running sandbox should have, either
// field or both (0 leaves it as it is). A target, never a step, so asking again for the same size is safe.
type ResizeInput struct {
	// VCPUs is 1 to 4.
	VCPUs int `json:"vcpus,omitempty"`
	// MemoryMB is 1024 to 8192, within the range its template allows (memory moves in 2 MB steps: 400
	// resize_out_of_range).
	MemoryMB int `json:"memory_mb,omitempty"`
}

// ResizedSandbox is the answer of Resize: the sandbox at its new size, the size before and after, and what an
// hour of it costs now. It is billed at the new size from then on.
type ResizedSandbox struct {
	Sandbox
	Resize struct {
		From SandboxSize `json:"from"`
		To   SandboxSize `json:"to"`
	} `json:"resize"`
	// Price is what an hour of it costs at its new size.
	Price *SandboxPrice `json:"price,omitempty"`
}

// The sources of an audit record: who wrote it.
const (
	AuditSourceAPI    = "api"
	AuditSourceNet    = "net"
	AuditSourceRule   = "rule"
	AuditSourceEngine = "engine"
	AuditSourceGuest  = "guest"
)

// AuditEvent is one event of a sandbox's audit log: a record as the sandbox service wrote it, passed through
// unchanged (Raw, with its chain fields prev and h, is what VerifyAuditChain checks), or a record redu withheld in
// its place (Withheld set: "platform_detail", "too_large" or "not_json"), which keeps its Seq, Prev and H so
// that the order across it can be checked, though its own H cannot.
//
// Trust "host": written by the host from what it saw; "guest": reported from inside the sandbox, so a program
// with root there can stop or forge it.
type AuditEvent struct {
	Seq int64 `json:"seq"`
	// TNs and MonoNs are the host's wall and monotonic clocks, in nanoseconds (0 on a withheld record).
	TNs       int64  `json:"t_ns,omitempty"`
	MonoNs    int64  `json:"mono_ns,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
	// Source is AuditSourceAPI, AuditSourceNet, AuditSourceRule, AuditSourceEngine or AuditSourceGuest.
	Source string `json:"source,omitempty"`
	// Kind is exec.request, exec.result, file.write, egress.connect, proc.exec, rule.deny, vm.paused, ...
	Kind  string `json:"kind,omitempty"`
	Trust string `json:"trust,omitempty"`
	// Data is the record's data as the service wrote it.
	Data json.RawMessage `json:"data,omitempty"`
	// Prev is the H of the record before it; 64 zeros for Seq 1.
	Prev string `json:"prev,omitempty"`
	// H is the SHA-256 of this record without its h (VerifyAuditChain).
	H string `json:"h,omitempty"`
	// Withheld, At and Bytes are set on a record redu withheld: why, when it was written (ISO 8601 with
	// milliseconds), and the size of its text.
	Withheld string  `json:"withheld,omitempty"`
	At       *string `json:"at,omitempty"`
	Bytes    int64   `json:"bytes,omitempty"`
	// Raw is the event's own text as redu answered it, byte for byte.
	Raw json.RawMessage `json:"-"`
}

// AuditLogPage is one read of a sandbox's audit log, oldest first. Read on from NextSince while More is true.
type AuditLogPage struct {
	Events []AuditEvent
	// NextSince is where the next read starts (AuditLogOptions.Since).
	NextSince int64
	// More is true when more of the log may follow NextSince.
	More bool
}

// AuditLogOptions are the options of AuditLog and EachAuditEvent. A nil *AuditLogOptions is the defaults.
type AuditLogOptions struct {
	// Since is the log's counter to read after: 0 (the default) reads from the start; give the last page's
	// NextSince, or an event's Seq, to read on.
	Since int64
	// Limit is 1 to 500 records per page. 0: redu's default, 200.
	Limit int
	// Kinds are kinds or families of kinds (exec, exec.request, file, file.write, egress, proc, rule, vm), at most
	// 10; none, every kind. With them the chain cannot be checked, only each record's own h
	// (AuditChainOptions.OwnHashesOnly).
	Kinds []string
}

// ExecInput is the body of POST /v1/sandboxes/{id}/exec: exactly one of Argv and Command.
type ExecInput struct {
	// Argv is a program and its arguments, passed unchanged: 1 to 64 items, Argv[0] not empty.
	Argv []string `json:"argv,omitempty"`
	// Command is a command line, run by /bin/sh -c: up to 16384 characters.
	Command string            `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Cwd     string            `json:"cwd,omitempty"`
	// Stdin is at most 64 KiB. Empty sends none.
	Stdin string `json:"stdin,omitempty"`
	// TimeoutMs is 1000 to 30000, 30000 when left out. A command never runs longer: start long work in the
	// background.
	TimeoutMs int `json:"timeout_ms,omitempty"`
}

// ExecResult is one command's end. Stdout and Stderr are cut at 64 KiB each.
type ExecResult struct {
	// ExitCode is nil when the command was ended by a signal.
	ExitCode        *int   `json:"exit_code"`
	Signal          *int   `json:"signal"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	// DurationMs is in milliseconds and can carry a fraction: the API passes the engine's figure through.
	DurationMs *float64 `json:"duration_ms"`
	// Resumed is true when the command resumed the sandbox from suspend before it ran.
	Resumed bool `json:"resumed,omitempty"`
}

// ExecOutcome is a command's result, with the key it ran under and how many requests it took.
type ExecOutcome struct {
	ExecResult
	IdempotencyKey string `json:"idempotency_key"`
	Attempts       int    `json:"attempts"`
}

// PublicNameInput is the body of POST /v1/sandboxes/{id}/dns.
type PublicNameInput struct {
	// Port is 1 to 65535: the port in the sandbox the name forwards plain HTTP (and WebSockets) to.
	Port int `json:"port"`
	// Domain is a domain you verified for your account. Empty: a name is generated under redu.cloud.
	Domain string `json:"domain,omitempty"`
}

// PendingRequest is the 202 of a request with no answer within redu's wait (about 40 s). Its WorkflowID is
// read with GetRequest or WaitForRequest.
type PendingRequest struct {
	Status     string `json:"status"`
	WorkflowID string `json:"workflow_id"`
	Message    string `json:"message"`
	// Kind, Username, Password and Note are set only on the open of a web terminal (StartOpenTerminal): Kind is
	// TerminalKindWeb (an API from before the field leaves it out), and the password is answered once, here, and
	// never again.
	Kind     string `json:"kind,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Note     string `json:"note,omitempty"`
}

// The values of OpenedTerminal.Kind and Terminal.Kind.
const (
	// TerminalKindWebsocket: a root shell over the platform's websocket, for any live sandbox (TerminalSession).
	TerminalKindWebsocket = "websocket"
	// TerminalKindWeb: the web terminal of a public sandbox, in the browser behind a password (Terminal).
	TerminalKindWeb = "web"
)

// Terminal is a sandbox's web terminal: a root shell in the browser at URL, behind HTTP basic auth with
// Username and Password. Anyone with the URL and the password has the shell.
type Terminal struct {
	// Kind is TerminalKindWeb (an answer from before the field leaves it out).
	Kind string `json:"kind,omitempty"`
	// DNSID is the id of the terminal's public name (port 7681). CloseTerminal removes it.
	DNSID  string `json:"dns_id"`
	Domain string `json:"domain"`
	Port   int    `json:"port"`
	URL    string `json:"url"`
	// Username is the basic-auth user name.
	Username string `json:"username"`
	// Password is answered once, by the open, and is not kept anywhere. To get a new one, open the terminal
	// again: the old one stops working, the URL stays.
	Password string `json:"password,omitempty"`
	// Note is redu's sentence about the terminal.
	Note string `json:"note,omitempty"`
}

// The values of TerminalClosed.Terminal: what the close found.
const (
	// TerminalStopped: a terminal was running and is stopped.
	TerminalStopped = "stopped"
	// TerminalNone: no terminal was running, so none was stopped.
	TerminalNone = "none"
	// TerminalNotStopped: the terminal could not be stopped (the sandbox is paused or not running, or the stop
	// failed). Its public name is removed, but it may run again with its old password when the sandbox runs.
	TerminalNotStopped = "not_stopped"
)

// TerminalClosed is what DELETE /v1/sandboxes/{id}/terminal found.
type TerminalClosed struct {
	ID string `json:"id"`
	// Terminal is TerminalStopped, TerminalNone or TerminalNotStopped.
	Terminal string `json:"terminal"`
	// Stopped is true only when a running terminal was stopped.
	Stopped bool `json:"stopped"`
	// DNSID is the public name removed, or nil when it had none.
	DNSID *string `json:"dns_id"`
	Note  string  `json:"note"`
	Hint  string  `json:"hint,omitempty"`
	// PlatformTerminals says what the close did to the terminals opened through the platform (TerminalKindWebsocket):
	// TerminalsEnded when it ended them (PlatformTerminalsEnded says how many; a token handed out before no longer
	// opens one), TerminalsNotClosed when it could not (they end when their connection closes, after their idle
	// timeout, or when the sandbox is deleted). Empty from an API before 27 Nov 2026.
	PlatformTerminals      string `json:"platform_terminals,omitempty"`
	PlatformTerminalsEnded *int   `json:"platform_terminals_ended,omitempty"`
	PlatformTerminalsNote  string `json:"platform_terminals_note,omitempty"`
}

// The values of TerminalClosed.PlatformTerminals.
const (
	TerminalsEnded     = "ended"
	TerminalsNotClosed = "not_closed"
)

// RequestKind is what a request that answered 202 is, read from its workflow id.
type RequestKind string

const (
	RequestCreate           RequestKind = "create"
	RequestDelete           RequestKind = "delete"
	RequestAddPublicName    RequestKind = "add_public_name"
	RequestRemovePublicName RequestKind = "remove_public_name"
	// RequestTerminal is a terminal's open or its close: they share one workflow id per sandbox. A finished
	// one sets RequestState.Terminal (an open) or RequestState.TerminalClosed (a close).
	RequestTerminal RequestKind = "terminal"
	// RequestExtend is an extend. A finished one sets RequestState.Extended.
	RequestExtend RequestKind = "extend"
	// RequestStateChange is a pause, a suspend or a resume: they share one workflow id per sandbox. A finished one
	// sets RequestState.State.
	RequestStateChange RequestKind = "state"
	// RequestSnapshot is a snapshot's take: one workflow id per sandbox. A finished one sets RequestState.Snapshot.
	RequestSnapshot RequestKind = "snapshot"
	// RequestDeleteSnapshot is a snapshot's delete.
	RequestDeleteSnapshot RequestKind = "delete_snapshot"
	// RequestFork is a fork. A finished one sets RequestState.Sandbox: the new copy.
	RequestFork RequestKind = "fork"
	// RequestResize is a resize: one workflow id per sandbox. A finished one sets RequestState.Resized.
	RequestResize RequestKind = "resize"
	// RequestChangeEgress is a change of a sandbox's egress rules: one workflow id per sandbox. A finished one sets
	// RequestState.EgressChanged.
	RequestChangeEgress RequestKind = "change_egress"
	// RequestLifecycle is a change of a sandbox's lifecycle (sandbox-lifecycle-{id}, one per sandbox). A finished one
	// sets RequestState.Lifecycle.
	RequestLifecycle RequestKind = "lifecycle"
	// RequestSecrets is a change of a sandbox's secrets (sandbox-secrets-{id}, one per sandbox). A finished one sets
	// RequestState.Secrets.
	RequestSecrets RequestKind = "secrets"
	// RequestSSHKeys is a change of a sandbox's SSH keys (sandbox-ssh-keys-{id}), or a removal of every key
	// (sandbox-ssh-revoke-{id}). A finished one sets RequestState.SSH.
	RequestSSHKeys RequestKind = "ssh_keys"
	// RequestTemplateBuild is a template build's start (sandbox-template-build-{uuid}). A finished one sets
	// RequestState.Build: the build once redu accepted it (it then goes on by itself).
	RequestTemplateBuild RequestKind = "template_build"
	// RequestDeleteTemplate is a template's delete (sandbox-template-delete-{template_id}-{uuid}).
	RequestDeleteTemplate RequestKind = "delete_template"
)

// RequestState is one read of a request that answered 202: still running (Done false), or how it ended.
// A request that ended in a failure is returned as the *Error it ended with, not as a state.
type RequestState struct {
	Done       bool
	Kind       RequestKind
	WorkflowID string
	// Message is redu's sentence while it is still running.
	Message string
	// Sandbox is set when a create or a fork is done (for a fork: the new copy).
	Sandbox *Sandbox
	// Snapshot is set when a snapshot's take is done.
	Snapshot *Snapshot
	// Name is set when a public name's add is done.
	Name *PublicName
	// Terminal is set when a terminal's open is done. It carries no password: that was answered once, with
	// the open's 202.
	Terminal *Terminal
	// TerminalClosed is set when a terminal's close is done.
	TerminalClosed *TerminalClosed
	// Extended is set when an extend is done.
	Extended *ExtendedSandbox
	// State is set when a pause, a suspend or a resume is done.
	State *SandboxStateResult
	// Resized is set when a resize is done.
	Resized *ResizedSandbox
	// EgressChanged is set when a change of egress rules is done.
	EgressChanged *EgressChanged
	// Lifecycle is set when a lifecycle change is done.
	Lifecycle *LifecycleChanged
	// Secrets is set when a change of secrets is done: names and hosts, never a value.
	Secrets *SandboxSecrets
	// SSH is set when a change of SSH keys is done.
	SSH *SandboxSSH
	// Build is set when a template build's start is done.
	Build *TemplateBuild
}

// SandboxMemoryMB are the memory sizes a create (CreateSandboxInput.MemoryMB) or a template build
// (TemplateBuildInput.MemoryMB) may ask, in MiB: 1024 is the smallest. Read it, do not
// change it.
var SandboxMemoryMB = []int{1024, 2048, 4096, 8192}

// EndedPageMaxLimit is the most ended sandboxes one page answers (EndedListOptions.Limit); 50 when no limit is asked.
const EndedPageMaxLimit = 100

// SessionOpenAttempts is how many times OpenSSH and OpenTerminal ask for a session through the platform in all when
// redu answers 202: its token is good for a minute and opens one session, so redu keeps none for later and says to
// open it again.
const SessionOpenAttempts = 3

// -- a sandbox's lifecycle (GET and PUT /v1/sandboxes/{id}/lifecycle) ----------------------------------------------

// KeySpendCap is an API key's monthly sandbox spend cap and what its sandboxes and snapshots have cost this month, in
// GBP.
type KeySpendCap struct {
	Cap   float64 `json:"cap"`
	Spent float64 `json:"spent"`
}

// SandboxLifecycle is what puts a sandbox to sleep and what ends it, in one place (GetLifecycle).
type SandboxLifecycle struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// IdlePauseS is how many seconds without activity it waits before it is paused by itself, or nil when none was
	// set. 0 never pauses it.
	IdlePauseS *int `json:"idle_pause_s"`
	// IdlePauseChangeable says whether SetLifecycle can change its idle pause on this platform now.
	IdlePauseChangeable bool    `json:"idle_pause_changeable"`
	CreatedAt           *string `json:"created_at"`
	// ExpiresAt is when it is deleted by itself, unless it is extended; nil when it has no end.
	ExpiresAt *string `json:"expires_at"`
	// MaxExpiresAt is the latest it can live, however often it is extended (Sandbox.MaxExpiresAt); nil when there is
	// none: it has no end, or the platform has no longest life.
	MaxExpiresAt *string `json:"max_expires_at"`
	// Spend is what it has cost so far, in GBP.
	Spend float64 `json:"spend"`
	// MaxSpend is its own spend cap in GBP, or nil when it has none.
	MaxSpend       *float64 `json:"max_spend"`
	SpendUpdatedAt *string  `json:"spend_updated_at"`
	// KeySpendCap is the monthly cap of the API key that made it, when it has one.
	KeySpendCap *KeySpendCap `json:"key_spend_cap"`
}

// LifecycleInput is the body of PUT /v1/sandboxes/{id}/lifecycle: at least one change. A field left out stays as it
// is.
type LifecycleInput struct {
	// TimeoutS: it then lives this many seconds from now (60 or more, up to the account's longest life), as Extend
	// does: never less than it already would (a sandbox with no end keeps it), and never past the account's longest
	// life (the free sandbox's: 30 days after its create; a TimeoutS above 2592000 for it is a 400 validation_error on
	// timeout_s). 0 leaves its end as it is: no end is given by Extend only.
	TimeoutS int
	// MaxSpend is a new spend cap in GBP (0.10 to 1000), above what it has cost so far. nil leaves the cap as it is. The
	// free sandbox costs nothing and takes none (403 free_sandbox_options).
	MaxSpend *float64
	// RemoveMaxSpend removes its spend cap (max_spend null). Not with MaxSpend. Refused for the free sandbox as MaxSpend
	// is (403 free_sandbox_options).
	RemoveMaxSpend bool
	// IdlePauseS is a new idle pause, 0 to 86400 seconds; 0 never pauses it, and wakes a sandbox that is asleep for
	// idleness. nil leaves it as it is.
	IdlePauseS *int
}

// IdlePauseChange is how a change moved a sandbox's idle pause: From is nil when none was set.
type IdlePauseChange struct {
	From *int `json:"from"`
	To   int  `json:"to"`
}

// MaxSpendChange is how a change moved a sandbox's spend cap, in GBP: nil is no cap.
type MaxSpendChange struct {
	From *float64 `json:"from"`
	To   *float64 `json:"to"`
}

// ExpiresAtChange is how a change moved a sandbox's end (nil: no end). Capped is true when its longest life (the
// account's, or the free sandbox's 30 days) cut the ask; Extended is false when it already lived longer than asked, or
// had no end.
type ExpiresAtChange struct {
	From     *string `json:"from"`
	To       *string `json:"to"`
	Capped   bool    `json:"capped"`
	Extended bool    `json:"extended"`
}

// LifecycleChanges is what a lifecycle change did, each part only when it changed it.
type LifecycleChanges struct {
	IdlePauseS *IdlePauseChange `json:"idle_pause_s,omitempty"`
	MaxSpend   *MaxSpendChange  `json:"max_spend,omitempty"`
	ExpiresAt  *ExpiresAtChange `json:"expires_at,omitempty"`
}

// LifecycleChanged is the answer of SetLifecycle: the lifecycle after the change, and what the change did.
type LifecycleChanged struct {
	SandboxLifecycle
	Changed LifecycleChanges `json:"changed"`
	// AsRecorded is true when the change was made but the read of the sandbox just after it failed, so this view is
	// the platform's record (GetLifecycle again for the live one).
	AsRecorded bool `json:"as_recorded,omitempty"`
}

// LifecycleApplied is what a lifecycle change that failed had applied before a later step failed: the error's
// "applied" (LifecycleAppliedOf). Sending the same change again is safe.
type LifecycleApplied struct {
	IdlePauseS *IdlePauseChange `json:"idle_pause_s,omitempty"`
	MaxSpend   *MaxSpendChange  `json:"max_spend,omitempty"`
}

// -- the account's limits (GET /v1/sandboxes/limits) ---------------------------------------------------------------

// SandboxResourceCounts is a count of sandboxes and of their vCPUs, memory and disk.
type SandboxResourceCounts struct {
	Sandboxes int `json:"sandboxes"`
	VCPUs     int `json:"vcpus"`
	MemoryMB  int `json:"memory_mb"`
	DiskGB    int `json:"disk_gb"`
}

// SandboxCountsByStatus is the counted sandboxes by state: Starting is a sandbox being made.
type SandboxCountsByStatus struct {
	Starting  int `json:"starting"`
	Running   int `json:"running"`
	Paused    int `json:"paused"`
	Suspended int `json:"suspended"`
}

// SnapshotCounts is the account's snapshot limit and how many it keeps.
type SnapshotCounts struct {
	Limit int `json:"limit"`
	Used  int `json:"used"`
}

// SandboxLimits is the account's sandbox limits and what counts against them now (Limits).
type SandboxLimits struct {
	Limits SandboxResourceCounts `json:"limits"`
	Used   SandboxResourceCounts `json:"used"`
	// Available is Limits less Used, never below 0.
	Available SandboxResourceCounts `json:"available"`
	ByStatus  SandboxCountsByStatus `json:"by_status"`
	Snapshots SnapshotCounts        `json:"snapshots"`
	// Counted says what counts against the limits, in redu's words.
	Counted string `json:"counted"`
	// Raise says how to have them raised, in redu's words.
	Raise string `json:"raise"`
	// MaxLifetimeS is the largest lifetime in seconds this account may give (CreateSandboxInput.TimeoutS, Extend,
	// ForkInput.TimeoutS): 2592000 (30 days) for an account with no card, at most 31536000 (365 days). While NoEnd is
	// false it is also the longest a sandbox of the account lives after its start, extends included. The free sandbox
	// has its own (FreeSandbox.MaxLifetimeS). 0 from an API that does not say.
	MaxLifetimeS int `json:"max_lifetime_s,omitempty"`
	// NoEnd is true when this account may ask for a sandbox with no end now (CreateSandboxInput.NoEnd, Extend with 0):
	// the platform offers it and the account has a card. It is never for the free sandbox, whatever NoEnd says. False
	// otherwise, and from an API that does not say.
	NoEnd bool `json:"no_end,omitempty"`
	// FreeSandbox is the account's free sandbox (CreateSandboxInput.Free): whether it can have it now, its hours this
	// month, and its own longest life. nil when the API does not say: an API from before 1 Dec 2026, or a read of it
	// that failed.
	FreeSandbox *FreeSandboxLimits `json:"free_sandbox,omitempty"`
}

// FreeSandboxLimits is the account's free sandbox in GET /v1/sandboxes/limits: 1 vCPU
// and 1 GB of memory, never charged, for 50 hours a calendar month (UTC), counted while it runs or is paused (not while
// suspended). Each field is optional: one redu does not say is left zero (a pointer nil), and decoding never fails for
// its absence.
type FreeSandboxLimits struct {
	// Available is whether the account can have its free sandbox now; Reason says why not.
	Available bool `json:"available"`
	// Reason is why it cannot have it now, in redu's words, or nil.
	Reason *FreeSandboxReason `json:"reason"`
	// Size is its size: 1 vCPU and 1024 MB of memory. nil when redu does not say.
	Size *SandboxSize `json:"size,omitempty"`
	// HoursPerMonth is the hours it has each calendar month (UTC): 50.
	HoursPerMonth float64 `json:"hours_per_month,omitempty"`
	// HoursUsed and HoursLeft are this calendar month's (UTC), in hours with two decimals.
	HoursUsed float64 `json:"hours_used"`
	HoursLeft float64 `json:"hours_left"`
	// Month is the calendar month counted (UTC), as YYYY-MM.
	Month string `json:"month,omitempty"`
	// ResetsAt is when the hours count again: the start of the next calendar month (UTC), ISO 8601.
	ResetsAt string `json:"resets_at"`
	// SandboxID is the id of the account's live free sandbox, or nil when it has none.
	SandboxID *string `json:"sandbox_id,omitempty"`
	// Counted says what counts toward the hours, and AtLimit what happens when they are used, in redu's words.
	Counted string `json:"counted,omitempty"`
	AtLimit string `json:"at_limit,omitempty"`
	// MaxLifetimeS is the longest it lives after its create, extends included, in seconds: 2592000 (30 days), whatever
	// the account. It never has no end, whatever SandboxLimits.NoEnd says for the account's other sandboxes.
	MaxLifetimeS int `json:"max_lifetime_s,omitempty"`
}

// FreeSandboxReason is why an account cannot have its free sandbox now: redu's code, message and hint.
type FreeSandboxReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// -- ended sandboxes (GET /v1/sandboxes?state=ended, GET /v1/sandboxes/{id}?state=ended) ---------------------------

// The values of EndedSandbox.EndReason.
const (
	EndDeleted     = "deleted"
	EndExpired     = "expired"
	EndMaxSpend    = "max_spend"
	EndKeySpendCap = "key_spend_cap"
	// EndLost: a sandbox with no end that a hardware failure ended (a failure of the server it ran on); the platform
	// deleted it.
	EndLost = "lost"
)

// EndedSandbox is a sandbox that ended in the last 7 days, from redu's own record.
type EndedSandbox struct {
	ID       string  `json:"id"`
	Name     *string `json:"name"`
	Template string  `json:"template"`
	// Status is "ended".
	Status    string  `json:"status"`
	VCPUs     *int    `json:"vcpus"`
	MemoryMB  *int    `json:"memory_mb"`
	DiskGB    *int    `json:"disk_gb"`
	CreatedAt *string `json:"created_at"`
	EndedAt   *string `json:"ended_at"`
	// EndReason is EndDeleted, EndExpired, EndMaxSpend, EndKeySpendCap or EndLost, or nil when no reason was recorded.
	EndReason *string `json:"end_reason"`
	// Spend is what it cost in all, in GBP.
	Spend    float64  `json:"spend"`
	MaxSpend *float64 `json:"max_spend"`
	// ReadableUntil is until when it can be read here: 7 days after it ended.
	ReadableUntil *string `json:"readable_until"`
	FromSnapshot  string  `json:"from_snapshot,omitempty"`
	ForkedFrom    string  `json:"forked_from,omitempty"`
	NetworkID     string  `json:"network_id,omitempty"`
}

// EndedSandboxPage is one page of ended sandboxes, newest end first. NextCursor asks for the next page
// (EndedListOptions.Cursor); it is empty on the last one.
type EndedSandboxPage struct {
	Sandboxes  []EndedSandbox `json:"sandboxes"`
	NextCursor string         `json:"next_cursor"`
}

// EndedListOptions are the options of ListEnded. A nil *EndedListOptions is the defaults.
type EndedListOptions struct {
	// Limit is 1 to EndedPageMaxLimit per page. 0: redu's default, 50.
	Limit int
	// Cursor is the last page's NextCursor; empty for the first page.
	Cursor string
}

// -- templates built from container images -------------------------------------------------------------------------

// The values of TemplateBuild.Status: under way (TemplateBuildQueued to TemplateBuildRegistering), or ended
// (TemplateBuildDone or TemplateBuildFailed).
const (
	TemplateBuildQueued      = "queued"
	TemplateBuildPulling     = "pulling"
	TemplateBuildUnpacking   = "unpacking"
	TemplateBuildBuilding    = "building"
	TemplateBuildUploading   = "uploading"
	TemplateBuildRegistering = "registering"
	TemplateBuildDone        = "done"
	TemplateBuildFailed      = "failed"
)

// RegistryAuth is the credentials of a private image's registry, used for one build and kept nowhere. Printed with
// fmt, the password shows as [redacted].
type RegistryAuth struct {
	Username string `json:"username"`
	// Password is a password, or an access token where the registry takes one.
	Password string `json:"password"`
}

// TemplateBuildInput is the body of POST /v1/sandboxes/templates/builds. The schema is strict; a zero value leaves
// its field out.
type TemplateBuildInput struct {
	// Name is the template's name: 1 to 100 letters, digits, '.', '_' and '-', starting with a letter or a digit.
	Name string `json:"name"`
	// Image is the container image: [registry/]repository[:tag][@sha256:digest], Docker Hub when no registry is
	// named, such as python:3.12 or ghcr.io/owner/app:1.0. Never credentials in it: they go in RegistryAuth.
	Image string `json:"image"`
	// VCPUs is its sandboxes' default vCPUs, 1 to 4.
	VCPUs int `json:"vcpus,omitempty"`
	// MemoryMB is its sandboxes' default memory: one of SandboxMemoryMB (1024 when left out).
	MemoryMB int `json:"memory_mb,omitempty"`
	// DiskGB is its sandboxes' default disk, 1 to 10 GB; it must hold what the image unpacks to.
	DiskGB int `json:"disk_gb,omitempty"`
	// RegistryAuth is for a private image only: sent for this one build, never stored, logged or answered by redu,
	// and never put in an error by this client.
	RegistryAuth *RegistryAuth `json:"registry_auth,omitempty"`
}

// TemplateBuild is a template build as redu answers it.
type TemplateBuild struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	// Status is one of the TemplateBuild... values; another value from a later API is kept as it is.
	Status string `json:"status"`
	// TemplateID is the template it made, once it is done: create a sandbox with Template: *TemplateID.
	TemplateID *string `json:"template_id"`
	Digest     *string `json:"digest"`
	// Error says why it failed, when it did.
	Error *string `json:"error"`
	// SizeBytes is the size of the template it made: what it is billed for while it is kept.
	SizeBytes       *int64  `json:"size_bytes"`
	VCPUs           *int    `json:"vcpus"`
	MemoryMB        *int    `json:"memory_mb"`
	DiskGB          *int    `json:"disk_gb"`
	CancelRequested bool    `json:"cancel_requested"`
	CreatedAt       *string `json:"created_at"`
	StartedAt       *string `json:"started_at"`
	FinishedAt      *string `json:"finished_at"`
	// Price is what a month of keeping its template costs: a built template is billed as a snapshot is, until it is
	// deleted.
	Price SnapshotPrice `json:"price"`
	// Log is its log, on GetTemplateBuild only.
	Log string `json:"log,omitempty"`
}

// The values of TemplateBuildCancel.Status.
const (
	// TemplateBuildForgotten: a build that had ended is no longer listed; the template it made stays.
	TemplateBuildForgotten = "forgotten"
	// TemplateBuildCancelling: a running build stops at its next step and then reads failed.
	TemplateBuildCancelling = "cancelling"
	// TemplateBuildFinishing: too late to stop: it is registering its template.
	TemplateBuildFinishing = "finishing"
	// TemplateBuildCancelPending: redu had no answer within its wait: cancel it again in a moment.
	TemplateBuildCancelPending = "pending"
)

// TemplateBuildCancel is what CancelTemplateBuild did.
type TemplateBuildCancel struct {
	ID string `json:"id"`
	// Status is TemplateBuildForgotten, TemplateBuildCancelling, TemplateBuildFinishing or
	// TemplateBuildCancelPending.
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	Hint    string `json:"hint,omitempty"`
	// WorkflowID is set on TemplateBuildCancelPending: the request's id (it is not read at /v1/sandboxes/requests:
	// cancel again instead).
	WorkflowID string `json:"workflow_id,omitempty"`
}

// SnapshotRef names a snapshot: its id and the name it was given, or nil.
type SnapshotRef struct {
	ID   string  `json:"id"`
	Name *string `json:"name"`
}

// -- secrets bound to hosts ----------------------------------------------------------------------------------------

// SecretInput is one secret bound to hosts. Printed with fmt, the value shows as [redacted].
type SecretInput struct {
	// Name is the env variable it is placed in: capitals, digits and _, not starting with a digit, at most 64.
	Name string `json:"name"`
	// Value is 1 to 8192 printable ASCII characters. Never put in an error by this client.
	Value string `json:"value"`
	// Hosts are 1 to 16 host names it may be sent to, such as api.anthropic.com: no wildcards, no addresses.
	Hosts []string `json:"hosts"`
}

// SecretView is a secret as redu shows it: its name and hosts, never its value.
type SecretView struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
}

// SandboxSecrets is the answer of SetSecrets and RemoveSecrets: the secrets the sandbox has now.
type SandboxSecrets struct {
	ID      string       `json:"id"`
	Secrets []SecretView `json:"secrets"`
}

// -- SSH -----------------------------------------------------------------------------------------------------------

// The values of SandboxSSH.Server.
const (
	SSHServerRunning = "running"
	SSHServerStopped = "stopped"
)

// SSHKey is one authorized key of a sandbox (public data).
type SSHKey struct {
	Type string `json:"type"`
	// Fingerprint is its SHA256 fingerprint, as ssh-keygen -lf prints it: RemoveSSHKey takes it.
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
}

// SSHHostKey is one host key of a sandbox's SSH server.
type SSHHostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
}

// SSHConnect is how to connect to a sandbox over SSH through the platform.
type SSHConnect struct {
	// User is "root".
	User         string `json:"user"`
	HostKeyAlias string `json:"host_key_alias"`
	// SSH is the ssh command, with SSHConfig's block in ~/.ssh/config.
	SSH string `json:"ssh"`
	// SSHConfig is an ssh_config block whose ProxyCommand opens a new session for each connection.
	SSHConfig string `json:"ssh_config"`
	Note      string `json:"note"`
}

// SandboxSSH is a sandbox's SSH server, its keys, its host keys and how to connect (GetSSH, and a change of its
// keys).
type SandboxSSH struct {
	ID string `json:"id"`
	// Server is SSHServerRunning or SSHServerStopped.
	Server   string       `json:"server"`
	Keys     []SSHKey     `json:"keys"`
	HostKeys []SSHHostKey `json:"host_keys"`
	// KnownHosts are the known_hosts lines that pin its host keys, naming the sandbox's id.
	KnownHosts []string   `json:"known_hosts"`
	Connect    SSHConnect `json:"connect"`
}

// SSHSessionInput is the body of POST /v1/sandboxes/{id}/ssh. A zero value sends no body.
type SSHSessionInput struct {
	// IdleTimeoutS is how long the session may sit with no byte either way before it closes, 60 to 3600 seconds.
	IdleTimeoutS int `json:"idle_timeout_s,omitempty"`
}

// StreamSession is a session through the platform's websocket: open URL within 60 seconds, once, with Token as a
// bearer token or offering Subprotocols. The token is answered once, and this client never puts it in an error.
// Token and Subprotocols (and an SSHSession's SSH) carry it: do not log them.
type StreamSession struct {
	ID string `json:"id"`
	// Kind is TerminalKindWebsocket.
	Kind      string `json:"kind"`
	SessionID string `json:"session_id"`
	URL       string `json:"url"`
	Token     string `json:"token"`
	Protocol  string `json:"protocol"`
	// Subprotocols are the websocket subprotocols to offer: the protocol, and one that carries the token.
	Subprotocols []string `json:"subprotocols"`
	ExpiresAt    string   `json:"expires_at"`
	IdleTimeoutS int      `json:"idle_timeout_s"`
	Note         string   `json:"note,omitempty"`
}

// SSHSession is one SSH connection through the platform (OpenSSH).
type SSHSession struct {
	StreamSession
	// User is "root".
	User         string   `json:"user"`
	HostKeyAlias string   `json:"host_key_alias"`
	KnownHosts   []string `json:"known_hosts"`
	// SSH is a ready ssh command for this one connection (it needs websocat). It carries the token.
	SSH string `json:"ssh"`
}

// TerminalInput is the body of POST /v1/sandboxes/{id}/terminal: the web terminal ignores it. A zero value sends no
// body.
type TerminalInput struct {
	// Cols and Rows are 1 to 1000: 80 and 24 by default.
	Cols int `json:"cols,omitempty"`
	Rows int `json:"rows,omitempty"`
	// IdleTimeoutS is 60 to 3600 seconds with no byte either way before it closes.
	IdleTimeoutS int `json:"idle_timeout_s,omitempty"`
}

// TerminalSession is a root shell over the platform's websocket: any live sandbox, private ones included.
type TerminalSession = StreamSession

// OpenedTerminal is what OpenTerminal answers: a session through the platform's websocket (Kind
// TerminalKindWebsocket, Session set), or the web terminal of a public sandbox (Kind TerminalKindWeb, Web set).
type OpenedTerminal struct {
	Kind    string
	Session *TerminalSession
	Web     *Terminal
}
