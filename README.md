# redu-sandbox-sdk-go

A Go client for the redu.cloud API. Version 0.1 covers sandboxes: isolated machines started from a template, for
running commands. It has the features and semantics of the TypeScript and Python clients (redu-sandbox-sdk-ts,
redu-sandbox-sdk-python).

- Standard library only (`net/http`), Go 1.22 or later.
- A `context.Context` on every call.
- License: Apache-2.0 (see `LICENSE`).
- Repository: https://github.com/redu-cloud/redu-sandbox-sdk-go
- Homepage: https://redu.cloud
- Documentation: https://docs.redu.cloud/Services/sandboxes

Where sandboxes are not available for an account, every sandbox route answers it `403 sandboxes_not_available`.

## Install

```sh
go get github.com/redu-cloud/redu-sandbox-sdk-go@v0.1.0
```

The module is `github.com/redu-cloud/redu-sandbox-sdk-go`; its package is `redu`.

## Quick start

```go
client, err := redu.NewClient(redu.WithAPIKey(os.Getenv("REDU_API_KEY")))
if err != nil {
	return err
}
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node", TimeoutS: 600}, nil)
if err != nil {
	return err
}
defer client.Sandboxes.Delete(context.Background(), sb.ID, nil)

out, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "node -v"}, nil)
if err != nil {
	return err
}
fmt.Println(*out.ExitCode, out.Stdout)
```

## Credentials

| Option | Sent as | Notes |
|---|---|---|
| `WithAPIKey(key)` | `Authorization: Bearer <key>` | The key needs `sandbox:*`, or the route's own `sandbox:<action>`. A full-access `*` key does not include sandboxes: `403 insufficient_scope`. |
| `WithToken(token)`, `WithTokenSource(fn)` | `Authorization: Bearer <token>` | A signed-in session's access token. A source hands a fresh token to each request. |

Give one of them. With neither, the client reads `REDU_API_KEY` from the environment. The base URL defaults to
`REDU_API_BASE`, else `https://console.redu.cloud`.

```go
client, err := redu.NewClient(redu.WithTokenSource(func(ctx context.Context) (string, error) {
	return fresh(ctx) // your sign-in's current access token
}))
```

`SandboxesEnabled` tells whether sandboxes are on for the caller's account (from `GET /v1/capabilities`):

```go
on, err := client.SandboxesEnabled(ctx)
```

## Sandboxes

| Method | Route | Answer |
|---|---|---|
| `Templates(ctx)` | `GET /v1/sandboxes/templates` | `[]Template` (name, vcpus, memory_mb, disk_gb, price) |
| `List(ctx)` | `GET /v1/sandboxes` | your live sandboxes |
| `Get(ctx, id)` | `GET /v1/sandboxes/{id}` | one sandbox |
| `Create(ctx, in, opts)` | `POST /v1/sandboxes` | the sandbox once it is running |
| `Exec(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/exec` | exit code, stdout, stderr |
| `Delete(ctx, id, opts)` | `DELETE /v1/sandboxes/{id}` | returns once it is gone |
| `AddPublicName(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/dns` | `PublicName` (id, domain, port, url) once it serves |
| `RemovePublicName(ctx, id, dnsID, opts)` | `DELETE /v1/sandboxes/{id}/dns/{dns_id}` | returns once it no longer serves |
| `OpenTerminal(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/terminal` | `OpenedTerminal`: a session over the platform's websocket (any live sandbox), or the web terminal (url, username, password) of a public one |
| `CloseTerminal(ctx, id, opts)` | `DELETE /v1/sandboxes/{id}/terminal` | `TerminalClosed`: whether a terminal was stopped, and the platform's terminals |
| `Extend(ctx, id, timeoutS, opts)` | `POST /v1/sandboxes/{id}/extend` | `ExtendedSandbox`: the sandbox with its new `ExpiresAt` (nil: no end) |
| `Pause`, `Resume`, `Suspend(ctx, id, opts)` | `POST /v1/sandboxes/{id}/pause`, `/resume`, `/suspend` | `SandboxStateResult` (Status, Already, From, ExpiresAt) |
| `ReadFile(ctx, id, path)` | `GET /v1/sandboxes/{id}/files?path=` | the bytes of a file of at most 8 MiB |
| `ReadFileRange(ctx, id, path, offset, length)` | the same, with a `Range` | one `FileRange` (Data, Offset, Next, Size) |
| `ReadFileRanges(ctx, id, path, opts, fn)`, `ReadLargeFile(ctx, id, path, w, opts)` | the same, part after part | each part to fn as it comes, or the whole file to an `io.Writer` |
| `WriteFile(ctx, id, path, data, opts)` | `PUT /v1/sandboxes/{id}/files?path=` | `WrittenFile` (Path, Bytes) |
| `StartCommand(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/commands` | `StartedCommand`, running in the background |
| `ListCommands(ctx, id)` | `GET /v1/sandboxes/{id}/commands` | the running ones and the last 32 that ended |
| `GetCommand(ctx, id, commandID, opts)` | `GET /v1/sandboxes/{id}/commands/{command_id}` | `CommandOutput`: the command and its output past the offsets |
| `FollowCommand(ctx, id, commandID, opts, fn)`, `WaitForCommand(...)` | the same, until it ends | its output to fn as it comes, or `CommandEnd` with all of it |
| `StopCommand(ctx, id, commandID, signal)` | `DELETE /v1/sandboxes/{id}/commands/{command_id}` | the `Command`, signalled |
| `TakeSnapshot(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/snapshots` | `Snapshot` once it is taken |
| `ListSnapshots(ctx)` | `GET /v1/sandboxes/snapshots` | your snapshots, oldest first |
| `GetSnapshot(ctx, snapshotID)` | `GET /v1/sandboxes/snapshots/{snapshot_id}` | one snapshot |
| `DeleteSnapshot(ctx, snapshotID, opts)` | `DELETE /v1/sandboxes/snapshots/{snapshot_id}` | returns once it is gone |
| `Fork(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/fork` | the new copy, a `Sandbox`, once it runs |
| `EgressLog(ctx, id, opts)` | `GET /v1/sandboxes/{id}/egress/log?since=&limit=` | one `EgressLogPage` (Events, NextSince, More) |
| `EachEgressEvent(ctx, id, opts, fn)` | the same, page after page | each event to fn; where to read on from |
| `Resize(ctx, id, in, opts)` | `POST /v1/sandboxes/{id}/resize` | `ResizedSandbox`: at its new size, with `Resize.From`, `Resize.To`, `Price` |
| `ChangeEgress(ctx, id, policy, opts)` | `PUT /v1/sandboxes/{id}/egress` | `EgressChanged` (ID, Egress, ConnectionsClosed) once the sandbox has the new rules |
| `AuditLog(ctx, id, opts)` | `GET /v1/sandboxes/{id}/audit?since=&limit=&kind=` | one `AuditLogPage` (Events, NextSince, More) |
| `EachAuditEvent(ctx, id, opts, fn)` | the same, page after page | each event to fn; where to read on from |
| `redu.VerifyAuditChain(events, opts)` | none: a check run here | `AuditChainResult` (OK, Checked, Withheld, Last, Problem) |
| `GetLifecycle(ctx, id)` | `GET /v1/sandboxes/{id}/lifecycle` | `SandboxLifecycle`: its idle pause, its end, its spend and caps |
| `SetLifecycle(ctx, id, in, opts)` | `PUT /v1/sandboxes/{id}/lifecycle` | `LifecycleChanged`: the lifecycle after the change, and what it `Changed` |
| `Limits(ctx)` | `GET /v1/sandboxes/limits` | `SandboxLimits`: the account's limits, what is used and what is left |
| `ListEnded(ctx, opts)` | `GET /v1/sandboxes?state=ended&limit=&cursor=` | one `EndedSandboxPage` (Sandboxes, NextCursor) |
| `GetEnded(ctx, id)` | `GET /v1/sandboxes/{id}?state=ended` | one `EndedSandbox`: when and why it ended, what it cost |
| `BuildTemplate(ctx, in, opts)` | `POST /v1/sandboxes/templates/builds` | `TemplateBuild` once redu accepted it |
| `ListTemplateBuilds(ctx)` | `GET /v1/sandboxes/templates/builds` | your builds, newest first |
| `GetTemplateBuild(ctx, buildID)` | `GET /v1/sandboxes/templates/builds/{build_id}` | one build, with its `Log` |
| `CancelTemplateBuild(ctx, buildID)` | `DELETE /v1/sandboxes/templates/builds/{build_id}` | `TemplateBuildCancel`: forgotten, cancelling, finishing or pending |
| `DeleteTemplate(ctx, templateID, opts)` | `DELETE /v1/sandboxes/templates/{template_id}` | returns once it is gone |
| `SetSecrets(ctx, id, secrets, opts)` | `PUT /v1/sandboxes/{id}/secrets` | `SandboxSecrets`: names and hosts, never a value |
| `RemoveSecrets(ctx, id, opts)` | `DELETE /v1/sandboxes/{id}/secrets` | the same, with none left |
| `GetSSH(ctx, id)` | `GET /v1/sandboxes/{id}/ssh` | `SandboxSSH`: its server, keys, host keys and how to connect |
| `AddSSHKey(ctx, id, key, opts)` | `POST /v1/sandboxes/{id}/ssh/keys` | the same, with the key |
| `RemoveSSHKey(ctx, id, fingerprint, opts)`, `RemoveAllSSHKeys(ctx, id, opts)` | `DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint=`, `?all=true` | the same, without it (or any) |
| `OpenSSH(ctx, id, in)` | `POST /v1/sandboxes/{id}/ssh` | `SSHSession`: one connection's url, one-time token and ssh command |
| `GetRequest(ctx, workflowID)` | `GET /v1/sandboxes/requests/{workflow_id}` | one read of a request that answered 202 |
| `WaitForRequest(ctx, workflowID, timeout)` | the same, until it ends | how it ended |

Every method that can answer 202 has a `Start...` form that does not wait: `StartCreate`, `StartDelete`,
`StartAddPublicName`, `StartRemovePublicName`, `StartOpenTerminal`, `StartCloseTerminal`, `StartExtend`,
`StartPause`, `StartResume`, `StartSuspend`, `StartTakeSnapshot`, `StartDeleteSnapshot`, `StartFork`, `StartResize`,
`StartChangeEgress`, `StartSetLifecycle`, `StartBuildTemplate`, `StartDeleteTemplate`, `StartSetSecrets`,
`StartRemoveSecrets`, `StartAddSSHKey`, `StartRemoveSSHKey`, `StartRemoveAllSSHKeys`, `StartOpenSSH`. A session
through the platform (`StartOpenSSH`, and `StartOpenTerminal` where it opens one) hands back a 202 that is not read at
`/v1/sandboxes/requests`: its token is not kept, so it is opened again.

Extend, pause, suspend, resume, files and background commands need the redu API version that adds them (the API of
20 Nov 2026). An API from before answers them `404 not_found`. Snapshots, forks, egress rules and the egress log need
the version that adds them (also 20 Nov 2026): an API from before answers their routes `404 not_found`, and refuses
`Snapshot` and `Egress` in a create (`400 validation_error`). A create's size and `NetworkID`, resize and the audit log
need the version of 21 Nov 2026: an API from before answers their routes `404 not_found` and refuses the new create
fields (`400 validation_error`). `ChangeEgress`, a create's `Volumes`, a sandbox's `ResizeRange` and the storage prices
need the later version of 21 Nov 2026: an API from before answers the change `404 not_found`, refuses `Volumes`
(`400 validation_error`), and leaves the new fields zero. A sandbox's lifecycle, the limits, ended sandboxes, templates
built from container images, secrets, SSH and the terminal over the platform's websocket need the API version of
27 Nov 2026: an API from before answers their routes `404 not_found`, refuses `IdlePauseS` or `Secrets` at create
(`400 validation_error`), and opens only the web terminal. A sandbox with no end (`NoEnd`, `Extend` with 0), `Free` and
the new fields of `Limits` need the API version of 1 Dec 2026: an API from before refuses `timeout_s` 0 and `free`
(`400 validation_error`), and leaves the new fields of `Limits` and `Sandbox.Free` out. How long a sandbox may live is
the platform's and your account's to say, never this client's: `Limits` answers it (`MaxLifetimeS`).

### Create

```go
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{
	Template: "ubuntu-node",                         // a name or id from Templates
	Name:     "build-42",                            // optional
	TimeoutS: 3600,                                  // 60 up to your account's MaxLifetimeS; deleted by itself when it runs out (default 3600)
	Env:      map[string]string{"NODE_ENV": "test"}, // optional
	Public:   true,                                  // optional: it can then have public names and a web terminal
	MaxSpend: 2,                                     // optional, GBP: see "Spend cap"
}, nil)
```

A zero value leaves its field out. Give `Snapshot` (see "Snapshots") instead of `Template` to start from a snapshot,
and `Egress` (see "Egress rules") to limit what the sandbox may connect out to. `Template` may also be the id or name
of a template your account built (see "Templates from container images"). `IdlePauseS` pauses the sandbox by itself
after that many seconds without activity (a pointer: 0 never pauses it; see "Lifecycle"), and `Secrets` binds
secrets to hosts (see "Secrets"). `TimeoutS` is its lifetime in seconds, up to your account's `MaxLifetimeS` (see
"Limits and ended sandboxes"); `NoEnd` asks for a sandbox with no end instead (see "No end"), and `Free` for your
account's free sandbox (see "The free sandbox"). redu answers 201 once the sandbox is
running. When it is still being made after about 40 seconds, redu answers 202 with a `workflow_id`, and `Create`
waits for it through
`GET /v1/sandboxes/requests/{workflow_id}` (for at most `WaitOptions.WaitTimeout`, by default the longest the request
can run). `StartCreate` hands the 202 back instead:

```go
sb, pending, err := client.Sandboxes.StartCreate(ctx, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
if err != nil {
	return nil, err
}
if pending != nil {
	state, err := client.Sandboxes.WaitForRequest(ctx, pending.WorkflowID, 0)
	if err != nil {
		return nil, err
	}
	sb = state.Sandbox
}
```

The client never sends a create twice by itself: a create whose answer was lost may still be running, and a second
one makes a second sandbox (`List` shows the first one once it is ready). `CreateOptions.IdempotencyKey` lets you
repeat a create safely once the first one has answered: redu stores that answer for the key for 24 hours.

From a template, a create can also set the sandbox's size, each 0 for the template's own: `VCPUs` (1 to 4), `MemoryMB`
(one of `redu.SandboxMemoryMB`: 1024, 2048, 4096 or 8192) and `DiskGB` (at least this much disk, 1 to 10). A vCPU count or memory size other
than the template's takes the slower path (seconds rather than a fraction of one). Every read shows the sandbox's
`VCPUs`, `MemoryMB` and `DiskGB`, the size it is billed at. `400 size_unsupported` (the template cannot be made at that
size), `409 quota_exceeded` (your sandbox limits cannot hold it now). `NetworkID` puts it on one of your private
networks, so it reaches your machines there; all its traffic leaves through that network. It gets a security group of
its own that lets nothing in, and it is not public (no public names, no terminal). `404 network_not_found`, `409
network_unusable` (no IPv4 subnet), `409 security_group_quota_exceeded`. A size with `Snapshot` (a sandbox made from
a snapshot has the snapshot's size), and `Public` with `NetworkID`, are refused before anything is sent.

```go
big, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node", VCPUs: 2, MemoryMB: 2048, DiskGB: 8}, nil)
if err != nil {
	return err
}
fmt.Println(*big.VCPUs, *big.MemoryMB, *big.DiskGB)
inside, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node", NetworkID: networkID}, nil)
if err != nil {
	return err
}
fmt.Println(inside.NetworkID) // one of your private networks, from GET /v1/private_networks
```

`Volumes` attaches and mounts one or two of your volumes (`SandboxVolumesMax`), from a template only: with `Snapshot`
it is refused before anything is sent. Each is a `VolumeInput`: `ID` from `GET /v1/volumes/list`; `MountPath` an
absolute path outside the system's own directories (empty: `/mnt/volumes/<id>`; no two at the same place or one inside
the other); `Format` (nil or true) formats a volume with no filesystem, partition table or other signature, so its data
is gone, and mounts one with a signature as it is (false: a volume with none fails the create). Every read shows
`Sandbox.Volumes` (`VolumeID`, `MountPath`, `Status`). When the sandbox is deleted, or ends, its volumes are detached
and keep their data; a volume keeps its own price while attached. A sandbox with volumes cannot be snapshotted, forked
or suspended (`409 sandbox_has_volumes`: pause it instead). An API key needs `volume:attach` or `volume:*` beside its
sandbox scope (`403 insufficient_scope`).

```go
keep := false // a volume with no filesystem fails the create instead of being formatted
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{
	Template: "ubuntu-node",
	Volumes:  []redu.VolumeInput{{ID: volumeID, MountPath: "/work", Format: &keep}}, // an id from GET /v1/volumes/list
}, nil)
if err != nil {
	return err
}
for _, v := range sb.Volumes {
	fmt.Println(v.VolumeID, *v.MountPath, v.Status) // "attached"
}
```

| Code | What it means |
|---|---|
| `404 volume_not_found` | no such volume in your account |
| `409 volume_in_use` | it is attached to something else: a machine or another sandbox |
| `409 volume_not_available` | it is being made, changed or deleted, or it failed |
| `400 volume_unsupported` | it is encrypted, or it can be attached to several machines at once |
| `400 too_many_volumes` | the template takes fewer volumes |
| `409 volumes_unavailable` | volumes cannot be attached to sandboxes yet on this cloud |
| `502 volume_attach_failed` | they could not be attached: no sandbox was made, and the volumes stay available |

In each of them nothing was made.

### The free sandbox

Every account with the free tier has one free sandbox: 1 vCPU and 1 GB of memory from a template, never charged, one
at a time, with 50 hours a calendar month (UTC) of running and paused time (suspended time does not count). An account
with no card has it during its 7-day trial; an account with a card has it every month, beside its paid sandboxes. When
the month's hours are used it is deleted, and a new one can be made from the 1st of the next month. It never has no
end, and it lives at most 30 days after its create, extends included, whatever the account (`FreeSandbox.MaxLifetimeS`
in `Limits`).

`CreateSandboxInput.Free` asks for it (`&true`) or for a paid sandbox (`&false`); nil leaves the field out, and an
account with no card then gets its free sandbox while any other gets a paid one. It is sent only when given. It takes
no `Snapshot`, other `VCPUs` or `MemoryMB`, `DiskGB`, `Public`, `NetworkID`, `Volumes`, `MaxSpend` or `NoEnd`, and a
`TimeoutS` above 2592000 for it is a `400 validation_error` on `timeout_s`. It is created through the redu MCP only: a create
from this client that asks for it (`Free` true, or an account with no card leaving `Free` nil) answers
`403 free_sandbox_mcp_only` once nothing else refuses it.

Once made it is used as any sandbox, and every read shows `Sandbox.Free` true. It keeps its size (`Resize` answers
`403 free_sandbox_size`) and costs nothing, so it takes no spend cap (`SetLifecycle` with `MaxSpend` or
`RemoveMaxSpend` answers `403 free_sandbox_options`). `Extend` of it with 0 answers `403 free_sandbox_options`, and a
lifetime past its 30 days (`Extend`, `SetLifecycle`) a `400 validation_error` on `timeout_s`. `Limits` shows whether
your account can have it now and its hours this month (`FreeSandbox`, see "Limits and ended sandboxes").

| Code | What it means |
|---|---|
| `403 free_sandbox_options` | the create asked for something it does not take (one of the options above, or `NoEnd`); or `Extend` of it with 0, or a spend cap for it in `SetLifecycle` |
| `403 free_sandbox_mcp_only` | it is created through the redu MCP only |
| `403 free_sandbox_exists` | your account has it already, one at a time: use it, or delete it to make another |
| `409 free_sandbox_creating` | it is being created: its request says how that ends |
| `402 free_sandbox_hours_used` | this month's hours are used: a new one can be made from the 1st of the next month (UTC) |
| `403 free_sandbox_size` | a resize of it: it keeps its size (a paid sandbox, or a paid fork of it, can be any size) |
| `403 free_sandbox_unavailable` | your account has no free sandbox now: its setup is not complete |

In each of them nothing was made or changed.

### Spend cap (`MaxSpend`)

`MaxSpend` is a cap in GBP for one sandbox (at least 0.10, at most 1000; a smaller one is refused with
`400 validation_error`). When what the sandbox has cost reaches it, the sandbox is deleted, and nothing is charged above
it. The sandbox can keep running past its cap for up to one usage interval of the sandbox service plus a minute before
it is deleted; that run is not charged. A sandbox made with one shows `Spend` (so far), `MaxSpend` and `SpendUpdatedAt`
(when the usage `Spend` comes from was read; nil before the first read), so `Spend` can trail what the sandbox has cost.
With the same API version, each template has a `Price` (GBP per busy vCPU-hour and per GB-hour of memory while it runs,
the disk included, and what an hour costs idle and fully busy). A paused or suspended sandbox costs storage only: its
memory at the storage rate. From the later API version of 21 Nov 2026 the price also has `StoragePerGBMonth` (the
storage rate), `PausedOrSuspendedPerHour` and `PausedOrSuspendedPerMonth`, and each snapshot has its own `Price`
(`SnapshotPrice`: `PerGBMonth`, and `PerMonth`, a month of it at its size, nil while its size is not known).

`MaxSpend` needs the redu API version that adds sandbox spend caps. An API without it refuses the field
(`400 validation_error`, since the create's schema is strict). A key with a monthly sandbox cap that has been reached
gets `402 spend_cap_reached` on create.

### Exec

```go
out, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{
	Argv:      []string{"node", "-e", "console.log(1 + 1)"}, // or Command: "echo hi" (run by /bin/sh -c)
	Env:       map[string]string{"A": "1"},
	Cwd:       "/root",
	Stdin:     "...",
	TimeoutMs: 30000, // 1000 to 30000
}, nil)
if err != nil {
	return err
}
if out.ExitCode != nil { // nil when a signal ended it (out.Signal)
	fmt.Println(*out.ExitCode, out.Stdout, out.Stderr, out.StdoutTruncated, out.StderrTruncated)
}
fmt.Println(out.DurationMs, out.IdempotencyKey, out.Attempts)
```

`DurationMs` is a `*float64`: it can carry a fraction.

A command runs for at most 30 seconds. Start longer work in the background and read its output later with another
command (`nohup sh -c '...' > /tmp/out.log 2>&1 &`, then `tail -c 65536 /tmp/out.log`). Stdout and stderr are cut
at 64 KiB each.

A command is not safe to run twice, so every call carries an `Idempotency-Key` (yours, or a new random one), and the
answers decide what happens next:

| Answer | Did it run? | What the client does |
|---|---|---|
| 200 | yes | returns the result |
| 202 (no result after about 40 s) | may have | sends it again with the **same** key, which never runs it twice and answers from the first run |
| no answer (lost connection, timeout, a proxy's error page) | may have | the same: sends it again with the same key |
| a 2xx whose body is not JSON (`unexpected_answer`) | may have: the request got through | the same; on the last attempt it returns `Ran: RanUnknown` |
| 502 `exec_outcome_unknown` | may have | sends it once more with the same key; a second one is final (`RanUnknown`) |
| 502 `exec_result_lost` | yes | returns (`RanYes`): check its effects before running it again |
| 503 `exec_not_started`, 429 `sandbox_busy` | no | the key keeps this answer for about a day, so with its own key the client tries once more under a new key; with your key it returns (`RanNo`) |
| 409 `idempotency_key_reused` | no | returns: the same key was used for another command |
| any other error | no, or unknown after an earlier lost answer | returns |
| the context ends | unknown while a request was in flight | returns `canceled` |

At most `ExecOptions.MaxAttempts` requests (default 4) are sent per call. Every exec error carries `Ran` and
`IdempotencyKey`, so you know whether running it again is safe and under which key it was tried. To repeat a command
yourself after `RanUnknown`, call `Exec` again with the same input and that key:

```go
_, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "echo hi"}, nil)
if e, ok := redu.AsError(err); ok && e.Ran == redu.RanUnknown {
	_, err = client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "echo hi"},
		&redu.ExecOptions{IdempotencyKey: e.IdempotencyKey})
}
```

### Public names

A sandbox made with `Public: true` can have one public https name per port. The program must listen on
`0.0.0.0:<port>` and keep running after the command that starts it.

```go
_, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{
	Command: `nohup node -e "require('http').createServer((q, s) => s.end('ok')).listen(8000, '0.0.0.0')" > /tmp/http.log 2>&1 &`,
}, nil)
if err != nil {
	return err
}
name, err := client.Sandboxes.AddPublicName(ctx, sb.ID, redu.PublicNameInput{Port: 8000}, nil)
if err != nil {
	return err
}
fmt.Println(name.URL) // https://...redu.cloud
return client.Sandboxes.RemovePublicName(ctx, sb.ID, name.ID, nil)
```

Without `Domain` a name is generated under redu.cloud; a domain of your own must be verified for your account first.

### Terminal

A root shell in the sandbox. `OpenTerminal` answers one of two kinds, and `Kind` says which.

```go
term, err := client.Sandboxes.OpenTerminal(ctx, sb.ID, redu.TerminalInput{Cols: 120, Rows: 40}, nil)
if err != nil {
	return err
}
switch term.Kind {
case redu.TerminalKindWebsocket: // any live sandbox, where the platform offers it
	fmt.Println(term.Session.URL, term.Session.Subprotocols[0]) // open it within 60 s, once; Token is the way in
case redu.TerminalKindWeb: // a public sandbox, elsewhere: a shell in the browser
	fmt.Println(term.Web.URL, term.Web.Username, term.Web.Password) // the password is answered only now
}
closed, err := client.Sandboxes.CloseTerminal(ctx, sb.ID, nil)
if err != nil {
	return err
}
fmt.Println(closed.Terminal, closed.Stopped) // "stopped" and true when a running terminal was stopped
```

Where the platform offers terminals over its websocket, any live sandbox gets one, private ones included:
`TerminalKindWebsocket`, with `Session` (`URL`, a one-time `Token`, `Protocol`, `Subprotocols`, `ExpiresAt`,
`IdleTimeoutS`). Connect within 60 seconds, once, with a websocket client of your own: open `URL` offering
`Subprotocols` (or with `Token` as a bearer token). `TerminalInput` sets its size (`Cols`, `Rows`, 1 to 1000) and how
long it may sit with no byte either way (`IdleTimeoutS`, 60 to 3600 seconds); a zero value sends no body. When redu
answers 202 (a suspended sandbox is woken first), it keeps no token for later, so `OpenTerminal` asks again after the
poll interval, up to `redu.SessionOpenAttempts` (3) requests in all, then returns `still_pending` (status 202): open it
again in a moment. `StartOpenTerminal` sends one request and hands that 202 back. The client never puts the token in an
error; do not log `Token` or `Subprotocols` yourself.

Elsewhere, a sandbox made with `Public: true` gets the web terminal: `TerminalKindWeb`, with `Web` (`URL`, `Username`,
`Password`), a root shell in the browser at a public name of port 7681. Anyone with the URL and the password has the
shell. redu answers the password once and keeps it nowhere: opening the terminal again restarts it with a new
password and keeps the URL. When the open answers 202, the password comes with the 202 and the URL with the request's
end; `OpenTerminal` puts them together. If its wait ends early (`wait_timeout`), that password is lost with it;
`StartOpenTerminal` hands the 202 (with the password) back instead.

`CloseTerminal` says what it found: `stopped`, `none` (no terminal was running), or `not_stopped` (the sandbox is paused
or not running: its name is removed, but the terminal may run again with its old password, so close it again once the
sandbox runs, or delete the sandbox). From the API version of 27 Nov 2026 it also says what it did to the terminals over
the websocket: `PlatformTerminals` is `ended` (`PlatformTerminalsEnded` says how many; a token handed out before no
longer opens one) or `not_closed` (they end when their connection closes, after their idle timeout, or when the sandbox
is deleted). One open or close of the web terminal runs at a time per sandbox: `409 terminal_busy`.

### Extend

```go
x, err := client.Sandboxes.Extend(ctx, sb.ID, 7200, nil) // 60 or more seconds from now, up to your account's MaxLifetimeS
if err != nil {
	return err
}
if x.ExpiresAt != nil { // nil: it has no end
	fmt.Println(*x.ExpiresAt, x.PreviousExpiresAt, x.Extended, x.Capped, x.MaxExpiresAt)
}
```

The sandbox then ends `timeoutS` seconds from now, never sooner than it already would (`Extended` is false then), and
never past its longest life after it was created: the platform's (`MaxExpiresAt`, nil when the platform has none), or
30 days for an account with no card and for the free sandbox. `Capped` is true when that cut the ask. `timeoutS` is 60
or more, up to `MaxLifetimeS` (see "Limits and ended sandboxes"; the free sandbox's is at most 2592000, else a `400
validation_error` on `timeout_s`); 0 takes the sandbox's end away (see "No end"), never the free sandbox's, and a
sandbox with no end keeps it. Calling it again is safe, so it works as a keep-alive; leave `ExtendOptions.IdempotencyKey`
empty for that, since a repeated key replays the first answer and extends nothing. A sandbox costs while it lives. `409
sandbox_deleting`, `402 max_spend_reached` or `spend_cap_reached`, and `404 sandbox_not_found` once it has ended.

### No end

```go
l, err := client.Sandboxes.Limits(ctx)
if err != nil {
	return err
}
if !l.NoEnd { // an account with no card, or a platform that does not offer it
	return nil // give lifetimes in seconds instead, at most l.MaxLifetimeS
}
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node", NoEnd: true}, nil)
if err != nil {
	return err
}
fmt.Println(sb.ExpiresAt == nil, sb.MaxExpiresAt == nil)  // true true: it runs until it is deleted
_, err = client.Sandboxes.Extend(ctx, running.ID, 0, nil) // 0 takes a running sandbox's end away
return err
```

`CreateSandboxInput.NoEnd` (it sends `timeout_s` 0), or `Extend` with 0, asks for a sandbox with no end: it runs until
you delete it, or until its `MaxSpend`, its API key's monthly cap or a suspended account ends it, and every read shows
its `ExpiresAt` and `MaxExpiresAt` as nil. It is billed by use as any sandbox, and `IdlePauseS` still puts it to sleep.
Only where `Limits` says `NoEnd`: the platform offers it and the account has a card. Never with volumes attached, and
never for the free sandbox. `NoEnd` with `TimeoutS` is refused before anything is sent; the rest is sent as given, and
redu checks it. A fork and a lifecycle change never give no end: extend the sandbox for that.

The platform's maintenance (an update or a planned restart of the server it runs on) pauses a sandbox with no end for
a few minutes and brings it back as it was, with its address, public names and secrets: its open connections,
terminals and SSH sessions are cut, and calls to it during those minutes fail (try again after). A sandbox lives on one
server with its memory and disk, so a failure of that server can still end it: the platform then deletes it, and the
ended sandbox reads `EndReason` `lost`.

| Code | What it means |
|---|---|
| `403 no_end_needs_card` | a sandbox with no end needs a card on the account: nothing was made or changed |
| `403 free_sandbox_options` | the free sandbox never has no end (see "The free sandbox") |
| `400 validation_error` on `timeout_s` | no end is not offered on this platform yet, or the sandbox has volumes; or a lifetime above your account's `MaxLifetimeS` (or the free sandbox's 30 days) |
| `503 no_end_unavailable` | no end cannot be given right now: no sandbox was kept, and an existing one keeps the end it had. A create or an extend returns it at once: the client never sends it again |

### Pause, suspend, resume

```go
if _, err := client.Sandboxes.Pause(ctx, sb.ID, nil); err != nil { // CPUs stop, memory kept: no CPU charge
	return err
}
if _, err := client.Sandboxes.Suspend(ctx, sb.ID, nil); err != nil { // memory saved and freed: no memory charge
	return err
}
r, err := client.Sandboxes.Resume(ctx, sb.ID, nil)
if err != nil {
	return err
}
fmt.Println(r.Status, r.From) // running disk
```

Each returns a `SandboxStateResult`: `Status`, `Already` (it was in that state), `From` (`"disk"` after a suspend) and
`ExpiresAt`. A paused sandbox refuses commands (`409 sandbox_not_running`); a suspended one is resumed by its next
command (`ExecOutcome.Resumed`). Both are still deleted at `ExpiresAt` and still count against your limits. A 202 is
waited on. Codes: `409 sandbox_suspended` (a suspended sandbox cannot be paused), `409 sandbox_cannot_suspend` (a
command or file transfer runs in it, or it was just created: try again in a minute, or pause it), `409
sandbox_resume_unavailable` (no room right now: it stays suspended with its memory and files), `409
sandbox_state_busy` (another change of it is under way). No `Idempotency-Key` is ever sent with these: redu's replay
cache keys on the credential and the key, whatever the route, so a reused key would replay a pause's answer for a
resume.

### Lifecycle

What puts a sandbox to sleep and what ends it, read and changed in one place.

```go
l, err := client.Sandboxes.GetLifecycle(ctx, sb.ID)
if err != nil {
	return err
}
end := "no end"
if l.ExpiresAt != nil {
	end = *l.ExpiresAt
}
fmt.Println(l.IdlePauseChangeable, end, l.Spend) // what puts it to sleep and what ends it
idle, budget := 300, 5.0
changed, err := client.Sandboxes.SetLifecycle(ctx, sb.ID, redu.LifecycleInput{
	IdlePauseS: &idle,   // paused by itself after 5 minutes without activity (0: never)
	MaxSpend:   &budget, // a new cap in GBP, above what it has cost so far (RemoveMaxSpend: no cap)
	TimeoutS:   7200,    // it then lives 2 hours from now, as Extend does
}, nil)
if err != nil {
	return err
}
fmt.Println(*changed.IdlePauseS, *changed.MaxSpend, changed.Changed.ExpiresAt.Extended)
```

`GetLifecycle` answers its idle pause (`IdlePauseS`, nil when none was set, and `IdlePauseChangeable`, whether it can
be changed on this platform now), its end (`ExpiresAt`, `MaxExpiresAt`: both nil when it has no end), and its spend
(`Spend`, `MaxSpend`, `SpendUpdatedAt`, and `KeySpendCap`, the monthly cap of the API key that made it). A read: a 202
or a lost answer is read again.

`SetLifecycle` changes each field by its own rule, and a field left out stays as it is: `TimeoutS` as `Extend` does
(never shorter, never past your account's longest life; a sandbox with no end keeps it, and only `Extend` with 0 gives
no end), `MaxSpend` a new cap above what it has cost so far
(`RemoveMaxSpend` removes it; not both), `IdlePauseS` a new idle pause (0 to 86400 seconds; 0 never pauses it and wakes
a sandbox asleep for idleness). It needs at least one; an empty change is refused before anything is sent. The answer
is the lifecycle after the change, and `Changed`, each part only when it changed it (`IdlePauseS`, `MaxSpend` and
`ExpiresAt`, each with `From` and `To`; `ExpiresAt` with `Capped` and `Extended`). A 202 is waited on through
`GET /v1/sandboxes/requests/sandbox-lifecycle-{id}`; `StartSetLifecycle` hands it back. Sending the same change again
is safe; the client never sends it twice by itself, and never with an `Idempotency-Key`. A paused sandbox is billed
for its memory only, and resumes on its next command. The free sandbox costs nothing, so it takes no `MaxSpend` or
`RemoveMaxSpend` (`403 free_sandbox_options`), and it lives at most 30 days after its create (a `TimeoutS` above
2592000 for it is a `400 validation_error` on `timeout_s`).

| Code | What it means |
|---|---|
| `409 lifecycle_busy` | a change of its lifecycle is under way: wait for it |
| `403 free_sandbox_options` | a spend cap for the free sandbox, which costs nothing |
| `409 max_spend_below_spend` | the new cap is not above what it has cost so far |
| `409 idle_pause_not_changeable`, `409 idle_pause_change_unsupported` | its idle pause cannot be changed on this platform, or on this sandbox: fork it with `ForkInput.IdlePauseS` |
| `409 sandbox_deleting` | its delete has begun |
| `402 max_spend_reached`, `402 spend_cap_reached` | its own cap, or the API key's monthly cap, is reached |
| `502 idle_pause_outcome_unknown` | the idle pause may have been changed: send the same change again |
| `503 usage_not_current` | its usage is not recent enough to change its cap safely: try again in a few minutes |

In each of them nothing changed, except that a change that failed after its idle pause or its cap was applied says
so: `redu.LifecycleAppliedOf(err)` is what was applied (its `IdlePauseS`, its `MaxSpend`), from the error's `applied`.

`IdlePauseS` is also a create field (`CreateSandboxInput.IdlePauseS`) and a fork field (`ForkInput.IdlePauseS`; a copy
without one keeps the original's), and every read shows it (`Sandbox.IdlePauseS`). It is a pointer, so that 0 (never
pause) can be sent.

### Files

```go
_, err := client.Sandboxes.WriteFile(ctx, sb.ID, "/root/app/main.py", []byte("print('hi')\n"),
	&redu.WriteFileOptions{Mode: "644"})
if err != nil {
	return err
}
data, err := client.Sandboxes.ReadFile(ctx, sb.ID, "/root/app/main.py") // at most 8 MiB
if err != nil {
	return err
}
fmt.Println(string(data))
var buf bytes.Buffer // any io.Writer: a file, a hash
if _, err := client.Sandboxes.ReadLargeFile(ctx, sb.ID, "/root/app/main.py", &buf, nil); err != nil {
	return err
}
return client.Sandboxes.ReadFileRanges(ctx, sb.ID, "/root/app/main.py", nil, func(p *redu.FileRange) error {
	fmt.Println(p.Offset, len(p.Data), p.Size) // Size is -1 while the sandbox does not know it
	return nil
})
```

Paths are absolute (at most 4096 characters). `ReadFile` returns `413 file_too_large` for a file over 8 MiB (its
message says the size): read it with `ReadLargeFile`, or part by part with `ReadFileRanges` or `ReadFileRange(ctx, id,
path, offset, length)` (length 0: to the end), which follows the `Content-Range` of each answer. `416
range_not_satisfiable` past the end, `404 file_not_found` when the sandbox has no such file. `WriteFile` sends at most
`FileWriteMaxBytes` (12517376 bytes, 12 MiB less 64 KiB; a larger file is refused before anything is sent), replaces a
file that is there, and creates missing parent folders.

### Background commands

```go
cmd, err := client.Sandboxes.StartCommand(ctx, sb.ID, redu.CommandInput{Command: "npm run build", Cwd: "/root/app"}, nil)
if err != nil {
	return err
}
_, err = client.Sandboxes.FollowCommand(ctx, sb.ID, cmd.ID, nil, func(o *redu.CommandOutput) error {
	fmt.Print(o.Stdout)
	return nil
})
if err != nil {
	return err
}
end, err := client.Sandboxes.WaitForCommand(ctx, sb.ID, cmd.ID, nil) // or all of it at the end
if err != nil {
	return err
}
fmt.Println(*end.Command.ExitCode, end.Stdout, end.StdoutLost)
_, err = client.Sandboxes.StopCommand(ctx, sb.ID, cmd.ID, redu.SignalKill) // "" sends TERM
return err
```

A background command runs for up to an hour (`TimeoutMs`, default and most 3600000), at most 16 at once per sandbox
(`429 sandbox_busy`). `StartCommand` follows Exec's rules for a lost answer and its `Idempotency-Key` (the table
above): the same key never starts it twice, and its errors carry `Ran` and `IdempotencyKey`. `GetCommand` reads the
output past `StdoutOffset` and `StderrOffset`, waiting up to `WaitMs` (20000 at most) for more; ask again from
`StdoutNext` and `StderrNext`. `FollowCommand` does that until the command has ended and all its output is read
(`FollowOptions.Timeout` stops following with `wait_timeout`, its `Details` holding the offsets to follow on from; the
command runs on). The sandbox keeps the last 1 MiB of each stream: what was written faster than it was read is counted
in `StdoutLost` and `StderrLost`. `404 command_not_found` once it is forgotten (the last 32 ended ones are kept).

### Snapshots

```go
snap, err := client.Sandboxes.TakeSnapshot(ctx, sb.ID, redu.SnapshotInput{Name: "deps-installed"}, nil)
if err != nil {
	return err
}
fmt.Println(snap.ID, snap.Status) // "available"
if snap.SizeBytes != nil {
	fmt.Println(*snap.SizeBytes) // what it holds on its server; redu may not know it yet (nil)
}
fromSnap, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Snapshot: snap.ID}, nil)
if err != nil {
	return err
}
fmt.Println(fromSnap.FromSnapshot) // the snapshot's id
snaps, err := client.Sandboxes.ListSnapshots(ctx)
if err != nil {
	return err
}
fmt.Println(len(snaps))
return client.Sandboxes.DeleteSnapshot(ctx, snap.ID, nil) // sandboxes made from it keep running
```

A snapshot holds a running or paused sandbox's files, memory and running programs; the sandbox pauses for about a
second while it is taken. It is kept until you delete it, also after the sandbox is gone, on the server the sandbox
ran on: it is not a backup. `Create` with `Snapshot` instead of `Template` starts a sandbox from an available one, at
its size and template. Codes: `409 snapshot_in_progress` (one take at a time per sandbox), `409
sandbox_busy_for_snapshot` (a command or a file transfer runs in it), `409 snapshot_not_possible` (it is not running
or paused), `409 snapshot_limit_reached` (delete one first), `409 snapshot_deleting` (a delete of one still being
taken). A create from a snapshot: `404 snapshot_not_found`, `409 snapshot_unavailable`, `503
snapshot_server_unavailable`.

The client never sends a take twice by itself. Two answers say different things:

| Answer | Was it taken? | What to do |
|---|---|---|
| `503 snapshot_not_taken` (`CodeSnapshotNotTaken`) | no, nothing was kept | take it again |
| `503 snapshot_outcome_unknown` (`CodeSnapshotOutcomeUnknown`), a lost answer (`network_error`), a wait that ended (`wait_timeout`) | it may have been | list your snapshots, and wait a few minutes before taking another: one that was taken counts against your limit even while it is not listed |

```go
_, err := client.Sandboxes.TakeSnapshot(ctx, sb.ID, redu.SnapshotInput{}, nil)
if redu.IsCode(err, redu.CodeSnapshotOutcomeUnknown) {
	snaps, lerr := client.Sandboxes.ListSnapshots(ctx) // it may be there: do not take another yet
	if lerr != nil {
		return lerr
	}
	fmt.Println(len(snaps))
	return nil
}
return err
```

`TakeSnapshot` and `Fork` take `CreateOptions`: its `IdempotencyKey` repeats one safely once it has answered. redu
keeps that first answer for the key for 24 hours, whatever the route, so give each call its own key. A call whose key
was used before for another request gets that request's answer and does nothing: `Create`, `TakeSnapshot` and `Fork`
refuse an answer that is not theirs (a create's sandbox as a fork's copy, another sandbox's snapshot) with
`unexpected_answer`, and the answer in `Details`.

### Fork

```go
cp, err := client.Sandboxes.Fork(ctx, sb.ID, redu.ForkInput{
	Name:     "try-b",                     // optional
	TimeoutS: 1800,                        // its own lifetime (default 3600)
	Env:      map[string]string{"B": "1"}, // the only env its commands get
	MaxSpend: 1,                           // its own cap, GBP
}, nil)
if err != nil {
	return err
}
fmt.Println(cp.ID, cp.ForkedFrom) // a new id, and the original's
```

A fork is a new sandbox: a running copy of a running or paused one as it is now (its files, memory and running
programs), at its template and size. The original goes on; it pauses a moment while its memory is copied. The copy
keeps the original's egress rules, is public when the original is (with no public names yet), counts against your
limits and is billed as any sandbox. Programs keep running in the copy, so anything they do outside happens twice.
Its `TimeoutS` is 60 or more, up to your account's `MaxLifetimeS`; a copy never starts with no end (`Extend` it with
0 once it runs). Codes: `409 fork_not_now` (a command or a file transfer runs in it: fork it between them), `409 fork_unsupported`,
`409 sandbox_not_running`, `503 fork_no_room` (no room on the original's server: try again in a few minutes). The
client never sends a fork twice by itself: a fork whose answer was lost may still make its copy, which `List` then
shows.

### Egress rules

```go
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{
	Template: "ubuntu-node",
	Egress: &redu.EgressPolicy{
		DefaultAction: redu.EgressDeny, // for a connection no rule matches
		Rules: []redu.EgressRule{
			{Action: redu.EgressAllow, Hosts: []string{"registry.npmjs.org", "*.github.com"}, Ports: []redu.EgressPort{redu.Port(443)}},
			{Action: redu.EgressAllow, CIDRs: []string{"198.51.100.0/24"}, Ports: []redu.EgressPort{redu.PortRange(5432, 5433)}},
		},
	},
}, nil)
if err != nil {
	return err
}
fmt.Println(sb.Egress.DefaultAction, len(sb.Egress.Rules), *sb.Egress.UpdatedAt)
```

The rules are tried in order and the first that matches decides; `DefaultAction` decides the rest. With `Egress` nil,
everything is allowed. A host matches the name a TLS or HTTP connection carries: an exact name, or `*.example.com`
for every name under it (not example.com itself). `CIDRs` are IPv4 networks (sandboxes have no IPv6); a rule gives
hosts or CIDRs, not both. Ports are `Port(443)` or `PortRange(8000, 8999)`. At most 32 rules, 256 host names, 128
address ranges and 32 ports per rule; rules refused as written are `400 validation_error`, with redu's sentence. The
rules are set at create, and a fork keeps them. Every read shows them in `Sandbox.Egress`, as redu normalized them
(`UpdatedAt` nil for a sandbox made without rules).

`ChangeEgress` replaces the rules of a running or paused sandbox, live: the same policy, rules and limits as at create.
Nothing restarts; the open connections the new rules refuse are closed. `EgressPolicy{DefaultAction: EgressAllow}`
removes every rule.

```go
x, err := client.Sandboxes.ChangeEgress(ctx, sb.ID, redu.EgressPolicy{
	DefaultAction: redu.EgressDeny,
	Rules: []redu.EgressRule{
		{Action: redu.EgressAllow, Hosts: []string{"pypi.org", "files.pythonhosted.org"}, Ports: []redu.EgressPort{redu.Port(443)}},
	},
}, nil)
if err != nil {
	return err
}
fmt.Println(x.Egress.DefaultAction, len(x.Egress.Rules)) // every read shows these rules from now on
if x.ConnectionsClosed != nil {
	fmt.Println(*x.ConnectionsClosed) // the open connections the new rules closed
}
```

A 202 is waited on through `GET /v1/sandboxes/requests/sandbox-egress-rules-{id}`; `StartChangeEgress` hands it back.
Sending the same rules again is safe; the client never sends them twice by itself.

| Code | What it means |
|---|---|
| `409 egress_change_busy` | a change of its rules is under way: wait for it, then send yours again |
| `409 egress_change_unavailable` | a running sandbox's rules cannot be changed on this platform yet: create a sandbox with the rules you need |
| `409 egress_change_unsupported` | it started before its rules could be changed while it runs: it keeps them until it ends |
| `409 egress_not_filtered` | its connections are not filtered, so rules would never apply to it |
| `409 sandbox_suspended` | resume it first |
| `409 sandbox_changing` | another change of it (a resize, a suspend or a resume) is under way: try again in a moment |
| `409 sandbox_ending`, `409 sandbox_not_running` | it is being deleted or has ended, or it does not run |
| `400 egress_rules_refused` | the rules were refused as written |
| `502 egress_change_outcome_unknown` | the change may have been made: send the same rules again; until then reads show the rules last confirmed |

Nothing changed in any of them but the last.

### Egress log

```go
page, err := client.Sandboxes.EgressLog(ctx, sb.ID, &redu.EgressLogOptions{Limit: 100})
if err != nil {
	return err
}
fmt.Println(len(page.Events), page.NextSince, page.More)
next, err := client.Sandboxes.EachEgressEvent(ctx, sb.ID, nil, func(e *redu.EgressEvent) error {
	if e.Type == redu.EgressDenied && e.Rule != nil {
		fmt.Println(e.Seq, e.Rule.Number, e.Rule.Default) // Default: no rule matched
	}
	return nil
})
if err != nil {
	return err
}
fmt.Println(next) // read on later from EgressLogOptions{Since: next}
```

Each `EgressEvent` has a `Type`, a `Seq` and an `At`: `connect` (`Host`, `ClaimedHost`, `Address`,
`RequestedAddress`, `Port`, `Protocol`), `denied` (`ConnectSeq`, and the `Rule` that denied it: its number, or
`Default`), `closed` (`BytesOut`, `BytesIn`, `DurationMs`), `failed`, and `refused` (`Reason`: too_many_open, too_fast
or local_address, and `Counts`). `EgressLog` reads one page (`Limit` 1 to 500, 200 by default). `EachEgressEvent`
reads on from each page's `NextSince` while redu says `More` (a page can come back empty with `More` true when the
records it scanned held no connection), and returns where to read on from later. It never asks twice for a
`NextSince` that did not move on: such a page ends it with `unexpected_answer`. A host name in the log was written by
a program in the sandbox: show it, never trust it.

### Resize

```go
r, err := client.Sandboxes.Resize(ctx, sb.ID, redu.ResizeInput{VCPUs: 2, MemoryMB: 2048}, nil)
if err != nil {
	return err
}
fmt.Println(r.Resize.From, r.Resize.To, r.Price.BusyPerHour) // billed at the new size from now on
```

A running sandbox's vCPUs (1 to 4) and memory (1024 to 8192 MB) change live: nothing restarts, and its files and
programs stay. Memory moves in 2 MB steps within the range its template allows. The answer is the sandbox at its new
size, with `Resize.From`, `Resize.To` and its `Price` at that size; it is billed at the new size from then on. A 202 is
waited on through `GET /v1/sandboxes/requests/sandbox-resize-{id}`; `StartResize` hands it back. The size is a target,
not a step, so calling it again for the same size is safe; the client never sends it twice by itself. `409
resize_not_available` (its template cannot be resized), `409 resize_busy` (one is under way), `409 resize_refused` (no
room right now: try again in a minute), `409 sandbox_not_running` (resume it first), `400 resize_out_of_range`, `429
resize_limit_reached`, `502 resize_failed` (nothing changed), `502 resize_incomplete` and `502 resize_outcome_unknown`
(`Get` shows the size it has, which is what it is billed at). `403 free_sandbox_size`: the free sandbox keeps its size
(a paid sandbox, or a paid fork of it, can be any size).

A sandbox's own range is in `Sandbox.ResizeRange` when the platform reports one (`MinVCPUs`, `MaxVCPUs`, `MinMemoryMB`,
`MaxMemoryMB`, `MemoryStepMB`), set by the size it was created at and fixed while it lives. Ask inside it (memory from
`MinMemoryMB` in steps of `MemoryStepMB`), or it is `400 resize_out_of_range`. `ResizeRange` is nil when the platform
reports nothing (the bounds above apply), and also when it reports null, which means the sandbox cannot be resized.

### Audit log

```go
page, err := client.Sandboxes.AuditLog(ctx, sb.ID, &redu.AuditLogOptions{Limit: 200})
if err != nil {
	return err
}
check := redu.VerifyAuditChain(page.Events, nil)
fmt.Println(check.OK, check.Checked, check.Withheld)
if !check.OK {
	fmt.Println(check.Problem.Reason, check.Problem.Message)
}
var all []redu.AuditEvent
next, err := client.Sandboxes.EachAuditEvent(ctx, sb.ID, nil, func(e *redu.AuditEvent) error {
	all = append(all, *e)
	return nil
})
if err != nil {
	return err
}
fmt.Println(len(all), redu.VerifyAuditChain(all, nil).OK, next) // read on later from AuditLogOptions{Since: next}
```

The sandbox's own event log, oldest first: each command and file read or write sent to it through the API, its
outbound connections, the programs started and ended inside it, the rule decisions that refuse something, and the
machine's own life. Never a command's env, its output or a file's content. Each `AuditEvent` is a record as the
sandbox service wrote it, passed through unchanged: its fields (`Seq`, `TNs`, `MonoNs`, `SandboxID`, `Source`, `Kind`,
`Trust`, `Data`, `Prev`, `H`) and `Raw`, its own text byte for byte. A record redu cannot answer whole comes in its
place with `Withheld` set (`platform_detail`, `too_large` or `not_json`), its `Seq`, `Prev`, `H`, `At` and `Bytes`.
`Trust` "guest" records come from inside the sandbox, so a program with root there can stop or forge them.

`AuditLogOptions.Kinds` takes kinds or families of kinds (`exec`, `exec.request`, `file`, `egress`, `proc`, `rule`,
`vm`), at most 10. `EachAuditEvent` reads on from each page's `NextSince` while redu says `More`, returns where to read
on from later, and never asks twice for a `NextSince` that did not move on (such a page ends it with
`unexpected_answer`). A read changes nothing, so a 202, a lost answer or a `429 too_many_log_reads` (at most 2 log
reads of your account at once) is read again, the 429 after its Retry-After. `502 event_log_unreadable`: the log
cannot be read past that `Since`.

`VerifyAuditChain` checks the records' `Raw` texts as the API describes: seq counts 1, 2, 3 without gaps; `prev` is
the `h` before it (64 zeros for seq 1); `h` is the SHA-256 of the record without `h`, written as Python's
`json.dumps(record, sort_keys=True, separators=(",", ":"))` writes it (the client writes that text itself: keys in
code point order, ASCII escapes, floats as Python writes them). It stops at the first problem (`AuditNotARecord`,
`AuditSeqGap`, `AuditPrevMismatch` or `AuditHashMismatch`). A withheld record's own `h` cannot be checked, but the
order across it is. Check from `Since` 0, or pass `After` (the `Last` of the check of the page before) to go on from a
later page. For records read with `Kinds`, set `OwnHashesOnly`: only each record's own `h` can be checked. The chain
has no key or signature: it shows a record changed or removed in the middle, not a log cut at its end or replaced as a
whole.

### Limits and ended sandboxes

```go
l, err := client.Sandboxes.Limits(ctx)
if err != nil {
	return err
}
fmt.Println(l.Available.Sandboxes, l.Available.VCPUs, l.Available.MemoryMB, l.ByStatus.Running, l.Snapshots.Used)
fmt.Println(l.MaxLifetimeS, l.NoEnd) // the longest lifetime you may give, and whether you may ask for no end
if free := l.FreeSandbox; free != nil {
	fmt.Println(free.Available, free.HoursUsed, free.HoursLeft, free.ResetsAt) // the free sandbox's month
	fmt.Println(free.MaxLifetimeS)                                             // its own longest life: 30 days
}
page, err := client.Sandboxes.ListEnded(ctx, &redu.EndedListOptions{Limit: 20})
for err == nil {
	for _, e := range page.Sandboxes {
		reason := "not recorded"
		if e.EndReason != nil {
			reason = *e.EndReason // deleted, expired, max_spend, key_spend_cap or lost
		}
		fmt.Println(e.ID, reason, e.Spend)
	}
	if page.NextCursor == "" {
		break
	}
	page, err = client.Sandboxes.ListEnded(ctx, &redu.EndedListOptions{Limit: 20, Cursor: page.NextCursor})
}
return err
```

`Limits` is the account's sandbox limits (`Limits`: sandboxes, vCPUs, memory, disk), what counts against them now
(`Used`, and `ByStatus`: starting, running, paused, suspended), what is left (`Available`), its snapshots (`Limit`,
`Used`), and in redu's words what counts (`Counted`) and how to have them raised (`Raise`). A sandbox asleep still
counts.

It also says how long your sandboxes may live. `MaxLifetimeS` is the largest lifetime in seconds you may give
(`TimeoutS`, `Extend`, a fork's `TimeoutS`): 2592000 (30 days) for an account with no card, at most 31536000 (365
days); while `NoEnd` is false it is also the longest a sandbox lives after its start, extends included. `NoEnd` is
true when your account may ask for a sandbox with no end now (see "No end"); it is never for the free sandbox.
`FreeSandbox` is your account's free sandbox (see "The free sandbox"): whether you can have it now (`Available`, else
`Reason`, with its `Code`, `Message` and `Hint`), its `Size` (1 vCPU and 1024 MB), `HoursPerMonth` (50), its
`HoursUsed` and `HoursLeft` this calendar month (`Month`, YYYY-MM, UTC), `ResetsAt` (when the hours count again),
`SandboxID` (the live one, or nil), `Counted` and `AtLimit` (what counts, and what happens at the limit, in redu's
words), and `MaxLifetimeS` (its own longest life: 2592000, 30 days, whatever `NoEnd` says). Each of its fields is
optional: one redu does not say is left zero or nil. An API that does not send them leaves `MaxLifetimeS` 0, `NoEnd`
false and `FreeSandbox` nil, and redu leaves `FreeSandbox` out when it could not read it.

`ListEnded` pages through the sandboxes that ended in the last 7 days, newest end first, from redu's own record: each
`EndedSandbox` with its size, `CreatedAt`, `EndedAt`, `EndReason` (`redu.EndDeleted`, `EndExpired`, `EndMaxSpend`,
`EndKeySpendCap`, `EndLost` for a sandbox with no end that a hardware failure ended and the platform deleted, or nil),
`Spend` (what it cost in all), `MaxSpend`, and `ReadableUntil`. `Limit` is 1 to `redu.EndedPageMaxLimit` (100; 50 when
left out), and `Cursor` the last page's `NextCursor`, which is empty on the last page. `GetEnded` reads one; a sandbox
that still lives is `404 sandbox_not_found` there (`Get` reads it). Both are reads: a 202 or a lost answer is read
again.

### Templates from container images

```go
build, err := client.Sandboxes.BuildTemplate(ctx, redu.TemplateBuildInput{
	Name:     "my-python",
	Image:    "python:3.12", // or ghcr.io/owner/app:1.0, or one with @sha256:<digest>
	MemoryMB: 2048,          // its sandboxes' default: one of redu.SandboxMemoryMB
	// RegistryAuth: &redu.RegistryAuth{Username: user, Password: token}, // for a private image only
}, nil)
if err != nil {
	return err
}
for {
	if build, err = client.Sandboxes.GetTemplateBuild(ctx, build.ID); err != nil {
		return err
	}
	if build.Status == redu.TemplateBuildDone || build.Status == redu.TemplateBuildFailed {
		break
	}
	time.Sleep(10 * time.Second) // a build takes a minute or more
}
if build.Status == redu.TemplateBuildFailed {
	return fmt.Errorf("the build failed: %s\n%s", *build.Error, build.Log)
}
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: *build.TemplateID}, nil)
if err != nil {
	return err
}
if err := client.Sandboxes.Delete(ctx, sb.ID, nil); err != nil {
	return err
}
return client.Sandboxes.DeleteTemplate(ctx, *build.TemplateID, nil) // its storage charge ends
```

`BuildTemplate` makes a private template of your account from a container image: `Name` (1 to 100 letters, digits,
`.`, `_` and `-`), `Image` (`[registry/]repository[:tag][@sha256:digest]`, Docker Hub when no registry is named; never
credentials in it), and its sandboxes' defaults (`VCPUs` 1 to 4, `MemoryMB`, `DiskGB` 1 to 10, which must hold what the
image unpacks to). `RegistryAuth` is for a private image: sent for this one build, never stored, logged or answered by
redu, never put in an error by the client, and shown as `[redacted]` when printed with `fmt`. The answer is the build
once redu accepted it (`Status` `queued`); it then goes on by itself (pulling, unpacking, building, uploading,
registering) to `done`, with its `TemplateID`, or `failed`, with its `Error`. `GetTemplateBuild` reads it with its
`Log`, `ListTemplateBuilds` lists them newest first. A 202 is waited on through
`GET /v1/sandboxes/requests/sandbox-template-build-{uuid}`; `StartBuildTemplate` hands it back. One build runs at a
time per account, so a repeat never starts two; the client never repeats it by itself and sends no `Idempotency-Key`.

A built template is billed as stored data, as a snapshot is (`Price`: `PerGBMonth`, and `PerMonth` at its size), from
when its build is done until `DeleteTemplate` deletes it; the build itself costs nothing. Sandboxes made from it keep
running after its delete.

`CancelTemplateBuild` answers one `TemplateBuildCancel`: `cancelling` (a running build stops at its next step, cleans
up and then reads failed; cancel it again to forget it), `finishing` (too late: it is registering its template, which
will be billed until you delete it), `forgotten` (a build that ended is no longer listed; the template it made stays),
or `pending` (redu had no answer within its wait: cancel it again in a moment; its `WorkflowID` is not read at
`/v1/sandboxes/requests`).

| Code | What it means |
|---|---|
| `409 template_build_in_progress` | another build of your account runs: one at a time |
| `409 template_name_taken` | your account already has a template with that name |
| `409 template_limit_reached` | your account holds the most built templates it can |
| `409 template_builds_unavailable` | templates cannot be built from images on this platform yet |
| `429 template_build_rate_limited` | the account started as many builds in 24 hours as it can (its own code: the client does not send it again) |
| `400 template_build_refused` | refused as written (an image reference, a registry, or a size) |
| `402 spend_cap_reached` | the API key's monthly cap is reached |
| `404 template_build_not_found` | no such build in your account |
| `404 template_not_found` | `DeleteTemplate` of a template your account did not build |
| `409 template_in_use` | snapshots need the template: `redu.TemplateInUseSnapshots(err)` names them (`ID`, `Name`); delete those first |

### Secrets

```go
sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{
	Template: "ubuntu-node",
	Secrets: []redu.SecretInput{{
		Name:  "OPENAI_API_KEY",           // the sandbox sees a placeholder in this env variable
		Value: apiKey,                     // the platform puts it into requests to these hosts only
		Hosts: []string{"api.openai.com"}, // no wildcards, no addresses
	}},
}, nil)
if err != nil {
	return err
}
fmt.Println(sb.Secrets) // names and hosts, never a value
now, err := client.Sandboxes.SetSecrets(ctx, sb.ID, []redu.SecretInput{
	{Name: "OPENAI_API_KEY", Value: apiKey, Hosts: []string{"api.openai.com"}},
	{Name: "GITHUB_TOKEN", Value: ghToken, Hosts: []string{"api.github.com"}},
}, nil) // the whole list, values included: a value is never shown back
if err != nil {
	return err
}
fmt.Println(len(now.Secrets))
_, err = client.Sandboxes.RemoveSecrets(ctx, sb.ID, nil)
return err
```

A secret bound to hosts is an env variable name (capitals, digits and `_`, at most 64), a value (1 to 8192 printable
ASCII characters) and 1 to 16 host names. The sandbox sees a placeholder in that variable, and the platform puts the
real value into requests to those hosts only, so code in the sandbox never reads it. Up to 16 at create
(`CreateSandboxInput.Secrets`, each name once and not also in `Env`). `SetSecrets` replaces the list of a living
sandbox, values included (a value is never shown back, so each change sends them all; an empty list removes them), and
`RemoveSecrets` removes every one, whatever the account's billing state. Both answer `SandboxSecrets`, names and hosts
only, and every read shows `Sandbox.Secrets` the same way.

Where a value is kept: it lives in the sandbox's own memory. To keep the sandbox through the platform's maintenance
(an update or a planned restart), it is written into the sandbox's saved state on the server it runs on, readable by
the platform only, and removed when the sandbox is brought back. A fork, and a sandbox made from a snapshot, start
without secrets: give them again. A 202 is waited on through `GET /v1/sandboxes/requests/sandbox-secrets-{id}`;
`StartSetSecrets` and `StartRemoveSecrets` hand it back. Sending the same list again is safe; the client never sends it
twice by itself.

A value is never put in an error by the client: a secret with no name, no value or no host is refused before anything
is sent, named by its place and name (`secrets[0] (name "TOKEN")`), and a `SecretInput` printed with `fmt` shows its
value as `[redacted]`. Codes: `409 secrets_change_busy` (one change at a time), `409 secrets_unavailable` (not on this
platform yet), `409 secrets_unsupported` (the sandbox started before it could have secrets: create a new one with
them), `409 secrets_need_egress_filtering`, `409 sandbox_not_running`, `400 secrets_refused`, `502 secrets_failed`
(nothing was set), `502 secrets_outcome_unknown` (send the same list again).

### SSH

```go
ssh, err := client.Sandboxes.AddSSHKey(ctx, sb.ID, publicKey, nil) // the one line of ~/.ssh/id_ed25519.pub
if err != nil {
	return err
}
fmt.Println(ssh.Server, ssh.Keys[0].Fingerprint)
fmt.Println(ssh.Connect.SSHConfig) // add it to ~/.ssh/config, and ssh.KnownHosts to ~/.ssh/known_hosts
fmt.Println(ssh.Connect.SSH)       // then run this
one, err := client.Sandboxes.OpenSSH(ctx, sb.ID, redu.SSHSessionInput{IdleTimeoutS: 600})
if err != nil {
	return err
}
fmt.Println(one.URL, one.ExpiresAt) // one.SSH is a ready command for this one connection: it carries the token
_, err = client.Sandboxes.RemoveSSHKey(ctx, sb.ID, ssh.Keys[0].Fingerprint, nil)
return err
```

SSH reaches any live sandbox of yours through the platform, private ones included. `AddSSHKey` adds one public key
(the one line of a `.pub` file; a key already there is answered as it is) and starts the sandbox's SSH server with it
(keys only, root). `RemoveSSHKey` removes one by its SHA256 fingerprint (as `GetSSH` lists it; the client encodes its
`+` and `/`), and `RemoveAllSSHKeys` removes every key and stops the server, which also ends the SSH sessions open
through the platform; both always work, whatever the account's billing state. Each answers `SandboxSSH`: `Server`
(`running` or `stopped`), `Keys` (`Type`, `Fingerprint`, `Comment`), `HostKeys`, the `KnownHosts` lines that pin them,
and `Connect` (an `SSHConfig` block whose ProxyCommand opens a session for each connection, and the `SSH` command). A
202 is waited on through `GET /v1/sandboxes/requests/sandbox-ssh-keys-{id}` (`sandbox-ssh-revoke-{id}` for every key);
the `Start...` forms hand it back. An API key needs `sandbox:ssh` for the keys.

`OpenSSH` opens ONE connection: a websocket `URL` and a one-time `Token` (60 seconds, once), the `KnownHosts` lines,
and a ready `SSH` command for that connection (it needs websocat). The sandbox's SSH server still asks for one of its
keys. `IdleTimeoutS` is 60 to 3600 seconds with no byte either way. A 202 (a suspended sandbox is woken first) is
opened again after the poll interval, up to `redu.SessionOpenAttempts` requests in all, then `still_pending`;
`StartOpenSSH` sends one. An API key needs `sandbox:ssh_connect`. The client never puts the token in an error.

Codes: `409 ssh_unavailable` (SSH is not on this platform yet), `409 ssh_unsupported` (its template has no SSH
server), `409 ssh_keys_busy` (one change of its keys at a time), `409 ssh_keys_revoked` (every key was removed while
this one was being added), `409 sandbox_not_running`, `400 ssh_key_refused`, `403 denied_by_sandbox_rules`, `502
ssh_failed`, `502 ssh_outcome_unknown` (`GetSSH`, then add it again).

## Errors

Every refusal or failure is a `*redu.Error`:

```go
_, err := client.Sandboxes.Get(ctx, id)
if e, ok := redu.AsError(err); ok && e.Code == "sandbox_not_found" {
	fmt.Println(e.Status, e.Message, e.Hint) // 404, and redu's own sentences
} else if err != nil {
	return err
}
```

| Field | Meaning |
|---|---|
| `Status` | the HTTP status, or 0 when no answer came back |
| `Code` | redu's stable code (`quota_exceeded`, `sandbox_not_public`, ...), or one of the client's own: `network_error`, `canceled`, `wait_timeout`, `still_pending`, `unexpected_answer` |
| `Message`, `Hint` | redu's sentences, unchanged |
| `Details` | the rest of redu's error, as JSON (a validation error's issues, a scope error's `required_scope`, a lifecycle change's `applied`, a template delete's `snapshots`) |
| `RetryAfter`, `HasRetryAfter` | from Retry-After |
| `WorkflowID` | when the error is how a request that answered 202 ended, or a wait for it |
| `Ran`, `IdempotencyKey` | on Exec and StartCommand errors (see the table above) |

`Unwrap` returns the cause, so `errors.Is(err, context.Canceled)` works. `redu.IsCode(err, code)` is a shortcut. The
codes of snapshots and forks are also constants: `CodeSnapshotNotTaken`, `CodeSnapshotOutcomeUnknown`,
`CodeSnapshotNotFound`, `CodeSnapshotLimitReached`, `CodeSnapshotInProgress`, `CodeSnapshotSandboxBusy`,
`CodeSnapshotNotPossible`, `CodeSnapshotUnavailable`, `CodeSnapshotServerUnavailable`, `CodeSnapshotDeleting`,
`CodeForkNotNow`, `CodeForkUnsupported`, `CodeForkNoRoom`, and those of a create's size and network, resize and the
logs: `CodeSizeUnsupported`, `CodeNetworkNotFound`, `CodeNetworkUnusable`, `CodeSecurityGroupQuotaExceeded`,
`CodeResizeNotAvailable`, `CodeResizeOutOfRange`, `CodeResizeRefused`, `CodeResizeBusy`, `CodeResizeLimitReached`,
`CodeResizeFailed`, `CodeResizeIncomplete`, `CodeResizeOutcomeUnknown`, `CodeEventLogUnreadable`, `CodeTooManyLogReads`,
and those of a change of egress rules and of volumes: `CodeEgressChangeUnavailable`, `CodeEgressChangeUnsupported`,
`CodeEgressNotFiltered`, `CodeSandboxChanging`, `CodeEgressChangeBusy`, `CodeEgressRulesRefused`,
`CodeEgressChangeOutcomeUnknown`, `CodeVolumeNotFound`, `CodeVolumeInUse`, `CodeVolumeNotAvailable`,
`CodeVolumeUnsupported`, `CodeTooManyVolumes`, `CodeVolumesUnavailable`, `CodeVolumeAttachFailed`,
`CodeSandboxHasVolumes`, and those of the API of 27 Nov 2026: `CodeLifecycleBusy`, `CodeIdlePauseNotChangeable`,
`CodeIdlePauseChangeUnsupported`, `CodeIdlePauseOutcomeUnknown`, `CodeMaxSpendBelowSpend`, `CodeUsageNotCurrent`,
`CodeSpendCapReached`, `CodeTemplateBuildInProgress`, `CodeTemplateBuildNotFound`, `CodeTemplateBuildRateLimited`,
`CodeTemplateBuildRefused`, `CodeTemplateBuildsUnavailable`, `CodeTemplateInUse`, `CodeTemplateLimitReached`,
`CodeTemplateNameTaken`, `CodeSecretsChangeBusy`, `CodeSecretsUnavailable`, `CodeSecretsUnsupported`,
`CodeSecretsRefused`, `CodeSecretsNeedEgressFiltering`, `CodeSecretsFailed`, `CodeSecretsOutcomeUnknown`,
`CodeSSHKeysBusy`, `CodeSSHUnavailable`, `CodeSSHUnsupported`, `CodeSSHKeysRevoked`, `CodeSSHKeyRefused`,
`CodeSSHFailed`, `CodeSSHOutcomeUnknown`, `CodeDeniedBySandboxRules`, `CodeTerminalUnavailable`,
`CodeSessionsNotClosable`, `CodeCommandStopUnconfirmed`, and those of a sandbox with no end and the free sandbox
(1 Dec 2026): `CodeNoEndNeedsCard` (403), `CodeNoEndUnavailable` (503), `CodeFreeSandboxOptions` (403),
`CodeFreeSandboxMCPOnly` (403), `CodeFreeSandboxExists` (403), `CodeFreeSandboxCreating` (409),
`CodeFreeSandboxHoursUsed` (402), `CodeFreeSandboxSize` (403), `CodeFreeSandboxUnavailable` (403).
`redu.LifecycleAppliedOf(err)` and `redu.TemplateInUseSnapshots(err)` read a lifecycle change's `applied` and a template
delete's `snapshots` out of `Details`. A `429 rate_limited` is sent again by the client after its Retry-After (up to
`WithMaxRateLimitRetries`, default 2): redu's rate limits answer before any route runs, so nothing was done. A 429 with
another code (`sandbox_busy`, `template_build_rate_limited`) is returned. A 5xx with one of redu's own codes
(`redu.IsSandboxAnswerCode`, a `503 no_end_unavailable` among them) is redu's answer about the request and is returned;
one without (a proxy's page, a gateway timeout) says nothing about it, so a read is read again and a wait reads on.

## Options

```go
client, err := redu.NewClient(
	redu.WithAPIKey(os.Getenv("REDU_API_KEY")),
	redu.WithBaseURL("https://console.redu.cloud"),
	redu.WithHTTPClient(&http.Client{}),
	redu.WithRequestTimeout(120*time.Second), // one HTTP request; redu holds a sandbox request up to about 40 s
	redu.WithPollInterval(5*time.Second),     // between reads of a request that answered 202
	redu.WithMaxRateLimitRetries(2),
	redu.WithUserAgent("my-agent/1.0"),
)
```

redu holds a sandbox request up to about 40 s before its 202, and a read of `GET /v1/sandboxes/requests/{workflow_id}`
up to about 10 s while the request runs (it answers as soon as the request ends): keep the request timeout well
above both.

## Development

```sh
go vet ./...
gofmt -l .
go test -p 1 ./...
```

The tests run against `fake_test.go`, a local `httptest` server that answers as the redu API's sandbox routes do
(`fake_mfb_test.go` holds the routes of 27 Nov 2026, and `fake_1dec_test.go` those of 1 Dec 2026: no end, each account's
own longest life, and the free sandbox with its own lifetime, size and cap). When those routes change, change the fake
with them. `readme_test.go` checks that every Go block of this README is in `readme_examples_test.go`, which the tests
compile and run against the fake. `publish_test.go` checks what a published module needs: the Apache-2.0 `LICENSE`, and
this README's install line for `Version` and its license line. `no_dashes_test.go` fails on any em dash or en dash in
the repo. `testdata/audit-chain.json` holds audit records hashed by Python exactly as the sandbox service hashes them
(the same file is in every redu sandbox SDK), and `testdata/float-repr.json` pairs of a double and Python's repr of it.

GitHub Actions runs the three commands above on every push and pull request (`.github/workflows/test.yml`, Go 1.22, as
`go.mod` says).

## Releases

A release is the tag `v<Version>` on this repository (`Version` in `client.go`, now 0.1.0, which the client also sends
in its User-Agent); the Go module proxy and pkg.go.dev read the module from that tag. The client has no dependencies,
so `go mod tidy` leaves `go.mod` as it is and there is no `go.sum`.

## License

Apache-2.0: see `LICENSE`. Copyright 2026 REDU CLOUD LTD.
