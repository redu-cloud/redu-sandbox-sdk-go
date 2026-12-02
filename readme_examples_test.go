package redu_test

// The README's Go examples. readme_test.go checks that every ```go block of README.md appears here line for
// line, compiles them with the package, and runs them against the fake redu. If the client's API changes,
// this stops compiling and the README is fixed with it.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func readmeQuickStart(ctx context.Context) error {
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
	return nil
}

func readmeToken(fresh func(context.Context) (string, error)) (*redu.Client, error) {
	client, err := redu.NewClient(redu.WithTokenSource(func(ctx context.Context) (string, error) {
		return fresh(ctx) // your sign-in's current access token
	}))
	return client, err
}

func readmeEnabled(ctx context.Context, client *redu.Client) (bool, error) {
	on, err := client.SandboxesEnabled(ctx)
	return on, err
}

func readmeCreate(ctx context.Context, client *redu.Client) (*redu.Sandbox, error) {
	sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{
		Template: "ubuntu-node",                         // a name or id from Templates
		Name:     "build-42",                            // optional
		TimeoutS: 3600,                                  // 60 up to your account's MaxLifetimeS; deleted by itself when it runs out (default 3600)
		Env:      map[string]string{"NODE_ENV": "test"}, // optional
		Public:   true,                                  // optional: it can then have public names and a web terminal
		MaxSpend: 2,                                     // optional, GBP: see "Spend cap"
	}, nil)
	return sb, err
}

func readmeStartCreate(ctx context.Context, client *redu.Client) (*redu.Sandbox, error) {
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
	return sb, nil
}

func readmeExec(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeExecAgain(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
	_, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "echo hi"}, nil)
	if e, ok := redu.AsError(err); ok && e.Ran == redu.RanUnknown {
		_, err = client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "echo hi"},
			&redu.ExecOptions{IdempotencyKey: e.IdempotencyKey})
	}
	return err
}

func readmeNames(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
}

func readmeTerminal(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeExtend(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
	x, err := client.Sandboxes.Extend(ctx, sb.ID, 7200, nil) // 60 or more seconds from now, up to your account's MaxLifetimeS
	if err != nil {
		return err
	}
	if x.ExpiresAt != nil { // nil: it has no end
		fmt.Println(*x.ExpiresAt, x.PreviousExpiresAt, x.Extended, x.Capped, x.MaxExpiresAt)
	}
	return nil
}

func readmeNoEnd(ctx context.Context, client *redu.Client, running *redu.Sandbox) error {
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
}

func readmeStates(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeFiles(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
}

func readmeCommands(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
}

func readmeSnapshots(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
}

func readmeSnapshotUnknown(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
}

func readmeFork(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeEgress(ctx context.Context, client *redu.Client) error {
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
	return nil
}

func readmeChangeEgress(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeVolumes(ctx context.Context, client *redu.Client, volumeID string) error {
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
	return nil
}

func readmeEgressLog(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeSizeAndNetwork(ctx context.Context, client *redu.Client, networkID string) error {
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
	return nil
}

func readmeResize(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
	r, err := client.Sandboxes.Resize(ctx, sb.ID, redu.ResizeInput{VCPUs: 2, MemoryMB: 2048}, nil)
	if err != nil {
		return err
	}
	fmt.Println(r.Resize.From, r.Resize.To, r.Price.BusyPerHour) // billed at the new size from now on
	return nil
}

func readmeAuditLog(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeLifecycle(ctx context.Context, client *redu.Client, sb *redu.Sandbox) error {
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
	return nil
}

func readmeLimitsAndEnded(ctx context.Context, client *redu.Client) error {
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
}

func readmeTemplateBuild(ctx context.Context, client *redu.Client) error {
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
}

func readmeSecrets(ctx context.Context, client *redu.Client, apiKey, ghToken string) error {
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
}

func readmeSSH(ctx context.Context, client *redu.Client, sb *redu.Sandbox, publicKey string) error {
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
}

func readmeErrors(ctx context.Context, client *redu.Client, id string) error {
	_, err := client.Sandboxes.Get(ctx, id)
	if e, ok := redu.AsError(err); ok && e.Code == "sandbox_not_found" {
		fmt.Println(e.Status, e.Message, e.Hint) // 404, and redu's own sentences
	} else if err != nil {
		return err
	}
	return nil
}

func readmeOptions() (*redu.Client, error) {
	client, err := redu.NewClient(
		redu.WithAPIKey(os.Getenv("REDU_API_KEY")),
		redu.WithBaseURL("https://console.redu.cloud"),
		redu.WithHTTPClient(&http.Client{}),
		redu.WithRequestTimeout(120*time.Second), // one HTTP request; redu holds a sandbox request up to about 40 s
		redu.WithPollInterval(5*time.Second),     // between reads of a request that answered 202
		redu.WithMaxRateLimitRetries(2),
		redu.WithUserAgent("my-agent/1.0"),
	)
	return client, err
}
