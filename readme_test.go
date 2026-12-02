package redu_test

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

var uuidPathRe = regexp.MustCompile("^/v1/sandboxes/" + uuidPat + "$")

// goBlocks are the ```go blocks of a Markdown text.
func goBlocks(md string) [][]string {
	var out [][]string
	var cur []string
	in := false
	for _, line := range strings.Split(md, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case !in && t == "```go":
			in, cur = true, nil
		case in && t == "```":
			in = false
			out = append(out, cur)
		case in:
			cur = append(cur, line)
		}
	}
	return out
}

// significant is the lines with their indentation and blank lines dropped.
func significant(lines []string) []string {
	var out []string
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func containsRun(hay, needle []string) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestReadmeGoBlocksAreTheCompiledExamples(t *testing.T) {
	md, err := os.ReadFile("README.md")
	ok(t, err)
	src, err := os.ReadFile("readme_examples_test.go")
	ok(t, err)
	hay := significant(strings.Split(string(src), "\n"))
	blocks := goBlocks(string(md))
	if len(blocks) < 8 {
		t.Fatalf("found %d go blocks in README.md: the extraction is broken", len(blocks))
	}
	for i, b := range blocks {
		if !containsRun(hay, significant(b)) {
			t.Errorf("README.md go block %d is not in readme_examples_test.go:\n%s", i+1, strings.Join(b, "\n"))
		}
	}
	// a known negative, so a check that matches everything cannot pass
	if containsRun(hay, []string{"this line is in no example"}) {
		t.Fatal("the check matches anything")
	}
}

// A snapshot's size_bytes can be null (a snapshot's view "size_bytes: number | null", from the
// service's nullable snapshots.size_bytes): the README's snapshot example runs on one without a size.
func TestReadmeSnapshotExampleRunsOnASnapshotWithNoSize(t *testing.T) {
	f, c := setup(t)
	f.addSandbox("proj-a", nil)
	f.snapshotSizeUnknown = true
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	ok(t, readmeSnapshots(bg, c, &list[0]))
}

func TestReadmeExamplesRunAgainstTheFake(t *testing.T) {
	f := newFake(t)
	f.spendCaps = true
	t.Setenv("REDU_API_KEY", keyOK)
	t.Setenv("REDU_API_BASE", f.URL())
	ctx := context.Background()

	ok(t, readmeQuickStart(ctx))
	if list := f.requestsTo("DELETE", uuidPathRe); len(list) != 1 {
		t.Fatalf("the quick start's sandbox was not deleted: %d deletes", len(list))
	}

	client := newClient(t, f, redu.WithAPIKey(keyOK))
	tc, err := readmeToken(func(context.Context) (string, error) { return "session-token", nil })
	ok(t, err)
	on, err := readmeEnabled(ctx, client)
	ok(t, err)
	eq(t, on, true, "enabled")
	_, err = tc.Sandboxes.List(ctx)
	ok(t, err)

	sb, err := readmeCreate(ctx, client)
	ok(t, err)
	f.pendingRead.create = 1
	sb2, err := readmeStartCreate(ctx, client)
	ok(t, err)
	if sb2 == nil || sb2.ID == "" {
		t.Fatal("StartCreate example ended with no sandbox")
	}
	ok(t, readmeExec(ctx, client, sb))
	ok(t, readmeExecAgain(ctx, client, sb))
	// the first call ends ran unknown (exec_outcome_unknown twice); the example repeats it under its key
	f.execPlans = append(f.execPlans, []execStep{outcomeUnknownStep(), outcomeUnknownStep(), {result: map[string]any{}}})
	runs := f.runsStarted
	ok(t, readmeExecAgain(ctx, client, sb))
	eq(t, f.runsStarted, runs+1, "one run for the call and its repeat")
	ok(t, readmeNames(ctx, client, sb))
	ok(t, readmeTerminal(ctx, client, sb))
	ok(t, readmeExtend(ctx, client, sb))
	// 1 Dec 2026: no end, on a platform that offers it to an account with a card
	f.lifeDays = 0
	running, err := client.Sandboxes.Get(ctx, f.addSandbox("proj-a", nil).ID)
	ok(t, err)
	ok(t, readmeNoEnd(ctx, client, running))
	noEndCreates := f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))
	eq(t, noEndCreates[len(noEndCreates)-1].raw, `{"template":"ubuntu-node","timeout_s":0}`, "the README asked for no end")
	eq(t, f.row(running.ID).sb.ExpiresAt, "", "the README took a running sandbox's end away")
	f.lifeDays = 30
	ok(t, readmeStates(ctx, client, sb))
	ok(t, readmeFiles(ctx, client, sb))
	ok(t, readmeCommands(ctx, client, sb))
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/resume$`))), 1, "the README resumed the sandbox")
	eq(t, f.commandsStarted, 1, "the README started a background command")
	ok(t, readmeSnapshots(ctx, client, sb))
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/snapshots$`))), 1, "the README took a snapshot")
	eq(t, len(f.requestsTo("DELETE", regexp.MustCompile(`^/v1/sandboxes/snapshots/`))), 1, "and deleted it")
	f.nextSnapshotFailure = &ansSnapshotOutcomeUnknown
	ok(t, readmeSnapshotUnknown(ctx, client, sb))
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes/snapshots$`))), 2, "the README listed after an unknown outcome")
	ok(t, readmeFork(ctx, client, sb))
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/fork$`))), 1, "the README forked the sandbox")
	ok(t, readmeEgress(ctx, client))
	f.logEgress(sb.ID, oneOfEach()...)
	ok(t, readmeEgressLog(ctx, client, sb))
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/egress/log$`))), 2, "the README read the egress log")
	ok(t, readmeSizeAndNetwork(ctx, client, f.addNetwork("proj-a", true)))
	creates := f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))
	eq(t, bodyOf(t, creates[len(creates)-2])["vcpus"], any(float64(2)), "the README sent a size")
	ok(t, readmeResize(ctx, client, sb))
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/resize$`))), 1, "the README resized the sandbox")
	ok(t, readmeChangeEgress(ctx, client, sb))
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/egress$`))), 1, "the README changed the sandbox's egress rules")
	ok(t, readmeVolumes(ctx, client, f.addVolume("proj-a", nil).id))
	creates = f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))
	if _, sent := bodyOf(t, creates[len(creates)-1])["volumes"]; !sent {
		t.Fatal("the README's create sent no volumes")
	}
	f.logAudit(sb.ID, loadAuditFixture(t).Records...)
	ok(t, readmeAuditLog(ctx, client, sb))
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`/audit$`))), 2, "the README read the audit log, a page and then all of it")
	ok(t, readmeErrors(ctx, client, randomUUID()))
	_, err = readmeOptions()
	ok(t, err)

	// the API of 27 Nov 2026: lifecycle, limits and ended sandboxes, a template built from an image, secrets, SSH and the
	// terminal over the platform's websocket
	ok(t, readmeLifecycle(ctx, client, sb))
	eq(t, len(f.requestsTo("PUT", regexp.MustCompile(`/lifecycle$`))), 1, "the README changed the lifecycle")
	for i := 0; i < 25; i++ {
		f.addEnded("proj-a", time.Duration(i+1)*time.Minute, nil)
	}
	f.freeSandbox = freeSandboxView(12.5, nil)
	ok(t, readmeLimitsAndEnded(ctx, client))
	eq(t, len(f.requestsTo("GET", regexp.MustCompile(`^/v1/sandboxes$`))) >= 2, true, "the README read two pages of ended sandboxes")
	f.autoFinishBuilds = true
	ok(t, readmeTemplateBuild(ctx, client))
	eq(t, len(f.requestsTo("DELETE", regexp.MustCompile(`^/v1/sandboxes/templates/`))), 1, "the README deleted its template")
	ok(t, readmeSecrets(ctx, client, "sk-readme-value", "ghp-readme-value"))
	eq(t, len(f.requestsTo("DELETE", regexp.MustCompile(`/secrets$`))), 1, "the README removed the secrets")
	f.streams = true
	ok(t, readmeSSH(ctx, client, sb, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop"))
	eq(t, len(f.sessionTokens), 1, "the README opened an SSH connection")
	ok(t, readmeTerminal(ctx, client, sb))
	eq(t, len(f.sessionTokens), 2, "and a terminal over the websocket")
}
