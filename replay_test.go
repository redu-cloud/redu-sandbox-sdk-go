package redu_test

import (
	"regexp"
	"testing"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

// Go's http.Transport sends a request again by itself when a kept-alive connection breaks after the request
// was written, if it counts the request as replayable, and a request carrying an "Idempotency-Key" header
// counts as replayable whatever its method (net/http Request.isReplayable). redu's idempotency store keeps a
// create's answer only once the create has answered, so a second create sent
// while the first is still running makes a second sandbox. The client must never send a create twice, with a
// key or without one.
func TestLostCreateAnswerWithAKeyOnAKeptAliveConnectionIsNeverRepeated(t *testing.T) {
	f, c := setup(t)
	// A read first, so that the create goes out on a kept-alive connection.
	_, err := c.Sandboxes.List(bg)
	ok(t, err)
	f.inject(injection{method: "POST", dropAfter: true})
	_, err = c.Sandboxes.Create(bg, redu.CreateSandboxInput{Template: "ubuntu-node"}, &redu.CreateOptions{IdempotencyKey: "create-1"})
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	creates := f.requestsTo("POST", regexp.MustCompile(`^/v1/sandboxes$`))
	eq(t, len(creates), 1, "creates sent")
	eq(t, creates[0].header.Get("Idempotency-Key"), "create-1", "the key still reaches redu")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 1, "sandboxes made")
}

// The same for a public name's add: a second add sent while the first runs is answered 409
// port_already_named, which would hide the first add's own answer.
func TestLostPublicNameAnswerWithAKeyOnAKeptAliveConnectionIsNeverRepeated(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", func(s *fakeSandbox) { s.Public = true })
	_, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	f.inject(injection{method: "POST", dropAfter: true})
	_, err = c.Sandboxes.AddPublicName(bg, sb.ID, redu.PublicNameInput{Port: 8000}, &redu.CreateOptions{IdempotencyKey: "name-1"})
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/dns$`))), 1, "adds sent")
}

// The same for a snapshot's take and a fork: neither is safe to send twice. A second take while the first runs is
// refused 409 snapshot_in_progress (which hides the first take's own answer), and a second fork makes a second
// copy. Both POSTs carry the key, so net/http would replay them by itself if the key were set under its
// canonical name.
func TestLostSnapshotAndForkAnswersWithAKeyOnAKeptAliveConnectionAreNeverRepeated(t *testing.T) {
	f, c := setup(t)
	sb := f.addSandbox("proj-a", nil)
	_, err := c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	f.inject(injection{method: "POST", dropAfter: true})
	_, err = c.Sandboxes.TakeSnapshot(bg, sb.ID, redu.SnapshotInput{}, &redu.CreateOptions{IdempotencyKey: "take-1"})
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	takes := f.requestsTo("POST", regexp.MustCompile(`/snapshots$`))
	eq(t, len(takes), 1, "takes sent")
	eq(t, takes[0].header.Get("Idempotency-Key"), "take-1", "the key still reaches redu")

	_, err = c.Sandboxes.Get(bg, sb.ID)
	ok(t, err)
	f.inject(injection{method: "POST", dropAfter: true})
	_, err = c.Sandboxes.Fork(bg, sb.ID, redu.ForkInput{}, &redu.CreateOptions{IdempotencyKey: "fork-1"})
	eq(t, refusal(t, err).Code, redu.CodeNetworkError, "code")
	eq(t, len(f.requestsTo("POST", regexp.MustCompile(`/fork$`))), 1, "forks sent")
	list, err := c.Sandboxes.List(bg)
	ok(t, err)
	eq(t, len(list), 2, "the original and one copy")
}
