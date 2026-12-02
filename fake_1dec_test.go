package redu_test

// The API of 1 Dec 2026 in the fake redu (fake_test.go): a sandbox with no end (timeout_s 0 at a create or an
// extend), each account's own longest life, and the account's free sandbox with its own lifetime (never no end, at most
// 30 days after its create), size and cap, with the free sandbox's create gate and its part of
// GET /v1/sandboxes/limits.

import (
	"fmt"
	"time"
)

const (
	// an account with no card, whatever the platform's setting
	noCardLifetimeS = 30 * 86400
	// the longest finite timeout_s any request carries
	lifetimeCeilingS = 365 * 86400
)

// lifePolicy is the account's lifetime policy for the caller's account on the fake's platform
// (f.lifeDays is SANDBOX_MAX_LIFETIME_DAYS: 0 is no cap, and no end offered), or with free for the account's free
// sandbox whatever the account: the longest a sandbox lives after its start (0: none), the
// largest finite timeout_s, and why timeout_s 0 may not be asked ("" when it may).
func (f *fakeRedu) lifePolicy(who *fakeAccount, free bool) (lifeS, maxTimeoutS int, noEndRefusal string) {
	offered := f.lifeDays == 0
	if free || who == nil || !who.card {
		most := noCardLifetimeS
		if !offered && f.platformLifeS() < most {
			most = f.platformLifeS()
		}
		switch {
		case free:
			return most, most, "not_for_free"
		case offered:
			return most, most, "needs_card"
		}
		return most, most, "not_offered"
	}
	if offered {
		return 0, lifetimeCeilingS, ""
	}
	return f.platformLifeS(), f.platformLifeS(), "not_offered"
}

// platformLifeS is the platform's longest life: the platform's longest life, 0 for none.
func (f *fakeRedu) platformLifeS() int { return f.lifeDays * 86400 }

// platformMaxTimeoutS is the largest timeout_s: the validator's largest finite timeout_s.
func (f *fakeRedu) platformMaxTimeoutS() int {
	if f.lifeDays == 0 {
		return lifetimeCeilingS
	}
	return f.platformLifeS()
}

// maxExpiresAt is maxExpiresAt as every read answers it: its start plus the platform's longest life,
// or null for a sandbox with no end (an empty ExpiresAt) or a platform with none.
func (f *fakeRedu) maxExpiresAt(s *fakeSandbox) any {
	if s.ExpiresAt == "" || f.lifeDays == 0 {
		return nil
	}
	began, err := time.Parse(time.RFC3339Nano, s.CreatedAt)
	if err != nil {
		return nil
	}
	return began.Add(time.Duration(f.platformLifeS()) * time.Second).UTC().Format(time.RFC3339Nano)
}

// endOf is a sandbox's end as a read answers it: null for one with no end (the fake keeps an empty ExpiresAt).
func endOf(expiresAt string) any {
	if expiresAt == "" {
		return nil
	}
	return expiresAt
}

// secondsText is secondsText: "2592000 (30 days)".
func secondsText(s int) string { return fmt.Sprintf("%d (%d days)", s, s/86400) }

// the sentences of a refused timeout_s, each answered as a validation issue on timeout_s.
func noEndNotOfferedText(maxS int) string {
	return "timeout_s 0 asks for a sandbox with no end, which is not offered yet: give timeout_s in seconds, 60 to " + secondsText(maxS) + "."
}

const noEndWithVolumesText = "timeout_s 0 (a sandbox with no end) cannot be given to a sandbox with volumes attached: give timeout_s in seconds instead."

func noCardMaxText(maxS int) string {
	return "timeout_s is at most " + secondsText(maxS) + " for an account with no card: add a payment method for longer lives, or give a shorter timeout_s."
}

func freeMaxText(maxS int) string {
	return "timeout_s is at most " + secondsText(maxS) + " for the free sandbox: give a shorter timeout_s, or create a paid sandbox for a longer life."
}

var (
	// timeout_s 0 from an account with no card, a code of its own
	ansNoEndNeedsCard = fakeAnswer{403, "no_end_needs_card", "A sandbox with no end (timeout_s 0) needs a card on the account. Nothing was made or changed.",
		"Add a payment method on the console billing page (/category/user/payment), or give timeout_s in seconds: a sandbox of an account with no card lives at most 30 days."}
	ansNoEndUnavailable = fakeAnswer{503, "no_end_unavailable", "A sandbox with no end cannot be made or kept right now. No sandbox was kept, and an existing one keeps the end it had.",
		"Try again in a few minutes, or give timeout_s in seconds instead (GET /v1/sandboxes/limits says how long) and extend it later."}
	// timeout_s 0 for the account's free sandbox (its extend; its create meets the gate's
	// free_sandbox_options first), whatever the account: never no_end_needs_card
	ansFreeNoEnd = fakeAnswer{403, "free_sandbox_options", "The free sandbox takes no end (timeout_s 0): it lives at most 30 days after its create, and its hours are limited each month. Nothing was changed.",
		"Give timeout_s in seconds, 60 to 2592000; a paid sandbox can have no end where the platform offers it."}
)

// lifetimeFieldIssue checks a create's or an extend's timeout_s (where 0 asks for no end) or, finite, a fork's or a
// lifecycle change's timeout_s: the issue's sentence, or "" when the field is taken.
func (f *fakeRedu) lifetimeFieldIssue(v any, finite bool) string {
	n, isNum := v.(float64)
	t := int(n)
	switch {
	case !isNum:
		return "Expected number"
	case n != float64(t):
		return "Expected integer, received float"
	case finite && t < 60:
		return "Number must be greater than or equal to 60"
	case t < 0:
		return "Number must be greater than or equal to 0"
	case t > lifetimeCeilingS:
		return fmt.Sprintf("Number must be less than or equal to %d", lifetimeCeilingS)
	case t != 0 && t < 60 && f.lifeDays == 0:
		return "timeout_s is at least 60, or 0 for a sandbox with no end."
	case t != 0 && t < 60:
		return "timeout_s is at least 60."
	case t == 0 && f.lifeDays != 0:
		return noEndNotOfferedText(f.platformMaxTimeoutS())
	case t > f.platformMaxTimeoutS():
		return "timeout_s is at most " + secondsText(f.platformMaxTimeoutS())
	}
	return ""
}

// lifetimeRefusal is lifetimeRefusal for the caller, after the field's own rule (free: the request acts
// on the account's free sandbox, volumes: the create's own, or the sandbox's for an
// extend): an issue on timeout_s, or an answer with a code of its own (no_end_needs_card, or free_sandbox_options for
// the free sandbox); both empty when the lifetime is taken.
func (f *fakeRedu) lifetimeRefusal(who *fakeAccount, free bool, t int, volumes bool) (string, *fakeAnswer) {
	_, maxTimeoutS, why := f.lifePolicy(who, free)
	if t == 0 {
		switch {
		case why == "not_for_free":
			return "", &ansFreeNoEnd
		case why == "needs_card":
			return "", &ansNoEndNeedsCard
		case why != "":
			return noEndNotOfferedText(f.platformMaxTimeoutS()), nil
		case volumes:
			return noEndWithVolumesText, nil
		}
		return "", nil
	}
	if t > maxTimeoutS {
		if free {
			return freeMaxText(maxTimeoutS), nil
		}
		return noCardMaxText(maxTimeoutS), nil
	}
	return "", nil
}

// limitsLife is the limits read: how long the account's sandboxes may live, beside the limits view.
func (f *fakeRedu) limitsLife(who *fakeAccount) map[string]any {
	_, maxTimeoutS, why := f.lifePolicy(who, false)
	return map[string]any{"max_lifetime_s": maxTimeoutS, "no_end": why == ""}
}

// -- the free sandbox -----------------------------------------------------

// freeCardHint is the card hint.
const freeCardHint = "connect a payment method on the console billing page (/category/user/payment) to create paid sandboxes"

var (
	ansFreeMCPOnly = fakeAnswer{403, "free_sandbox_mcp_only", "The free sandbox is created through the redu MCP only.",
		"Ask your agent to create it with the redu MCP (create_sandbox), or " + freeCardHint + "."}
	ansFreeOptions = fakeAnswer{403, "free_sandbox_options", "The free sandbox is 1 vCPU and 1 GB of memory, made from a template with its template's disk: it takes no snapshot, other vcpus or memory_mb, disk_gb, public, network_id, volumes or max_spend, and no end (timeout_s 0).",
		"Leave those out (or ask vcpus 1 and memory_mb 1024); or " + freeCardHint + ", of any size."}
	// a lifecycle change's max_spend (a cap or null) for the free sandbox
	ansFreeNoMaxSpend = fakeAnswer{403, "free_sandbox_options", "The free sandbox costs nothing, so it takes no max_spend.",
		"Leave max_spend out; its hours are limited instead (GET /v1/sandboxes/limits free_sandbox)."}
	// a resize of the free sandbox
	ansFreeNotResizable = fakeAnswer{403, "free_sandbox_size", "The free sandbox stays at 1 vCPU and 1 GB of memory.",
		"Create a paid sandbox of the size you need (it needs a payment method on the account), or fork this one into a paid copy."}
	// the free sandbox of an account with no billing row (its setup is not complete), answered by the gate before anything
	// else of the free path
	ansFreeUnavailable = fakeAnswer{403, "free_sandbox_unavailable", "This account has no free sandbox: its setup is not complete.",
		"Complete the account's setup, then try again."}
)

func ansFreeExists(id string) fakeAnswer {
	return fakeAnswer{403, "free_sandbox_exists", "This account already has its free sandbox (" + id + "): one at a time.",
		"Use it, or delete it (DELETE /v1/sandboxes/" + id + ") to make another; or " + freeCardHint + "."}
}

func ansFreeCreating(wf string) fakeAnswer {
	return fakeAnswer{409, "free_sandbox_creating", "This account's free sandbox is being created.",
		"GET " + requestPath(wf) + " answers with it once it is running, or says why the create failed."}
}

// freeNextMonth is the next month's start: when the hours count again.
func freeNextMonth() string {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02T15:04:05.000Z")
}

func ansFreeHoursUsed() fakeAnswer {
	return fakeAnswer{402, "free_sandbox_hours_used", "This account's free sandbox has used its 50 hours for this month (50 hours counted).",
		"A new one can be made from " + freeNextMonth() + " (the 1st, UTC); or " + freeCardHint + "."}
}

// freeGate is the free sandbox's create check on a create whose body the schema took: whether this create
// is the account's free sandbox ("free": true, or left out by an account with no card), and the refusal of the free
// path, in its order: the account's own (f.freeUnavailable: its setup is not complete), the options the free sandbox
// does not take (no end among them), the redu MCP's signature (f.freeThroughMCP models a request the MCP signed), a
// free create already running, the account's one free sandbox, and the month's hours.
func (f *fakeRedu) freeGate(c *ctx, b map[string]any) (free bool, refusal *fakeAnswer) {
	asked, given := b["free"].(bool)
	if !(asked || (!given && !c.who.card)) {
		return false, nil
	}
	// an account with no billing row has no free sandbox (UNAVAILABLE)
	if f.freeUnavailable {
		return true, &ansFreeUnavailable
	}
	_, snap := b["snapshot"]
	_, disk := b["disk_gb"]
	_, net := b["network_id"]
	_, spend := b["max_spend"]
	vols, _ := b["volumes"].([]any)
	vcpus, hasVCPUs := b["vcpus"]
	memory, hasMemory := b["memory_mb"]
	otherSize := (hasVCPUs && vcpus != float64(1)) || (hasMemory && memory != float64(1024))
	noEnd := b["timeout_s"] == float64(0) // never no end: it lives at most 30 days
	if snap || otherSize || disk || net || spend || b["public"] == true || len(vols) > 0 || noEnd {
		return true, &ansFreeOptions
	}
	if !f.freeThroughMCP {
		return true, &ansFreeMCPOnly
	}
	if f.freeCreating != "" {
		a := ansFreeCreating(f.freeCreating)
		return true, &a
	}
	for _, r := range f.rows {
		if r.project == c.who.project && !r.deleted && r.sb.Free {
			a := ansFreeExists(r.sb.ID)
			return true, &a
		}
	}
	if f.freeHoursUsed {
		a := ansFreeHoursUsed()
		return true, &a
	}
	return true, nil
}

// The free sandbox's words in its part of GET /v1/sandboxes/limits (the counted text and
// the at-limit text).
const (
	freeCountedText = "Running and paused time counts (asleep is paused); suspended time does not. 50 hours a calendar month (UTC), across the account's free sandboxes of that month."
	freeAtLimitText = "When the month's 50 hours are used, the free sandbox is deleted (within a few minutes) and no new one can be made until the 1st of the next month (UTC)."
)

// freeSandboxView is freeSandboxView: the free sandbox's part of GET /v1/sandboxes/limits, with its
// own longest life (the account's lifetime policy's free: 30 days, whatever the account and the platform's setting).
func freeSandboxView(hoursUsed float64, sandboxID any) map[string]any {
	return map[string]any{
		"available": true, "reason": nil, "size": map[string]any{"vcpus": 1, "memory_mb": 1024}, "hours_per_month": 50,
		"hours_used": hoursUsed, "hours_left": 50 - hoursUsed, "month": time.Now().UTC().Format("2006-01"),
		"resets_at": freeNextMonth(), "sandbox_id": sandboxID,
		"counted": freeCountedText, "at_limit": freeAtLimitText, "max_lifetime_s": noCardLifetimeS,
	}
}
