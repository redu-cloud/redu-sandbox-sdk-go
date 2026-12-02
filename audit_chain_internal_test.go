package redu

// Inside the package: Python's float repr against pairs Python wrote (testdata/float-repr.json), and the new codes
// as redu's own answers.

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

func TestPyFloatIsPythonsRepr(t *testing.T) {
	b, err := os.ReadFile("testdata/float-repr.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Pairs [][2]string `json:"pairs"`
	}
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Pairs) < 1000 {
		t.Fatalf("only %d pairs", len(fx.Pairs))
	}
	for _, p := range fx.Pairs {
		f, err := strconv.ParseFloat(p[0], 64)
		if err != nil {
			t.Fatalf("%s: %v", p[0], err)
		}
		if got := pyFloat(f); got != p[1] {
			t.Fatalf("pyFloat(%s) = %s, Python writes %s", p[0], got, p[1])
		}
	}
	for in, want := range map[string]string{"1E400": "Infinity", "-1e400": "-Infinity", "-0.0": "-0.0", "1e-400": "0.0", "-0": "0", "12": "12"} {
		if got := pyNumber(in); got != want {
			t.Fatalf("pyNumber(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestNewCodesAreRedusOwnAnswers(t *testing.T) {
	// a 5xx with one of these is redu's answer, never a lost one: a resize's 502 ends its wait at once
	for _, code := range []string{CodeSizeUnsupported, CodeNetworkNotFound, CodeNetworkUnusable, CodeSecurityGroupQuotaExceeded,
		CodeResizeNotAvailable, CodeResizeOutOfRange, CodeResizeRefused, CodeResizeBusy, CodeResizeLimitReached,
		CodeResizeFailed, CodeResizeIncomplete, CodeResizeOutcomeUnknown, CodeEventLogUnreadable, CodeTooManyLogReads} {
		if !sandboxAnswerCodes[code] {
			t.Errorf("%s is not among redu's own answers", code)
		}
	}
}
