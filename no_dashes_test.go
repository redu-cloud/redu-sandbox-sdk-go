package redu_test

// No em dash or en dash in any file of this repo (the rule of every redu repo, as redu-sandbox-sdk-ts
// test/no-dashes.test.ts checks it).

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dashes are the en dash (U+2013) and the em dash (U+2014), built from their code points so that this file
// holds neither.
var dashes = string([]rune{0x2013, 0x2014})

// repoFiles is every file of the repo except git's own.
func repoFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	ok(t, err)
	return out
}

func TestNoDashesInTheRepo(t *testing.T) {
	var found []string
	for _, p := range repoFiles(t) {
		b, err := os.ReadFile(p)
		ok(t, err)
		if strings.ContainsAny(string(b), dashes) {
			found = append(found, p)
		}
	}
	if len(found) > 0 {
		t.Fatalf("an em dash or en dash in: %s", strings.Join(found, ", "))
	}
}

func TestNoDashesCheckFindsADash(t *testing.T) {
	// a known positive, so a check that matches nothing cannot pass
	if !strings.ContainsAny("a "+string(rune(0x2014))+" b", dashes) || !strings.ContainsAny(string(rune(0x2013)), dashes) {
		t.Fatal("the check misses a dash")
	}
	var names []string
	for _, p := range repoFiles(t) {
		names = append(names, p)
	}
	all := strings.Join(names, " ")
	for _, want := range []string{"README.md", "go.mod", "client.go", ".gitignore", "LICENSE"} {
		if !strings.Contains(all, want) {
			t.Fatalf("the walk missed %s", want)
		}
	}
}
