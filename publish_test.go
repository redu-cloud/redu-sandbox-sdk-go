package redu_test

// What a published module needs, checked: the Apache-2.0 LICENSE with REDU CLOUD LTD's notice (pkg.go.dev shows the
// documentation of a module only with a license it recognises), the README's install line for this version and its
// license line, no wording of a module that is not published yet, the secrets' wording, and no production address
// used as an example.

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	redu "github.com/redu-cloud/redu-sandbox-sdk-go"
)

func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	ok(t, err)
	return string(b)
}

// apache2SHA256 is the SHA-256 of the Apache License 2.0 as https://www.apache.org/licenses/LICENSE-2.0.txt has it
// (11358 bytes, 202 lines; the same file as Debian's /usr/share/common-licenses/Apache-2.0).
const apache2SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

const (
	licenseNotice      = "   Copyright 2026 REDU CLOUD LTD\n"
	licensePlaceholder = "   Copyright [yyyy] [name of copyright owner]\n"
)

func TestLicenseIsTheApache2TextWithReduCloudsNotice(t *testing.T) {
	text := readText(t, "LICENSE")
	eq(t, strings.Count(text, licenseNotice), 1, "the notice in the appendix")
	if strings.Contains(text, "[yyyy]") || strings.Contains(text, "[name of copyright owner]") {
		t.Fatal("the appendix still has its placeholders")
	}
	// byte for byte the standard text, but for the notice in the place the appendix gives it
	sum := sha256.Sum256([]byte(strings.Replace(text, licenseNotice, licensePlaceholder, 1)))
	eq(t, hex.EncodeToString(sum[:]), apache2SHA256, "the standard Apache License 2.0 text")
	// a known negative, so a check that takes any text cannot pass
	other := sha256.Sum256([]byte(strings.Replace(text, "Version 2.0", "Version 2.1", 1)))
	if hex.EncodeToString(other[:]) == apache2SHA256 {
		t.Fatal("the check takes a changed text")
	}
}

func TestReadmeInstallsThisVersionAndNamesItsLicense(t *testing.T) {
	md := readText(t, "README.md")
	eq(t, redu.Version, "0.1.0", "the version to publish")
	install := "go get github.com/redu-cloud/redu-sandbox-sdk-go@v" + redu.Version
	if !strings.Contains(md, "\n"+install+"\n") {
		t.Fatalf("README.md has no install line %q", install)
	}
	for _, want := range []string{
		"License: Apache-2.0",
		"https://github.com/redu-cloud/redu-sandbox-sdk-go",
		"https://redu.cloud",
		"https://docs.redu.cloud/Services/sandboxes",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("README.md does not say %q", want)
		}
	}
	if !strings.HasPrefix(readText(t, "go.mod"), "module github.com/redu-cloud/redu-sandbox-sdk-go\n") {
		t.Fatal("go.mod names another module")
	}
}

func TestNothingReadsAsAPreviewOrAModuleNotPublishedYet(t *testing.T) {
	// the README and the package's own files, which pkg.go.dev shows (the tests may name the platform's own files)
	files := []string{"README.md"}
	for _, p := range repoFiles(t) {
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			files = append(files, p)
		}
	}
	if !contains(files, "doc.go") || !contains(files, "client.go") {
		t.Fatalf("the walk missed the package: %v", files)
	}
	banned := []string{"preview", "not published", "until it is published", "not done yet", "go mod edit -replace", "unlicensed", "proprietary"}
	for _, p := range files {
		text := strings.ToLower(readText(t, p))
		for _, word := range banned {
			if strings.Contains(text, word) {
				t.Errorf("%s says %q", p, word)
			}
		}
	}
	// a known positive, so a check that matches nothing cannot pass
	if !strings.Contains(strings.ToLower("Sandboxes are a Preview."), banned[0]) {
		t.Fatal("the check misses a banned word")
	}
}

// fieldDoc is the doc comment of a struct type's field in one of the package's files.
func fieldDoc(t *testing.T, file, typeName, field string) string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
	ok(t, err)
	doc := ""
	ast.Inspect(parsed, func(n ast.Node) bool {
		ts, isType := n.(*ast.TypeSpec)
		if !isType || ts.Name.Name != typeName {
			return true
		}
		if st, isStruct := ts.Type.(*ast.StructType); isStruct {
			for _, fl := range st.Fields.List {
				for _, name := range fl.Names {
					if name.Name == field {
						doc = fl.Doc.Text()
					}
				}
			}
		}
		return false
	})
	if doc == "" {
		t.Fatalf("no doc comment for %s.%s in %s", typeName, field, file)
	}
	return doc
}

// The secrets' wording (1 Dec 2026): during the platform's maintenance a
// value is written into the sandbox's saved state on the server it runs on, so no text may promise that redu keeps no
// value, and each place that says where a value is says so.
func TestSecretsWordingSaysWhereAValueIsAndNeverThatNoneIsKept(t *testing.T) {
	md := readText(t, "README.md")
	start := strings.Index(md, "\n### Secrets\n")
	if start < 0 {
		t.Fatal("README.md has no Secrets section")
	}
	section := md[start+1:]
	section = section[:strings.Index(section, "\n### ")]
	// the README's code is readme_examples_test.go's, line for line (readme_test.go), so its section covers both
	texts := map[string]string{
		"README.md, Secrets":                   section,
		"secrets.go":                           readText(t, "secrets.go"),
		"types.go, CreateSandboxInput.Secrets": fieldDoc(t, "types.go", "CreateSandboxInput", "Secrets"),
	}
	promises := []string{"keeps no value", "keeps none", "never stored", "keeps no copy", "kept nowhere"}
	for where, text := range texts {
		low := strings.ToLower(strings.Join(strings.Fields(text), " "))
		for _, promise := range promises {
			if strings.Contains(low, promise) {
				t.Errorf("%s promises %q", where, promise)
			}
		}
		for _, says := range []string{"never shown back", "saved state"} {
			if !strings.Contains(low, says) {
				t.Errorf("%s does not say %q", where, says)
			}
		}
	}
	// a known positive, so a check that matches nothing cannot pass
	if !strings.Contains("the whole list, values included: redu keeps none", promises[1]) {
		t.Fatal("the check misses the old promise")
	}
}

func TestNoProductionAddressIsUsedAsAnExample(t *testing.T) {
	// the platform's own addresses are never examples (prod is built from parts, so that this file holds none): an
	// example address is one of 203.0.113.0/24 (RFC 5737)
	prod := "10" + ".50."
	for _, p := range repoFiles(t) {
		if strings.Contains(readText(t, p), prod) {
			t.Errorf("%s has an address of %sx.x", p, prod)
		}
	}
	if !strings.Contains("the address 10"+".50.64.20", prod) {
		t.Fatal("the check misses a production address")
	}
}
