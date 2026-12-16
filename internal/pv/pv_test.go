package pv

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"mailstone-verifier/internal/fixture"
	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/verify"
)

func report(t *testing.T) *verify.Report {
	t.Helper()
	dir := filepath.Join("..", "verify", "testdata", "ere-accepted")
	doc, err := fixture.Load(filepath.Join(dir, "proof.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := fixture.Sums(filepath.Join(dir, "files.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := verify.RunInputs([]verify.Input{
		{Path: "proof.pdf", SHA256: strings.Repeat("0", 64), Doc: doc},
		{Path: "email.pdf", Size: 1234, SHA256: sums["email.pdf"]},
		{Path: "stranger.txt", Size: 5, SHA256: strings.Repeat("9", 64)},
	}, verify.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The record is a readable PDF in both languages, and it carries the verdict,
// the fingerprint of every file and the fingerprint of the executable.
func TestWrite(t *testing.T) {
	r := report(t)
	meta := Describe("MailStone Verifier", "0.0.0-test", nil)
	if len(meta.Executable) != 64 {
		t.Fatalf("executable fingerprint = %q", meta.Executable)
	}
	for _, lang := range []string{verify.EN, verify.FR} {
		r.Localize(lang)
		var buf bytes.Buffer
		if err := Write(&buf, r, meta); err != nil {
			t.Fatal(err)
		}
		doc, err := pdftext.Read(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("%s: the record cannot be read back: %v", lang, err)
		}
		text := strings.Join(doc.Text(), "\n")
		for _, want := range []string{r.Headline, r.Files[1].SHA256, r.Files[2].SHA256, meta.Executable, "0.0.0-test", r.Reference} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is not in the record", lang, want)
			}
		}
	}
}

// Every label the code asks for exists, in both languages.
func TestLabels(t *testing.T) {
	src, err := os.ReadFile("pv.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, mm := range regexp.MustCompile(`d\.l\("([a-zA-Z0-9.-]+)"\)`).FindAllStringSubmatch(string(src), -1) {
		if _, ok := labels[mm[1]]; !ok {
			t.Errorf("label %q is missing", mm[1])
		}
	}
	for key, pair := range labels {
		if pair[0] == "" || pair[1] == "" {
			t.Errorf("label %q: a language is missing", key)
		}
	}
	for _, dynamic := range []string{"product.mail", "product.ere", "format.legacy", "env.production", "env.test",
		"role.proof", "role.content-proof", "role.attachment", "role.receipt", "role.verification-data", "role.unknown", "seal.absent", "seal.intact", "seal.broken",
		"ledger.not-consulted", "ledger.confirmed", "ledger.foreign-account", "ledger.not-found", "ledger.mismatch", "ledger.error",
		"anchor.seal-organisation", "anchor.seal-certificate", "anchor.stellar-account", "anchor.timestamp-ca", "anchor.timestamp-issuer"} {
		if _, ok := labels[dynamic]; !ok {
			t.Errorf("label %q is missing", dynamic)
		}
	}
}
