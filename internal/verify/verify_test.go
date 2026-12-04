package verify

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mailstone-verifier/internal/fixture"
)

// set is one proof with the fingerprints of the files it covers.
type set struct {
	proof Input
	sums  map[string]string // file name → sha256
	extra map[string]Input  // files whose text matters (the receipt)
}

func loadSet(t *testing.T, dir string) set {
	t.Helper()
	doc, err := fixture.Load(filepath.Join("testdata", dir, "proof.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := fixture.Sums(filepath.Join("testdata", dir, "files.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	s := set{proof: Input{Path: "proof.pdf", SHA256: strings.Repeat("0", 64), Doc: doc}, sums: sums, extra: map[string]Input{}}
	if rdoc, err := fixture.Load(filepath.Join("testdata", dir, "receipt.tsv")); err == nil {
		s.extra["receipt.pdf"] = Input{Path: "receipt.pdf", SHA256: sums["receipt.pdf"], Doc: rdoc}
	}
	return s
}

func (s set) inputs(names ...string) []Input {
	ins := []Input{s.proof}
	for _, n := range names {
		if in, ok := s.extra[n]; ok {
			ins = append(ins, in)
		} else {
			ins = append(ins, Input{Path: n, SHA256: s.sums[n]})
		}
	}
	return ins
}

func run(t *testing.T, ins []Input) *Report {
	t.Helper()
	r, err := RunInputs(ins, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func failed(r *Report, code string) bool {
	for _, c := range r.Checks {
		if c.Code == code && c.Status == Fail {
			return true
		}
	}
	return false
}

func TestMailProofConforming(t *testing.T) {
	s := loadSet(t, "mail")
	r := run(t, s.inputs("email.pdf", "conditions.txt", "releve.csv"))
	if r.Verdict != VerdictConforming {
		t.Fatalf("verdict = %s, checks = %+v", r.Verdict, r.Checks)
	}
	roles := map[string]string{}
	for _, f := range r.Files {
		roles[f.Name] = f.Role + "/" + f.Status
		if f.Status == OK && (f.Root == "" || f.Transaction == "" || f.Timestamp == "") {
			t.Errorf("%s: chain incomplete: %+v", f.Name, f)
		}
	}
	want := map[string]string{"proof.pdf": "proof/info", "email.pdf": "content-proof/ok", "conditions.txt": "attachment/ok", "releve.csv": "attachment/ok"}
	for n, w := range want {
		if roles[n] != w {
			t.Errorf("%s = %s, want %s", n, roles[n], w)
		}
	}
}

// One attachment and the proof are enough: the Email PDF is not required.
func TestAttachmentAlone(t *testing.T) {
	s := loadSet(t, "mail")
	if r := run(t, s.inputs("releve.csv")); r.Verdict != VerdictConforming {
		t.Fatalf("verdict = %s", r.Verdict)
	}
}

func TestUnknownFileFails(t *testing.T) {
	s := loadSet(t, "mail")
	ins := append(s.inputs("email.pdf"), Input{Path: "other.pdf", SHA256: strings.Repeat("9", 64)})
	r := run(t, ins)
	if r.Verdict != VerdictNonConforming {
		t.Fatalf("verdict = %s", r.Verdict)
	}
	last := r.Files[len(r.Files)-1]
	if last.Role != RoleUnknown || last.Status != Fail {
		t.Errorf("unknown file = %+v", last)
	}
}

func TestRegisteredDeliveryConforming(t *testing.T) {
	for _, dir := range []string{"ere-accepted", "ere-refused"} {
		s := loadSet(t, dir)
		names := []string{"email.pdf", "receipt.pdf"}
		for n := range s.sums {
			if n != "email.pdf" && n != "receipt.pdf" {
				names = append(names, n)
			}
		}
		r := run(t, s.inputs(names...))
		if r.Verdict != VerdictConforming {
			t.Fatalf("%s: verdict = %s, checks = %+v, files = %+v", dir, r.Verdict, r.Checks, r.Files)
		}
		ok := false
		for _, c := range r.Checks {
			ok = ok || (c.Code == "decision.signature" && c.Status == OK)
		}
		if !ok {
			t.Errorf("%s: the recipient's signature was not verified", dir)
		}
		for _, f := range r.Files {
			if f.Name == "receipt.pdf" && (f.Role != RoleReceipt || f.Status != OK) {
				t.Errorf("%s: receipt = %+v", dir, f)
			}
		}
	}
}

func TestReceiptOfAnotherDeliveryFails(t *testing.T) {
	a, b := loadSet(t, "ere-accepted"), loadSet(t, "ere-refused")
	r := run(t, append(a.inputs("email.pdf"), b.extra["receipt.pdf"]))
	if r.Verdict != VerdictNonConforming {
		t.Fatalf("verdict = %s", r.Verdict)
	}
}

// alter returns the proof with one line rewritten.
func (s set) alter(t *testing.T, match func(string) bool, rewrite func(string) string) []Input {
	t.Helper()
	doc := *s.proof.Doc
	doc.Lines = append(doc.Lines[:0:0], doc.Lines...)
	for i, l := range doc.Lines {
		if match(l.Text) {
			doc.Lines[i].Text = rewrite(l.Text)
			in := s.proof
			in.Doc = &doc
			return []Input{in, {Path: "email.pdf", SHA256: s.sums["email.pdf"]}}
		}
	}
	t.Fatal("no line matched: the fixture changed")
	return nil
}

func swapLast(s string) string {
	c := byte('0')
	if s[len(s)-1] == '0' {
		c = '1'
	}
	return s[:len(s)-1] + string(c)
}

// Whatever is changed on the page, a recomputation fails.
func TestAlteredValuesAreDetected(t *testing.T) {
	ere := loadSet(t, "ere-accepted")
	mail := loadSet(t, "mail")
	cases := []struct {
		name string
		ins  []Input
		code string
	}{
		{"a fact of the deposit", ere.alter(t,
			func(l string) bool { return strings.HasPrefix(l, "recipient_email") },
			func(l string) string { return "recipient_emailsomeone.else@example.test" }), "event.leaf"},
		{"a sibling of a Merkle path", mail.alter(t,
			func(l string) bool { return strings.Contains(l, `"sibling_hash"`) },
			func(l string) string { return strings.TrimSuffix(swapLast(strings.TrimSuffix(l, `"`)), "") + `"` }), "merkle.path"},
		{"a character of a token", mail.alter(t,
			func(l string) bool { return len(l) > 100 && strings.HasPrefix(l, "MII") },
			func(l string) string { return l[:60] + swapLast(l[60:61]) + l[61:] }), "timestamp.token"},
		{"the decision that was signed", ere.alter(t,
			func(l string) bool { return l == "decision=accepted" },
			func(string) string { return "decision=refused" }), "decision.signature"},
	}
	for _, c := range cases {
		r := run(t, c.ins)
		if r.Verdict != VerdictNonConforming || !failed(r, c.code) {
			t.Errorf("%s: verdict = %s, expected a failed %q; checks = %+v", c.name, r.Verdict, c.code, r.Checks)
		}
	}
}

func TestProofSelection(t *testing.T) {
	mail, ere := loadSet(t, "mail"), loadSet(t, "ere-accepted")
	if _, err := RunInputs([]Input{{Path: "a.txt", SHA256: mail.sums["conditions.txt"]}}, Options{}); !errors.Is(err, ErrNoProof) {
		t.Errorf("no proof: err = %v", err)
	}
	if _, err := RunInputs([]Input{mail.proof, ere.proof}, Options{}); !errors.Is(err, ErrSeveralProofs) {
		t.Errorf("two proofs: err = %v", err)
	}
}

// A bundle downloaded before anything was anchored holds only its cover and
// its audit journal: nothing can be said of the files yet.
func TestNothingAnchoredYet(t *testing.T) {
	s := loadSet(t, "ere-accepted")
	doc := *s.proof.Doc
	doc.Lines = nil
	for _, l := range s.proof.Doc.Lines[:6] {
		doc.Lines = append(doc.Lines, l)
	}
	for _, t := range []string{"{", `  "status": "notified"`, "}"} {
		doc.Lines = append(doc.Lines, s.proof.Doc.Lines[0])
		doc.Lines[len(doc.Lines)-1].Text = t
	}
	in := s.proof
	in.Doc = &doc
	r := run(t, []Input{in, {Path: "email.pdf", SHA256: s.sums["email.pdf"]}})
	if r.Verdict != VerdictNothing || r.Files[1].Status != Info {
		t.Fatalf("verdict = %s, file = %+v", r.Verdict, r.Files[1])
	}
	if r.Anchorings == nil || r.headline.Key != "head.nothing" {
		t.Fatalf("anchorings = %v, headline = %s", r.Anchorings, r.headline.Key)
	}
}

// With MAILSTONE_VERIFIER_CORPUS set to a directory of real cases (one
// sub-directory per proof, files side by side or under pieces-jointes/), every
// case must be conforming. The corpus holds real documents and stays outside
// the repository.
func TestCorpus(t *testing.T) {
	root := os.Getenv("MAILSTONE_VERIFIER_CORPUS")
	if root == "" {
		t.Skip("MAILSTONE_VERIFIER_CORPUS is not set")
	}
	dirs, _ := filepath.Glob(filepath.Join(root, "*"))
	n := 0
	for _, d := range dirs {
		var files []string
		for _, pat := range []string{"*.pdf", "*.txt", "*.csv", "pieces-jointes/*"} {
			m, _ := filepath.Glob(filepath.Join(d, pat))
			files = append(files, m...)
		}
		if len(files) == 0 {
			continue
		}
		r, err := Run(files, Options{})
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(d), err)
			continue
		}
		n++
		if r.Verdict == VerdictNonConforming {
			t.Errorf("%s: non-conforming: %+v %+v", filepath.Base(d), r.Files, r.Checks)
		}
	}
	t.Logf("%d case(s) verified", n)
}

// A folder is handed over as the files it holds, hidden ones excepted.
func TestExpandFolders(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "attachments"), 0o755)
	os.MkdirAll(filepath.Join(dir, ".cache"), 0o755)
	for _, f := range []string{"proof.pdf", "attachments/a.txt", ".hidden", ".cache/x"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	single := filepath.Join(dir, "proof.pdf")
	got, err := expand([]string{dir, single})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || filepath.Base(got[0]) != "a.txt" || got[1] != single {
		t.Fatalf("expand = %v", got)
	}
	if _, err := expand([]string{filepath.Join(dir, "absent")}); err == nil {
		t.Fatal("a missing path must be an error")
	}
}
