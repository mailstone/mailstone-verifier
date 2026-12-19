package verify

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"

	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/trust"
)

// example loads one of the blocks published with the specification.
func example(t *testing.T, name string) (*bloc.Block, string) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/examples/" + name + ".mailstone-preuve.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := bloc.Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return b, string(raw)
}

// dossier is the proof dossier of a block: its attached file and, when
// printed is not empty, its annex.
func dossier(attached, printed string) Input {
	doc := &pdftext.Document{Pages: 4}
	for _, l := range strings.Split(strings.TrimRight(printed, "\n"), "\n") {
		if l != "" {
			doc.Lines = append(doc.Lines, pdftext.Line{Page: 3, Text: "  " + l}) // a page indents
		}
	}
	in := Input{Path: "Proof.pdf", SHA256: strings.Repeat("0", 64), Doc: doc}
	if attached != "" {
		in.Attached = []byte(attached)
	}
	return in
}

// files hands over every document the block lists, under plausible names.
func files(b *bloc.Block) []Input {
	var out []Input
	for _, d := range b.Documents {
		name := map[string]string{bloc.DocContent: "Content.pdf", bloc.DocReceipt: "Receipt.pdf"}[d.Kind]
		if name == "" {
			name = d.Name
		}
		out = append(out, Input{Path: name, SHA256: d.SHA256, Size: d.Size})
	}
	return out
}

func text(t *testing.T, b *bloc.Block) string {
	t.Helper()
	s, err := b.Text()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func check(r *Report, code string) (status string, n int) {
	for _, c := range r.Checks {
		if c.Code == code {
			n++
			if status == "" || c.Status == Fail {
				status = c.Status
			}
		}
	}
	return
}

// The two published examples verify: every path, every event, the token, the
// decision; each file handed over is placed by its fingerprint, the receipt
// included, and the same checks run as on the format issued until now.
func TestBlockExamples(t *testing.T) {
	for name, product := range map[string]string{"mail": "mail", "ere": "ere"} {
		b, raw := example(t, name)
		ins := append([]Input{dossier(raw, raw)}, files(b)...)
		r := run(t, ins)
		if r.Format != FormatBlock || r.Product != product || r.Reference != b.Reference {
			t.Errorf("%s: format=%s product=%s reference=%s", name, r.Format, r.Product, r.Reference)
		}
		if r.Verdict != VerdictConforming || r.Environment != trust.Test {
			for _, c := range r.Checks {
				if c.Status == Fail {
					t.Logf("%s: %s %s: %s", name, c.Code, c.Subject, c.Detail)
				}
			}
			t.Fatalf("%s: verdict=%s environment=%s", name, r.Verdict, r.Environment)
		}
		if s, _ := check(r, "block.read"); s != OK {
			t.Errorf("%s: block.read = %s", name, s)
		}
		for _, f := range r.Files[1:] {
			if f.Status != OK {
				t.Errorf("%s: %s is %s (%s)", name, f.Name, f.Status, f.Detail)
			}
		}
		if _, n := check(r, "merkle.path"); n != len(b.Leaves) {
			t.Errorf("%s: %d paths recomputed, %d leaves", name, n, len(b.Leaves))
		}
		if _, n := check(r, "event.leaf"); n != len(b.Stages) {
			t.Errorf("%s: %d events recomputed, %d stated", name, n, len(b.Stages))
		}
		if name == "ere" {
			if s, _ := check(r, "decision.signature"); s != OK {
				t.Errorf("decision: %s", s)
			}
			if got := r.Files[2]; got.Role != RoleReceipt || got.Name != "Receipt.pdf" {
				t.Errorf("receipt placed as %s", got.Role)
			}
		}
		if s, _ := check(r, "declared.account"); s != OK {
			t.Errorf("%s: declared account = %s", name, s)
		}
		// With the ledger: the account that sent the transaction is the one declared.
		r = runWith(t, ins, honest(r, testAccount))
		if r.Verdict != VerdictConforming || r.Origin != OriginEstablished {
			t.Errorf("%s with ledger: verdict=%s origin=%s", name, r.Verdict, r.Origin)
		}
	}
}

// Where the block is read from, and what a difference between its two copies
// means.
func TestBlockSources(t *testing.T) {
	b, raw := example(t, "mail")
	other := *b
	other.Reference = "00000000-0000-4000-8000-000000000000"
	otherText := text(t, &other)

	// A dossier that lost its attached file (printed, re-saved) is read from its annex.
	r := run(t, append([]Input{dossier("", raw)}, files(b)...))
	if s, _ := check(r, "block.read"); s != Info || r.Verdict != VerdictConforming {
		t.Errorf("annex only: block.read=%s verdict=%s", s, r.Verdict)
	}
	// Attached file alone: nothing to compare it with, and nothing wrong.
	r = run(t, append([]Input{dossier(raw, "")}, files(b)...))
	if s, _ := check(r, "block.read"); s != OK || r.Verdict != VerdictConforming {
		t.Errorf("attached only: block.read=%s verdict=%s", s, r.Verdict)
	}
	// The two copies say different things: the document is incoherent.
	r = run(t, append([]Input{dossier(raw, otherText)}, files(b)...))
	if s, _ := check(r, "block.read"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Errorf("copies differ: block.read=%s verdict=%s", s, r.Verdict)
	}
	// A character lost in the annex: the attached file is still read, and the
	// annex is reported as not compared.
	r = run(t, append([]Input{dossier(raw, strings.Replace(raw, "REFERENCE: 9", "REFERENCE: 8", 1))}, files(b)...))
	if s, _ := check(r, "block.read"); s != Info || r.Verdict != VerdictConforming {
		t.Errorf("annex damaged: block.read=%s verdict=%s", s, r.Verdict)
	}
	// Neither copy reads: this is said, never "not conforming".
	if _, err := RunInputs([]Input{dossier("", strings.Replace(raw, "REFERENCE: 9", "REFERENCE: 8", 1))}, Options{}); !errors.Is(err, ErrBlock) {
		t.Errorf("unreadable block: err = %v", err)
	}
	// The block saved beside the dossier and handed over with it is recognised.
	sum := sha256.Sum256([]byte(raw))
	r = run(t, append([]Input{dossier(raw, raw), {Path: "mailstone-preuve.txt", SHA256: hexOf(sum[:])}}, files(b)...))
	if got := r.Files[1]; got.Role != RoleData || got.Status != Info || r.Verdict != VerdictConforming {
		t.Errorf("block handed over: role=%s status=%s verdict=%s", got.Role, got.Status, r.Verdict)
	}
	// A dossier in each format is two proofs.
	if _, err := RunInputs([]Input{dossier(raw, raw), loadSet(t, "mail").proof}, Options{}); !errors.Is(err, ErrSeveralProofs) {
		t.Errorf("two formats: err = %v", err)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// A block rewritten with its checksum does not pass: what it states is
// recomputed, and what it declares is compared with what is observed.
func TestBlockRewritten(t *testing.T) {
	cases := map[string]struct {
		change func(b *bloc.Block)
		code   string
	}{
		"a path":                   {func(b *bloc.Block) { b.Leaves[0].Path[0].Hash = strings.Repeat("ab", 32) }, "merkle.path"},
		"a root":                   {func(b *bloc.Block) { b.Anchors[0].Root = strings.Repeat("cd", 32) }, "merkle.path"},
		"a token called qualified": {func(b *bloc.Block) { b.Tokens[0].Qualified = true }, "declared.token"},
		"a token serial":           {func(b *bloc.Block) { b.Tokens[0].Serial = "999" }, "declared.token"},
	}
	for name, c := range cases {
		b, _ := example(t, "mail")
		c.change(b)
		raw := text(t, b)
		r := run(t, append([]Input{dossier(raw, raw)}, files(b)...))
		if s, _ := check(r, c.code); s != Fail || r.Verdict != VerdictNonConforming {
			t.Errorf("%s: %s=%s verdict=%s", name, c.code, s, r.Verdict)
		}
	}

	// A fact of an event changed: its leaf no longer recomputes.
	b, _ := example(t, "ere")
	b.Stages[0].Facts[len(b.Stages[0].Facts)-1].Value = "Autre objet"
	raw := text(t, b)
	r := run(t, append([]Input{dossier(raw, raw)}, files(b)...))
	if s, _ := check(r, "event.leaf"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Errorf("fact changed: event.leaf=%s verdict=%s", s, r.Verdict)
	}

	// A file that reads as the receipt of the delivery but is not the one
	// whose fingerprint the dossier states.
	b, raw = example(t, "ere")
	ins := append([]Input{dossier(raw, raw)}, files(b)...)
	for i := range ins {
		if ins[i].Path == "Receipt.pdf" {
			ins[i].SHA256 = strings.Repeat("9", 64)
		}
	}
	r = run(t, ins)
	if r.Verdict != VerdictNonConforming {
		t.Errorf("another receipt: verdict=%s", r.Verdict)
	}
}

// The issuer declaration against what is observed: the certificate that
// seals the dossier, the account that sent the transaction.
func TestBlockDeclaration(t *testing.T) {
	b, raw := example(t, "mail")
	sealed := func(cert []byte) []Input {
		ins := append([]Input{dossier(raw, raw)}, files(b)...)
		s := *sealTrusted
		s.Cert = &x509.Certificate{Raw: cert}
		ins[0].Seal = &s
		return ins
	}
	// The dossier is sealed with another certificate than the one it declares.
	r := run(t, sealed([]byte("another certificate")))
	if s, _ := check(r, "declared.seal"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Errorf("another seal: declared.seal=%s verdict=%s", s, r.Verdict)
	}
	// No seal at all: nothing to compare, and nothing established.
	ins := append([]Input{dossier(raw, raw)}, files(b)...)
	ins[0].Seal = &seal.Result{}
	r = run(t, ins)
	if s, _ := check(r, "declared.seal"); s != Info || r.Verdict != VerdictConforming || r.Origin != OriginNotEstablished {
		t.Errorf("no seal: declared.seal=%s verdict=%s origin=%s", s, r.Verdict, r.Origin)
	}
	// The ledger names another account than the one declared.
	other := "GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4"
	r = runWith(t, ins, honest(r, other))
	if s, _ := check(r, "declared.account"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Errorf("another account: declared.account=%s verdict=%s", s, r.Verdict)
	}
	// An account declared that is not MailStone's proves nothing and breaks nothing.
	b2, _ := example(t, "mail")
	b2.Issuer.Accounts[0].ID = "G" + strings.Repeat("A", 55)
	raw2 := text(t, b2)
	r = run(t, append([]Input{dossier(raw2, raw2)}, files(b2)...))
	if s, _ := check(r, "declared.account"); s != Info || r.Verdict != VerdictConforming {
		t.Errorf("unknown account declared: declared.account=%s verdict=%s", s, r.Verdict)
	}
}

// A dossier downloaded before anything was anchored: its block lists the
// documents and nothing can be verified yet.
func TestBlockNothingAnchored(t *testing.T) {
	b, _ := example(t, "ere")
	b.Stages, b.Leaves, b.Anchors, b.Tokens, b.Decision = nil, nil, nil, nil, nil
	raw := text(t, b)
	r := run(t, []Input{dossier(raw, raw)})
	if r.Verdict != VerdictNothing {
		t.Errorf("verdict=%s", r.Verdict)
	}
}

// A presentation dated by the sending service to the nanosecond, and stated
// by the dossier to the microsecond (real values of a delivery on the test
// environment): the leaf is the hash of the stated facts completed by the
// three digits that were not recorded, and no other instant passes.
func TestPresentationHashedToTheNanosecond(t *testing.T) {
	st := legacy.Stage{Kind: evidence.StageDelivery, LeafHash: "7140b90d3203340a006474b0268913d394270bdeed7dcc41f86b8f92eef88fab", Fields: map[string]string{
		evidence.FieldEREID:       "391d0333-661d-4c83-bbc0-cfea38935f89",
		evidence.FieldDeliveredAt: "2026-12-04T17:54:13.208398Z",
		evidence.FieldMessageID:   "a8940c47-49a9-4069-9352-08647cb2fce9",
	}}
	_, hashed, res := subMicrosecond(st)
	if res == nil || hashed != "2026-12-04T17:54:13.208398176Z" || res.LeafHash != st.LeafHash {
		t.Fatalf("not found: %q %+v", hashed, res)
	}
	// Another microsecond, another message: nothing is found.
	for field, value := range map[string]string{evidence.FieldDeliveredAt: "2026-12-04T17:54:13.208399Z", evidence.FieldMessageID: "another"} {
		other := legacy.Stage{Kind: st.Kind, LeafHash: st.LeafHash, Fields: map[string]string{}}
		for k, v := range st.Fields {
			other.Fields[k] = v
		}
		other.Fields[field] = value
		if _, _, res := subMicrosecond(other); res != nil {
			t.Errorf("%s changed: a leaf was still found", field)
		}
	}
	// Not a presentation: never searched.
	st.Kind = evidence.StageEmission
	if _, _, res := subMicrosecond(st); res != nil {
		t.Error("an emission was searched")
	}
}

// emissionV2 rewrites the emission event of the registered-delivery example
// with the facts of a version 2 leaf, under the given format, and returns
// the leaf those facts hash to in version 2.
func emissionV2(t *testing.T, b *bloc.Block, format string) string {
	t.Helper()
	for i, st := range b.Stages {
		if st.Kind != "emission" {
			continue
		}
		fields := map[string]string{
			evidence.FieldFormat:         format,
			evidence.FieldMailService:    "TEM",
			evidence.FieldMessageFrom:    "service@example.org",
			evidence.FieldMessageTo:      "marie@banc.test",
			evidence.FieldMessageSubject: "Vous avez reçu un Envoi Recommandé Électronique",
			evidence.FieldTemplate:       "ere_recipient_notification",
			evidence.FieldTemplateSHA256: strings.Repeat("ab", 32),
			evidence.FieldLanguage:       "fr",
			evidence.FieldRelayResponse:  "250-2.0.0 Ok\r\n250 2.0.0 queued as 4c1b2a",
		}
		for _, f := range st.Facts {
			fields[f.Name] = f.Value
		}
		b.Stages[i].Facts = nil
		for name, value := range fields {
			b.Stages[i].Facts = append(b.Stages[i].Facts, bloc.Fact{Name: name, Value: value})
		}
		fields[evidence.FieldFormat] = evidence.FormatEmissionV2
		res, err := evidence.Compute(evidence.StageEmission, fields)
		if err != nil {
			t.Fatal(err)
		}
		for j := range b.Leaves {
			if b.Leaves[j].ID == st.ID {
				b.Leaves[j].Hash = res.LeafHash
			}
		}
		return res.LeafHash
	}
	t.Fatal("the example has no emission event")
	return ""
}

// An event sealed in version 2 is recomputed from its facts as the block
// carries them, an answer on several lines included; one byte changed in the
// relay's answer and the leaf no longer recomputes. (The example's batch was
// anchored with the version 1 leaf: only the recomputation of the event is
// looked at here.)
func TestEventVersion2RecomputedFromTheBlock(t *testing.T) {
	b, _ := example(t, "ere")
	emissionV2(t, b, evidence.FormatEmissionV2)
	raw := text(t, b)
	r := run(t, append([]Input{dossier(raw, raw)}, files(b)...))
	okCount := 0
	for _, c := range r.Checks {
		if c.Code == "event.leaf" {
			if c.Status != OK {
				t.Errorf("event.leaf = %s: %s", c.Status, c.Detail)
			}
			okCount++
		}
	}
	if okCount != len(b.Stages) {
		t.Errorf("%d events recomputed, %d in the block", okCount, len(b.Stages))
	}

	b, _ = example(t, "ere")
	emissionV2(t, b, evidence.FormatEmissionV2)
	for i, st := range b.Stages {
		if st.Kind != "emission" {
			continue
		}
		for j, f := range st.Facts {
			if f.Name == evidence.FieldRelayResponse {
				b.Stages[i].Facts[j].Value = strings.Replace(f.Value, "4c1b2a", "4c1b2b", 1)
			}
		}
	}
	raw = text(t, b)
	r = run(t, append([]Input{dossier(raw, raw)}, files(b)...))
	if s, _ := check(r, "event.leaf"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Errorf("one byte of the relay's answer changed: event.leaf=%s verdict=%s", s, r.Verdict)
	}
}

// An event sealed in a version this verifier does not know is not a defect
// of the document: the reader is told to update.
func TestEventInANewerVersion(t *testing.T) {
	b, _ := example(t, "ere")
	emissionV2(t, b, "ere-emission:v3")
	raw := text(t, b)
	r := run(t, append([]Input{dossier(raw, raw)}, files(b)...))
	var told bool
	for _, c := range r.Checks {
		if c.Code != "event.leaf" {
			continue
		}
		if c.Status == Fail {
			t.Errorf("event.leaf failed: %s", c.Detail)
		}
		if c.Status == Info && strings.Contains(c.Detail, "ere-emission:v3") {
			told = true
		}
	}
	if !told {
		t.Error("the reader is not told the event is in a newer version")
	}
}
