package legacy_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/fixture"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/pdftext"
)

func load(t *testing.T, name string) *legacy.Proof {
	t.Helper()
	doc, err := fixture.Load("../verify/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return legacy.Parse(doc)
}

func TestParseMailProof(t *testing.T) {
	p := load(t, "mail/proof.tsv")
	if p.Product != legacy.ProductMail || p.Reference == "" {
		t.Fatalf("product=%q reference=%q", p.Product, p.Reference)
	}
	// The Email PDF and its two attachments each have their Merkle proof;
	// the batch has one token, printed once per document.
	if len(p.Inclusions) != 3 || len(p.Tokens) != 1 || len(p.Stages) != 0 || len(p.Notes) != 0 {
		t.Fatalf("inclusions=%d tokens=%d stages=%d notes=%v", len(p.Inclusions), len(p.Tokens), len(p.Stages), p.Notes)
	}
	types := map[string]int{}
	for _, inc := range p.Inclusions {
		types[inc.Data.Leaves[0].EntityType]++
	}
	if types["email"] != 1 || types["attachment"] != 2 {
		t.Errorf("entity types = %v", types)
	}
}

func TestParseRegisteredDelivery(t *testing.T) {
	p := load(t, "ere-accepted/proof.tsv")
	if p.Product != legacy.ProductERE || len(p.Notes) != 0 {
		t.Fatalf("product=%q notes=%v", p.Product, p.Notes)
	}
	var kinds []string
	for _, st := range p.Stages {
		kinds = append(kinds, st.Kind)
		if len(st.LeafHash) != 64 {
			t.Errorf("stage %s: leaf %q", st.Kind, st.LeafHash)
		}
	}
	want := []string{evidence.StageDeposit, evidence.StageContent, evidence.StageEmission, evidence.StageDecision}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Errorf("stages = %v, want %v", kinds, want)
	}
	if p.Decision == nil || !strings.HasPrefix(p.Decision.Message, "ere/decision/v1\nere_id="+p.Reference+"\ndecision=accepted\n") {
		t.Fatalf("decision = %+v", p.Decision)
	}
	if len(p.Decision.KeyCandidatesB64) == 0 || len(p.Decision.SignatureCandidatesB64) == 0 {
		t.Errorf("decision candidates: keys=%d signatures=%d", len(p.Decision.KeyCandidatesB64), len(p.Decision.SignatureCandidatesB64))
	}
	if !p.Journal {
		t.Error("the audit journal was not recognised")
	}
}

func doc(lines ...string) *pdftext.Document {
	d := &pdftext.Document{Pages: 1}
	for _, l := range lines {
		d.Lines = append(d.Lines, pdftext.Line{Page: 1, Text: l})
	}
	return d
}

// A token that crosses a page break has a footer and a header in its middle,
// and the footer may wrap into a fragment that looks like base64.
func TestTokenAcrossPageBreak(t *testing.T) {
	der := make([]byte, 4+600)
	der[0], der[1], der[2], der[3] = 0x30, 0x82, 0x02, 0x58
	for i := 4; i < len(der); i++ {
		der[i] = byte(i)
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for i := 0; i < len(b64); i += 100 {
		lines = append(lines, b64[i:min(i+100, len(b64))])
	}
	withBreak := append([]string{}, lines[:3]...)
	withBreak = append(withBreak, "MailStone — Proof bundle", "Generated on 2026-12-04 06:00:35 UTC · Page 4 / 21", "CET")
	withBreak = append(withBreak, lines[3:]...)

	p := legacy.Parse(doc(withBreak...))
	if len(p.Tokens) != 1 || string(p.Tokens[0].DER) != string(der) || len(p.Notes) != 0 {
		t.Fatalf("tokens=%d notes=%v", len(p.Tokens), p.Notes)
	}

	// The same token cut short is reported, not returned.
	p = legacy.Parse(doc(lines[:len(lines)-2]...))
	if len(p.Tokens) != 0 || len(p.Notes) != 1 {
		t.Fatalf("truncated: tokens=%d notes=%v", len(p.Tokens), p.Notes)
	}
}

func TestJSONThatIsNotAMerkleProofIsSkipped(t *testing.T) {
	p := legacy.Parse(doc("{", `  "status": "expired",`, `  "events": [`, "    {", `      "type": "deposit"`, "    }", "  ]", "}"))
	if len(p.Inclusions) != 0 || len(p.Notes) != 0 || !p.Journal {
		t.Fatalf("inclusions=%d notes=%v journal=%v", len(p.Inclusions), p.Notes, p.Journal)
	}
	p = legacy.Parse(doc("{", `  "root_hash": 12,`, "}"))
	if len(p.Notes) != 1 {
		t.Fatalf("a broken Merkle proof must be reported, notes=%v", p.Notes)
	}
}

func TestStageFactsWrapAndKinds(t *testing.T) {
	leaf := strings.Repeat("ab", 32)
	p := legacy.Parse(doc(
		"1", "ere_id59218090-9cff-4ad3-8325-4fed440bb491",
		"2", "sender_emailsender@example.test",
		"3", "recipient_emailrecipient@example.test",
		"4", "subjectA subject long enough", "to wrap on two lines",
		"5", "content_hash"+strings.Repeat("cd", 32),
		"leaf_hash"+leaf,
		// A prose line that starts like a field name, outside any numbered list.
		"signature and public key are printed below",
	))
	if len(p.Stages) != 1 {
		t.Fatalf("stages = %d", len(p.Stages))
	}
	st := p.Stages[0]
	if st.Kind != evidence.StageDeposit || st.LeafHash != leaf {
		t.Errorf("kind=%q leaf=%q", st.Kind, st.LeafHash)
	}
	if got := st.Fields[evidence.FieldSubject]; got != "A subject long enough to wrap on two lines" {
		t.Errorf("subject = %q", got)
	}
}
