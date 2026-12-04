package bloc

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sample() *Block {
	h := func(c string) string { return strings.Repeat(c, 64) }
	return &Block{
		Product: ProductERE, Reference: "be580f04-8767-451d-89f0-eecbcb3f54e7",
		Generated: time.Date(2026, 12, 4, 6, 43, 16, 0, time.UTC),
		Issuer:    Issuer{SealSHA256: h("a"), Accounts: []Account{{NetworkTestnet, "GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN"}}},
		Documents: []Document{
			{ID: "C", Kind: DocContent, SHA256: h("1"), Size: 495968},
			{ID: "P1", Kind: DocAttachment, SHA256: h("2"), Size: 43, Name: "relevé — été 2026 📎.csv"},
		},
		Stages: []Stage{
			{ID: "E1", Kind: "depot", Facts: []Fact{{"ere_id", "be580f04-8767-451d-89f0-eecbcb3f54e7"},
				{"subject", "Renouvellement de contrat — pièces à signer, avec un objet assez long pour dépasser une ligne de soixante-quatre caractères"},
				{"content_hash", h("1")}}},
			{ID: "E2", Kind: "decision", Facts: []Fact{{"received_at", "2026-12-04T06:41:02Z"}}},
		},
		Decision: &Decision{Stage: "E2", Key: "q83vq83vq83vq83vq83vq83vq83vq83vq83vq83vq80=", Signature: strings.Repeat("A", 86) + "==",
			Message: []byte("ere/decision/v1\nere_id=be580f04-8767-451d-89f0-eecbcb3f54e7\ndecision=accepted\ndecided_at=2026-12-04T06:41:01Z\n")},
		Leaves: []Leaf{
			{ID: "E1", Kind: LeafStage, Hash: h("3"), Path: []Step{{"D", h("4")}, {"G", h("5")}}, Anchor: "A1"},
			{ID: "P1", Kind: LeafAttachment, Hash: h("2"), Anchor: "A1"},
		},
		Anchors: []Anchor{{ID: "A1", Root: h("6"), Network: NetworkTestnet, Transaction: h("7"), Ledger: 6068578, Token: "T1"}},
		Tokens:  []Token{{ID: "T1", Covers: h("6"), Serial: "14", DER: []byte(strings.Repeat("token bytes ", 30))}},
	}
}

func TestRoundTrip(t *testing.T) {
	text, err := sample().Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(text, "\n") {
		if !ascii(line) || len(line) > 120 {
			t.Errorf("line not ASCII or too long: %q", line)
		}
	}
	b, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	again, err := b.Text()
	if err != nil || again != text {
		t.Fatalf("a block read and written again must be identical\n%s\n---\n%s", text, again)
	}
	if b.Documents[1].Name != "relevé — été 2026 📎.csv" || !strings.Contains(b.Stages[0].Facts[1].Value, "—") ||
		b.Stages[0].Facts[1].Name != "subject" || string(b.Decision.Message[:15]) != "ere/decision/v1" ||
		len(b.Leaves[0].Path) != 2 || b.Anchors[0].Ledger != 6068578 || len(b.Tokens[0].DER) != 360 {
		t.Fatalf("values lost: %+v", b)
	}
}

// Text taken back from the printed annex: page furniture between two lines,
// indentation, even inside a token.
func TestPrintedAnnex(t *testing.T) {
	lines, _ := sample().Lines()
	var printed []string
	for i, l := range lines {
		printed = append(printed, "  "+l)
		if i%7 == 3 {
			printed = append(printed, "MailStone - Dossier de preuve", "12", "page 3 / 9")
		}
	}
	b, err := ParseLines(printed)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := b.Lines(); strings.Join(again, "\n") != strings.Join(lines, "\n") {
		t.Fatal("the block read through page furniture differs")
	}
	// The attached file takes no such liberty.
	if _, err := Parse(strings.Join(printed, "\n")); err == nil {
		t.Fatal("a foreign line in the attached file must be an error")
	}
}

func TestLossIsDetected(t *testing.T) {
	lines, _ := sample().Lines()
	for _, drop := range []int{3, 9, len(lines) - 4} {
		cut := append(append([]string(nil), lines[:drop]...), lines[drop+1:]...)
		if _, err := ParseLines(cut); !errors.Is(err, ErrChecksum) {
			t.Errorf("line %d dropped (%q): err = %v", drop, lines[drop], err)
		}
	}
	changed := append([]string(nil), lines...)
	changed[7] = strings.Replace(changed[7], "1", "0", 1)
	if _, err := ParseLines(changed); !errors.Is(err, ErrChecksum) {
		t.Errorf("a changed character: err = %v", err)
	}
}

func TestOtherFormats(t *testing.T) {
	lines, _ := sample().Lines()
	body := append([]string{"FORMAT: mailstone-preuve/2"}, lines[2:len(lines)-2]...)
	next := append(append([]string{Begin}, body...), "CONTROLE: "+checksum(body), End)
	var ef ErrFormat
	if _, err := ParseLines(next); !errors.As(err, &ef) || ef.Found != "mailstone-preuve/2" {
		t.Errorf("another version must be refused, not guessed: %v", err)
	}
	if _, err := ParseLines([]string{"nothing here"}); !errors.Is(err, ErrNoBlock) {
		t.Errorf("no block: %v", err)
	}
}

// A key this version does not know is kept and reported, and does not break
// the reading.
func TestUnknownKeys(t *testing.T) {
	b := sample()
	b.Unknown = []string{"FUTUR X1: quelque chose"}
	text, _ := b.Text()
	got, err := Parse(text)
	if err != nil || len(got.Unknown) != 1 || got.Unknown[0] != "FUTUR X1: quelque chose" {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestOnlyASCIIIsWritten(t *testing.T) {
	b := sample()
	b.Reference = "référence"
	if _, err := b.Lines(); err == nil {
		t.Fatal("a non-ASCII value outside a -b64 key must be refused")
	}
}
