package pdftext

import (
	"math"
	"strings"
	"testing"
)

// The sample is a page printed by Chromium through Gotenberg, like every
// MailStone document: Identity-H fonts, two pages.
func TestReadChromiumPDF(t *testing.T) {
	doc, err := ReadFile("testdata/chromium-sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Pages != 2 || doc.Unmapped != 0 {
		t.Fatalf("pages=%d unmapped=%d, want 2 and 0", doc.Pages, doc.Unmapped)
	}
	want := []Line{
		{1, "Identifier 59218090-9cff-4ad3-8325-4fed440bb491 office affluent"},
		{1, "Objet : mise en demeure — contrat n° 2026-118, « été »"},
		{1, "leaf_hash59140e2b17349ee93a3d95a51220169f7c5341e2383cc933e4be6f32f139d863"},
		// The "=" of base64 is the glyph a byte-wise reader loses.
		{1, "0pu85evPuhmR3uaOXY+Kmgn4NC/r9YucajolOQgq5FA="},
		{1, "z9wO0AeLCxfpWFXAQ=="},
		{2, "Second page"},
	}
	if len(doc.Lines) != len(want) {
		t.Fatalf("got %d lines, want %d: %q", len(doc.Lines), len(want), doc.Text())
	}
	for i, w := range want {
		if doc.Lines[i] != w {
			t.Errorf("line %d = %+v, want %+v", i, doc.Lines[i], w)
		}
	}
}

func TestReadRejectsWhatIsNotAPDF(t *testing.T) {
	for name, content := range map[string]string{
		"text":      "just a text file",
		"empty":     "",
		"truncated": "%PDF-1.4\n1 0 obj\n<< /Type /Catalog",
	} {
		if _, err := Read(strings.NewReader(content), int64(len(content))); err == nil {
			t.Errorf("%s: expected an error, got none", name)
		}
	}
}

func TestNormalizeExpandsLigatures(t *testing.T) {
	got := normalize("9cﬀ-4ad3 oﬃce ﬁn ·")
	if want := "9cff-4ad3 office fin ·"; got != want {
		t.Errorf("normalize = %q, want %q", got, want)
	}
}

func TestParseCMap(t *testing.T) {
	m := parseCMap(`2 beginbfchar
<0003> <0020>
<0010> <00660066>
endbfchar
2 beginbfrange
<0024> <0026> <0041>
<0030> <0031> [<0078> <0079>]
endbfrange`)
	for code, want := range map[uint16]string{0x03: " ", 0x10: "ff", 0x24: "A", 0x26: "C", 0x30: "x", 0x31: "y"} {
		if m[code] != want {
			t.Errorf("code %04X = %q, want %q", code, m[code], want)
		}
	}
	s, missing := m.decode("\x00\x24\x00\x99")
	if s != "A�" || missing != 1 {
		t.Errorf("decode = %q (%d missing), want A + U+FFFD (1)", s, missing)
	}
}

// The sample is laid out by Typst (testdata/typst-sample.typ), like the
// Dossier de preuve: no Td between the lines, every line is placed by a cm
// between q and Q. A bold run inside a line is a placement of its own, on the
// same baseline; the data block continues on the second page.
func TestReadTypstPDF(t *testing.T) {
	doc, err := ReadFile("testdata/typst-sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Pages != 2 || doc.Unmapped != 0 {
		t.Fatalf("pages=%d unmapped=%d, want 2 and 0", doc.Pages, doc.Unmapped)
	}
	want := []Line{
		{1, "Identifier 59218090-9cff-4ad3-8325-4fed440bb491 office affluent"},
		{1, "Objet : mise en demeure — contrat n° 2026-118, « été »"},
		{1, "-----DEBUT DONNEES MAILSTONE-----"},
		{1, "FAIT E1 content_hash: 59140e2b17349ee93a3d95a51220169f7c5341e2383cc933e4be6f32f139d863"},
		{1, "FAIT-b64 E1 subject: 0pu85evPuhmR3uaOXY+Kmgn4NC/r9YucajolOQgq5FA="},
		{1, "CHEMIN E1: D z9wO0AeLCxfpWFXAQ=="},
		{2, "ANCRE E1: A1"},
		{2, "-----FIN DONNEES MAILSTONE-----"},
		{2, "Second page"},
	}
	if len(doc.Lines) != len(want) {
		t.Fatalf("got %d lines, want %d: %q", len(doc.Lines), len(want), doc.Text())
	}
	for i, w := range want {
		if doc.Lines[i] != w {
			t.Errorf("line %d = %+v, want %+v", i, doc.Lines[i], w)
		}
	}
}

// The baseline is the origin of the text matrix seen through the
// transformation in effect: a flipped page, a scale, then a move.
func TestMatrixPlacesTheBaselineOnThePage(t *testing.T) {
	flip := matrix{1, 0, 0, -1, 0, 842}     // y grows downwards from the top
	scale := matrix{0.75, 0, 0, 0.75, 0, 0} // CSS pixels to points
	ctm := scale.mul(flip)                  // "flip cm" then "scale cm"
	text := matrix{1, 0, 0, -1, 40, 100}    // Tm
	if got := text.mul(ctm); got[4] != 30 || got[5] != 842-75 {
		t.Errorf("origin = (%v, %v), want (30, 767)", got[4], got[5])
	}
	moved := matrix{1, 0, 0, 1, 0, 12}.mul(text) // "0 12 Td" in a flipped text space
	if got := moved.mul(ctm)[5]; got != 842-75+9 {
		t.Errorf("baseline after Td = %v, want 776", got)
	}
}

// A text set at an angle advances along its baseline: every glyph has its
// own origin and all of them are one line.
func TestBaselineOfATextSetAtAnAngle(t *testing.T) {
	sin, cos := math.Sincos(math.Pi / 6)
	rot := matrix{cos, sin, -sin, cos, 200, 300}
	first, dir := baseline(rot)
	next, _ := baseline(matrix{1, 0, 0, 1, 14, 0}.mul(rot)) // 14 units further along the line
	if math.Abs(first-next) > 1e-9 || math.Abs(dir-math.Pi/6) > 1e-9 {
		t.Errorf("baseline moved from %v to %v along the line (direction %v)", first, next, dir)
	}
	under, _ := baseline(matrix{1, 0, 0, 1, 0, -12}.mul(rot)) // the line under it
	if math.Abs(first-under-12) > 1e-9 {
		t.Errorf("the next line is %v away, want 12", first-under)
	}
}
