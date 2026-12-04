package pdfattach

import (
	"bytes"
	"os"
	"testing"

	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/pdftext"
)

// testdata/attached.pdf was rendered by Gotenberg (Chromium) with the
// registered-delivery example of the format attached: the way the platform
// produces a proof dossier, before sealing.
func TestReadAttachedBlock(t *testing.T) {
	pdf, err := os.ReadFile("testdata/attached.pdf")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../docs/examples/ere.mailstone-preuve.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Find(pdf, bloc.FileName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the attached file is not read byte for byte (%d bytes, want %d)", len(got), len(want))
	}
	if _, err := bloc.Parse(string(got)); err != nil {
		t.Fatalf("the attached block does not parse: %v", err)
	}
}

func TestNoAttachment(t *testing.T) {
	pdf, err := os.ReadFile("../pdftext/testdata/chromium-sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if files, err := Read(pdf); err != nil || len(files) != 0 {
		t.Fatalf("%v %d", err, len(files))
	}
	if got, err := Find(pdf, bloc.FileName); err != nil || got != nil {
		t.Fatalf("%v %v", err, got)
	}
	if _, err := Read([]byte("not a pdf")); err == nil {
		t.Fatal("garbage must be an error, not a panic")
	}
}

// The same PDF prints the block in its annex, over several pages with a
// footer on each. Read back from the page, through the fonts, it must be the
// attached file to the byte: this is what lets a dossier without its
// attachment (printed, scanned by a tool that drops attachments) be verified.
func TestPrintedAnnexEqualsAttachedFile(t *testing.T) {
	doc, err := pdftext.ReadFile("testdata/attached.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Pages < 2 {
		t.Fatalf("the sample must span several pages, got %d", doc.Pages)
	}
	printed, err := bloc.ParseLines(doc.Text())
	if err != nil {
		t.Fatalf("the printed annex does not read: %v", err)
	}
	fromPage, err := printed.Text()
	if err != nil {
		t.Fatal(err)
	}
	pdf, _ := os.ReadFile("testdata/attached.pdf")
	attached, _ := Find(pdf, bloc.FileName)
	if fromPage != string(attached) {
		t.Fatal("the annex read from the page differs from the attached file")
	}
}
