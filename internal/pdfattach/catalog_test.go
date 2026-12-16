package pdfattach

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"testing"
)

// minimalPDF writes a one-page PDF whose catalog points, under a private
// key, to a stream holding body (deflated when deflate is set).
func minimalPDF(key string, body []byte, deflate bool) []byte {
	filter := ""
	if deflate {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(body)
		w.Close()
		body, filter = z.Bytes(), " /Filter /FlateDecode"
	}
	extra := ""
	if key != "" {
		extra = " /" + key + " 4 0 R"
	}
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R" + extra + " >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>",
		fmt.Sprintf("<< /Length %d%s >>\nstream\n%s\nendstream", len(body), filter, body),
	}
	var out bytes.Buffer
	out.WriteString("%PDF-1.7\n")
	offsets := make([]int, len(objects))
	for i, o := range objects {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return out.Bytes()
}

func TestCatalogStream(t *testing.T) {
	want := []byte(`{"format":"mailstone-stellar-anchor-bundle/1","anchors":[]}`)
	for _, deflate := range []bool{false, true} {
		got, err := CatalogStream(minimalPDF("MailStoneAnchor", want, deflate), "MailStoneAnchor")
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("deflate=%v: %q, %v", deflate, got, err)
		}
	}
	// Another key, or no private stream at all: nothing, and no error.
	if got, err := CatalogStream(minimalPDF("Other", want, true), "MailStoneAnchor"); err != nil || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	sample, err := os.ReadFile("testdata/attached.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := CatalogStream(sample, "MailStoneAnchor"); err != nil || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := CatalogStream([]byte("not a pdf"), "MailStoneAnchor"); err == nil {
		t.Fatal("garbage must be an error, not a panic")
	}
}
