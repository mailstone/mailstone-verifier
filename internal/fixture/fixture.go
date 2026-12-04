// Package fixture loads the text of a proof document saved for the tests:
// one line per printed line, "<page>\t<text>". Keeping the text instead of
// the PDF keeps the repository light and the test data reviewable.
package fixture

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"mailstone-verifier/internal/pdftext"
)

// Load reads a text fixture.
func Load(path string) (*pdftext.Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	doc := &pdftext.Document{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		page, text, _ := strings.Cut(sc.Text(), "\t")
		n, _ := strconv.Atoi(page)
		doc.Lines = append(doc.Lines, pdftext.Line{Page: n, Text: text})
		if n > doc.Pages {
			doc.Pages = n
		}
	}
	return doc, sc.Err()
}

// Sums reads a "<sha256>  <name>" list, as written by sha256sum.
func Sums(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			out[f[1]] = f[0]
		}
	}
	return out, nil
}
