// Package pdftext reads the text of a PDF produced by the MailStone platform
// (Chromium, through Gotenberg), line by line, exactly as it was printed.
//
// A general-purpose text extractor is not enough here. Chromium embeds its
// fonts as Identity-H: every glyph is a two-byte code, and the only way back
// to characters is the font's ToUnicode table. Reading the content stream as
// single bytes loses data silently — a glyph coded 0x0020 looks like a space
// and is dropped, which is how a base64 "=" or a hex digit disappears from a
// proof. This package therefore interprets the text operators itself (Tf, Tm,
// Td, TD, Tj, TJ, ', ") and decodes each string with the ToUnicode table of
// the font in effect.
//
// Lines are split on a change of baseline. Ligatures the font substituted
// (ff, fi, fl…) are expanded back, and non-breaking spaces become spaces, so
// identifiers and digests read as their plain characters.
package pdftext

import (
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/digitorus/pdf"
)

// Line is one printed line of text and the page it was read from (1-based).
type Line struct {
	Page int
	Text string
}

// Document is the text of a PDF.
type Document struct {
	Lines []Line
	Pages int
	// Unmapped counts glyphs that had no entry in their font's ToUnicode
	// table. They are rendered as U+FFFD; a non-zero count means some text
	// could not be read and any value containing U+FFFD must not be trusted.
	Unmapped int
}

// Text returns the lines without their page numbers.
func (d *Document) Text() []string {
	out := make([]string, len(d.Lines))
	for i, l := range d.Lines {
		out[i] = l.Text
	}
	return out
}

// ReadFile reads the text of the PDF at path.
func ReadFile(path string) (*Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return Read(f, st.Size())
}

// Read reads the text of a PDF. A file that is not a PDF, or one the parser
// cannot walk, is reported as an error: the underlying library panics on some
// malformed inputs, and a file dropped by a user must never crash the tool.
func Read(r io.ReaderAt, size int64) (doc *Document, err error) {
	defer func() {
		if p := recover(); p != nil {
			doc, err = nil, fmt.Errorf("pdftext: unreadable PDF: %v", p)
		}
	}()
	rd, err := pdf.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("pdftext: %w", err)
	}
	doc = &Document{Pages: rd.NumPage()}
	for i := 1; i <= rd.NumPage(); i++ {
		p := rd.Page(i)
		if p.V.IsNull() {
			continue
		}
		readPage(doc, i, p)
	}
	return doc, nil
}

func readPage(doc *Document, pageNo int, p pdf.Page) {
	cmaps := fontTables(p)
	var cur strings.Builder
	var table cmap
	y, prevY := 0.0, math.NaN()
	flush := func() {
		if cur.Len() > 0 {
			doc.Lines = append(doc.Lines, Line{Page: pageNo, Text: normalize(cur.String())})
			cur.Reset()
		}
	}
	emit := func(raw string) {
		if !math.IsNaN(prevY) && math.Abs(y-prevY) > 0.5 {
			flush()
		}
		prevY = y
		if table == nil {
			cur.WriteString(raw)
			return
		}
		s, missing := table.decode(raw)
		doc.Unmapped += missing
		cur.WriteString(s)
	}

	contents := p.V.Key("Contents")
	var streams []pdf.Value
	if contents.Kind() == pdf.Array {
		for j := 0; j < contents.Len(); j++ {
			streams = append(streams, contents.Index(j))
		}
	} else {
		streams = append(streams, contents)
	}
	for _, s := range streams {
		pdf.Interpret(s, func(stk *pdf.Stack, op string) {
			args := make([]pdf.Value, stk.Len())
			for k := len(args) - 1; k >= 0; k-- {
				args[k] = stk.Pop()
			}
			switch op {
			case "Tf":
				if len(args) == 2 {
					table = cmaps[args[0].Name()]
				}
			case "Tm":
				if len(args) == 6 {
					y = args[5].Float64()
				}
			case "Td", "TD":
				if len(args) == 2 {
					y += args[1].Float64()
				}
			case "Tj", "'", "\"":
				if len(args) > 0 {
					emit(args[len(args)-1].RawString())
				}
			case "TJ":
				if len(args) == 1 {
					a := args[0]
					for k := 0; k < a.Len(); k++ {
						if a.Index(k).Kind() == pdf.String {
							emit(a.Index(k).RawString())
						}
					}
				}
			}
		})
	}
	flush()
}

// ligatures maps the presentation forms a font may substitute back to the
// letters that were typed. Without this an identifier such as "9cff" reads
// "9cﬀ" and no longer matches.
var ligatures = strings.NewReplacer(
	"ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl", "ﬅ", "st", "ﬆ", "st",
	" ", " ", " ", " ",
)

func normalize(s string) string { return ligatures.Replace(s) }

// cmap is a ToUnicode table: two-byte glyph code to text.
type cmap map[uint16]string

func (m cmap) decode(raw string) (string, int) {
	var b strings.Builder
	missing := 0
	for i := 0; i+1 < len(raw); i += 2 {
		c := uint16(raw[i])<<8 | uint16(raw[i+1])
		if s, ok := m[c]; ok {
			b.WriteString(s)
		} else {
			b.WriteRune('�')
			missing++
		}
	}
	return b.String(), missing
}

// fontTables reads the ToUnicode table of every Identity-H font of the page,
// keyed by resource name (the name the Tf operator cites).
func fontTables(p pdf.Page) map[string]cmap {
	out := map[string]cmap{}
	fonts := p.Resources().Key("Font")
	for _, k := range fonts.Keys() {
		f := fonts.Key(k)
		if f.Key("Encoding").Name() != "Identity-H" || f.Key("ToUnicode").IsNull() {
			continue
		}
		data, err := io.ReadAll(f.Key("ToUnicode").Reader())
		if err != nil {
			continue
		}
		out[k] = parseCMap(string(data))
	}
	return out
}

var hexToken = regexp.MustCompile(`<([0-9A-Fa-f]+)>`)

// parseCMap reads the bfchar and bfrange sections of a ToUnicode CMap. Both
// range forms are handled: a start value, or an array of one value per code.
func parseCMap(s string) cmap {
	m := cmap{}
	section := ""
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasSuffix(l, "beginbfchar"):
			section = "char"
			continue
		case strings.HasSuffix(l, "beginbfrange"):
			section = "range"
			continue
		case strings.HasPrefix(l, "end"):
			section = ""
			continue
		}
		h := hexToken.FindAllStringSubmatch(l, -1)
		switch {
		case section == "char" && len(h) == 2:
			c, _ := strconv.ParseUint(h[0][1], 16, 16)
			m[uint16(c)] = utf16Hex(h[1][1])
		case section == "range" && len(h) >= 3 && strings.Contains(l, "["):
			a, _ := strconv.ParseUint(h[0][1], 16, 16)
			for i, v := range h[2:] {
				m[uint16(a)+uint16(i)] = utf16Hex(v[1])
			}
		case section == "range" && len(h) == 3:
			a, _ := strconv.ParseUint(h[0][1], 16, 16)
			z, _ := strconv.ParseUint(h[1][1], 16, 16)
			d, _ := strconv.ParseUint(h[2][1], 16, 32)
			for c := a; c <= z; c++ {
				m[uint16(c)] = string(rune(d + c - a))
			}
		}
	}
	return m
}

func utf16Hex(h string) string {
	b, _ := hex.DecodeString(h)
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}
