// Package legacy reads the proof documents MailStone issued before the
// machine-readable annex existed: the certified-email proof ("Dossier de
// Preuve") and the registered-delivery proof bundle ("Dossier de preuve ERE").
//
// Those documents were laid out for people. Labels are translated, values are
// glued to their labels, long digests wrap, and page footers land in the
// middle of whatever crosses a page break. Reading them by label and position
// would be fragile, so this reader ignores the layout and looks only for what
// is self-describing:
//
//   - Merkle inclusion proofs, printed as JSON blocks;
//   - RFC 3161 timestamp tokens, printed as base64 whose length the DER
//     header announces;
//   - the facts of each registered-delivery event, printed under the field
//     names the platform hashes (ere_id, subject, content_hash…), followed by
//     the leaf they must produce;
//   - the message the recipient signed, which starts with "ere/decision/v1".
//
// There is no checksum over these values. Each one is validated by its shape
// here and then by cryptography in the verify package: a value misread from
// the page makes a check fail, it can never make one pass.
package legacy

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/merkle"
	"mailstone-verifier/internal/pdftext"
)

// Product of a proof document.
const (
	ProductMail = "mail" // certified email
	ProductERE  = "ere"  // registered electronic delivery
)

// Proof is everything a legacy proof document states that can be verified.
type Proof struct {
	Product    string
	Reference  string // email id or ERE id (UUID), empty if not found
	Inclusions []Inclusion
	Tokens     []Token
	Stages     []Stage   // registered delivery only
	Decision   *Decision // registered delivery, when the recipient decided
	// Journal is true when the document prints the audit journal of a
	// registered delivery (JSON that is not a Merkle proof). It identifies a
	// proof bundle downloaded before anything was anchored.
	Journal bool
	// Notes are reading incidents that did not prevent parsing (a JSON block
	// that would not decode, a token cut short). They are reported to the
	// user: an incident may explain a failed check.
	Notes []string
}

// Inclusion is one printed Merkle proof: a leaf, its path, the root and the
// anchoring transaction.
type Inclusion struct {
	Data merkle.MerkleProofData
	Page int
}

// Token is one printed RFC 3161 timestamp response (DER).
type Token struct {
	DER  []byte
	Page int
}

// Stage is one event of a registered delivery: the facts printed for it and
// the leaf the document says they hash to.
type Stage struct {
	Kind     string            // evidence.Stage* constant, inferred from the fields
	Fields   map[string]string // field name → value as printed
	LeafHash string            // hex, lowercase
	Page     int
}

// Decision is the recipient's signed decision: the exact message, and the
// base64 values printed near it that have the size of an Ed25519 public key
// (32 bytes) or signature (64 bytes). The labels in front of them are
// translated, so the reader does not rely on them: verification tries the
// candidates, and only the genuine pair verifies.
type Decision struct {
	Message                string
	KeyCandidatesB64       []string
	SignatureCandidatesB64 []string
}

var (
	uuidRe    = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64Re     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	markerRe  = regexp.MustCompile(`^[0-9]{1,2}$`)
	productRe = regexp.MustCompile(`\b(ERE|RED)\b`)
	b64TailRe = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}$`)
)

// factFields are the field names the platform prints in front of each hashed
// fact, longest first so that a prefix never shadows a longer name.
var factFields = []string{
	evidence.FieldMessageID, evidence.FieldRecipientEmail, evidence.FieldSenderUserID,
	evidence.FieldSenderEmail, evidence.FieldContentHash, evidence.FieldSubmittedAt,
	evidence.FieldDeliveredAt, evidence.FieldPresentedAt, evidence.FieldReceivedAt,
	evidence.FieldAbortedAt, evidence.FieldExpiresAt, evidence.FieldSignature,
	evidence.FieldSubject, evidence.FieldOrdinal, evidence.FieldEREID,
}

const leafHashField = "leaf_hash"

// Parse reads a legacy proof document from its text.
func Parse(doc *pdftext.Document) *Proof {
	p := &Proof{Product: ProductMail}
	lines := doc.Lines

	for i := 0; i < len(lines) && i < 12 && p.Reference == ""; i++ {
		p.Reference = uuidRe.FindString(lines[i].Text)
	}

	for i := 0; i < len(lines); i++ {
		t := lines[i].Text
		switch {
		case strings.TrimSpace(t) == "{":
			inc, next, kind := readJSON(lines, i)
			switch kind {
			case jsonMerkle:
				p.Inclusions = append(p.Inclusions, inc)
			case jsonOther:
				p.Journal = true
			case jsonBroken:
				p.Notes = append(p.Notes, noteAt("a Merkle proof (JSON) could not be decoded", lines[i].Page))
			}
			i = next
		case isTokenStart(t):
			der, next, ok := readToken(lines, i)
			if ok {
				p.Tokens = append(p.Tokens, Token{DER: der, Page: lines[i].Page})
			} else {
				p.Notes = append(p.Notes, noteAt("a timestamp token is incomplete", lines[i].Page))
			}
			i = next
		case markerRe.MatchString(t) && i+1 < len(lines) && factKey(lines[i+1].Text) != "":
			if st, next, ok := readStage(lines, i); ok {
				p.Stages = append(p.Stages, st)
				i = next
			}
		case t == "ere/decision/v1":
			if d := readDecision(lines, i); d != nil {
				p.Decision = d
			}
		}
	}

	// A registered delivery downloaded before anything was anchored has no
	// event page yet; its cover still names the product (ERE, or RED in
	// English).
	if len(p.Stages) > 0 || p.Decision != nil {
		p.Product = ProductERE
	} else {
		for i := 0; i < len(lines) && i < 12; i++ {
			if productRe.MatchString(lines[i].Text) {
				p.Product = ProductERE
			}
		}
	}
	p.Tokens = dedupeTokens(p.Tokens)
	return p
}

func noteAt(msg string, page int) string {
	return msg + " (page " + itoa(page) + ")"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// readJSON collects the lines of a JSON object starting at lines[start] and
// decodes it as a Merkle proof. A page footer printed inside the block is not
// JSON and is skipped: only lines that begin (after indentation) with a JSON
// structural character or a quote are kept.
//
// The documents also print other JSON (the audit journal of a registered
// delivery): a block that is not a Merkle proof is skipped whole, silently.
func readJSON(lines []pdftext.Line, start int) (Inclusion, int, jsonKind) {
	var b strings.Builder
	depth := 0
	for i := start; i < len(lines) && i < start+4000; i++ {
		t := strings.TrimSpace(lines[i].Text)
		if t == "" || !strings.ContainsRune(`{}[]"`, rune(t[0])) {
			continue
		}
		b.WriteString(t)
		depth += braceDelta(t)
		if depth == 0 {
			text := b.String()
			looksMerkle := strings.Contains(text, `"root_hash"`) || strings.Contains(text, `"merkle_path"`)
			var data merkle.MerkleProofData
			if err := json.Unmarshal([]byte(text), &data); err != nil || data.RootHash == "" || len(data.Leaves) == 0 {
				if looksMerkle {
					return Inclusion{}, i, jsonBroken
				}
				return Inclusion{}, i, jsonOther
			}
			return Inclusion{Data: data, Page: lines[start].Page}, i, jsonMerkle
		}
	}
	return Inclusion{}, start, jsonOther
}

type jsonKind int

const (
	jsonOther  jsonKind = iota // not a Merkle proof
	jsonMerkle                 // a decoded Merkle proof
	jsonBroken                 // a Merkle proof that would not decode
)

// braceDelta counts the net opening of objects and arrays on a line, outside
// of string literals.
func braceDelta(s string) int {
	d, inStr, esc := 0, false, false
	for _, r := range s {
		switch {
		case esc:
			esc = false
		case inStr && r == '\\':
			esc = true
		case r == '"':
			inStr = !inStr
		case inStr:
		case r == '{' || r == '[':
			d++
		case r == '}' || r == ']':
			d--
		}
	}
	return d
}

// isTokenStart reports whether a line is the first line of a printed DER
// structure: base64 of a SEQUENCE whose length takes two bytes ("MII…").
func isTokenStart(t string) bool {
	return len(t) >= 40 && strings.HasPrefix(t, "MII") && b64Re.MatchString(t)
}

// readToken gathers the base64 lines of a token. The DER header gives the
// exact size, so the reader knows how many characters to expect and stops
// there. Between two token lines a page break may insert a footer and a
// header; those lines are skipped. A base64-looking fragment of such a footer
// (a wrapped "CET", a lone marker letter) is rejected because a genuine token
// line is nearly as wide as the first one (the font is not always monospace,
// so widths vary by a character or two) or is exactly what remains.
func readToken(lines []pdftext.Line, start int) ([]byte, int, bool) {
	first := lines[start].Text
	head, err := base64.StdEncoding.DecodeString(first[:8])
	if err != nil || len(head) < 4 || head[0] != 0x30 || head[1] != 0x82 {
		return nil, start, false
	}
	total := 4 + int(head[2])<<8 + int(head[3])
	need := (total + 2) / 3 * 4
	width := len(first)

	var b strings.Builder
	b.WriteString(first)
	i, skipped := start, 0
	for b.Len() < need && i+1 < len(lines) && skipped < 8 {
		i++
		t := lines[i].Text
		remaining := need - b.Len()
		if b64Re.MatchString(t) && len(t) <= remaining && (len(t)*10 >= width*8 || len(t) == remaining) {
			b.WriteString(t)
			skipped = 0
			continue
		}
		skipped++
	}
	if b.Len() != need {
		return nil, i - skipped, false
	}
	der, err := base64.StdEncoding.DecodeString(b.String())
	if err != nil || len(der) != total {
		return nil, i, false
	}
	return der, i, true
}

// dedupeTokens removes repeated prints of the same token: the legacy
// documents print the token of a batch once per event that belongs to it.
func dedupeTokens(in []Token) []Token {
	seen := map[string]bool{}
	var out []Token
	for _, t := range in {
		k := string(t.DER)
		if !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

// factKey returns the field name a line starts with, or "".
func factKey(t string) string {
	if strings.HasPrefix(t, leafHashField) {
		return leafHashField
	}
	for _, k := range factFields {
		if strings.HasPrefix(t, k) && len(t) > len(k) {
			return k
		}
	}
	return ""
}

// readStage reads the facts of one event. The document prints a numbered
// marker, then "<field><value>" (a long value continues on the next lines),
// and closes the list with "leaf_hash<64 hex>".
func readStage(lines []pdftext.Line, start int) (Stage, int, bool) {
	st := Stage{Fields: map[string]string{}, Page: lines[start].Page}
	cur := ""
	for i := start; i < len(lines) && i < start+80; i++ {
		t := lines[i].Text
		if markerRe.MatchString(t) {
			cur = ""
			continue
		}
		switch k := factKey(t); {
		case k == leafHashField:
			h := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(t, leafHashField)))
			// A digest too long for its column continues on the next line.
			for j := i + 1; len(h) < 64 && j < len(lines) && j <= i+2; j++ {
				h += strings.ToLower(strings.TrimSpace(lines[j].Text))
			}
			if !hex64Re.MatchString(h) {
				return st, i, false
			}
			st.LeafHash = h
			st.Kind = stageKind(st.Fields)
			return st, i, st.Kind != ""
		case k != "":
			cur = k
			st.Fields[k] = strings.TrimPrefix(t, k)
		case cur == evidence.FieldSubject:
			// The subject is free text and is hashed exactly as written: a
			// wrapped subject is rejoined with the space the wrap replaced.
			st.Fields[cur] += " " + t
		case cur != "":
			st.Fields[cur] += t
		default:
			return st, i, false
		}
	}
	return st, start, false
}

// stageKind infers the event from the set of fields printed for it. The
// printed title is translated; the field names are not.
func stageKind(f map[string]string) string {
	has := func(k string) bool { _, ok := f[k]; return ok }
	switch {
	case has(evidence.FieldSignature):
		return evidence.StageDecision
	case has(evidence.FieldAbortedAt):
		return evidence.StageAbort
	case has(evidence.FieldExpiresAt):
		return evidence.StageExpiry
	case has(evidence.FieldPresentedAt):
		return evidence.StagePresentation
	case has(evidence.FieldDeliveredAt):
		return evidence.StageDelivery
	case has(evidence.FieldSubmittedAt):
		return evidence.StageEmission
	case has(evidence.FieldSenderEmail):
		return evidence.StageDeposit
	case has(evidence.FieldContentHash):
		return evidence.StageContent
	}
	return ""
}

// readDecision reads the four-line message the recipient signed and collects
// the candidates for the public key: the base64 values of exactly 32 bytes
// printed on the same page or the one before.
func readDecision(lines []pdftext.Line, start int) *Decision {
	if start+3 >= len(lines) {
		return nil
	}
	l1, l2, l3 := lines[start+1].Text, lines[start+2].Text, lines[start+3].Text
	if !strings.HasPrefix(l1, "ere_id=") || !strings.HasPrefix(l2, "decision=") || !strings.HasPrefix(l3, "decided_at=") {
		return nil
	}
	d := &Decision{Message: "ere/decision/v1\n" + l1 + "\n" + l2 + "\n" + l3 + "\n"}
	page := lines[start].Page
	for _, l := range lines {
		if l.Page < page-1 || l.Page > page {
			continue
		}
		if len(l.Text) == 44 && b64Re.MatchString(l.Text) {
			if raw, err := base64.StdEncoding.DecodeString(l.Text); err == nil && len(raw) == 32 {
				d.KeyCandidatesB64 = append(d.KeyCandidatesB64, l.Text)
			}
		}
	}
	// The signature (88 base64 characters) is glued to its label and wraps:
	// take the base64 tail of a line and extend it with the next lines.
	for i, l := range lines {
		if l.Page < page-1 || l.Page > page {
			continue
		}
		cand := b64TailRe.FindString(l.Text)
		for j := i + 1; cand != "" && len(cand) < 88 && j < len(lines) && j <= i+2 && b64Re.MatchString(lines[j].Text); j++ {
			cand += lines[j].Text
		}
		if len(cand) == 88 {
			if raw, err := base64.StdEncoding.DecodeString(cand); err == nil && len(raw) == 64 {
				d.SignatureCandidatesB64 = append(d.SignatureCandidatesB64, cand)
			}
		}
	}
	return d
}
