// Package bloc reads and writes the verification data of a MailStone proof
// dossier in the format mailstone-preuve/1 (docs/FORMAT-mailstone-preuve-1.md).
//
// The block is a list of ASCII lines, "KEY [ID] [FIELD]: value". It is
// printed in an annex of the dossier and attached to the PDF as a file. It
// holds what a verifier needs and nothing it should believe: every value is
// either recomputed (fingerprints, paths, signatures) or compared with the
// verifier's own trust anchors (the issuer declaration).
package bloc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Format is the identifier of this version of the format.
const Format = "mailstone-preuve/1"

// Borders of the block and name of the attached file.
const (
	Begin    = "-----DEBUT DONNEES MAILSTONE-----"
	End      = "-----FIN DONNEES MAILSTONE-----"
	FileName = "mailstone-preuve.txt"
)

// Products.
const (
	ProductMail = "mail-certifie"
	ProductERE  = "ere"
)

// Kinds of document.
const (
	DocContent    = "contenu"      // the content proof
	DocReceipt    = "recepisse"    // the deposit receipt of a registered delivery
	DocAttachment = "piece-jointe" // an attachment
)

// Kinds of leaf.
const (
	LeafContent    = "contenu"
	LeafAttachment = "piece-jointe"
	LeafStage      = "etape"
)

// Networks.
const (
	NetworkPublic  = "stellar-public"
	NetworkTestnet = "stellar-testnet"
)

// chunk is the length of a line of base64: tokens and "-b64" values.
const chunk = 64

// Block is the content of a data block.
type Block struct {
	Product   string
	Reference string
	Generated time.Time
	Issuer    Issuer
	Documents []Document
	Stages    []Stage
	Decision  *Decision
	Leaves    []Leaf
	Anchors   []Anchor
	Tokens    []Token
	// Unknown holds the lines whose key this version does not know. They are
	// part of the block (the checksum covers them) but nothing is checked
	// about them: a verifier reports them.
	Unknown []string
}

// Issuer is what the issuer declares of itself. A verifier compares it with
// its own trust anchors; it never trusts it.
type Issuer struct {
	SealSHA256 string    // SHA-256 of the seal certificate
	Accounts   []Account // anchoring account, per network used
}

// Account is an anchoring account on a network.
type Account struct{ Network, ID string }

// Document is a file the proof covers.
type Document struct {
	ID     string // "C", "R", "P1", "P2"…
	Kind   string
	SHA256 string
	Size   int64  // in bytes; 0 when the issuer did not record it: the line then leaves it out
	Name   string // attachments: the file name, any characters
}

// Stage is an event of a registered delivery, with the facts that were hashed.
type Stage struct {
	ID    string // "E1", "E2"…
	Kind  string // depot, contenu, emission, remise, presentation, decision, expiration, annulation
	Facts []Fact
}

// Fact is one hashed fact of a stage, under the name the platform hashes it.
type Fact struct{ Name, Value string }

// Decision is the recipient's signed decision.
type Decision struct {
	Stage     string // the decision stage it belongs to
	Key       string // Ed25519 public key, base64
	Signature string // base64
	Message   []byte // the exact bytes that were signed
}

// Leaf is a leaf of an anchored batch and its path to the root.
type Leaf struct {
	ID     string // the document or stage it stands for
	Kind   string
	Hash   string
	Path   []Step // from the leaf up
	Anchor string
}

// Step is one level of a Merkle path: the sibling and the side it is on.
type Step struct {
	Side string // "G" (sibling on the left) or "D" (on the right)
	Hash string
}

// Anchor is an anchored batch.
type Anchor struct {
	ID          string // "A1"…
	Root        string
	Network     string
	Transaction string
	Ledger      int64
	Token       string // the token that covers the root
}

// Token is an RFC 3161 timestamp token.
type Token struct {
	ID        string // "T1"…
	Covers    string // the hash it covers
	Serial    string
	Qualified bool   // declared by the issuer; a verifier establishes it itself
	DER       []byte // the TimeStampResp
}

var plainRe = regexp.MustCompile(`^[A-Za-z0-9+/=:._-]{1,100}$`)

// Lines renders the block, borders and checksum included.
func (b *Block) Lines() ([]string, error) {
	var l []string
	add := func(format string, a ...any) { l = append(l, fmt.Sprintf(format, a...)) }
	b64 := func(key string, value []byte) {
		enc := base64.StdEncoding.EncodeToString(value)
		for len(enc) > chunk {
			add("%s: %s", key, enc[:chunk])
			enc = enc[chunk:]
		}
		add("%s: %s", key, enc)
	}
	add("FORMAT: %s", Format)
	add("PRODUIT: %s", b.Product)
	add("REFERENCE: %s", b.Reference)
	add("GENERE: %s", b.Generated.UTC().Format(time.RFC3339))
	if b.Issuer.SealSHA256 != "" {
		add("EMETTEUR CACHET: %s", b.Issuer.SealSHA256)
	}
	for _, a := range b.Issuer.Accounts {
		add("EMETTEUR COMPTE: %s %s", a.Network, a.ID)
	}
	for _, d := range b.Documents {
		if d.Size > 0 {
			add("DOCUMENT %s: %s %s %d", d.ID, d.Kind, d.SHA256, d.Size)
		} else {
			add("DOCUMENT %s: %s %s", d.ID, d.Kind, d.SHA256)
		}
		if d.Name != "" {
			b64("NOM-b64 "+d.ID, []byte(d.Name))
		}
	}
	leafOf := map[string]Leaf{}
	for _, f := range b.Leaves {
		leafOf[f.ID] = f
	}
	written := map[string]bool{}
	leaf := func(id string) {
		f, ok := leafOf[id]
		if !ok || written[id] {
			return
		}
		written[id] = true
		add("FEUILLE %s: %s %s", f.ID, f.Kind, f.Hash)
		for _, s := range f.Path {
			add("CHEMIN %s: %s %s", f.ID, s.Side, s.Hash)
		}
		add("ANCRE %s: %s", f.ID, f.Anchor)
	}
	for _, st := range b.Stages {
		add("ETAPE %s: %s", st.ID, st.Kind)
		for _, f := range st.Facts {
			if plainRe.MatchString(f.Value) {
				add("FAIT %s %s: %s", st.ID, f.Name, f.Value)
			} else {
				b64("FAIT-b64 "+st.ID+" "+f.Name, []byte(f.Value))
			}
		}
		if d := b.Decision; d != nil && d.Stage == st.ID {
			add("DECISION %s CLE: %s", st.ID, d.Key)
			add("DECISION %s SIGNATURE: %s", st.ID, d.Signature)
			b64("DECISION-b64 "+st.ID+" MESSAGE", d.Message)
		}
		leaf(st.ID)
	}
	for _, f := range b.Leaves {
		leaf(f.ID)
	}
	for _, a := range b.Anchors {
		add("RACINE %s: %s", a.ID, a.Root)
		add("TRANSACTION %s: %s %s", a.ID, a.Network, a.Transaction)
		add("LEDGER %s: %d", a.ID, a.Ledger)
		if a.Token != "" {
			add("HORODATAGE %s: %s", a.ID, a.Token)
		}
	}
	for _, t := range b.Tokens {
		enc := base64.StdEncoding.EncodeToString(t.DER)
		class := "non-qualifie"
		if t.Qualified {
			class = "qualifie"
		}
		add("JETON %s: %s %s %s %d", t.ID, t.Covers, t.Serial, class, len(enc))
		add("-----DEBUT JETON %s-----", t.ID)
		for len(enc) > chunk {
			l = append(l, enc[:chunk])
			enc = enc[chunk:]
		}
		l = append(l, enc)
		add("-----FIN JETON %s-----", t.ID)
	}
	l = append(l, b.Unknown...)
	for _, line := range l {
		if !ascii(line) {
			return nil, fmt.Errorf("line is not printable ASCII: %q", line)
		}
	}
	out := append([]string{Begin}, l...)
	return append(out, "CONTROLE: "+checksum(l), End), nil
}

// Text renders the block as the content of the attached file: its lines,
// each ended by a line feed.
func (b *Block) Text() (string, error) {
	lines, err := b.Lines()
	if err != nil {
		return "", err
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func checksum(lines []string) string {
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

var (
	lineRe  = regexp.MustCompile(`^([A-Z][A-Z0-9]*(?:-b64)?)((?: [A-Za-z0-9_-]+){0,2}): (.*)$`)
	hexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	tokenRe = regexp.MustCompile(`^-----(DEBUT|FIN) JETON ([A-Z][0-9]+)-----$`)
)

// Errors a caller tells apart.
var (
	ErrNoBlock  = fmt.Errorf("no %s block", Format)
	ErrChecksum = fmt.Errorf("the CONTROLE line does not match the lines read: part of the block was lost or changed in reading")
)

// ErrFormat is returned for a block in another version of the format.
type ErrFormat struct{ Found string }

func (e ErrFormat) Error() string {
	return fmt.Sprintf("format %q is not %s: this version cannot read it", e.Found, Format)
}

// Parse reads a block from the content of the attached file: every line
// between the borders belongs to the block.
func Parse(text string) (*Block, error) {
	return parse(strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), true)
}

// ParseLines reads a block from text taken back from the printed annex. Page
// furniture (a footer, a page number) may sit between two lines of the
// block: a line that is not a line of the format is dropped. The checksum
// then says whether what remains is the whole block.
func ParseLines(lines []string) (*Block, error) {
	return parse(lines, false)
}

func parse(lines []string, strict bool) (*Block, error) {
	start, end := -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case Begin:
			if start < 0 {
				start = i
			}
		case End:
			if start >= 0 && end < 0 {
				end = i
			}
		}
	}
	if start < 0 || end < 0 {
		return nil, ErrNoBlock
	}
	// Keep the lines of the format; inside a token, the base64 lines.
	var kept []string
	want := map[string]int{} // token id → announced base64 length
	inToken, got := "", 0
	for _, raw := range lines[start+1 : end] {
		l := strings.TrimRight(raw, " \t\r")
		if !strict {
			l = strings.TrimSpace(l)
		}
		if m := tokenRe.FindStringSubmatch(l); m != nil {
			if m[1] == "DEBUT" {
				inToken, got = m[2], 0
			} else {
				inToken = ""
			}
			kept = append(kept, l)
			continue
		}
		if inToken != "" {
			// Every line of a token is 64 characters, the last one the rest.
			rest := want[inToken] - got
			if b64Re.MatchString(l) && rest > 0 && (len(l) == chunk && rest >= chunk || len(l) == rest && rest < chunk) {
				kept, got = append(kept, l), got+len(l)
			} else if strict {
				return nil, fmt.Errorf("unexpected line in token %s: %q", inToken, l)
			}
			continue
		}
		m := lineRe.FindStringSubmatch(l)
		if m == nil {
			if strict && l != "" {
				return nil, fmt.Errorf("not a line of the format: %q", l)
			}
			continue
		}
		if m[1] == "JETON" {
			f := strings.Fields(m[3])
			if len(f) == 4 {
				want[strings.TrimSpace(m[2])], _ = strconv.Atoi(f[3])
			}
		}
		kept = append(kept, l)
	}
	if len(kept) < 2 || !strings.HasPrefix(kept[len(kept)-1], "CONTROLE: ") {
		return nil, ErrChecksum
	}
	body, sum := kept[:len(kept)-1], strings.TrimPrefix(kept[len(kept)-1], "CONTROLE: ")
	if len(body) == 0 || !strings.HasPrefix(body[0], "FORMAT: ") {
		return nil, ErrNoBlock
	}
	if f := strings.TrimPrefix(body[0], "FORMAT: "); f != Format {
		return nil, ErrFormat{Found: f}
	}
	if checksum(body) != sum {
		return nil, ErrChecksum
	}
	return decode(body)
}

// decode turns the checked lines into a Block.
func decode(lines []string) (*Block, error) {
	b := &Block{}
	b64s := map[string]*strings.Builder{} // "-b64" values, joined in order
	var b64order []string
	docs, stages, leaves, anchors, tokens := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	bad := func(l string) error { return fmt.Errorf("malformed line: %q", l) }
	inToken := ""
	var tokenB64 strings.Builder
	for _, l := range lines[1:] {
		if m := tokenRe.FindStringSubmatch(l); m != nil {
			if m[1] == "DEBUT" {
				inToken = m[2]
				tokenB64.Reset()
			} else {
				i, ok := tokens[inToken]
				der, err := base64.StdEncoding.DecodeString(tokenB64.String())
				if !ok || err != nil {
					return nil, fmt.Errorf("token %s cannot be decoded", inToken)
				}
				b.Tokens[i].DER = der
				inToken = ""
			}
			continue
		}
		if inToken != "" {
			tokenB64.WriteString(l)
			continue
		}
		m := lineRe.FindStringSubmatch(l)
		key, args, value := m[1], strings.Fields(m[2]), m[3]
		f := strings.Fields(value)
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch key {
		case "PRODUIT":
			b.Product = value
		case "REFERENCE":
			b.Reference = value
		case "GENERE":
			t, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return nil, bad(l)
			}
			b.Generated = t
		case "EMETTEUR":
			switch {
			case arg(0) == "CACHET" && hexRe.MatchString(value):
				b.Issuer.SealSHA256 = value
			case arg(0) == "COMPTE" && len(f) == 2:
				b.Issuer.Accounts = append(b.Issuer.Accounts, Account{Network: f[0], ID: f[1]})
			default:
				return nil, bad(l)
			}
		case "DOCUMENT":
			if len(args) != 1 || len(f) < 2 || len(f) > 3 || !hexRe.MatchString(f[1]) {
				return nil, bad(l)
			}
			var size int64 // optional: the issuer may not have recorded it
			if len(f) == 3 {
				var err error
				if size, err = strconv.ParseInt(f[2], 10, 64); err != nil || size <= 0 {
					return nil, bad(l)
				}
			}
			docs[arg(0)] = len(b.Documents)
			b.Documents = append(b.Documents, Document{ID: arg(0), Kind: f[0], SHA256: f[1], Size: size})
		case "ETAPE":
			if len(args) != 1 {
				return nil, bad(l)
			}
			stages[arg(0)] = len(b.Stages)
			b.Stages = append(b.Stages, Stage{ID: arg(0), Kind: value})
		case "FAIT":
			i, ok := stages[arg(0)]
			if !ok || len(args) != 2 {
				return nil, bad(l)
			}
			b.Stages[i].Facts = append(b.Stages[i].Facts, Fact{Name: arg(1), Value: value})
		case "DECISION":
			if _, ok := stages[arg(0)]; !ok || len(args) != 2 {
				return nil, bad(l)
			}
			if b.Decision == nil {
				b.Decision = &Decision{Stage: arg(0)}
			}
			switch arg(1) {
			case "CLE":
				b.Decision.Key = value
			case "SIGNATURE":
				b.Decision.Signature = value
			default:
				b.Unknown = append(b.Unknown, l)
			}
		case "NOM-b64", "FAIT-b64", "DECISION-b64":
			id := key + m[2]
			if b64s[id] == nil {
				b64s[id] = &strings.Builder{}
				b64order = append(b64order, id)
				if key == "FAIT-b64" {
					// Keep the place of the fact among the facts of its stage.
					if i, ok := stages[arg(0)]; ok && len(args) == 2 {
						b.Stages[i].Facts = append(b.Stages[i].Facts, Fact{Name: arg(1), Value: "\x00" + id})
					}
				}
			}
			b64s[id].WriteString(value)
		case "FEUILLE":
			if len(args) != 1 || len(f) != 2 || !hexRe.MatchString(f[1]) {
				return nil, bad(l)
			}
			leaves[arg(0)] = len(b.Leaves)
			b.Leaves = append(b.Leaves, Leaf{ID: arg(0), Kind: f[0], Hash: f[1]})
		case "CHEMIN":
			i, ok := leaves[arg(0)]
			if !ok || len(f) != 2 || (f[0] != "G" && f[0] != "D") || !hexRe.MatchString(f[1]) {
				return nil, bad(l)
			}
			b.Leaves[i].Path = append(b.Leaves[i].Path, Step{Side: f[0], Hash: f[1]})
		case "ANCRE":
			i, ok := leaves[arg(0)]
			if !ok {
				return nil, bad(l)
			}
			b.Leaves[i].Anchor = value
		case "RACINE":
			if len(args) != 1 || !hexRe.MatchString(value) {
				return nil, bad(l)
			}
			anchors[arg(0)] = len(b.Anchors)
			b.Anchors = append(b.Anchors, Anchor{ID: arg(0), Root: value})
		case "TRANSACTION":
			i, ok := anchors[arg(0)]
			if !ok || len(f) != 2 || !hexRe.MatchString(f[1]) {
				return nil, bad(l)
			}
			b.Anchors[i].Network, b.Anchors[i].Transaction = f[0], f[1]
		case "LEDGER":
			i, ok := anchors[arg(0)]
			n, err := strconv.ParseInt(value, 10, 64)
			if !ok || err != nil {
				return nil, bad(l)
			}
			b.Anchors[i].Ledger = n
		case "HORODATAGE":
			i, ok := anchors[arg(0)]
			if !ok {
				return nil, bad(l)
			}
			b.Anchors[i].Token = value
		case "JETON":
			if len(args) != 1 || len(f) != 4 || !hexRe.MatchString(f[0]) || (f[2] != "qualifie" && f[2] != "non-qualifie") {
				return nil, bad(l)
			}
			tokens[arg(0)] = len(b.Tokens)
			b.Tokens = append(b.Tokens, Token{ID: arg(0), Covers: f[0], Serial: f[1], Qualified: f[2] == "qualifie"})
		default:
			b.Unknown = append(b.Unknown, l)
		}
	}
	// Decode the "-b64" values and put them where they belong.
	for _, id := range b64order {
		raw, err := base64.StdEncoding.DecodeString(b64s[id].String())
		if err != nil {
			return nil, fmt.Errorf("%s is not valid base64", id)
		}
		f := strings.Fields(id)
		switch f[0] {
		case "NOM-b64":
			if i, ok := docs[f[1]]; ok && len(f) == 2 {
				b.Documents[i].Name = string(raw)
				continue
			}
		case "DECISION-b64":
			if len(f) == 3 && f[2] == "MESSAGE" && b.Decision != nil && b.Decision.Stage == f[1] {
				b.Decision.Message = raw
				continue
			}
		case "FAIT-b64":
			if i, ok := stages[f[1]]; ok && len(f) == 3 {
				for j := range b.Stages[i].Facts {
					if b.Stages[i].Facts[j].Value == "\x00"+id {
						b.Stages[i].Facts[j].Value = string(raw)
					}
				}
				continue
			}
		}
		return nil, fmt.Errorf("%s refers to nothing declared before it", id)
	}
	if b.Product == "" || b.Reference == "" {
		return nil, fmt.Errorf("PRODUIT and REFERENCE are required")
	}
	return b, nil
}
