// Package pv writes the "procès-verbal de vérification": the PDF record of
// one run of the tool, to be kept with the files it was run on. It states
// where, when, with which version and on which exact files (SHA-256) the
// verification ran, every check with its outcome, and the verdict.
//
// It is produced by the reader's own copy of the tool. It is not a document
// issued by MailStone, and it says so on every page.
package pv

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"mailstone-verifier/internal/trust"
	"mailstone-verifier/internal/verify"
)

// Meta describes the run, beyond what the report holds.
type Meta struct {
	Tool       string
	Version    string
	Executable string // SHA-256 of the executable that ran, to compare with the published sums
	OS, Arch   string
	Host, User string
	Sources    map[string][]string // Horizon servers per network, when the ledger was consulted
}

type rgb [3]int

var (
	navy   = rgb{30, 58, 138}
	ink    = rgb{31, 41, 55}
	muted  = rgb{100, 110, 125}
	rule   = rgb{209, 213, 219}
	shade  = rgb{243, 244, 246}
	green  = rgb{21, 101, 52}
	greenF = rgb{236, 253, 243}
	amber  = rgb{146, 84, 12}
	amberF = rgb{255, 247, 230}
	red    = rgb{153, 27, 27}
	redF   = rgb{254, 240, 240}
	blue   = rgb{30, 64, 120}
	blueF  = rgb{239, 244, 255}
)

const (
	left, right, top = 16.0, 16.0, 14.0
	width            = 210 - left - right
)

type doc struct {
	*fpdf.Fpdf
	tr   func(string) string
	lang string
}

func (d *doc) l(key string) string {
	pair, ok := labels[key]
	if !ok {
		return key
	}
	if d.lang == verify.FR {
		return pair[1]
	}
	return pair[0]
}

func (d *doc) font(style string, size float64, c rgb) {
	d.SetFont("Helvetica", style, size)
	d.SetTextColor(c[0], c[1], c[2])
}

func (d *doc) mono(size float64, c rgb) {
	d.SetFont("Courier", "", size)
	d.SetTextColor(c[0], c[1], c[2])
}

// para writes wrapped text over the full width.
func (d *doc) para(text string, lineHeight float64) {
	d.SetX(left)
	d.MultiCell(width, lineHeight, d.tr(text), "", "L", false)
}

// section starts a numbered section.
func (d *doc) section(n int, title string) {
	if d.GetY() > 232 {
		d.AddPage()
	}
	d.Ln(4)
	d.SetX(left)
	d.SetFillColor(navy[0], navy[1], navy[2])
	d.font("B", 9, rgb{255, 255, 255})
	d.CellFormat(6, 6, fmt.Sprint(n), "", 0, "C", true, 0, "")
	d.font("B", 11.5, navy)
	d.CellFormat(width-6, 6, "  "+d.tr(title), "", 1, "L", false, 0, "")
	d.SetDrawColor(navy[0], navy[1], navy[2])
	d.SetLineWidth(0.4)
	d.Line(left, d.GetY()+1, left+width, d.GetY()+1)
	d.Ln(3)
}

// kv writes a label and its value; the value wraps.
func (d *doc) kv(label, value string, monoValue bool) {
	if value == "" {
		return
	}
	const lw = 46.0
	if d.GetY() > 272 {
		d.AddPage()
	}
	y := d.GetY()
	d.SetXY(left, y)
	d.font("", 8.5, muted)
	d.MultiCell(lw, 4.4, d.tr(label), "", "L", false)
	yl := d.GetY()
	d.SetXY(left+lw, y)
	if monoValue {
		d.mono(8, ink)
	} else {
		d.font("", 8.5, ink)
	}
	d.MultiCell(width-lw, 4.4, d.tr(value), "", "L", false)
	if yl > d.GetY() {
		d.SetY(yl)
	}
}

func (d *doc) statusColours(status string) (rgb, string) {
	switch status {
	case verify.OK:
		return green, d.l("st.ok")
	case verify.Fail:
		return red, d.l("st.fail")
	}
	return muted, d.l("st.info")
}

// Write renders the procès-verbal of r, in the language of r.
func Write(w io.Writer, r *verify.Report, meta Meta) error {
	lang := r.Language
	p := fpdf.New("P", "mm", "A4", "")
	d := &doc{Fpdf: p, tr: p.UnicodeTranslatorFromDescriptor(""), lang: lang}
	title := d.l("title")
	p.SetTitle(title+" - "+r.Reference, true)
	p.SetAuthor(meta.Tool+" "+meta.Version, true)
	p.SetCreator(meta.Tool+" "+meta.Version, true)
	p.SetMargins(left, top, right)
	p.SetAutoPageBreak(true, 18)
	p.AliasNbPages("{nb}")
	p.SetFooterFunc(func() {
		p.SetY(-13)
		p.SetDrawColor(rule[0], rule[1], rule[2])
		p.SetLineWidth(0.2)
		p.Line(left, p.GetY(), left+width, p.GetY())
		p.Ln(1.5)
		d.font("", 7, muted)
		p.SetX(left)
		p.CellFormat(width-22, 4, d.tr(d.l("footer")), "", 0, "L", false, 0, "")
		p.CellFormat(22, 4, d.tr(fmt.Sprintf(d.l("page"), p.PageNo())), "", 0, "R", false, 0, "")
	})
	p.AddPage()

	// Title band.
	p.SetFillColor(navy[0], navy[1], navy[2])
	p.Rect(0, 0, 210, 26, "F")
	p.SetXY(left, 7)
	d.font("B", 16, rgb{255, 255, 255})
	p.CellFormat(width, 8, d.tr(title), "", 1, "L", false, 0, "")
	p.SetX(left)
	d.font("", 9, rgb{219, 228, 250})
	p.CellFormat(width, 5, d.tr(fmt.Sprintf("%s %s · %s", meta.Tool, meta.Version, r.Finished.Format("2006-01-02 15:04:05 MST"))), "", 1, "L", false, 0, "")
	p.SetY(32)

	// Verdict.
	fg, bg := blue, blueF
	switch {
	case r.Verdict == verify.VerdictNonConforming:
		fg, bg = red, redF
	case r.Verdict == verify.VerdictNothing:
		fg, bg = muted, shade
	case r.Origin != verify.OriginEstablished:
		fg, bg = amber, amberF
	case r.Environment == trust.Production:
		fg, bg = green, greenF
	}
	y0 := p.GetY()
	// Measure, draw the box, then write over it.
	lines := 0.0
	d.font("", 9, ink)
	for _, e := range r.Explanation {
		lines += float64(len(p.SplitLines([]byte(d.tr(e)), width-10)))
	}
	h := 4 + 8 + lines*4.6 + 3.5
	p.SetFillColor(bg[0], bg[1], bg[2])
	p.SetDrawColor(fg[0], fg[1], fg[2])
	p.SetLineWidth(0.4)
	p.Rect(left, y0, width, h, "FD")
	p.SetXY(left+5, y0+4)
	d.font("B", 14, fg)
	p.CellFormat(width-10, 8, d.tr(r.Headline), "", 1, "L", false, 0, "")
	d.font("", 9, ink)
	for _, e := range r.Explanation {
		p.SetX(left + 5)
		p.MultiCell(width-10, 4.6, d.tr(e), "", "L", false)
	}
	p.SetY(y0 + h + 3)

	product := d.l("product." + r.Product)
	d.kv(d.l("proof"), product+" - "+r.Reference, false)
	d.kv(d.l("format"), d.l("format."+r.Format), false)
	if r.Environment != "" {
		d.kv(d.l("environment"), d.l("env."+r.Environment), false)
	}

	// The sections are numbered as they come: an export has one more.
	n := 0
	section := func(key string) {
		n++
		d.section(n, d.l(key))
	}

	// What this record states.
	section("s.scope")
	d.font("", 8.5, ink)
	if r.Format == verify.FormatExport {
		d.para(d.l("scope.1.export"), 4.4)
	} else {
		d.para(d.l("scope.1"), 4.4)
	}
	p.Ln(1)
	d.para(d.l("scope.2"), 4.4)

	// Files.
	section("s.files")
	for _, f := range r.Files {
		d.file(f)
	}
	for _, mi := range r.Missing {
		if p.GetY() > 265 {
			p.AddPage()
		}
		p.SetX(left)
		d.font("B", 9, muted)
		p.CellFormat(width, 5, d.tr(d.l("missing")+" - "+d.l("role."+mi.Role)), "", 1, "L", false, 0, "")
		d.kv("SHA-256", mi.SHA256, true)
		p.Ln(1.5)
	}

	// What the export holds.
	if r.Export != nil {
		section("s.content")
		d.font("", 8.5, ink)
		d.para(fmt.Sprintf(d.l("content.intro"), r.Export.Emails, r.Export.Attachments, r.Export.Acknowledgements), 4.4)
		p.Ln(1.5)
		for _, e := range r.Export.Entries {
			d.entry(e)
		}
	}

	// Anchorings.
	section("s.anchorings")
	if len(r.Anchorings) == 0 {
		d.font("", 8.5, ink)
		d.para(d.l("anchorings.none"), 4.4)
	}
	// An export of a whole account holds hundreds of anchorings: one line
	// each, the detail being in the checks and in the detailed record.
	compact := r.Format == verify.FormatExport && len(r.Anchorings) > maxDetailedAnchorings
	for i, a := range r.Anchorings {
		if compact {
			if i == 0 {
				d.font("", 8.5, ink)
				d.para(fmt.Sprintf(d.l("anchorings.compact"), len(r.Anchorings)), 4.4)
				p.Ln(1)
			}
			if p.GetY() > 270 {
				p.AddPage()
			}
			d.kv(a.Transaction[:min(16, len(a.Transaction))]+"…", d.evidenceShort(a), false)
			continue
		}
		if p.GetY() > 215 {
			p.AddPage()
		}
		p.SetX(left)
		d.font("B", 9, ink)
		p.CellFormat(width, 5, d.tr(fmt.Sprintf(d.l("anchoring.n"), i+1, len(r.Anchorings))), "", 1, "L", false, 0, "")
		d.kv(d.l("root"), a.Root, true)
		if a.TokenTime != "" {
			d.kv(d.l("token"), fmt.Sprintf(d.l("token.v"), a.TokenTime, a.TokenSigner, a.TokenSerial), false)
			d.kv(d.l("authority"), d.authority(a), false)
		}
		d.kv(d.l("tx"), a.Transaction, true)
		d.kv(d.l("network"), "Stellar "+a.Network, false)
		d.kv(d.l("evidence"), d.evidence(a), false)
		if len(a.Validators) > 0 {
			d.kv(d.l("validators"), strings.Join(a.Validators, ", "), false)
		}
		d.kv(d.l("ledger"), d.ledger(a), false)
		if a.Account != "" {
			d.kv(d.l("account"), a.Account, true)
		}
		if a.Source != "" {
			d.kv(d.l("source"), a.Source, false)
		}
		p.Ln(2)
	}

	// Checks.
	section("s.checks")
	for _, c := range r.Checks {
		d.check(c)
	}

	// Execution.
	section("s.exec")
	d.kv(d.l("tool"), meta.Tool+" "+meta.Version+" ("+meta.OS+"/"+meta.Arch+")", false)
	d.kv(d.l("exe"), meta.Executable, true)
	d.kv(d.l("host"), strings.TrimSpace(meta.Host+" - "+meta.User), false)
	d.kv(d.l("started"), r.Started.Format("2006-01-02 15:04:05 MST"), false)
	d.kv(d.l("finished"), r.Finished.Format("2006-01-02 15:04:05 MST")+" ("+r.Finished.UTC().Format(time.RFC3339)+")", false)
	if r.LedgerConsulted {
		var used []string
		seen := map[string]bool{}
		for _, a := range r.Anchorings {
			if !seen[a.Network] {
				seen[a.Network] = true
				used = append(used, meta.Sources[a.Network]...)
			}
		}
		d.kv(d.l("network.use"), d.l("network.yes")+" "+strings.Join(used, ", "), false)
	} else {
		d.kv(d.l("network.use"), d.l("network.no"), false)
	}
	p.Ln(1)
	d.font("", 8, muted)
	d.para(d.l("exe.note"), 4)

	// Trust anchors.
	section("s.anchors")
	d.font("", 8.5, ink)
	d.para(d.l("anchors.note"), 4.4)
	p.Ln(1.5)
	for _, e := range trust.List() {
		label := fmt.Sprintf(d.l("anchor."+e.Kind), e.Label)
		if e.Environment != "" {
			label += " - " + d.l("env."+e.Environment)
		}
		if e.ValidUntil != "" {
			label += " (" + fmt.Sprintf(d.l("until"), e.ValidUntil) + ")"
		}
		if p.GetY() > 270 {
			p.AddPage()
		}
		p.SetX(left)
		d.font("", 8, muted)
		p.MultiCell(width, 4, d.tr(label), "", "L", false)
		p.SetX(left)
		d.mono(7.5, ink)
		p.MultiCell(width, 4, e.Value, "", "L", false)
		p.Ln(0.8)
	}
	return p.Output(w)
}

func (d *doc) authority(a verify.Anchoring) string {
	switch a.TokenClass {
	case trust.TimestampQualified:
		return fmt.Sprintf(d.l("tsa.qualified"), a.TokenAuthority)
	case trust.TimestampRecognised:
		return fmt.Sprintf(d.l("tsa.recognised"), a.TokenSigner, a.TokenAuthority)
	case trust.TimestampInternal:
		return d.l("tsa.internal")
	}
	return d.l("tsa.unknown")
}

// maxDetailedAnchorings is the number of anchorings of an export described
// in full; above it they are listed one per line.
const maxDetailedAnchorings = 20

// evidenceShort is evidence on one line, for the long lists of an export.
func (d *doc) evidenceShort(a verify.Anchoring) string {
	switch a.Evidence {
	case "verified", "foreign-account":
		return fmt.Sprintf(d.l("evidence.short."+a.Evidence), a.LedgerNumber, a.LedgerTime)
	case "outdated-list", "newer-format", "failed":
		return d.l("evidence." + a.Evidence)
	}
	return d.l("evidence.absent")
}

// evidence words what the anchor evidence of an anchoring proved.
func (d *doc) evidence(a verify.Anchoring) string {
	from := d.l("evidence.from.dossier")
	if a.EvidenceFrom != "" && a.EvidenceFrom != "dossier" {
		from = fmt.Sprintf(d.l("evidence.from.file"), a.EvidenceFrom)
	}
	switch a.Evidence {
	case "verified":
		return fmt.Sprintf(d.l("evidence.verified"), from, a.LedgerNumber, a.LedgerTime, len(a.Validators), a.TopTier, a.Threshold)
	case "foreign-account":
		return fmt.Sprintf(d.l("evidence.foreign-account"), from, a.LedgerNumber, a.LedgerTime)
	case "outdated-list", "newer-format", "failed":
		return d.l("evidence." + a.Evidence)
	}
	return d.l("evidence.absent")
}

func (d *doc) ledger(a verify.Anchoring) string {
	if a.Ledger == "not-consulted" && a.Evidence == "verified" {
		return d.l("ledger.not-consulted.proven")
	}
	if a.Ledger == "not-found" && a.Evidence == "verified" {
		return d.l("ledger.not-found.proven")
	}
	switch a.Ledger {
	case "confirmed", "foreign-account":
		return fmt.Sprintf(d.l("ledger."+a.Ledger), a.LedgerNumber, a.LedgerTime)
	}
	return d.l("ledger." + a.Ledger)
}

func (d *doc) file(f verify.File) {
	if d.GetY() > 245 {
		d.AddPage()
	}
	c, word := d.statusColours(f.Status)
	if f.Role == verify.RoleProof {
		c, word = navy, d.l("st.ref")
	}
	d.SetX(left)
	d.font("B", 8, c)
	d.CellFormat(24, 5, d.tr(word), "", 0, "L", false, 0, "")
	d.font("B", 9, ink)
	d.MultiCell(width-24, 5, d.tr(f.Name), "", "L", false)
	d.kv(d.l("role"), d.l("role."+f.Role), false)
	d.kv("SHA-256", f.SHA256, true)
	if f.Size > 0 {
		d.kv(d.l("size"), fmt.Sprintf(d.l("bytes"), f.Size), false)
	}
	d.kv(d.l("result"), f.Detail, false)
	if s := f.Seal; s != nil {
		text := d.l("seal." + s.State)
		if s.State != "absent" {
			text += " - " + s.Signer
			if s.SignedAt != "" {
				text += ", " + s.SignedAt
			}
			if s.Trusted {
				text += " - " + fmt.Sprintf(d.l("seal.trusted"), s.Organisation)
			} else if s.State == "intact" {
				text += " - " + d.l("seal.untrusted")
			}
		}
		d.kv(d.l("seal"), text, false)
	}
	d.Ln(2)
}

// entry writes one row of an export: a certified email, or under it one of
// its attachments or its acknowledgement.
func (d *doc) entry(e verify.ExportEntry) {
	// An email is not left alone at the foot of a page, away from its rows.
	limit := 262.0
	if e.Kind == "email" {
		limit = 244
	}
	if d.GetY() > limit {
		d.AddPage()
	}
	indent := 0.0
	if e.Kind != "email" {
		indent = 6
	} else {
		d.Ln(1.2)
	}
	col, word := d.statusColours(e.Status)
	d.SetX(left + indent)
	d.font("B", 7.5, col)
	d.CellFormat(20, 4.2, d.tr(word), "", 0, "L", false, 0, "")
	d.font("B", 8, ink)
	title := e.Label
	switch e.Kind {
	case "attachment":
		title = d.l("content.attachment") + " - " + e.Label
	case "ack":
		title = d.l("content.ack")
	}
	if title == "" {
		title = e.ID
	}
	d.MultiCell(width-20-indent, 4.2, d.tr(title), "", "L", false)
	line := func(text string, mono bool) {
		if text == "" {
			return
		}
		d.SetX(left + indent + 20)
		if mono {
			d.mono(7.5, ink)
		} else {
			d.font("", 8, ink)
		}
		d.MultiCell(width-20-indent, 4, d.tr(text), "", "L", false)
	}
	if e.Kind == "email" {
		var who []string
		if e.Date != "" {
			who = append(who, e.Date)
		}
		if e.From != "" {
			who = append(who, fmt.Sprintf(d.l("content.from"), e.From))
		}
		if e.To != "" {
			who = append(who, fmt.Sprintf(d.l("content.to"), e.To))
		}
		line(strings.Join(who, " - "), false)
		line(d.l("content.id")+" "+e.ID, false)
	} else if e.Size != "" {
		line(fmt.Sprintf(d.l("content.size"), e.Size), false)
	}
	line("SHA-256 "+e.Fingerprint, true)
	d.Ln(0.8)
}

func (d *doc) check(c verify.Check) {
	if d.GetY() > 268 {
		d.AddPage()
	}
	col, word := d.statusColours(c.Status)
	y := d.GetY()
	d.SetXY(left, y)
	d.font("B", 7.5, col)
	d.CellFormat(20, 4.2, d.tr(word), "", 0, "L", false, 0, "")
	d.font("B", 8, ink)
	d.SetX(left + 20)
	d.MultiCell(width-20, 4.2, d.tr(c.Subject), "", "L", false)
	d.SetX(left + 20)
	d.font("", 8, ink)
	d.MultiCell(width-20, 4.2, d.tr(c.Detail), "", "L", false)
	d.Ln(1.2)
}
