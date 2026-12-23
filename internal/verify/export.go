package verify

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mailstone-verifier/internal/anchorevidence"
	"mailstone-verifier/internal/timestamp"
	"mailstone-verifier/internal/trust"
)

// An export of proofs is the ZIP archive a customer downloads from
// MailStone for a folder or for the whole account: proofs.csv and
// attachments.csv (one row per certified email and per attachment), the
// timestamp tokens (tsr/) and the anchor evidence (anchors/).
//
// Each row is verified on its own, with nothing but the archive: the Merkle
// path leads from the fingerprint to the root, a timestamp token covers the
// root, and the anchor evidence proves the root was written in a ledger the
// Stellar validators signed. The files themselves (content proofs,
// attachments) are not in the archive: handed over with it, each is
// recognised by its fingerprint.

// FormatExport is the Report.Format of an export of proofs.
const FormatExport = "export"

// RoleExport is the role of the archive itself among the files.
const RoleExport = "export"

// ExportSummary counts what an export of proofs holds and what was verified.
type ExportSummary struct {
	Emails           int `json:"emails"`
	Attachments      int `json:"attachments"`
	Acknowledgements int `json:"acknowledgements"`
	Verified         int `json:"verified"`   // fingerprint, path, token and anchoring all verified
	Incomplete       int `json:"incomplete"` // nothing wrong, but a link of the chain is not in the archive
	Failed           int `json:"failed"`
	NoPath           int `json:"noPath"`     // anchored rows whose Merkle path the archive does not give
	NoEvidence       int `json:"noEvidence"` // anchored rows whose anchor evidence the archive does not hold
	Unanchored       int `json:"unanchored"` // rows not anchored yet when the export was made

	// Entries lists the rows: each certified email, then its
	// acknowledgement and its attachments.
	Entries []ExportEntry `json:"entries"`
}

// ExportEntry is one row of an export, as the archive states it, with the
// outcome of its verification.
type ExportEntry struct {
	Kind        string `json:"kind"` // "email", "attachment" or "ack"
	ID          string `json:"id"`
	EmailID     string `json:"emailId,omitempty"` // certified email an attachment or an acknowledgement belongs to
	Label       string `json:"label"`             // subject of the email, name of the attachment
	From        string `json:"from,omitempty"`
	To          string `json:"to,omitempty"`
	Date        string `json:"date,omitempty"`
	Size        string `json:"size,omitempty"` // bytes, attachments only
	Fingerprint string `json:"fingerprint"`
	Root        string `json:"root,omitempty"`
	Transaction string `json:"transaction,omitempty"`
	Status      string `json:"status"`
}

// Bounds of what is read from an archive: a file dropped by mistake must
// not exhaust the machine.
const (
	maxExportEntries = 500000
	maxExportCSV     = 256 << 20
	maxExportFile    = 64 << 20
)

// isExport reports whether the file at path is a ZIP archive holding a
// proofs.csv at its root.
func isExport(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	head := make([]byte, 4)
	_, err = io.ReadFull(f, head)
	f.Close()
	if err != nil || !bytes.Equal(head, []byte("PK\x03\x04")) {
		return false
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return false
	}
	defer zr.Close()
	for _, e := range zr.File {
		if e.Name == "proofs.csv" {
			return true
		}
	}
	return false
}

// exportItem is one row of the archive: a certified email, one of its
// attachments, or its acknowledgement.
type exportItem struct {
	kind  string // "email", "attachment" or "ack"
	id    string
	label string
	hash  string // fingerprint: the leaf
	root  string
	tx    string
	path  string // Merkle path, JSON; "" when the archive gives none
	token string // path of the timestamp token in the archive
	evid  string // path of the anchor evidence in the archive

	email          string // certified email the row belongs to
	from, to, date string
	size           string

	status string
}

type exportTable struct {
	rows    []map[string]string
	columns map[string]bool
}

func readTable(zr *zip.ReadCloser, name string) (*exportTable, error) {
	for _, e := range zr.File {
		if e.Name != name {
			continue
		}
		if e.UncompressedSize64 > maxExportCSV {
			return nil, fmt.Errorf("%s is too large", name)
		}
		rc, err := e.Open()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		defer rc.Close()
		rd := csv.NewReader(io.LimitReader(rc, maxExportCSV))
		rd.FieldsPerRecord = -1
		all, err := rd.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		t := &exportTable{columns: map[string]bool{}}
		if len(all) == 0 {
			return t, nil
		}
		header := all[0]
		header[0] = strings.TrimPrefix(header[0], "\xef\xbb\xbf")
		for _, h := range header {
			t.columns[h] = true
		}
		for _, rec := range all[1:] {
			row := make(map[string]string, len(header))
			for i, h := range header {
				if i < len(rec) {
					row[h] = strings.TrimSpace(rec[i])
				}
			}
			t.rows = append(t.rows, row)
		}
		return t, nil
	}
	return nil, nil
}

// runExport verifies an export of proofs. rest are the other files handed
// over with it.
func runExport(archive string, rest []string, opt Options, started time.Time) (*Report, error) {
	raw, err := os.Open(archive)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(archive), err)
	}
	sum := sha256.New()
	size, err := io.Copy(sum, raw)
	raw.Close()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(archive), err)
	}
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(archive), err)
	}
	defer zr.Close()
	if len(zr.File) > maxExportEntries {
		return nil, fmt.Errorf("%s holds too many files", filepath.Base(archive))
	}
	entries := make(map[string]*zip.File, len(zr.File))
	for _, e := range zr.File {
		entries[e.Name] = e
	}
	read := func(name string) ([]byte, error) {
		e := entries[name]
		if e == nil {
			return nil, fmt.Errorf("the archive does not hold %s", name)
		}
		if e.UncompressedSize64 > maxExportFile {
			return nil, fmt.Errorf("%s is too large", name)
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, maxExportFile))
	}

	proofs, err := readTable(zr, "proofs.csv")
	if err != nil {
		return nil, err
	}
	atts, err := readTable(zr, "attachments.csv")
	if err != nil {
		return nil, err
	}
	if atts == nil {
		atts = &exportTable{columns: map[string]bool{}}
	}

	name := filepath.Base(archive)
	r := &Report{Format: FormatExport, Product: "export", Reference: name, Started: opt.Now,
		Files: []File{}, Anchorings: []Anchoring{}, Checks: []Check{}, Steps: []Step{}, Explanation: []string{},
		Export: &ExportSummary{}}
	v := &legacyRun{r: r, opt: opt}
	r.Files = append(r.Files, File{Path: archive, Name: name, Size: size, SHA256: hex.EncodeToString(sum.Sum(nil)),
		Role: RoleExport, Status: Info, detail: m("file.export")})

	var items []*exportItem
	lower := func(s string) string { return strings.ToLower(s) }
	for _, row := range proofs.rows {
		label := row["subject"]
		if label == "" {
			label = row["message_id"]
		}
		date := row["date"]
		if date == "" {
			date = row["received_at"]
		}
		items = append(items, &exportItem{kind: "email", id: row["email_id"], label: label, hash: lower(row["pdf_hash"]),
			root: lower(row["merkle_root_hash"]), tx: lower(row["blockchain_tx_hash"]), path: row["merkle_proof"],
			token: row["tsa_token_file"], evid: row["blockchain_evidence_file"],
			email: row["email_id"], from: row["from"], to: row["to"], date: date})
		r.Export.Emails++
		if row["ack_confirmation_hash"] != "" {
			items = append(items, &exportItem{kind: "ack", id: row["email_id"], label: label, hash: lower(row["ack_confirmation_hash"]),
				root: lower(row["ack_merkle_root_hash"]), tx: lower(row["ack_blockchain_tx_hash"]), path: row["ack_merkle_proof"],
				token: row["ack_tsa_token_file"], evid: row["ack_blockchain_evidence_file"], email: row["email_id"]})
			r.Export.Acknowledgements++
		}
	}
	for _, row := range atts.rows {
		items = append(items, &exportItem{kind: "attachment", id: row["attachment_id"], label: row["filename"], hash: lower(row["file_hash"]),
			root: lower(row["merkle_root_hash"]), tx: lower(row["blockchain_tx_hash"]), path: row["merkle_proof"],
			token: row["tsa_token_file"], evid: row["blockchain_evidence_file"], email: row["email_id"], size: row["size_bytes"]})
		r.Export.Attachments++
	}

	anchorings := map[string]*Anchoring{} // transaction → anchoring, verified once
	tokens := map[string]*tokenRef{}      // token file → token, opened once
	tokenErr := map[string]error{}
	for _, it := range items {
		v.exportItem(it, read, anchorings, tokens, tokenErr)
		switch it.status {
		case OK:
			r.Export.Verified++
		case Fail:
			r.Export.Failed++
		default:
			r.Export.Incomplete++
		}
	}

	r.Export.Entries = exportEntries(items)

	var list []*Anchoring
	for _, a := range anchorings {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].LedgerNumber != list[j].LedgerNumber {
			return list[i].LedgerNumber < list[j].LedgerNumber
		}
		return list[i].Transaction < list[j].Transaction
	})
	v.exportLedger(list)
	for _, a := range list {
		r.Anchorings = append(r.Anchorings, *a)
	}

	v.exportFiles(rest, items)
	v.exportConclude(len(items))
	r.Documents, r.Verified = len(items), r.Export.Verified
	orderSteps(r)
	r.Started, r.Finished = started, time.Now()
	return r.Localize(EN), nil
}

// exportEntries lists the rows for the report: each certified email is
// followed by its acknowledgement and its attachments; an attachment whose
// email is not in the export comes last.
func exportEntries(items []*exportItem) []ExportEntry {
	entry := func(it *exportItem) ExportEntry {
		date := it.date
		if at, err := time.Parse(time.RFC3339, date); err == nil {
			date = at.UTC().Format("2006-01-02 15:04:05 UTC") // as the other dates of the report
		}
		to := strings.Join(strings.FieldsFunc(it.to, func(r rune) bool { return r == ';' }), "; ")
		e := ExportEntry{Kind: it.kind, ID: it.id, Label: it.label, From: it.from, To: to, Date: date, Size: it.size,
			Fingerprint: it.hash, Root: it.root, Transaction: it.tx, Status: it.status}
		if it.kind != "email" {
			e.EmailID = it.email
		}
		return e
	}
	children := map[string][]*exportItem{}
	emails := map[string]bool{}
	for _, it := range items {
		if it.kind == "email" {
			emails[it.id] = true
		} else {
			children[it.email] = append(children[it.email], it)
		}
	}
	out := make([]ExportEntry, 0, len(items))
	for _, it := range items {
		if it.kind != "email" {
			continue
		}
		out = append(out, entry(it))
		for _, c := range children[it.id] {
			out = append(out, entry(c))
		}
		delete(children, it.id) // an email listed twice does not list its rows twice
	}
	for _, it := range items {
		if it.kind != "email" && !emails[it.email] {
			out = append(out, entry(it))
		}
	}
	return out
}

// exportItem verifies one row: path, token, anchoring.
func (v *legacyRun) exportItem(it *exportItem, read func(string) ([]byte, error), anchorings map[string]*Anchoring, tokens map[string]*tokenRef, tokenErr map[string]error) {
	subject := m("s.export."+it.kind, it.label, it.id)
	code := "export." + it.kind
	if it.root == "" || it.tx == "" {
		v.r.Export.Unanchored++
		it.status = Info
		v.r.add(code, Info, subject, m("export.unanchored"))
		return
	}
	failed := false
	var parts []T

	// 1. From the fingerprint to the root.
	pathOK := false
	switch {
	case it.path == "":
		v.r.Export.NoPath++
		parts = append(parts, m("export.path.none"))
	default:
		var steps []struct {
			Hash     string `json:"hash"`
			Position string `json:"position"`
		}
		if err := json.Unmarshal([]byte(it.path), &steps); err != nil {
			failed = true
			parts = append(parts, m("export.path.unreadable"))
			break
		}
		path := make([]struct{ position, sibling string }, len(steps))
		for i, s := range steps {
			path[i].position, path[i].sibling = strings.ToUpper(s.Position), strings.ToLower(s.Hash)
		}
		_, _, root := climb(it.hash, path)
		if root != it.root {
			failed = true
			parts = append(parts, m("export.path.fail", short(it.hash), short(it.root)))
		} else {
			pathOK = true
			parts = append(parts, m("export.path.ok", short(it.hash), short(it.root), len(steps)))
		}
	}

	// 2. The timestamp token covers the root (or, for older proofs, the leaf).
	tokenOK := false
	var ref *tokenRef
	switch {
	case it.token == "":
		parts = append(parts, m("export.token.none"))
	default:
		ref = tokens[it.token]
		err := tokenErr[it.token]
		if ref == nil && err == nil {
			var der []byte
			if der, err = read(it.token); err == nil {
				var tok *timestamp.Token
				if tok, err = timestamp.Open(der); err == nil {
					if !tok.SignatureOK {
						err = fmt.Errorf("%s", tok.Note)
					} else {
						ref = &tokenRef{tok: tok}
						ref.class, ref.authority = trust.ClassifyTimestamp(tok.Signer, tok.Carried, tok.Time)
						tokens[it.token] = ref
					}
				}
			}
			tokenErr[it.token] = err
		}
		switch {
		case err != nil:
			failed = true
			parts = append(parts, m("export.token.fail", err.Error()))
		case strings.ToLower(ref.tok.Imprint) != it.root && strings.ToLower(ref.tok.Imprint) != it.hash:
			failed = true
			parts = append(parts, m("export.token.foreign", short(ref.tok.Imprint)))
		default:
			tokenOK = true
			var who T
			switch ref.class {
			case trust.TimestampQualified:
				who = m("tsa.qualified", ref.authority)
			case trust.TimestampRecognised:
				who, v.recognisedTSA = m("tsa.recognised", ref.tok.Signer.Subject.CommonName, ref.authority), true
			case trust.TimestampInternal:
				who, v.internalTSA = m("tsa.internal"), true
			default:
				who, v.unknownTSA = m("tsa.unknown"), true
			}
			parts = append(parts, m("export.token.ok", ref.tok.Time.Format(dateLayout), who))
		}
	}

	// 3. The anchoring of the root.
	a := anchorings[it.tx]
	if a == nil {
		a = &Anchoring{Root: it.root, Transaction: it.tx, Ledger: "not-consulted", Evidence: "absent"}
		anchorings[it.tx] = a
		if it.evid != "" {
			a.EvidenceFrom = it.evid
			raw, err := read(it.evid)
			var ev *anchorevidence.Evidence
			if err == nil {
				var bundle *anchorevidence.Bundle
				if bundle, err = anchorevidence.ParseBundle(raw); err == nil {
					if ev = bundle.Find(it.tx); ev == nil {
						err = fmt.Errorf("%s is not the evidence of this transaction", it.evid)
					}
				}
			}
			if err != nil {
				a.Evidence = "failed"
				v.r.add("anchor.evidence", Fail, m("s.tx", short(it.tx)), m("evidence.failed", err.Error()))
			} else {
				a.Network = trust.NormalizeNetwork(ev.Network)
				if trust.EnvironmentOf(a.Network) == "" {
					v.unknownNetwork = true
				}
				v.checkEvidence(a, ev)
			}
		}
	}
	if a.TokenTime == "" && tokenOK && strings.ToLower(ref.tok.Imprint) == a.Root {
		a.tokenTime = ref.tok.Time
		a.TokenTime, a.TokenSerial = ref.tok.Time.Format(dateLayout), ref.tok.Serial
		a.TokenSigner, a.TokenClass, a.TokenAuthority = ref.tok.Signer.Subject.CommonName, ref.class, ref.authority
	}
	anchored := false
	switch {
	case a.Root != it.root:
		// One transaction carries one root.
		failed = true
		parts = append(parts, m("export.anchor.other", short(it.tx), short(a.Root)))
	case a.Evidence == "verified":
		anchored = true
		parts = append(parts, m("export.anchor.ok", a.LedgerNumber, a.LedgerTime))
	case a.Evidence == "failed":
		failed = true
		parts = append(parts, m("export.anchor.fail"))
	case a.Evidence == "foreign-account":
		parts = append(parts, m("export.anchor.foreign"))
	case a.Evidence == "outdated-list", a.Evidence == "newer-format":
		parts = append(parts, m("export.anchor.outdated"))
	default:
		v.r.Export.NoEvidence++
		parts = append(parts, m("export.anchor.none"))
	}

	switch {
	case failed:
		it.status = Fail
	case pathOK && tokenOK && anchored:
		it.status = OK
	default:
		it.status = Info
	}
	v.r.add(code, it.status, subject, m("export.item", parts[0], parts[1], parts[2]))
}

// maxExportLookups bounds what an export asks of the ledger: beyond it the
// reader would wait minutes for a second source of what the anchor evidence
// already proves.
const maxExportLookups = 200

// exportLedger reads, when asked, the anchoring transactions of an export
// from the Stellar ledger. Only an anchoring whose network is known, that
// is one with a readable anchor evidence, can be looked up: the export
// names no network otherwise.
func (v *legacyRun) exportLedger(list []*Anchoring) {
	if v.opt.Ledger == nil || len(list) == 0 {
		return
	}
	var known []*Anchoring
	for _, a := range list {
		if trust.EnvironmentOf(a.Network) != "" {
			known = append(known, a)
		}
	}
	switch {
	case len(known) == 0:
		v.r.add("ledger.transaction", Info, m("s.proof"), m("ledger.export.unknown"))
	case len(known) > maxExportLookups:
		v.r.add("ledger.transaction", Info, m("s.proof"), m("ledger.export.many", len(known), maxExportLookups))
	default:
		v.consult(known)
	}
}

// exportFiles places the files handed over with the archive: each is looked
// up by its fingerprint among the rows.
func (v *legacyRun) exportFiles(paths []string, items []*exportItem) {
	byHash := map[string]*exportItem{}
	for _, it := range items {
		if it.kind != "ack" && it.hash != "" && byHash[it.hash] == nil {
			byHash[it.hash] = it
		}
	}
	seen := map[string]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		f := File{Path: p, Name: filepath.Base(p), Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:]), Role: RoleUnknown}
		if seen[f.SHA256] {
			continue
		}
		seen[f.SHA256] = true
		it := byHash[f.SHA256]
		switch {
		case it == nil:
			f.Status, f.detail = Fail, m("file.export.unknown")
		default:
			f.Role = map[string]string{"email": RoleContentProof, "attachment": RoleAttachment}[it.kind]
			f.Root, f.Transaction = it.root, it.tx
			switch it.status {
			case OK:
				f.Status, f.detail = OK, m("file.export.ok", it.label)
			case Fail:
				f.Status, f.detail = Fail, m("file.export.fail", it.label)
			default:
				f.Status, f.detail = Info, m("file.export.partial", it.label)
			}
		}
		v.r.Files = append(v.r.Files, f)
		v.fileStep(f)
	}
}

// exportConclude gives the verdict of an export and words it.
func (v *legacyRun) exportConclude(items int) {
	r, s := v.r, v.r.Export
	envs := map[string]bool{}
	proven := 0
	for _, a := range r.Anchorings {
		if a.Network != "" {
			envs[trust.EnvironmentOf(a.Network)] = true
		}
		if a.Evidence == "verified" {
			proven++
		}
	}
	if len(envs) == 1 {
		for e := range envs {
			r.Environment = e
		}
	}
	// An archive is not sealed: only the anchorings can say who issued it.
	r.Origin = OriginNotEstablished
	if len(r.Anchorings) > 0 && proven == len(r.Anchorings) && !v.unknownTSA && !v.unknownNetwork && len(envs) == 1 {
		r.Origin = OriginEstablished
		r.add("origin", OK, m("s.origin"), m("origin.ledger"))
	}

	switch {
	case r.Failed():
		r.Verdict, r.headline = VerdictNonConforming, m("head.fail")
		r.explanation = append(r.explanation, m("why.export.fail", s.Failed, items))
	case items == 0 || s.Unanchored == items:
		r.Verdict, r.headline = VerdictNothing, m("head.nothing")
		r.explanation = append(r.explanation, m("why.export.nothing"))
		return
	case s.Incomplete > 0:
		r.Verdict, r.headline = VerdictConforming, m("head.export.partial")
		r.explanation = append(r.explanation, m("why.export.partial", s.Verified, items, s.Incomplete))
	default:
		r.Verdict = VerdictConforming
		switch {
		case r.Origin != OriginEstablished:
			r.headline = m("head.intact")
		case r.Environment == trust.Production:
			r.headline = m("head.production")
		default:
			r.headline = m("head.test")
		}
		r.explanation = append(r.explanation, m("why.export.all", items))
	}
	r.explanation = append(r.explanation, m("why.export.rows", s.Emails, s.Attachments, s.Acknowledgements, len(r.Anchorings)))
	if s.NoPath > 0 {
		r.explanation = append(r.explanation, m("why.export.nopath", s.NoPath))
	}
	if s.NoEvidence > 0 {
		r.explanation = append(r.explanation, m("why.export.noevidence", s.NoEvidence))
	}
	if s.Unanchored > 0 {
		r.explanation = append(r.explanation, m("why.export.unanchored", s.Unanchored))
	}
	if v.newerFormat {
		r.explanation = append(r.explanation, m("why.evidence.newer"))
	}
	if v.outdated {
		r.explanation = append(r.explanation, m("why.evidence.outdated"))
	}
	if r.Environment == trust.Test {
		r.explanation = append(r.explanation, m("why.test"))
	} else if v.internalTSA {
		r.explanation = append(r.explanation, m("why.unqualified"))
	}
	if v.recognisedTSA && r.Environment != trust.Test {
		r.explanation = append(r.explanation, m("why.recognised"))
	}
	if r.LedgerConsulted {
		confirmed := 0
		for _, a := range r.Anchorings {
			if a.Ledger == "confirmed" {
				confirmed++
			}
		}
		if confirmed == len(r.Anchorings) {
			r.explanation = append(r.explanation, mn("why.ledger.yes", confirmed))
		} else {
			r.explanation = append(r.explanation, m("why.ledger.part", confirmed, len(r.Anchorings)))
			r.ledgerGone()
		}
	}
	r.explanation = append(r.explanation, m("why.export.files"))
}
