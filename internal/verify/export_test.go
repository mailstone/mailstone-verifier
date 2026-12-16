package verify

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mailstone-verifier/internal/stellar"
	"mailstone-verifier/internal/trust"
)

// exportFiles loads testdata/export: a small export of proofs made on the
// test bench (two certified emails, one attachment, two anchorings).
func exportFiles(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	root := "testdata/export"
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// archive writes the files as a ZIP in a temporary directory.
func archive(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "proofs-folder.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// edit rewrites one CSV of the export: fn receives each data row as a map
// and changes it in place; a column fn deletes from the first row is dropped.
func edit(t *testing.T, files map[string][]byte, name string, fn func(row map[string]string)) {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(files[name])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	header := rows[0]
	var kept []string
	var out [][]string
	for i, rec := range rows[1:] {
		row := map[string]string{}
		for j, h := range header {
			row[h] = rec[j]
		}
		fn(row)
		if i == 0 {
			for _, h := range header {
				if _, ok := row[h]; ok {
					kept = append(kept, h)
				}
			}
			out = append(out, kept)
		}
		line := make([]string, len(kept))
		for j, h := range kept {
			line[j] = row[h]
		}
		out = append(out, line)
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.WriteAll(out)
	files[name] = buf.Bytes()
}

func runExportOf(t *testing.T, files map[string][]byte, more ...string) *Report {
	t.Helper()
	r, err := Run(append([]string{archive(t, files)}, more...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A complete export is verified row by row from the archive alone.
func TestExportVerified(t *testing.T) {
	r := runExportOf(t, exportFiles(t))
	if r.Format != FormatExport || r.Verdict != VerdictConforming || r.Origin != OriginEstablished || r.Environment != trust.Test {
		t.Fatalf("format=%s verdict=%s origin=%s environment=%s\n%v", r.Format, r.Verdict, r.Origin, r.Environment, r.Explanation)
	}
	s := r.Export
	if s == nil || s.Emails != 2 || s.Attachments != 1 || s.Verified != 3 || s.Incomplete != 0 || s.Failed != 0 {
		t.Fatalf("summary %+v", s)
	}
	if len(r.Anchorings) != 2 {
		t.Fatalf("%d anchorings", len(r.Anchorings))
	}
	for _, a := range r.Anchorings {
		if a.Evidence != "verified" || a.TokenTime == "" || a.LedgerNumber == 0 || !strings.HasPrefix(a.EvidenceFrom, "anchors/") {
			t.Errorf("anchoring %+v", a)
		}
	}
	if s, n := check(r, "export.email"); s != OK || n != 2 {
		t.Errorf("export.email = %s ×%d", s, n)
	}
	if s, n := check(r, "export.attachment"); s != OK || n != 1 {
		t.Errorf("export.attachment = %s ×%d", s, n)
	}
	if r.Files[0].Role != RoleExport || len(r.Files[0].SHA256) != 64 {
		t.Errorf("archive listed as %+v", r.Files[0])
	}

	// The report lists the rows: each certified email, its attachments
	// under it.
	if len(s.Entries) != 3 {
		t.Fatalf("%d entries listed, 3 rows in the export", len(s.Entries))
	}
	emails := map[string]bool{}
	for i, e := range s.Entries {
		if e.Status != OK || len(e.Fingerprint) != 64 || e.Label == "" || e.Transaction == "" {
			t.Errorf("entry %d: %+v", i, e)
		}
		switch e.Kind {
		case "email":
			emails[e.ID] = true
			if e.EmailID != "" {
				t.Errorf("entry %d: an email belongs to no other email: %+v", i, e)
			}
		case "attachment":
			if i == 0 || !emails[e.EmailID] || (s.Entries[i-1].ID != e.EmailID && s.Entries[i-1].EmailID != e.EmailID) {
				t.Errorf("entry %d: the attachment does not follow its certified email: %+v", i, e)
			}
		}
	}
	if s.Entries[0].Kind != "email" {
		t.Errorf("the list starts with %+v", s.Entries[0])
	}
}

// An export made before the Merkle paths and the anchor evidence were
// included is not wrong: what it gives is verified, and the report says
// what is missing.
func TestExportWithoutPathsNorEvidence(t *testing.T) {
	files := exportFiles(t)
	for _, name := range []string{"proofs.csv", "attachments.csv"} {
		edit(t, files, name, func(row map[string]string) {
			delete(row, "merkle_proof")
			delete(row, "ack_merkle_proof")
		})
	}
	r := runExportOf(t, files)
	if r.Verdict != VerdictConforming || r.Export.Incomplete != 3 || r.Export.NoPath != 3 || r.Export.Failed != 0 {
		t.Fatalf("verdict=%s summary=%+v", r.Verdict, r.Export)
	}
	if !strings.Contains(r.Headline, "incomplete") {
		t.Errorf("headline %q", r.Headline)
	}

	files = exportFiles(t)
	for _, name := range []string{"proofs.csv", "attachments.csv"} {
		edit(t, files, name, func(row map[string]string) {
			delete(row, "blockchain_evidence_file")
			delete(row, "ack_blockchain_evidence_file")
		})
	}
	r = runExportOf(t, files)
	if r.Verdict != VerdictConforming || r.Export.NoEvidence != 3 || r.Origin != OriginNotEstablished {
		t.Fatalf("verdict=%s origin=%s summary=%+v", r.Verdict, r.Origin, r.Export)
	}
}

// Whatever is changed in the archive, the row it belongs to fails.
func TestExportAltered(t *testing.T) {
	const mail = "52a847b5-b854-4501-b6e8-2e819e2d3556" // anchored with its attachment
	flipHex := func(s string) string {
		c := byte('0')
		if s[0] == '0' {
			c = '1'
		}
		return string(c) + s[1:]
	}
	cases := map[string]func(files map[string][]byte){
		"fingerprint": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["pdf_hash"] = flipHex(row["pdf_hash"])
				}
			})
		},
		"path": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["merkle_proof"] = strings.Replace(row["merkle_proof"], "RIGHT", "LEFT", 1)
				}
			})
		},
		"root": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["merkle_root_hash"] = flipHex(row["merkle_root_hash"])
				}
			})
		},
		"token of another mail": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["tsa_token_file"] = "tsr/emails/71f02edf-1655-4429-b41f-849a12cc5f34.tsr"
				}
			})
		},
		"token damaged": func(files map[string][]byte) {
			name := "tsr/emails/" + mail + ".tsr"
			b := append([]byte{}, files[name]...)
			b[len(b)-20] ^= 1
			files[name] = b
		},
		"evidence of another anchoring": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["blockchain_evidence_file"] = "anchors/4530011c17b9164eb9d1f295be447f57c2ed9c3fe7b588e6f7330f113ef8bf85.json.gz"
				}
			})
		},
		"evidence missing from the archive": func(files map[string][]byte) {
			delete(files, "anchors/ab279c19ccce8ed8b7909466beb4bdebea7e35f319246ea67c0ba77c649bf361.json.gz")
		},
		"transaction of another anchoring": func(files map[string][]byte) {
			edit(t, files, "proofs.csv", func(row map[string]string) {
				if row["email_id"] == mail {
					row["blockchain_tx_hash"] = "4530011c17b9164eb9d1f295be447f57c2ed9c3fe7b588e6f7330f113ef8bf85"
					row["blockchain_evidence_file"] = "anchors/4530011c17b9164eb9d1f295be447f57c2ed9c3fe7b588e6f7330f113ef8bf85.json.gz"
				}
			})
		},
	}
	for name, alter := range cases {
		files := exportFiles(t)
		alter(files)
		r := runExportOf(t, files)
		if r.Verdict != VerdictNonConforming || r.Export.Failed == 0 {
			t.Errorf("%s: verdict=%s summary=%+v", name, r.Verdict, r.Export)
		}
		// The email that was not touched and shares nothing with the altered
		// one keeps its own result.
		ok := false
		for _, c := range r.Checks {
			if c.Code == "export.email" && strings.Contains(c.Subject, "71f02edf") && c.Status == OK {
				ok = true
			}
		}
		if !ok && name != "transaction of another anchoring" {
			t.Errorf("%s: the untouched email is no longer verified", name)
		}
	}
}

// A file handed over with the export is recognised by its fingerprint.
func TestExportWithFiles(t *testing.T) {
	files := exportFiles(t)
	dir := t.TempDir()
	content := []byte("the content proof of a certified email")
	sum := sha256.Sum256(content)
	edit(t, files, "proofs.csv", func(row map[string]string) {
		if strings.HasPrefix(row["email_id"], "71f02edf") { // single leaf: the root is the fingerprint
			row["pdf_hash"] = hex.EncodeToString(sum[:])
		}
	})
	known := filepath.Join(dir, "Content.pdf")
	other := filepath.Join(dir, "other.pdf")
	os.WriteFile(known, content, 0o600)
	os.WriteFile(other, []byte("something else"), 0o600)

	r := runExportOf(t, files, known, other)
	// The row was rewritten, so it no longer leads to its root: the file is
	// recognised, and inherits the failure of its row.
	if got := r.Files[1]; got.Name != "Content.pdf" || got.Role != RoleContentProof || got.Status != Fail {
		t.Errorf("known file: %+v", got)
	}
	if got := r.Files[2]; got.Role != RoleUnknown || got.Status != Fail {
		t.Errorf("unknown file: %+v", got)
	}

	// With a row that holds, the file is identical to the original: the
	// attachment of the test bench, whose fingerprint the export states.
	attachment := filepath.Join(dir, "facture.txt")
	os.WriteFile(attachment, []byte("Facture de test du banc\n"), 0o600)
	r = runExportOf(t, exportFiles(t), attachment)
	if got := r.Files[1]; got.Role != RoleAttachment || got.Status != OK || got.Root == "" {
		t.Errorf("attachment: %+v", got)
	}
	if r.Verdict != VerdictConforming {
		t.Errorf("verdict=%s", r.Verdict)
	}
}

func TestExportOneAtATime(t *testing.T) {
	a, b := archive(t, exportFiles(t)), archive(t, exportFiles(t))
	if _, err := Run([]string{a, b}, Options{}); err != ErrSeveralExports {
		t.Fatalf("two exports: %v", err)
	}
	// A ZIP that is not an export is an ordinary file, not an export.
	other := archive(t, map[string][]byte{"readme.txt": []byte("x")})
	if isExport(other) {
		t.Fatal("any ZIP taken for an export")
	}
}

// With the ledger asked for, each anchoring of an export is also read from
// it, and the ledger must agree with the anchor evidence.
func TestExportLedgerConsulted(t *testing.T) {
	path := archive(t, exportFiles(t))
	offline, err := Run([]string{path}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if offline.LedgerConsulted {
		t.Fatal("the ledger is consulted without being asked for")
	}
	agree := ledger{}
	for _, a := range offline.Anchorings {
		agree[a.Transaction] = &stellar.Transaction{Hash: a.Transaction, Ledger: a.LedgerNumber, Successful: true,
			Account: a.Account, MemoHash: a.Root, Source: "test"}
	}
	r, err := Run([]string{path}, Options{Ledger: agree})
	if err != nil {
		t.Fatal(err)
	}
	if !r.LedgerConsulted || r.Verdict != VerdictConforming || r.Export.Verified != 3 {
		t.Fatalf("consulted=%v verdict=%s summary=%+v", r.LedgerConsulted, r.Verdict, r.Export)
	}
	for _, a := range r.Anchorings {
		if a.Ledger != "confirmed" || a.Evidence != "verified" || a.Source != "test" {
			t.Errorf("anchoring %+v", a)
		}
	}
	if s, n := check(r, "ledger.transaction"); s != OK || n != 2 {
		t.Errorf("ledger.transaction = %s ×%d", s, n)
	}

	// A server that places a transaction in another ledger contradicts the
	// evidence: the export does not hold.
	other := ledger{}
	for k, tx := range agree {
		c := *tx.(*stellar.Transaction)
		c.Ledger++
		other[k] = &c
	}
	r, err = Run([]string{path}, Options{Ledger: other})
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != VerdictNonConforming {
		t.Errorf("verdict=%s with a ledger that contradicts the evidence", r.Verdict)
	}

	// A transaction the source no longer keeps takes nothing away.
	r, err = Run([]string{path}, Options{Ledger: ledger{}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != VerdictConforming || r.Anchorings[0].Ledger != "not-found" {
		t.Errorf("verdict=%s ledger=%s when the source keeps nothing", r.Verdict, r.Anchorings[0].Ledger)
	}
	if s, n := check(r, "ledger.transaction"); s != Info || n != 2 {
		t.Errorf("a transaction out of the history is a note, not a failure: %s ×%d", s, n)
	}
	if !strings.Contains(strings.Join(r.Localize(FR).Explanation, " "), "ce n'est pas une erreur") {
		t.Errorf("the verdict does not say the missing history is no error: %v", r.Explanation)
	}
}
