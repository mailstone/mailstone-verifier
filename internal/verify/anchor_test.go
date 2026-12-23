package verify

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"mailstone-verifier/internal/anchorevidence"
	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/stellar"
)

// anchored loads a proof dossier of the test bench with the anchor evidence
// it carries: testdata/anchor/<name>.mailstone-preuve.txt is its attached
// block, <name>.anchors.json.gz the private stream of its catalog.
func anchored(t *testing.T, name string) (Input, *bloc.Block, *anchorevidence.Bundle) {
	t.Helper()
	raw, err := os.ReadFile("testdata/anchor/" + name + ".mailstone-preuve.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := bloc.Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return dossier(string(raw), string(raw)), b, bundle(t, name)
}

func bundle(t *testing.T, name string) *anchorevidence.Bundle {
	t.Helper()
	z, err := os.ReadFile("testdata/anchor/" + name + ".anchors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	bd, err := anchorevidence.ParseBundle(z)
	if err != nil {
		t.Fatal(err)
	}
	return bd
}

// The evidence a dossier carries proves each of its anchorings without the
// network: a certified email has one, a registered delivery one per batch.
func TestAnchorEvidenceCarried(t *testing.T) {
	for name, want := range map[string]int{"mail": 1, "ere": 2} {
		in, _, bd := anchored(t, name)
		in.Anchors = bd
		r := run(t, []Input{in})
		if r.Verdict != VerdictConforming || len(r.Anchorings) != want {
			t.Fatalf("%s: verdict=%s anchorings=%d", name, r.Verdict, len(r.Anchorings))
		}
		for _, a := range r.Anchorings {
			if a.Evidence != "verified" || a.EvidenceFrom != "dossier" || a.Ledger != "not-consulted" {
				t.Errorf("%s: %s evidence=%s from=%s ledger=%s", name, a.Transaction, a.Evidence, a.EvidenceFrom, a.Ledger)
			}
			if a.LedgerNumber == 0 || a.LedgerTime == "" || a.Account == "" || len(a.Validators) < a.Threshold || a.Threshold == 0 {
				t.Errorf("%s: what the evidence proves is not reported: %+v", name, a)
			}
		}
		if s, n := check(r, "anchor.evidence"); s != OK || n != want {
			t.Errorf("%s: anchor.evidence = %s ×%d", name, s, n)
		}
		steps := 0
		for _, s := range r.Steps {
			if s.Kind == "anchor.evidence" {
				steps++
			}
		}
		if steps != want {
			t.Errorf("%s: %d evidence steps in the detailed record", name, steps)
		}
		if !strings.Contains(strings.Join(r.Localize(FR).Explanation, " "), "sans le réseau") {
			t.Errorf("%s: the explanation does not say the anchoring is proven offline: %v", name, r.Explanation)
		}
	}
}

// A dossier without evidence is verified as before, and says what is missing.
func TestAnchorEvidenceAbsent(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	r := run(t, []Input{in})
	if r.Verdict != VerdictConforming || r.Anchorings[0].Evidence != "absent" {
		t.Fatalf("verdict=%s evidence=%s", r.Verdict, r.Anchorings[0].Evidence)
	}
	if _, n := check(r, "anchor.evidence"); n != 0 {
		t.Fatalf("%d evidence checks for a dossier that carries none", n)
	}
}

// An evidence that was altered makes the dossier not conforming: it lies
// inside what the seal covers, and nothing in it may be wrong.
func TestAnchorEvidenceAltered(t *testing.T) {
	in, _, bd := anchored(t, "mail")
	raw, err := base64.StdEncoding.DecodeString(bd.Anchors[0].LedgerHeaderXDR)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 1
	bd.Anchors[0].LedgerHeaderXDR = base64.StdEncoding.EncodeToString(raw)
	in.Anchors = bd
	r := run(t, []Input{in})
	if r.Verdict != VerdictNonConforming || r.Anchorings[0].Evidence != "failed" {
		t.Fatalf("verdict=%s evidence=%s", r.Verdict, r.Anchorings[0].Evidence)
	}
	if s, _ := check(r, "anchor.evidence"); s != Fail {
		t.Fatalf("anchor.evidence = %s", s)
	}
}

// The evidence of another anchoring proves nothing about this one, even
// renamed: its transaction hash is recomputed, and the root is the proof's.
func TestAnchorEvidenceOfAnotherAnchoring(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	other := bundle(t, "ere")
	in.Anchors = other
	r := run(t, []Input{in})
	if r.Anchorings[0].Evidence != "absent" || r.Verdict != VerdictConforming {
		t.Fatalf("evidence=%s verdict=%s", r.Anchorings[0].Evidence, r.Verdict)
	}
	other.Anchors[0].TxHash = r.Anchorings[0].Transaction // pass it off as this one
	r = run(t, []Input{in})
	if r.Anchorings[0].Evidence != "failed" || r.Verdict != VerdictNonConforming {
		t.Fatalf("renamed: evidence=%s verdict=%s", r.Anchorings[0].Evidence, r.Verdict)
	}
}

// An unreadable evidence stream is a failure, not an absence.
func TestAnchorEvidenceUnreadable(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	_, in.AnchorsErr = anchorevidence.ParseBundle([]byte("{"))
	r := run(t, []Input{in})
	if s, _ := check(r, "anchor.evidence"); s != Fail || r.Verdict != VerdictNonConforming {
		t.Fatalf("anchor.evidence=%s verdict=%s", s, r.Verdict)
	}
}

// Evidence files handed over next to a dossier that carries none (those of
// an export of proofs): the one of its anchoring proves it, the others are
// set aside without failing anything.
func TestAnchorEvidenceHandedOver(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	mine := Input{Path: "anchors/mine.json.gz", SHA256: strings.Repeat("1", 64), Anchors: bundle(t, "mail")}
	other := Input{Path: "anchors/other.json.gz", SHA256: strings.Repeat("2", 64), Anchors: bundle(t, "ere")}
	_, bad := anchorevidence.ParseBundle([]byte("{"))
	broken := Input{Path: "anchors/broken.json.gz", SHA256: strings.Repeat("3", 64), AnchorsErr: bad}

	r := run(t, []Input{in, other, mine})
	if r.Verdict != VerdictConforming {
		t.Fatalf("verdict=%s", r.Verdict)
	}
	if a := r.Anchorings[0]; a.Evidence != "verified" || a.EvidenceFrom != "mine.json.gz" {
		t.Fatalf("evidence=%s from=%s", a.Evidence, a.EvidenceFrom)
	}
	for _, f := range r.Files[1:] {
		want := map[string]string{"mine.json.gz": OK, "other.json.gz": Info}[f.Name]
		if f.Role != RoleAnchor || f.Status != want || f.Detail == "" {
			t.Errorf("%s: role=%s status=%s detail=%q", f.Name, f.Role, f.Status, f.Detail)
		}
	}
	// The dossier's own evidence comes first: a file handed over is not used.
	in.Anchors = bundle(t, "mail")
	r = run(t, []Input{in, mine})
	if a := r.Anchorings[0]; a.EvidenceFrom != "dossier" || r.Files[1].Status != Info {
		t.Fatalf("from=%s file=%s", a.EvidenceFrom, r.Files[1].Status)
	}
	in.Anchors = nil
	r = run(t, []Input{in, broken})
	if r.Files[1].Status != Fail || r.Verdict != VerdictNonConforming {
		t.Fatalf("broken file: %s, verdict=%s", r.Files[1].Status, r.Verdict)
	}
}

// With the network too: the server and the evidence must place the
// transaction in the same ledger. The evidence alone establishes that an
// unsealed dossier was anchored by MailStone; a server the transaction has
// aged out of changes nothing.
func TestAnchorEvidenceAndLedger(t *testing.T) {
	in, b, bd := anchored(t, "mail")
	in.Anchors, in.Seal = bd, sealAbsent
	account := b.Issuer.Accounts[0].ID

	r := runWith(t, []Input{in}, nil)
	if r.Origin != OriginEstablished {
		t.Fatalf("offline, unsealed, evidence verified: origin=%s", r.Origin)
	}
	proved := r.Anchorings[0].LedgerNumber

	l := honest(r, account)
	l[r.Anchorings[0].Transaction].(*stellar.Transaction).Ledger = proved
	r = runWith(t, []Input{in}, l)
	if a := r.Anchorings[0]; a.Ledger != "confirmed" || a.Evidence != "verified" || r.Verdict != VerdictConforming {
		t.Fatalf("agreeing server: ledger=%s evidence=%s verdict=%s", a.Ledger, a.Evidence, r.Verdict)
	}

	l[r.Anchorings[0].Transaction].(*stellar.Transaction).Ledger = proved + 1
	r = runWith(t, []Input{in}, l)
	if a := r.Anchorings[0]; a.Ledger != "mismatch" || r.Verdict != VerdictNonConforming {
		t.Fatalf("disagreeing server: ledger=%s verdict=%s", a.Ledger, r.Verdict)
	}

	r = runWith(t, []Input{in}, ledger{}) // the server no longer knows the transaction
	if a := r.Anchorings[0]; a.Ledger != "not-found" || a.Evidence != "verified" || r.Verdict != VerdictConforming || r.Origin != OriginEstablished {
		t.Fatalf("aged out: ledger=%s evidence=%s verdict=%s origin=%s", a.Ledger, a.Evidence, r.Verdict, r.Origin)
	}
}

// bundleV2 is the evidence of the same dossier in version 2 of the format
// (result set of the ledger in place of its transaction set).
func bundleV2(t *testing.T, name string) *anchorevidence.Bundle {
	t.Helper()
	z, err := os.ReadFile("testdata/anchor/" + name + ".anchors-v2.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	bd, err := anchorevidence.ParseBundle(z)
	if err != nil {
		t.Fatal(err)
	}
	return bd
}

// Version 2 of the evidence proves the same anchorings, and a dossier may
// carry both versions: a stage anchored before the change, one after.
func TestAnchorEvidenceVersion2(t *testing.T) {
	for name, want := range map[string]int{"mail": 1, "ere": 2} {
		in, _, _ := anchored(t, name)
		v1, v2 := bundle(t, name), bundleV2(t, name)
		for _, e := range v2.Anchors {
			if e.Format != anchorevidence.FormatV2 || e.TxSetXDR != "" {
				t.Fatalf("%s: test evidence is %s", name, e.Format)
			}
		}
		in.Anchors = v2
		r := run(t, []Input{in})
		if r.Verdict != VerdictConforming || len(r.Anchorings) != want {
			t.Fatalf("%s: verdict=%s anchorings=%d", name, r.Verdict, len(r.Anchorings))
		}
		// Same facts as version 1 proves.
		in1, _, _ := anchored(t, name)
		in1.Anchors = v1
		r1 := run(t, []Input{in1})
		for i, a := range r.Anchorings {
			b := r1.Anchorings[i]
			if a.Evidence != "verified" || a.LedgerNumber != b.LedgerNumber || a.LedgerTime != b.LedgerTime || a.Account != b.Account || a.Threshold != b.Threshold {
				t.Errorf("%s: version 2 proves %+v, version 1 %+v", name, a, b)
			}
		}
		if s, n := check(r, "anchor.evidence"); s != OK || n != want {
			t.Errorf("%s: anchor.evidence = %s ×%d", name, s, n)
		}
	}
	// Both versions in one dossier.
	in, _, _ := anchored(t, "ere")
	mixed := bundle(t, "ere")
	mixed.Anchors[1] = bundleV2(t, "ere").Find(mixed.Anchors[1].TxHash)
	in.Anchors = mixed
	if r := run(t, []Input{in}); r.Verdict != VerdictConforming || r.Anchorings[0].Evidence != "verified" || r.Anchorings[1].Evidence != "verified" {
		t.Fatalf("mixed versions: verdict=%s %+v", r.Verdict, r.Anchorings)
	}
}

// A version 2 evidence whose result set was altered does not hold.
func TestAnchorEvidenceVersion2Altered(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	bd := bundleV2(t, "mail")
	raw, err := base64.StdEncoding.DecodeString(bd.Anchors[0].ResultSetXDR)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	bd.Anchors[0].ResultSetXDR = base64.StdEncoding.EncodeToString(raw)
	in.Anchors = bd
	r := run(t, []Input{in})
	if r.Verdict != VerdictNonConforming || r.Anchorings[0].Evidence != "failed" {
		t.Fatalf("verdict=%s evidence=%s", r.Verdict, r.Anchorings[0].Evidence)
	}
}

// An evidence in a version of the format this verifier does not know yet is
// not held against the dossier: the reader is told to update.
func TestAnchorEvidenceNewerFormat(t *testing.T) {
	in, _, _ := anchored(t, "mail")
	bd := bundleV2(t, "mail")
	bd.Anchors[0].Format = "mailstone-stellar-anchor/3"
	in.Anchors = bd
	r := run(t, []Input{in})
	if r.Verdict == VerdictNonConforming || r.Anchorings[0].Evidence != "newer-format" {
		t.Fatalf("verdict=%s evidence=%s", r.Verdict, r.Anchorings[0].Evidence)
	}
	if s, _ := check(r, "anchor.evidence"); s != Info {
		t.Fatalf("anchor.evidence = %s", s)
	}
	if fr := strings.Join(r.Localize(FR).Explanation, " "); !strings.Contains(fr, "format plus récent") || !strings.Contains(fr, "mettez à jour") {
		t.Fatalf("the explanation does not ask for an update: %s", fr)
	}
	// A format that is not an anchor evidence at all still fails.
	bd.Anchors[0].Format = "something-else/1"
	in.Anchors = bd
	if r := run(t, []Input{in}); r.Anchorings[0].Evidence != "failed" {
		t.Fatalf("unknown format: evidence=%s", r.Anchorings[0].Evidence)
	}
}

func TestLooksLikeEvidence(t *testing.T) {
	for _, name := range []string{"mail.anchors.json.gz", "mail.anchors-v2.json.gz"} {
		z, err := os.ReadFile("testdata/anchor/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !looksLikeEvidence(z) {
			t.Errorf("%s is not recognised as an anchor evidence", name)
		}
	}
	for _, ev := range bundleV2(t, "mail").Anchors {
		single, err := ev.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !looksLikeEvidence(single) {
			t.Error("a single version 2 evidence is not recognised")
		}
	}
	if looksLikeEvidence([]byte(`{"format":"mailstone-preuve/1"}`)) {
		t.Error("a proof block is taken for an anchor evidence")
	}
}
