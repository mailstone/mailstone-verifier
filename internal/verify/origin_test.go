package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/stellar"
)

const (
	testAccount = "GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN"
	prodAccount = "GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4"
)

var (
	sealTrusted   = &seal.Result{Signed: true, Signatures: 1, SignatureOK: true, CoversWhole: true, Chained: true, OrganisationOK: true, Organisation: "NTRFR-852381052", Authority: "Authority"}
	sealForeign   = &seal.Result{Signed: true, Signatures: 1, SignatureOK: true, CoversWhole: true}
	sealAbsent    = &seal.Result{}
	sealAppended  = &seal.Result{Signed: true, Signatures: 1, SignatureOK: true, CoversWhole: false, Chained: true, OrganisationOK: true}
	sealDifferent = &seal.Result{Signed: true, Signatures: 1, SignatureOK: false, CoversWhole: true, Note: "digest mismatch"}
)

// ledger is a Stellar ledger for the tests: transaction hash → answer.
type ledger map[string]any

func (l ledger) Transaction(_ context.Context, network, hash string) (*stellar.Transaction, error) {
	switch v := l[hash].(type) {
	case *stellar.Transaction:
		return v, nil
	case error:
		return nil, v
	}
	return nil, stellar.ErrNotFound
}

// honest builds the ledger that agrees with a report: every transaction
// carries its root and was sent by account.
func honest(r *Report, account string) ledger {
	l := ledger{}
	for _, a := range r.Anchorings {
		l[a.Transaction] = &stellar.Transaction{Hash: a.Transaction, Ledger: 42, Successful: true, Account: account, MemoHash: a.Root, Source: "test"}
	}
	return l
}

func (s set) with(sl *seal.Result, names ...string) []Input {
	ins := s.inputs(names...)
	ins[0].Seal = sl
	return ins
}

func runWith(t *testing.T, ins []Input, l Ledger) *Report {
	t.Helper()
	r, err := RunInputs(ins, Options{Ledger: l})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOrigin(t *testing.T) {
	s := loadSet(t, "mail")
	base := run(t, s.inputs("email.pdf"))
	good := honest(base, testAccount)
	if len(base.Anchorings) == 0 {
		t.Fatal("the fixture has no anchoring")
	}
	tx := base.Anchorings[0].Transaction

	cases := []struct {
		name    string
		seal    *seal.Result
		ledger  Ledger
		verdict string
		origin  string
		state   string // ledger state of the first anchoring
	}{
		{"seal not examined, ledger not consulted", nil, nil, VerdictConforming, OriginNotEstablished, "not-consulted"},
		{"seal of MailStone, ledger not consulted", sealTrusted, nil, VerdictConforming, OriginEstablished, "not-consulted"},
		{"seal of MailStone, ledger confirms", sealTrusted, good, VerdictConforming, OriginEstablished, "confirmed"},
		{"no seal, ledger confirms", sealAbsent, good, VerdictConforming, OriginEstablished, "confirmed"},
		{"no seal, ledger not consulted", sealAbsent, nil, VerdictConforming, OriginNotEstablished, "not-consulted"},
		{"somebody else's seal, even if the ledger confirms", sealForeign, good, VerdictConforming, OriginNotEstablished, "confirmed"},
		{"anchored by an account that is not MailStone's", sealTrusted, honest(base, prodAccount), VerdictConforming, OriginNotEstablished, "foreign-account"},
		{"transaction older than the source's history", sealTrusted, ledger{}, VerdictConforming, OriginEstablished, "not-found"},
		{"no seal and a transaction the source does not know", sealAbsent, ledger{}, VerdictConforming, OriginNotEstablished, "not-found"},
		{"ledger unreachable", sealTrusted, ledger{tx: errors.New("timeout")}, VerdictConforming, OriginEstablished, "error"},
		{"the transaction carries another root", sealTrusted, ledger{tx: &stellar.Transaction{Hash: tx, Successful: true, Account: testAccount, MemoHash: strings.Repeat("ab", 32)}}, VerdictNonConforming, OriginEstablished, "mismatch"},
		{"the transaction failed", sealTrusted, ledger{tx: &stellar.Transaction{Hash: tx, Successful: false, Account: testAccount, MemoHash: base.Anchorings[0].Root}}, VerdictNonConforming, OriginEstablished, "mismatch"},
		{"data added after the seal", sealAppended, nil, VerdictNonConforming, OriginNotEstablished, "not-consulted"},
		{"content changed under the seal", sealDifferent, good, VerdictNonConforming, OriginNotEstablished, "confirmed"},
	}
	for _, c := range cases {
		r := runWith(t, s.with(c.seal, "email.pdf"), c.ledger)
		if r.Verdict != c.verdict || r.Origin != c.origin || r.Anchorings[0].Ledger != c.state {
			t.Errorf("%s: verdict=%s origin=%s ledger=%s, want %s %s %s\n%+v", c.name, r.Verdict, r.Origin, r.Anchorings[0].Ledger, c.verdict, c.origin, c.state, r.Checks)
		}
		if r.Environment != "test" {
			t.Errorf("%s: environment = %q", c.name, r.Environment)
		}
		if r.LedgerConsulted != (c.ledger != nil) {
			t.Errorf("%s: LedgerConsulted = %v", c.name, r.LedgerConsulted)
		}
	}
}

// rewrite returns the proof with every line passed through f.
func (s set) rewrite(f func(string) string) Input {
	doc := pdftext.Document{Pages: s.proof.Doc.Pages}
	for _, l := range s.proof.Doc.Lines {
		doc.Lines = append(doc.Lines, pdftext.Line{Page: l.Page, Text: f(l.Text)})
	}
	in := s.proof
	in.Doc = &doc
	return in
}

// The environment comes from the network, and a test account does not pass
// for production.
func TestEnvironment(t *testing.T) {
	s := loadSet(t, "mail")
	public := s.rewrite(func(l string) string { return strings.Replace(l, `"testnet"`, `"public"`, 1) })
	public.Seal = sealTrusted
	ins := []Input{public, {Path: "email.pdf", SHA256: s.sums["email.pdf"]}}

	r := runWith(t, ins, nil)
	if r.Environment != "production" || r.Origin != OriginEstablished {
		t.Fatalf("environment=%s origin=%s", r.Environment, r.Origin)
	}
	// The fixture is timestamped by the internal authority: on production
	// that is a non-qualified timestamp, and the report says so.
	if !strings.Contains(strings.Join(r.Explanation, " "), "not a qualified timestamp") {
		t.Errorf("the non-qualified timestamp is not mentioned: %q", r.Explanation)
	}
	if r := runWith(t, ins, honest(r, prodAccount)); r.Origin != OriginEstablished || r.headline.Key != "head.production" {
		t.Errorf("production account: origin=%s headline=%s", r.Origin, r.headline.Key)
	}
	if r := runWith(t, ins, honest(r, testAccount)); r.Origin != OriginNotEstablished || r.Anchorings[0].Ledger != "foreign-account" {
		t.Errorf("the test account on the public network must not establish the origin: %s %s", r.Origin, r.Anchorings[0].Ledger)
	}
}

func TestHeadlines(t *testing.T) {
	s := loadSet(t, "mail")
	want := map[string]*seal.Result{"head.test": sealTrusted, "head.intact": sealForeign, "head.fail": sealAppended}
	for key, sl := range want {
		if r := runWith(t, s.with(sl, "email.pdf"), nil); r.headline.Key != key {
			t.Errorf("headline = %s, want %s", r.headline.Key, key)
		}
	}
}

func TestCoverage(t *testing.T) {
	s := loadSet(t, "mail")
	r := run(t, s.inputs("releve.csv"))
	if r.Documents != 3 || r.Verified != 1 || len(r.Missing) != 2 || r.Missing[0].Role != RoleContentProof {
		t.Fatalf("documents=%d verified=%d missing=%+v", r.Documents, r.Verified, r.Missing)
	}
	if r := run(t, s.inputs("email.pdf", "conditions.txt", "releve.csv")); r.Verified != 3 || len(r.Missing) != 0 {
		t.Fatalf("verified=%d missing=%+v", r.Verified, r.Missing)
	}
}

func TestReceiptChangedAfterSealing(t *testing.T) {
	s := loadSet(t, "ere-accepted")
	ins := s.inputs("email.pdf", "receipt.pdf")
	ins[2].Seal = sealDifferent
	r := run(t, ins)
	if r.Verdict != VerdictNonConforming || r.Files[2].Status != Fail || r.Files[2].Seal.State != "broken" {
		t.Fatalf("verdict=%s receipt=%+v", r.Verdict, r.Files[2])
	}
}

// A dossier whose block is in a later version of the format must be answered
// "update", not "this is not a proof" and never "not conforming"; one whose
// block does not read at all says so.
func TestNewerFormat(t *testing.T) {
	s := loadSet(t, "mail")
	with := func(lines ...string) Input {
		doc := *s.proof.Doc
		doc.Lines = append([]pdftext.Line(nil), doc.Lines...)
		for _, l := range lines {
			doc.Lines = append(doc.Lines, pdftext.Line{Page: doc.Pages, Text: l})
		}
		in := s.proof
		in.Doc = &doc
		return in
	}
	later := with("-----DEBUT DONNEES MAILSTONE-----", "FORMAT: mailstone-preuve/2", "CONTROLE: 00", "-----FIN DONNEES MAILSTONE-----")
	if _, err := RunInputs([]Input{later}, Options{}); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("later version: err = %v", err)
	}
	cut := with("-----DEBUT DONNEES MAILSTONE-----", "FORMAT: mailstone-preuve/1")
	if _, err := RunInputs([]Input{cut}, Options{}); !errors.Is(err, ErrBlock) {
		t.Fatalf("cut block: err = %v", err)
	}
}

func TestLocalize(t *testing.T) {
	s := loadSet(t, "ere-accepted")
	r := runWith(t, s.with(sealTrusted, "email.pdf", "receipt.pdf"), nil)
	en := fmt.Sprint(r.Headline, r.Explanation, r.Checks, r.Files)
	r.Localize(FR)
	fr := fmt.Sprint(r.Headline, r.Explanation, r.Checks, r.Files)
	if r.Language != FR || !strings.HasPrefix(r.Headline, "Conforme") || en == fr {
		t.Fatalf("headline = %q", r.Headline)
	}
	for _, c := range r.Checks {
		if c.Subject == "" || c.Detail == "" || strings.Contains(c.Detail, "%!") {
			t.Errorf("check %s badly rendered: %q / %q", c.Code, c.Subject, c.Detail)
		}
	}
	if r.Localize(EN); fmt.Sprint(r.Headline, r.Explanation, r.Checks, r.Files) != en {
		t.Error("rendering is not repeatable")
	}
}

// Both languages of a text take the same arguments.
func TestCatalog(t *testing.T) {
	verb := regexp.MustCompile(`%(\[\d+\])?[.0-9]*[a-zA-Z]`)
	for key, pair := range catalog {
		if pair[0] == "" || pair[1] == "" {
			t.Errorf("%s: a language is missing", key)
		}
		if len(verb.FindAllString(pair[0], -1)) != len(verb.FindAllString(pair[1], -1)) {
			t.Errorf("%s: the two languages do not take the same arguments", key)
		}
		// A singular form takes the arguments of its plural, less the count.
		if plural, ok := catalog[strings.TrimSuffix(key, ".1")]; ok && strings.HasSuffix(key, ".1") {
			if len(verb.FindAllString(pair[0], -1)) != len(verb.FindAllString(plural[0], -1))-1 {
				t.Errorf("%s: a singular form takes one argument less than its plural", key)
			}
		}
	}
}

// Every text the engine asks for exists in the catalog.
func TestCatalogCoversTheCode(t *testing.T) {
	call := regexp.MustCompile(`\bmn?\("([a-zA-Z0-9.]+)"`)
	for _, file := range []string{"verify.go", "origin.go", "steps.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, mm := range call.FindAllStringSubmatch(string(src), -1) {
			if _, ok := catalog[mm[1]]; !ok && !strings.HasSuffix(mm[1], ".") {
				t.Errorf("%s asks for %q, which the catalog does not have", file, mm[1])
			}
		}
	}
}
