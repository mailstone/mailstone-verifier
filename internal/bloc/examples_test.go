package bloc_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/signature"
	"mailstone-verifier/internal/stellar"
	"mailstone-verifier/internal/timestamp"
	"mailstone-verifier/internal/trust"
)

// The examples published with the specification are real: they are converted
// from proof dossiers produced on a test bench, with fictitious senders and
// recipients, and every value in them verifies.
//
//	go test ./internal/bloc -run TestExamples -update -corpus <dir>
//
// rewrites them from <dir>/mail and <dir>/ere (a proof dossier named
// proof.pdf or Proof-*.pdf beside the files it covers). It reads the ledger
// number of each anchoring from Horizon, which the dossiers issued until now
// do not print.
var (
	update = flag.Bool("update", false, "rewrite docs/examples from -corpus")
	corpus = flag.String("corpus", "", "directory holding the cases to convert")
)

const examples = "../../docs/examples"

var stageKinds = map[string]string{
	evidence.StageDeposit: "depot", evidence.StageContent: "contenu", evidence.StageEmission: "emission",
	evidence.StageDelivery: "remise", evidence.StagePresentation: "presentation", evidence.StageDecision: "decision",
	evidence.StageAbort: "annulation", evidence.StageExpiry: "expiration",
}

func TestExamples(t *testing.T) {
	if *update {
		for _, name := range []string{"mail", "ere"} {
			text := convert(t, filepath.Join(*corpus, name))
			if err := os.WriteFile(filepath.Join(examples, name+".mailstone-preuve.txt"), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(examples, "*.mailstone-preuve.txt"))
	if len(files) < 2 {
		t.Fatalf("examples missing in %s", examples)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b, err := bloc.Parse(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(f), err)
		}
		verify(t, filepath.Base(f), b)
	}
}

func pair(left, right string) string {
	l, _ := hex.DecodeString(left)
	r, _ := hex.DecodeString(right)
	sum := sha256.Sum256(append(l, r...))
	return hex.EncodeToString(sum[:])
}

// verify recomputes everything a block states.
func verify(t *testing.T, name string, b *bloc.Block) {
	t.Helper()
	anchors, tokens := map[string]bloc.Anchor{}, map[string]bloc.Token{}
	for _, a := range b.Anchors {
		anchors[a.ID] = a
	}
	for _, k := range b.Tokens {
		tokens[k.ID] = k
	}
	leaves := map[string]bool{}
	for _, f := range b.Leaves {
		cur := f.Hash
		for _, s := range f.Path {
			if s.Side == "G" {
				cur = pair(s.Hash, cur)
			} else {
				cur = pair(cur, s.Hash)
			}
		}
		if a, ok := anchors[f.Anchor]; !ok || a.Root != cur {
			t.Errorf("%s: leaf %s does not lead to the root of %s", name, f.ID, f.Anchor)
		}
		leaves[f.Hash] = true
	}
	for _, a := range b.Anchors {
		k, ok := tokens[a.Token]
		if !ok {
			t.Errorf("%s: anchor %s has no token", name, a.ID)
			continue
		}
		tok, err := timestamp.Open(k.DER)
		if err != nil || !tok.SignatureOK || tok.Imprint != a.Root || k.Covers != a.Root || tok.Serial != k.Serial {
			t.Errorf("%s: token %s does not cover the root of %s (%v)", name, k.ID, a.ID, err)
		}
		if a.Ledger <= 0 || trust.AccountOn(strings.TrimPrefix(a.Network, "stellar-"), b.Issuer.Accounts[0].ID) == nil {
			t.Errorf("%s: anchor %s: ledger %d, account %+v", name, a.ID, a.Ledger, b.Issuer.Accounts)
		}
	}
	for _, d := range b.Documents {
		if d.Kind != bloc.DocReceipt && !leaves[d.SHA256] {
			t.Errorf("%s: document %s is the leaf of nothing", name, d.ID)
		}
	}
	back := map[string]string{}
	for legacyKind, kind := range stageKinds {
		back[kind] = legacyKind
	}
	leafOf := map[string]string{}
	for _, f := range b.Leaves {
		leafOf[f.ID] = f.Hash
	}
	for _, st := range b.Stages {
		fields := map[string]string{}
		for _, f := range st.Facts {
			fields[f.Name] = f.Value
		}
		res, err := evidence.Compute(back[st.Kind], fields)
		if err != nil || res.LeafHash != leafOf[st.ID] {
			t.Errorf("%s: stage %s (%s) does not hash to its leaf: %v", name, st.ID, st.Kind, err)
		}
	}
	if d := b.Decision; d != nil {
		if res, err := signature.Verify(d.Key, d.Signature, string(d.Message)); err != nil || !res.Valid {
			t.Errorf("%s: the decision signature does not verify: %v", name, err)
		}
	}
	if len(b.Unknown) != 0 {
		t.Errorf("%s: unknown lines %q", name, b.Unknown)
	}
}

// convert builds a block from a proof dossier in the format issued until now.
func convert(t *testing.T, dir string) string {
	t.Helper()
	var proofPath string
	sums := map[string]string{} // sha256 → file
	sizes := map[string]int64{}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		sums[h], sizes[h] = p, int64(len(data))
		if n := strings.ToLower(d.Name()); n == "proof.pdf" || strings.HasPrefix(n, "proof-") {
			proofPath = p
		}
		return nil
	})
	if proofPath == "" {
		t.Fatalf("no proof dossier in %s", dir)
	}
	data, _ := os.ReadFile(proofPath)
	doc, err := pdftext.ReadFile(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	p := legacy.Parse(doc)
	b := &bloc.Block{Product: bloc.ProductMail, Reference: p.Reference}
	if p.Product == legacy.ProductERE {
		b.Product = bloc.ProductERE
	}
	if s, err := seal.Verify(data, seal.MailStone(), time.Now()); err == nil && s.Cert != nil {
		sum := sha256.Sum256(s.Cert.Raw)
		b.Issuer.SealSHA256 = hex.EncodeToString(sum[:])
		b.Generated = s.SignedAt
	}

	stageOf := map[string]string{} // leaf → stage id
	content := ""
	for i, st := range p.Stages {
		id := "E" + string(rune('1'+i))
		stage := bloc.Stage{ID: id, Kind: stageKinds[st.Kind]}
		var names []string
		for n := range st.Fields {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v := st.Fields[n]
			if n != evidence.FieldSubject {
				v = strings.Join(strings.Fields(v), "")
			}
			stage.Facts = append(stage.Facts, bloc.Fact{Name: n, Value: v})
		}
		b.Stages = append(b.Stages, stage)
		stageOf[st.LeafHash] = id
		if st.Kind == evidence.StageContent {
			content = strings.Join(strings.Fields(st.Fields[evidence.FieldContentHash]), "")
		}
		if st.Kind == evidence.StageDecision && p.Decision != nil {
			sig := strings.Join(strings.Fields(st.Fields[evidence.FieldSignature]), "")
			for _, key := range p.Decision.KeyCandidatesB64 {
				if res, err := signature.Verify(key, sig, p.Decision.Message); err == nil && res.Valid {
					b.Decision = &bloc.Decision{Stage: id, Key: key, Signature: sig, Message: []byte(p.Decision.Message)}
				}
			}
		}
	}

	roots := map[string]string{} // root → anchor id
	seen := map[string]bool{}
	attachments := 0
	ledger := &stellar.Client{}
	for _, inc := range p.Inclusions {
		d := inc.Data
		root := strings.ToLower(d.RootHash)
		if roots[root] == "" {
			id := "A" + string(rune('1'+len(roots)))
			roots[root] = id
			network := "stellar-" + trust.NormalizeNetwork(d.Blockchain.Network)
			a := bloc.Anchor{ID: id, Root: root, Network: network, Transaction: strings.ToLower(d.Blockchain.TxHash)}
			tx, err := ledger.Transaction(context.Background(), trust.NormalizeNetwork(d.Blockchain.Network), a.Transaction)
			if err != nil {
				t.Fatalf("ledger: %v", err)
			}
			a.Ledger = tx.Ledger
			b.Anchors = append(b.Anchors, a)
			if len(b.Issuer.Accounts) == 0 {
				b.Issuer.Accounts = []bloc.Account{{Network: network, ID: tx.Account}}
			}
		}
		for _, leaf := range d.Leaves {
			h := strings.ToLower(leaf.LeafHash)
			if seen[h] {
				continue
			}
			seen[h] = true
			f := bloc.Leaf{Hash: h, Anchor: roots[root]}
			for _, n := range leaf.MerklePath {
				side := "D"
				if n.Position == "LEFT" {
					side = "G"
				}
				f.Path = append(f.Path, bloc.Step{Side: side, Hash: strings.ToLower(n.SiblingHash)})
			}
			switch {
			case stageOf[h] != "":
				f.ID, f.Kind = stageOf[h], bloc.LeafStage
			case leaf.EntityType == "email":
				f.ID, f.Kind = "C", bloc.LeafContent
				content = h
			default:
				attachments++
				f.ID, f.Kind = "P"+string(rune('0'+attachments)), bloc.LeafAttachment
				b.Documents = append(b.Documents, bloc.Document{ID: f.ID, Kind: bloc.DocAttachment, SHA256: h, Size: sizes[h], Name: filepath.Base(sums[h])})
			}
			b.Leaves = append(b.Leaves, f)
		}
	}
	docs := []bloc.Document{{ID: "C", Kind: bloc.DocContent, SHA256: content, Size: sizes[content]}}
	for h, path := range sums {
		if strings.Contains(strings.ToLower(filepath.Base(path)), "rece") {
			docs = append(docs, bloc.Document{ID: "R", Kind: bloc.DocReceipt, SHA256: h, Size: sizes[h]})
		}
	}
	b.Documents = append(docs, b.Documents...)

	for i, k := range p.Tokens {
		tok, err := timestamp.Open(k.DER)
		if err != nil {
			t.Fatal(err)
		}
		id := "T" + string(rune('1'+i))
		class, _ := trust.ClassifyTimestamp(tok.Signer, tok.Carried, tok.Time)
		b.Tokens = append(b.Tokens, bloc.Token{ID: id, Covers: tok.Imprint, Serial: tok.Serial, Qualified: class == trust.TimestampQualified, DER: k.DER})
		for j := range b.Anchors {
			if b.Anchors[j].Root == tok.Imprint {
				b.Anchors[j].Token = id
			}
		}
	}
	text, err := b.Text()
	if err != nil {
		t.Fatal(err)
	}
	return text
}
