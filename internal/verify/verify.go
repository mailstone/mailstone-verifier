// Package verify runs the whole verification of a MailStone proof from the
// files a user hands over: the proof dossier, and any of the documents it
// covers (the content proof, attachments, the deposit receipt).
//
// The proof dossier is the reference. Every other file is looked up in it by
// its SHA-256; a file the proof does not know is reported, never ignored.
// From there each check is a recomputation: facts to leaf, leaf to Merkle
// root, root to timestamp token, signed message to signature. Nothing is
// taken from the page on trust.
//
// Two questions are answered separately. Integrity: the files are the ones
// that were timestamped and anchored. Origin: the proof was issued by
// MailStone, which rests on the trust anchors of package trust (the seal,
// the anchoring accounts, the timestamping authorities) and not on anything
// the document says of itself.
package verify

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mailstone-verifier/internal/anchorevidence"
	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/merkle"
	"mailstone-verifier/internal/pdfattach"
	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/signature"
	"mailstone-verifier/internal/stellar"
	"mailstone-verifier/internal/timestamp"
	"mailstone-verifier/internal/trust"
)

// Status of a check or of a file.
const (
	OK   = "ok"
	Fail = "fail"
	Info = "info" // nothing wrong, something the reader should know
)

// Verdict of a whole run, on integrity.
const (
	VerdictConforming    = "conforming"     // every check passed
	VerdictNonConforming = "non-conforming" // at least one check failed
	VerdictNothing       = "nothing"        // the proof holds nothing verifiable yet
)

// Origin of the proof.
const (
	OriginEstablished    = "established"     // issued by MailStone
	OriginNotEstablished = "not-established" // nothing wrong found, but not attributable to MailStone
)

// Role of a file in a proof.
const (
	RoleProof        = "proof"
	RoleContentProof = "content-proof"
	RoleAttachment   = "attachment"
	RoleReceipt      = "receipt"
	RoleData         = "verification-data" // the block of the dossier, extracted from it and handed over as a file
	RoleAnchor       = "anchor-evidence"   // Stellar anchor evidence handed over as a file (export of proofs)
	RoleUnknown      = "unknown"
)

// Format of the proof dossier.
const FormatLegacy = "legacy" // values read back from the printed text

// Check is one verification step and its outcome.
type Check struct {
	Code    string `json:"code"`    // stable identifier, e.g. "merkle.path"
	Status  string `json:"status"`  // OK, Fail or Info
	Subject string `json:"subject"` // what was checked (a file, a stage, a root…)
	Detail  string `json:"detail"`  // what was found

	subject, detail T
}

// Seal is what was found of the electronic seal of a PDF.
type Seal struct {
	State        string `json:"state"`   // "absent", "intact" or "broken"
	Trusted      bool   `json:"trusted"` // intact, and applied with MailStone's certificate
	Signer       string `json:"signer,omitempty"`
	Organisation string `json:"organisation,omitempty"`
	Authority    string `json:"authority,omitempty"`
	SignedAt     string `json:"signedAt,omitempty"`
	ValidUntil   string `json:"validUntil,omitempty"`
	Expired      bool   `json:"expired,omitempty"`
}

// File is one file handed over and what the proof says about it.
type File struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Role   string `json:"role"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Seal   *Seal  `json:"seal,omitempty"`
	// For a file that is a leaf of an anchored batch: the chain that dates it.
	Root        string `json:"root,omitempty"`
	Transaction string `json:"transaction,omitempty"`
	Network     string `json:"network,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"` // date carried by the token over Root

	detail T
}

// Anchoring is one anchored batch the proof refers to: a Merkle root, the
// token that dates it and the transaction that carries it.
type Anchoring struct {
	Root        string `json:"root"`
	Network     string `json:"network"`
	Transaction string `json:"transaction"`
	// Timestamp token over the root.
	TokenTime      string `json:"tokenTime,omitempty"`
	TokenSerial    string `json:"tokenSerial,omitempty"`
	TokenSigner    string `json:"tokenSigner,omitempty"`
	TokenClass     string `json:"tokenClass,omitempty"` // trust.Timestamp*
	TokenAuthority string `json:"tokenAuthority,omitempty"`
	// Ledger: "not-consulted", "confirmed", "not-found", "mismatch",
	// "foreign-account" or "error".
	Ledger       string `json:"ledger"`
	LedgerNumber int64  `json:"ledgerNumber,omitempty"`
	LedgerTime   string `json:"ledgerTime,omitempty"`
	Account      string `json:"account,omitempty"`
	Source       string `json:"source,omitempty"`
	// Evidence is the outcome of the anchor evidence, verified without the
	// network: "absent", "verified", "foreign-account", "outdated-list",
	// "newer-format" or "failed". When verified, LedgerNumber, LedgerTime and Account are
	// those the evidence proves.
	Evidence string `json:"evidence"`
	// EvidenceFrom: "dossier" (carried by the sealed proof dossier) or the
	// name of the file handed over.
	EvidenceFrom string   `json:"evidenceFrom,omitempty"`
	Validators   []string `json:"validators,omitempty"` // organisations whose validator signed the ledger
	Threshold    int      `json:"threshold,omitempty"`  // organisations required for that ledger
	TopTier      int      `json:"topTier,omitempty"`    // organisations of the validator list for that ledger

	tokenTime time.Time
}

// Missing is a document of the proof that was not handed over.
type Missing struct {
	Role   string `json:"role"`
	SHA256 string `json:"sha256"`
}

// Report is the outcome of a run.
type Report struct {
	Language  string `json:"language"`
	Format    string `json:"format"`
	Product   string `json:"product"`
	Reference string `json:"reference"`

	Verdict     string   `json:"verdict"`
	Origin      string   `json:"origin"`
	Environment string   `json:"environment"` // trust.Production, trust.Test or ""
	Headline    string   `json:"headline"`
	Explanation []string `json:"explanation"`

	Documents int       `json:"documents"` // documents the proof covers
	Verified  int       `json:"verified"`  // of which handed over and identical
	Missing   []Missing `json:"missing,omitempty"`

	Files      []File      `json:"files"`
	Anchorings []Anchoring `json:"anchorings"`
	Checks     []Check     `json:"checks"`
	// Steps is the detailed record: every operation with its complete
	// values, for an expert who wants to redo the verification by hand.
	Steps []Step   `json:"steps"`
	Notes []string `json:"notes,omitempty"`

	// Export is set when the run verified an export of proofs.
	Export *ExportSummary `json:"export,omitempty"`

	LedgerConsulted bool      `json:"ledgerConsulted"`
	Started         time.Time `json:"started"`
	Finished        time.Time `json:"finished"`

	headline    T
	explanation []T
}

func (r *Report) add(code, status string, subject, detail T) {
	r.Checks = append(r.Checks, Check{Code: code, Status: status, subject: subject, detail: detail})
}

// Localize renders every text of the report in lang (EN or FR). It can be
// called again with another language.
func (r *Report) Localize(lang string) *Report {
	if lang != FR {
		lang = EN
	}
	r.Language = lang
	for i := range r.Checks {
		r.Checks[i].Subject, r.Checks[i].Detail = r.Checks[i].subject.In(lang), r.Checks[i].detail.In(lang)
	}
	for i := range r.Files {
		r.Files[i].Detail = r.Files[i].detail.In(lang)
	}
	for i := range r.Steps {
		r.Steps[i].Title, r.Steps[i].Method = r.Steps[i].title.In(lang), r.Steps[i].method.In(lang)
	}
	r.Headline = r.headline.In(lang)
	r.Explanation = r.Explanation[:0]
	for _, t := range r.explanation {
		r.Explanation = append(r.Explanation, t.In(lang))
	}
	return r
}

// Failed reports whether any check or file failed.
func (r *Report) Failed() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return true
		}
	}
	for _, f := range r.Files {
		if f.Status == Fail {
			return true
		}
	}
	return false
}

// Ledger gives access to anchoring transactions. *stellar.Client is one.
type Ledger interface {
	Transaction(ctx context.Context, network, hash string) (*stellar.Transaction, error)
}

// Options of a run.
type Options struct {
	// Ledger, when set, is consulted for every anchoring transaction. Left
	// nil, the tool stays off the network and the anchoring is the one the
	// document states.
	Ledger Ledger
	// Now is the date of the run (time.Now when zero).
	Now time.Time
}

// Input is one file as the engine sees it: its name, its SHA-256 and, when it
// is a readable PDF, its text and its seal.
type Input struct {
	Path   string
	Size   int64
	SHA256 string
	Doc    *pdftext.Document // nil when the file is not a readable PDF
	Seal   *seal.Result      // nil when the seal was not examined
	// Attached is the content of the file mailstone-preuve.txt attached to
	// the PDF, nil when there is none.
	Attached []byte
	// Anchors is the Stellar anchor evidence the file holds: the private
	// stream of a PDF, or the whole of a file that is one. AnchorsErr is
	// set when the file holds one that cannot be read.
	Anchors    *anchorevidence.Bundle
	AnchorsErr error
}

// Run verifies the files at paths. Exactly one of them must be a proof
// document; the order does not matter.
func Run(paths []string, opt Options) (*Report, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no file given")
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	started := time.Now()
	paths, err := expand(paths)
	if err != nil {
		return nil, err
	}
	// An export of proofs is verified row by row, from the archive alone;
	// the other files are looked up in it.
	for i, p := range paths {
		if isExport(p) {
			rest := append(append([]string{}, paths[:i]...), paths[i+1:]...)
			for _, o := range rest {
				if isExport(o) {
					return nil, ErrSeveralExports
				}
			}
			return runExport(p, rest, opt, started)
		}
	}
	var ins []Input
	same := map[string]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(p), err)
		}
		sum := sha256.Sum256(b)
		in := Input{Path: p, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
		if same[in.SHA256] {
			continue // a second copy of a file already handed over
		}
		same[in.SHA256] = true
		if doc, err := pdftext.Read(bytes.NewReader(b), int64(len(b))); err == nil {
			in.Doc = doc
			if s, err := seal.Verify(b, seal.MailStone(), opt.Now); err == nil {
				in.Seal = s
			}
			if att, err := pdfattach.Find(b, bloc.FileName); err == nil {
				in.Attached = att
			}
			if raw, err := pdfattach.CatalogStream(b, anchorevidence.CatalogKey); err != nil {
				in.AnchorsErr = err
			} else if raw != nil {
				in.Anchors, in.AnchorsErr = anchorevidence.ParseBundle(raw)
			}
		} else if looksLikeEvidence(b) {
			in.Anchors, in.AnchorsErr = anchorevidence.ParseBundle(b)
		}
		ins = append(ins, in)
	}
	r, err := RunInputs(ins, opt)
	if r != nil {
		r.Started = started
	}
	return r, err
}

// looksLikeEvidence tells an anchor evidence file (JSON, gzip-compressed or
// not) from any other file handed over, without decoding it.
func looksLikeEvidence(b []byte) bool {
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return false
		}
		head := make([]byte, 512)
		n, _ := io.ReadFull(zr, head)
		b = head[:n]
	}
	if len(b) > 512 {
		b = b[:512]
	}
	// Every version of the format, and the bundle of several evidence.
	return bytes.Contains(b, []byte(`"mailstone-stellar-anchor/`)) || bytes.Contains(b, []byte(`"`+anchorevidence.BundleFormat))
}

// maxFiles bounds what one run reads: a folder dropped by mistake (a home
// directory) must not be hashed whole.
const maxFiles = 200

// expand replaces each directory by the regular files under it, so that a
// folder holding a proof and its files can be handed over as it is. Hidden
// files are skipped.
func expand(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(p), err)
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if strings.HasPrefix(d.Name(), ".") && path != p {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				out = append(out, path)
				if len(out) > maxFiles {
					return fmt.Errorf("more than %d files", maxFiles)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("cannot read folder %s: %w", filepath.Base(p), err)
		}
	}
	// The same file named twice (a folder and one of its files) counts once.
	seen := map[string]bool{}
	uniq := out[:0]
	for _, p := range out {
		key := p
		if abs, err := filepath.Abs(p); err == nil {
			key = abs
		}
		if !seen[key] {
			seen[key] = true
			uniq = append(uniq, p)
		}
	}
	out = uniq
	if len(out) == 0 {
		return nil, fmt.Errorf("no file given")
	}
	return out, nil
}

// RunInputs verifies files already read. It is Run without the file system.
func RunInputs(ins []Input, opt Options) (*Report, error) {
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	// The proof dossier is the PDF that carries Merkle proofs, event facts
	// or timestamp tokens. A registered delivery downloaded before anything
	// was anchored carries none of them yet: it is recognised by its audit
	// journal, and only when no other file qualifies.
	proofIdx, proofs, emptyIdx := -1, 0, -1
	var proof, empty *legacy.Proof
	var block *blockRead
	for i, in := range ins {
		if in.Doc == nil {
			continue
		}
		// A dossier that carries a mailstone-preuve block is read from it,
		// never from its printed pages.
		if br := readBlock(in); br != nil {
			proofs++
			if proofIdx < 0 {
				proofIdx, block = i, br
			}
			continue
		}
		p := legacy.Parse(in.Doc)
		switch {
		case len(p.Inclusions) > 0 || len(p.Stages) > 0 || len(p.Tokens) > 0:
			proofs++
			if proofIdx < 0 {
				proofIdx, proof = i, p
			}
		case p.Journal && p.Reference != "" && emptyIdx < 0:
			emptyIdx, empty = i, p
		}
	}
	if proofs == 0 && empty != nil {
		proofIdx, proof, proofs = emptyIdx, empty, 1
	}
	switch {
	case proofs == 0:
		return nil, ErrNoProof
	case proofs > 1:
		return nil, ErrSeveralProofs
	}
	format := FormatLegacy
	if block != nil {
		if block.block == nil {
			return nil, block.err()
		}
		format, proof = FormatBlock, proofOfBlock(block.block)
	}

	r := &Report{Format: format, Product: proof.Product, Reference: proof.Reference, Notes: proof.Notes, Started: opt.Now,
		// Never nil: the report is read as JSON by the page and by scripts.
		Files: []File{}, Anchorings: []Anchoring{}, Checks: []Check{}, Steps: []Step{}, Explanation: []string{}}
	v := &legacyRun{r: r, proof: proof, proofDoc: ins[proofIdx].Doc, opt: opt}
	v.carried, v.carriedErr = ins[proofIdx].Anchors, ins[proofIdx].AnchorsErr
	if block != nil {
		v.block = block.block
		v.blockLines, _ = block.block.Lines()
		sum := sha256.Sum256([]byte(strings.Join(v.blockLines, "\n") + "\n"))
		v.blockSum = hex.EncodeToString(sum[:])
		v.proofName = filepath.Base(ins[proofIdx].Path)
		v.blockReading(block)
	}
	v.reading()
	v.inclusions()
	v.stages()
	v.tokens()
	v.decision()

	pf := File{Path: ins[proofIdx].Path, Name: filepath.Base(ins[proofIdx].Path), Size: ins[proofIdx].Size, SHA256: ins[proofIdx].SHA256,
		Role: RoleProof, Status: Info, detail: m("file.proof")}
	if v.block != nil {
		pf.detail = m("file.proof.block")
	}
	v.sealOf(&pf, ins[proofIdx].Seal)
	r.Files = append(r.Files, pf)
	v.sealStep(pf, ins[proofIdx].Seal)
	for i, in := range ins {
		if i != proofIdx {
			if in.Doc == nil && (in.Anchors != nil || in.AnchorsErr != nil) {
				// Placed once the anchorings are known (evidence()).
				f := File{Path: in.Path, Name: filepath.Base(in.Path), Size: in.Size, SHA256: in.SHA256, Role: RoleAnchor, Status: Info}
				if in.AnchorsErr != nil {
					f.Status, f.detail = Fail, m("file.anchor.unreadable", in.AnchorsErr.Error())
				} else {
					v.handed = append(v.handed, handedEvidence{file: len(r.Files), bundle: in.Anchors})
				}
				r.Files = append(r.Files, f)
				v.fileStep(f)
				continue
			}
			f := v.file(in)
			v.sealOf(&f, in.Seal)
			r.Files = append(r.Files, f)
			v.fileStep(f)
			v.sealStep(f, in.Seal)
		}
	}
	v.ledger()
	if v.block != nil {
		v.declared(ins[proofIdx].Seal)
	}
	v.coverage()
	v.conclude(ins[proofIdx].Seal)
	orderSteps(r)
	r.Finished = time.Now()
	return r.Localize(EN), nil
}

// Errors of Run that the caller turns into a message for the user.
var (
	ErrNoProof        = errors.New("none of the files is a MailStone proof dossier")
	ErrSeveralProofs  = errors.New("several proof dossiers were given: verify one proof at a time")
	ErrSeveralExports = errors.New("several exports of proofs were given: verify one export at a time")
	ErrNewerFormat    = errors.New("this proof dossier is in a newer format than this version reads: update MailStone Verifier")
)

type legacyRun struct {
	r     *Report
	proof *legacy.Proof
	// block is set for a dossier read from its mailstone-preuve block; proof
	// then restates it (proofOfBlock).
	block      *bloc.Block
	blockLines []string
	blockSum   string // SHA-256 of the block as its attached file holds it
	proofName  string // file name of the dossier
	proofDoc   *pdftext.Document
	opt        Options

	leaves        map[string]*leafRef  // leaf hash → where it is anchored
	rootOK        map[string]bool      // root → every path to it recomputed
	tokenOn       map[string]string    // hash covered by a valid token → token date
	tokens_       map[string]*tokenRef // hash covered by a valid token → that token
	unknownTSA    bool
	internalTSA   bool
	recognisedTSA bool // a token comes from a unit recognised by the issuer of its certificate

	// Anchor evidence: the one the proof dossier carries, and the files
	// handed over (index in r.Files → their content).
	carried     *anchorevidence.Bundle
	carriedErr  error
	handed      []handedEvidence
	outdated    bool // an evidence needs a validator list newer than this version's
	newerFormat bool // an evidence is in a version of its format this version does not know

	foreignAccount bool // an anchoring was sent by an account that is not MailStone's
	unknownNetwork bool
	contentSum     string // registered delivery: SHA-256 of the content proof
	depositLeaf    string
}

type handedEvidence struct {
	file   int // index in r.Files
	bundle *anchorevidence.Bundle
	used   int // anchorings of the proof it served
	failed bool
}

type tokenRef struct {
	tok       *timestamp.Token
	class     string
	authority string
}

type leafRef struct {
	entity string
	root   string
	tx     string
	net    string
	ok     bool
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

// reading reports what could not be read from the page.
func (v *legacyRun) reading() {
	if v.block != nil {
		return // nothing is read from the printed text: see blockReading
	}
	if v.proofDoc.Unmapped > 0 {
		v.r.add("read.text", Fail, m("s.proof"), m("read.text.fail", v.proofDoc.Unmapped))
	} else {
		v.r.add("read.text", OK, m("s.proof"), m("read.text.ok", v.proofDoc.Pages))
	}
	for _, n := range v.proof.Notes {
		v.r.add("read.incident", Info, m("s.proof"), m("read.incident", n))
	}
}

// inclusions recomputes every printed Merkle path up to its root.
func (v *legacyRun) inclusions() {
	v.leaves, v.rootOK = map[string]*leafRef{}, map[string]bool{}
	for _, inc := range v.proof.Inclusions {
		d := inc.Data
		root := strings.ToLower(d.RootHash)
		if _, seen := v.rootOK[root]; !seen {
			v.rootOK[root] = true
		}
		for _, leaf := range d.Leaves {
			h := strings.ToLower(leaf.LeafHash)
			if prev, dup := v.leaves[h]; dup && prev.root == root {
				continue // the same proof printed twice
			}
			res, err := merkle.VerifyHash(h, &d)
			ok := err == nil && res != nil && res.Success
			var path []struct{ position, sibling string }
			for _, n := range leaf.MerklePath {
				path = append(path, struct{ position, sibling string }{n.Position, n.SiblingHash})
			}
			values, redo, got := climb(h, path)
			values = append(values, val("root.computed", got), val("root.stated", root))
			if v.block == nil {
				// The block gives the path itself, not a position in the batch.
				values = append(values, val("leaf.index", leaf.LeafIndex), val("batch.leaf_count", d.LeafCount))
			}
			values = append(values, val("anchoring.network", d.Blockchain.Network), val("anchoring.transaction", d.Blockchain.TxHash))
			if len(path) == 0 {
				redo = []string{"# a batch of one leaf: the leaf is the root"}
			}
			status := OK
			if !ok {
				status = Fail
			}
			v.r.step("merkle.path", status, m("st.merkle", leafKind(leaf.EntityType)), m("st.merkle.how"), values, redo...)
			v.leaves[h] = &leafRef{entity: leaf.EntityType, root: root, tx: d.Blockchain.TxHash, net: d.Blockchain.Network, ok: ok}
			if ok {
				v.r.add("merkle.path", OK, m("s.leaf", short(h)), m("merkle.ok", leafKind(leaf.EntityType), short(root), len(leaf.MerklePath)))
			} else {
				v.rootOK[root] = false
				v.r.add("merkle.path", Fail, m("s.leaf", short(h)), m("merkle.fail", short(root)))
			}
		}
	}
}

// stages recomputes the leaf of every registered-delivery event from the
// facts printed for it, and requires that leaf to be anchored.
func (v *legacyRun) stages() {
	for _, st := range v.proof.Stages {
		subject := m("s.event", m("stage."+st.Kind))
		res, err := evidence.Compute(st.Kind, st.Fields)
		// A presentation is dated by the sending service, sometimes to the
		// nanosecond, while the platform records microseconds: the dossier
		// then states the instant without its last three digits. They are
		// searched for — a thousand candidates, all within the stated
		// microsecond — and the leaf must be the hash of one of them.
		refined := ""
		if err == nil && strings.ToLower(res.LeafHash) != st.LeafHash {
			if fields, hashed, full := subMicrosecond(st); full != nil {
				st.Fields, res, refined = fields, full, hashed
			}
		}
		v.stageStep(st, res, err)
		switch {
		case errors.Is(err, evidence.ErrNewerFormat):
			// Sealed in a version of the leaf this version does not know:
			// nothing is wrong with the document, the leaf cannot be
			// recomputed here. Its anchoring is still checked below.
			v.r.add("event.leaf", Info, subject, m("event.newer", st.Fields[evidence.FieldFormat]))
		case err != nil:
			v.r.add("event.leaf", Fail, subject, m("event.hash.err", err.Error()))
		case strings.ToLower(res.LeafHash) != st.LeafHash:
			v.r.add("event.leaf", Fail, subject, m("event.hash.fail", short(res.LeafHash), short(st.LeafHash)))
		case refined != "":
			v.r.add("event.leaf", OK, subject, m("event.hash.refined", short(st.LeafHash), refined))
		default:
			v.r.add("event.leaf", OK, subject, m("event.hash.ok", short(st.LeafHash), len(st.Fields)))
		}
		if ref, ok := v.leaves[st.LeafHash]; !ok {
			v.r.add("event.anchored", Fail, subject, m("event.anchor.none", short(st.LeafHash)))
		} else if !ref.ok {
			v.r.add("event.anchored", Fail, subject, m("event.anchor.broken", short(st.LeafHash)))
		}
		switch st.Kind {
		case evidence.StageContent:
			v.contentSum = strings.ToLower(strings.Join(strings.Fields(st.Fields[evidence.FieldContentHash]), ""))
		case evidence.StageDeposit:
			v.depositLeaf = st.LeafHash
		}
	}
}

// tokens checks every printed timestamp token and ties each anchored root to
// the token that dates it.
func (v *legacyRun) tokens() {
	v.tokenOn, v.tokens_ = map[string]string{}, map[string]*tokenRef{}
	for _, t := range v.proof.Tokens {
		tok, err := timestamp.Open(t.DER)
		if err != nil {
			v.r.add("timestamp.token", Fail, m("s.tokenAt", t.Page), m("token.decode", err.Error()))
			continue
		}
		subject := m("s.token", tok.Serial)
		if !tok.SignatureOK {
			v.r.add("timestamp.token", Fail, subject, m("token.signature", tok.Note))
			continue
		}
		h := strings.ToLower(tok.Imprint)
		_, isRoot := v.rootOK[h]
		_, isLeaf := v.leaves[h]
		if !isRoot && !isLeaf {
			v.r.add("timestamp.token", Fail, subject, m("token.foreign", short(h)))
			continue
		}
		ref := &tokenRef{tok: tok}
		ref.class, ref.authority = trust.ClassifyTimestamp(tok.Signer, tok.Carried, tok.Time)
		date := tok.Time.Format("2006-01-02 15:04:05 MST")
		v.tokenOn[h], v.tokens_[h] = date, ref
		what := m("token.root")
		if !isRoot {
			what = m("token.leaf")
		}
		var who T
		switch ref.class {
		case trust.TimestampQualified:
			who = m("tsa.qualified", ref.authority)
		case trust.TimestampRecognised:
			who, v.recognisedTSA = m("tsa.recognised", tok.Signer.Subject.CommonName, ref.authority), true
		case trust.TimestampInternal:
			who, v.internalTSA = m("tsa.internal"), true
		default:
			who, v.unknownTSA = m("tsa.unknown"), true
		}
		v.r.add("timestamp.token", OK, subject, m("token.ok", tok.Signer.Subject.CommonName, what, short(h), date, who))
		v.tokenStep(t.DER, tok, ref, isRoot)
	}
	var roots []string
	for root := range v.rootOK {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	for _, root := range roots {
		if v.tokens_[root] != nil {
			continue
		}
		// Older proofs timestamped each leaf instead of the root.
		all := true
		for h, ref := range v.leaves {
			if ref.root == root && v.tokens_[h] == nil {
				all = false
			}
		}
		if !all {
			v.r.add("timestamp.root", Fail, m("s.root", short(root)), m("token.none"))
		}
	}
}

// decision verifies the recipient's signature over the decision message.
//
// The signature is printed twice: in the decision section, and as a fact of
// the decision event once that event is anchored. A bundle downloaded between
// the decision and its anchoring has only the first; the signature is then
// verified all the same, and the missing anchoring is reported.
func (v *legacyRun) decision() {
	subject := m("s.decision")
	staged := ""
	for _, st := range v.proof.Stages {
		if st.Kind == evidence.StageDecision {
			staged = strings.Join(strings.Fields(st.Fields[evidence.FieldSignature]), "")
		}
	}
	d := v.proof.Decision
	if d == nil {
		if staged != "" {
			v.r.add("decision.signature", Fail, subject, m("decision.unprinted"))
		}
		return
	}
	if v.proof.Reference != "" && !strings.Contains(d.Message, "ere_id="+v.proof.Reference+"\n") {
		v.r.add("decision.signature", Fail, subject, m("decision.other"))
		return
	}
	sigs := d.SignatureCandidatesB64
	if staged != "" {
		sigs = []string{staged} // the anchored signature is the one that must verify
	}
	for _, sig := range sigs {
		for _, key := range d.KeyCandidatesB64 {
			if res, err := signature.Verify(key, sig, d.Message); err == nil && res.Valid {
				line := strings.Split(d.Message, "\n")
				v.r.add("decision.signature", OK, subject, m("decision.ok", key, line[2], line[3]))
				v.decisionStep(d.Message, key, sig, OK)
				if staged == "" {
					v.r.add("decision.anchored", Info, subject, m("decision.pending"))
				}
				return
			}
		}
	}
	v.r.add("decision.signature", Fail, subject, m("decision.fail"))
	if len(sigs) > 0 && len(d.KeyCandidatesB64) > 0 {
		v.decisionStep(d.Message, d.KeyCandidatesB64[0], sigs[0], Fail)
	}
}

// file places one handed-over file in the proof.
func (v *legacyRun) file(in Input) File {
	if v.block != nil {
		if f, ok := v.blockFile(in); ok {
			return f
		}
	}
	f := File{Path: in.Path, Name: filepath.Base(in.Path), Size: in.Size, SHA256: in.SHA256, Role: RoleUnknown}
	if len(v.proof.Inclusions) == 0 {
		// Nothing is anchored yet: the proof cannot vouch for any file, and
		// saying "unknown file" would be wrong.
		f.Status, f.detail = Info, m("file.early")
		return f
	}
	if ref, ok := v.leaves[in.SHA256]; ok {
		f.Role = RoleAttachment
		if ref.entity == "email" || in.SHA256 == v.contentSum {
			f.Role = RoleContentProof
		}
		f.Root, f.Transaction, f.Network = ref.root, ref.tx, ref.net
		f.Timestamp = v.tokenOn[ref.root]
		if f.Timestamp == "" {
			f.Timestamp = v.tokenOn[in.SHA256]
		}
		switch {
		case !ref.ok:
			f.Status, f.detail = Fail, m("file.path")
		case f.Timestamp == "":
			f.Status, f.detail = Fail, m("file.untimed")
		default:
			f.Status = OK
			f.detail = m("file.ok", short(ref.root), short(ref.tx), ref.net, f.Timestamp)
		}
		return f
	}
	if in.SHA256 == v.contentSum && v.contentSum != "" {
		f.Role, f.Status = RoleContentProof, Fail
		f.detail = m("file.unanchored")
		return f
	}
	if in.Doc != nil && v.proof.Product == legacy.ProductERE && v.isReceipt(in.Doc) {
		f.Role, f.Status = RoleReceipt, OK
		f.detail = m("file.receipt")
		if v.receiptStated() != "" {
			// It reads as the receipt of this delivery, but the dossier
			// states the fingerprint of the receipt and this is not it.
			f.Status, f.detail = Fail, m("file.receipt.other")
		}
		return f
	}
	f.Status = Fail
	f.detail = m("file.unknown")
	return f
}

// isReceipt reports whether a PDF is the deposit receipt of this delivery:
// it prints the delivery identifier, the content fingerprint and the leaf of
// the deposit event. The receipt is stored at deposit time and is not itself
// a leaf, so it is recognised by what it states.
func (v *legacyRun) isReceipt(doc *pdftext.Document) bool {
	if v.proof.Reference == "" || v.contentSum == "" || v.depositLeaf == "" {
		return false
	}
	text := strings.ToLower(strings.Join(strings.Fields(strings.Join(doc.Text(), "")), ""))
	return strings.Contains(text, v.proof.Reference) && strings.Contains(text, v.contentSum) && strings.Contains(text, v.depositLeaf)
}

// subMicrosecond looks, for a presentation whose stated instant has
// microsecond precision, for the nanoseconds that were hashed: the instant
// stated plus 1 to 999 nanoseconds. It returns the facts with the instant
// that was hashed, that instant, and the recomputation that matches the
// stated leaf; nil when none does. The instant found is within the stated
// microsecond: nothing the dossier says is contradicted, and the leaf is
// shown to be the hash of these very facts.
func subMicrosecond(st legacy.Stage) (map[string]string, string, *evidence.Result) {
	field := map[string]string{evidence.StageDelivery: evidence.FieldDeliveredAt, evidence.StagePresentation: evidence.FieldPresentedAt}[st.Kind]
	if field == "" {
		return nil, "", nil
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(st.Fields[field]))
	if err != nil || at.Nanosecond()%1000 != 0 {
		return nil, "", nil // unreadable, or already stated to the nanosecond
	}
	fields := make(map[string]string, len(st.Fields))
	for k, val := range st.Fields {
		fields[k] = val
	}
	for n := 1; n < 1000; n++ {
		candidate := at.Add(time.Duration(n)).UTC().Format(time.RFC3339Nano)
		fields[field] = candidate
		if res, err := evidence.Compute(st.Kind, fields); err == nil && strings.ToLower(res.LeafHash) == st.LeafHash {
			return fields, candidate, res
		}
	}
	return nil, "", nil
}
