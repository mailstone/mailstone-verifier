// Package verify runs the whole verification of a MailStone proof from the
// files a user hands over: the proof document, and any of the documents it
// covers (the Email PDF, attachments, the deposit receipt).
//
// The proof document is the reference. Every other file is looked up in it by
// its SHA-256; a file the proof does not know is reported, never ignored.
// From there each check is a recomputation: facts to leaf, leaf to Merkle
// root, root to timestamp token, signed message to signature. Nothing is
// taken from the page on trust.
//
// What this package establishes is integrity: the files are the ones that
// were sealed, timestamped and anchored. Establishing who issued the proof
// (seal, anchoring account, timestamping authority) is a separate set of
// checks.
package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/merkle"
	"mailstone-verifier/internal/pdftext"
	"mailstone-verifier/internal/signature"
	"mailstone-verifier/internal/timestamp"
)

// Status of a check or of a file.
const (
	OK   = "ok"
	Fail = "fail"
	Info = "info" // nothing wrong, something the reader should know
)

// Verdict of a whole run.
const (
	VerdictConforming    = "conforming"     // every check passed
	VerdictNonConforming = "non-conforming" // at least one check failed
	VerdictNothing       = "nothing"        // the proof holds nothing verifiable yet
)

// Role of a file in a proof.
const (
	RoleProof      = "proof"
	RoleEmailPDF   = "email-pdf"
	RoleAttachment = "attachment"
	RoleReceipt    = "receipt"
	RoleUnknown    = "unknown"
)

// Format of the proof document.
const FormatLegacy = "legacy" // values read back from the printed text

// Check is one verification step and its outcome.
type Check struct {
	Code    string `json:"code"`    // stable identifier, e.g. "merkle.path"
	Status  string `json:"status"`  // OK, Fail or Info
	Subject string `json:"subject"` // what was checked (a file, a stage, a root…)
	Detail  string `json:"detail"`  // what was found
}

// File is one file handed over and what the proof says about it.
type File struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Role   string `json:"role"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// For a file that is a leaf of an anchored batch: the chain that dates it.
	Root        string `json:"root,omitempty"`
	Transaction string `json:"transaction,omitempty"`
	Network     string `json:"network,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"` // date carried by the token over Root
}

// Report is the outcome of a run.
type Report struct {
	Format    string   `json:"format"`
	Product   string   `json:"product"`
	Reference string   `json:"reference"`
	Files     []File   `json:"files"`
	Checks    []Check  `json:"checks"`
	Notes     []string `json:"notes,omitempty"`
	Verdict   string   `json:"verdict"`
}

func (r *Report) add(code, status, subject, format string, a ...any) {
	r.Checks = append(r.Checks, Check{Code: code, Status: status, Subject: subject, Detail: fmt.Sprintf(format, a...)})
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

// Input is one file as the engine sees it: its name, its SHA-256 and, when it
// is a readable PDF, its text.
type Input struct {
	Path   string
	SHA256 string
	Doc    *pdftext.Document // nil when the file is not a readable PDF
}

// Run verifies the files at paths. Exactly one of them must be a proof
// document; the order does not matter.
func Run(paths []string) (*Report, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no file given")
	}
	var ins []Input
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", filepath.Base(p), err)
		}
		sum := sha256.Sum256(b)
		in := Input{Path: p, SHA256: hex.EncodeToString(sum[:])}
		if doc, err := pdftext.ReadFile(p); err == nil {
			in.Doc = doc
		}
		ins = append(ins, in)
	}
	return RunInputs(ins)
}

// RunInputs verifies files already read. It is Run without the file system.
func RunInputs(ins []Input) (*Report, error) {
	// The proof document is the PDF that carries Merkle proofs, event facts
	// or timestamp tokens. A registered delivery downloaded before anything
	// was anchored carries none of them yet: it is recognised by its audit
	// journal, and only when no other file qualifies.
	proofIdx, proofs, emptyIdx := -1, 0, -1
	var proof, empty *legacy.Proof
	for i, in := range ins {
		if in.Doc == nil {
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

	r := &Report{Format: FormatLegacy, Product: proof.Product, Reference: proof.Reference, Notes: proof.Notes}
	v := &legacyRun{r: r, proof: proof, proofDoc: ins[proofIdx].Doc}
	v.reading()
	v.inclusions()
	v.stages()
	v.tokens()
	v.decision()

	r.Files = append(r.Files, File{Path: ins[proofIdx].Path, Name: filepath.Base(ins[proofIdx].Path), SHA256: ins[proofIdx].SHA256,
		Role: RoleProof, Status: Info, Detail: "proof document (legacy format: values read back from the printed text)"})
	for i, in := range ins {
		if i != proofIdx {
			r.Files = append(r.Files, v.file(in))
		}
	}

	switch {
	case r.Failed():
		r.Verdict = VerdictNonConforming
	case len(proof.Inclusions) == 0:
		r.Verdict = VerdictNothing
		r.add("proof.empty", Info, "proof document", "nothing is anchored yet in this document: download it again once the delivery has been timestamped and anchored")
	default:
		r.Verdict = VerdictConforming
	}
	return r, nil
}

// Errors of Run that the caller turns into a message for the user.
var (
	ErrNoProof       = fmt.Errorf("none of the files is a MailStone proof document")
	ErrSeveralProofs = fmt.Errorf("several proof documents were given: verify one proof at a time")
)

type legacyRun struct {
	r        *Report
	proof    *legacy.Proof
	proofDoc *pdftext.Document

	leaves      map[string]*leafRef // leaf hash → where it is anchored
	rootOK      map[string]bool     // root → every path to it recomputed
	tokenOn     map[string]string   // hash covered by a valid token → token date
	contentSum  string              // registered delivery: SHA-256 of the Email PDF
	depositLeaf string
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
	if v.proofDoc.Unmapped > 0 {
		v.r.add("read.text", Fail, "proof document", "%d character(s) could not be decoded: values containing them are unreliable", v.proofDoc.Unmapped)
	} else {
		v.r.add("read.text", OK, "proof document", "text read without loss (%d pages)", v.proofDoc.Pages)
	}
	for _, n := range v.proof.Notes {
		v.r.add("read.incident", Info, "proof document", "%s", n)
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
			v.leaves[h] = &leafRef{entity: leaf.EntityType, root: root, tx: d.Blockchain.TxHash, net: d.Blockchain.Network, ok: ok}
			if ok {
				v.r.add("merkle.path", OK, "leaf "+short(h), "%s leaf leads to root %s (%d step(s))", leaf.EntityType, short(root), len(leaf.MerklePath))
			} else {
				v.rootOK[root] = false
				v.r.add("merkle.path", Fail, "leaf "+short(h), "the printed path does not lead to root %s", short(root))
			}
		}
	}
}

// stages recomputes the leaf of every registered-delivery event from the
// facts printed for it, and requires that leaf to be anchored.
func (v *legacyRun) stages() {
	for _, st := range v.proof.Stages {
		subject := "event " + st.Kind
		res, err := evidence.Compute(st.Kind, st.Fields)
		switch {
		case err != nil:
			v.r.add("event.leaf", Fail, subject, "facts cannot be hashed: %v", err)
		case strings.ToLower(res.LeafHash) != st.LeafHash:
			v.r.add("event.leaf", Fail, subject, "the printed facts hash to %s, the document states %s", short(res.LeafHash), short(st.LeafHash))
		default:
			v.r.add("event.leaf", OK, subject, "leaf %s recomputed from its %d printed fact(s)", short(st.LeafHash), len(st.Fields))
		}
		if ref, ok := v.leaves[st.LeafHash]; !ok {
			v.r.add("event.anchored", Fail, subject, "no Merkle proof is printed for leaf %s", short(st.LeafHash))
		} else if !ref.ok {
			v.r.add("event.anchored", Fail, subject, "the Merkle proof of leaf %s does not hold", short(st.LeafHash))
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
	v.tokenOn = map[string]string{}
	covered := map[string]bool{}
	for _, t := range v.proof.Tokens {
		res, err := timestamp.ParseTimestamp(t.DER)
		if err != nil || res == nil {
			v.r.add("timestamp.token", Fail, fmt.Sprintf("token (page %d)", t.Page), "cannot be decoded: %v", err)
			continue
		}
		h := strings.ToLower(res.TimestampedHash)
		subject := "token " + res.SerialNumber
		if !res.SignatureVerified {
			v.r.add("timestamp.token", Fail, subject, "signature does not verify (%s)", res.Error)
			continue
		}
		_, isRoot := v.rootOK[h]
		_, isLeaf := v.leaves[h]
		if !isRoot && !isLeaf {
			v.r.add("timestamp.token", Fail, subject, "covers %s, which is neither a root nor a leaf of this proof", short(h))
			continue
		}
		v.tokenOn[h] = res.DateTime
		covered[h] = true
		what := "root"
		if !isRoot {
			what = "leaf"
		}
		v.r.add("timestamp.token", OK, subject, "valid signature by %q, covers %s %s, dated %s", res.SignerSubject, what, short(h), res.DateTime)
	}
	var roots []string
	for root := range v.rootOK {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	for _, root := range roots {
		if covered[root] {
			continue
		}
		// Older proofs timestamped each leaf instead of the root.
		all := true
		for h, ref := range v.leaves {
			if ref.root == root && !covered[h] {
				all = false
			}
		}
		if !all {
			v.r.add("timestamp.root", Fail, "root "+short(root), "no timestamp token in the document covers this root")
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
	const subject = "recipient decision"
	staged := ""
	for _, st := range v.proof.Stages {
		if st.Kind == evidence.StageDecision {
			staged = strings.Join(strings.Fields(st.Fields[evidence.FieldSignature]), "")
		}
	}
	d := v.proof.Decision
	if d == nil {
		if staged != "" {
			v.r.add("decision.signature", Fail, subject, "a decision event is anchored but the signed message is not printed")
		}
		return
	}
	if v.proof.Reference != "" && !strings.Contains(d.Message, "ere_id="+v.proof.Reference+"\n") {
		v.r.add("decision.signature", Fail, subject, "the signed message names another delivery")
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
				v.r.add("decision.signature", OK, subject, "Ed25519 signature valid for key %s over %q, %q", key, line[2], line[3])
				if staged == "" {
					v.r.add("decision.anchored", Info, subject, "the decision is signed, but its anchoring is not in this document yet: download it again later for the complete proof")
				}
				return
			}
		}
	}
	v.r.add("decision.signature", Fail, subject, "the signature does not verify with any key printed in the document")
}

// file places one handed-over file in the proof.
func (v *legacyRun) file(in Input) File {
	f := File{Path: in.Path, Name: filepath.Base(in.Path), SHA256: in.SHA256, Role: RoleUnknown}
	if len(v.proof.Inclusions) == 0 {
		// Nothing is anchored yet: the proof cannot vouch for any file, and
		// saying "unknown file" would be wrong.
		f.Status, f.Detail = Info, "cannot be checked yet: the proof document holds no anchored fingerprint"
		return f
	}
	if ref, ok := v.leaves[in.SHA256]; ok {
		f.Role = RoleAttachment
		if ref.entity == "email" || in.SHA256 == v.contentSum {
			f.Role = RoleEmailPDF
		}
		f.Root, f.Transaction, f.Network = ref.root, ref.tx, ref.net
		f.Timestamp = v.tokenOn[ref.root]
		if f.Timestamp == "" {
			f.Timestamp = v.tokenOn[in.SHA256]
		}
		switch {
		case !ref.ok:
			f.Status, f.Detail = Fail, "its fingerprint is in the proof but the Merkle path does not hold"
		case f.Timestamp == "":
			f.Status, f.Detail = Fail, "its fingerprint is anchored but no valid timestamp token covers it"
		default:
			f.Status = OK
			f.Detail = fmt.Sprintf("fingerprint found in the proof, anchored under root %s (transaction %s on %s), timestamped %s",
				short(ref.root), short(ref.tx), ref.net, f.Timestamp)
		}
		return f
	}
	if in.SHA256 == v.contentSum && v.contentSum != "" {
		f.Role, f.Status = RoleEmailPDF, Fail
		f.Detail = "its fingerprint is the content of this delivery, but no Merkle proof anchors it in the document"
		return f
	}
	if in.Doc != nil && v.proof.Product == legacy.ProductERE && v.isReceipt(in.Doc) {
		f.Role, f.Status = RoleReceipt, OK
		f.Detail = "deposit receipt of this delivery: it carries the delivery identifier, the content fingerprint and the deposit leaf"
		return f
	}
	f.Status = Fail
	f.Detail = "its fingerprint matches no document of this proof"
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
