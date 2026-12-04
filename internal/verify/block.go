package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"mailstone-verifier/internal/bloc"
	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/merkle"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/trust"
)

// FormatBlock is the format of a proof dossier that carries its verification
// data as a mailstone-preuve/1 block (docs/FORMAT-mailstone-preuve-1.md).
const FormatBlock = bloc.Format

// ErrBlock is returned for a dossier whose verification data cannot be read:
// neither its attached file nor its printed annex gives a whole block.
var ErrBlock = errors.New("the verification data of this proof dossier could not be read")

// blockRead is what was found of the block of a dossier.
type blockRead struct {
	block    *bloc.Block
	attached bool // read from the attached file
	annex    bool // read from the printed annex
	differ   bool // both were read and they are not the same
	// Why a source that was present did not read.
	attachedErr, annexErr error
}

// readBlock looks for the block of a dossier in its attached file and in its
// printed annex. It returns nil for a document that carries neither: a
// dossier in the format issued until now, or any other PDF.
func readBlock(in Input) *blockRead {
	marked := false
	if in.Doc != nil {
		for _, l := range in.Doc.Lines {
			if strings.Contains(l.Text, bloc.Begin) {
				marked = true
				break
			}
		}
	}
	if in.Attached == nil && !marked {
		return nil
	}
	br := &blockRead{}
	var fromFile, fromPage *bloc.Block
	if in.Attached != nil {
		fromFile, br.attachedErr = bloc.Parse(string(in.Attached))
		br.attached = br.attachedErr == nil
	}
	if marked {
		fromPage, br.annexErr = bloc.ParseLines(in.Doc.Text())
		br.annex = br.annexErr == nil
	}
	switch {
	case br.attached && br.annex:
		a, _ := fromFile.Text()
		p, _ := fromPage.Text()
		br.differ = a != p
		br.block = fromFile
	case br.attached:
		br.block = fromFile
	case br.annex:
		br.block = fromPage
	}
	return br
}

// err words why no block could be read. A block in a later version of the
// format is the "update the Verifier" case.
func (br *blockRead) err() error {
	for _, e := range []error{br.attachedErr, br.annexErr} {
		var other bloc.ErrFormat
		if errors.As(e, &other) {
			return ErrNewerFormat
		}
	}
	for _, e := range []error{br.attachedErr, br.annexErr} {
		if e != nil {
			return fmt.Errorf("%w: %v", ErrBlock, e)
		}
	}
	return ErrBlock
}

// Kinds of event of the format, as the evidence package names them.
var stageOfKind = map[string]string{
	"depot": evidence.StageDeposit, "contenu": evidence.StageContent, "emission": evidence.StageEmission,
	"remise": evidence.StageDelivery, "presentation": evidence.StagePresentation, "decision": evidence.StageDecision,
	"annulation": evidence.StageAbort, "expiration": evidence.StageExpiry,
}

// proofOfBlock restates a block in the terms the checks are written in. The
// same checks then run on both formats: only the reading differs — values
// read back from printed text in one, stated without ambiguity in the other.
func proofOfBlock(b *bloc.Block) *legacy.Proof {
	p := &legacy.Proof{Product: legacy.ProductMail, Reference: b.Reference}
	if b.Product == bloc.ProductERE {
		p.Product = legacy.ProductERE
	}
	anchors := map[string]bloc.Anchor{}
	for _, a := range b.Anchors {
		anchors[a.ID] = a
	}
	leafOf := map[string]bloc.Leaf{}
	for _, f := range b.Leaves {
		leafOf[f.ID] = f
		a := anchors[f.Anchor]
		entity := "ere"
		switch {
		case f.Kind == bloc.LeafContent:
			entity = "email"
		case f.Kind == bloc.LeafAttachment && b.Product == bloc.ProductERE:
			entity = "ere_attachment"
		case f.Kind == bloc.LeafAttachment:
			entity = "attachment"
		}
		leaf := merkle.LeafData{EntityType: entity, LeafHash: f.Hash}
		for i, s := range f.Path {
			pos := "RIGHT"
			if s.Side == "G" {
				pos = "LEFT"
			}
			leaf.MerklePath = append(leaf.MerklePath, merkle.MerklePathNode{Level: i, Position: pos, SiblingHash: s.Hash})
		}
		var d merkle.MerkleProofData
		d.RootHash, d.Leaves = a.Root, []merkle.LeafData{leaf}
		d.Blockchain.TxHash, d.Blockchain.Network, d.Blockchain.Provider = a.Transaction, strings.TrimPrefix(a.Network, "stellar-"), "Stellar"
		p.Inclusions = append(p.Inclusions, legacy.Inclusion{Data: d})
	}
	for _, st := range b.Stages {
		kind, ok := stageOfKind[st.Kind]
		if !ok {
			kind = st.Kind // an event this version does not know: reported by the check that recomputes it
		}
		stage := legacy.Stage{Kind: kind, Fields: map[string]string{}, LeafHash: leafOf[st.ID].Hash}
		for _, f := range st.Facts {
			stage.Fields[f.Name] = f.Value
		}
		p.Stages = append(p.Stages, stage)
	}
	for _, t := range b.Tokens {
		p.Tokens = append(p.Tokens, legacy.Token{DER: t.DER})
	}
	if d := b.Decision; d != nil {
		p.Decision = &legacy.Decision{Message: string(d.Message), KeyCandidatesB64: []string{d.Key}, SignatureCandidatesB64: []string{d.Signature}}
	}
	return p
}

// blockReading reports how the block was read: from the attached file, from
// the printed annex, and whether the two agree.
func (v *legacyRun) blockReading(br *blockRead) {
	subject := m("s.block")
	defer func() {
		status, _ := v.lastStatus("block.read")
		n := len(v.blockLines)
		source := "attached-file"
		if !br.attached {
			source = "printed-annex"
		}
		v.r.step("block.read", status, m("st.block"), m("st.block.how"),
			[]Value{val("format", bloc.Format), val("read.from", source), val("attached.file", br.attached), val("printed.annex", br.annex),
				val("lines", n), val("controle.stated", strings.TrimPrefix(v.blockLines[n-2], "CONTROLE: ")), val("block.sha256", v.blockSum)},
			fmt.Sprintf("pdfdetach -save 1 -o %s %q", bloc.FileName, v.proofName),
			"# CONTROLE is the SHA-256 of the lines between the opening border and the CONTROLE line,",
			"# joined by a line feed, without a final line feed:",
			fmt.Sprintf("sed '1d;/^CONTROLE: /,$d' %s | head -c -1 | sha256sum", bloc.FileName),
			fmt.Sprintf("grep '^CONTROLE: ' %s", bloc.FileName),
			"# every value of the following steps is a line of this file")
	}()
	switch {
	case br.attached && br.annex && !br.differ:
		v.r.add("block.read", OK, subject, m("block.both", len(v.blockLines)))
	case br.attached && br.annex:
		v.r.add("block.read", Fail, subject, m("block.differ"))
	case br.attached && br.annexErr != nil:
		v.r.add("block.read", Info, subject, m("block.attached.only", br.annexErr.Error()))
	case br.attached:
		v.r.add("block.read", OK, subject, m("block.attached", len(v.blockLines)))
	case br.attachedErr != nil:
		v.r.add("block.read", Info, subject, m("block.annex.only.err", br.attachedErr.Error()))
	default:
		v.r.add("block.read", Info, subject, m("block.annex.only"))
	}
	if n := len(v.block.Unknown); n > 0 {
		v.r.add("block.unknown", Info, subject, mn("block.unknown", n))
	}
	for _, st := range v.block.Stages {
		if _, ok := stageOfKind[st.Kind]; !ok {
			v.r.add("block.unknown", Info, subject, m("block.unknown.event", st.Kind))
		}
	}
}

// declared compares what the block declares with what was established: the
// class of each token, the certificate of the seal, the anchoring accounts.
// A declaration proves nothing by itself — it is the issuer speaking — but
// one that contradicts what is observed makes the document incoherent.
func (v *legacyRun) declared(proofSeal *seal.Result) {
	b := v.block
	for _, t := range b.Tokens {
		ref := v.tokens_[strings.ToLower(t.Covers)]
		if ref == nil {
			continue // the token did not verify: already reported
		}
		if t.Qualified && ref.class != trust.TimestampQualified {
			v.r.add("declared.token", Fail, m("s.token", ref.tok.Serial), m("declared.token.fail"))
		}
		if t.Serial != ref.tok.Serial {
			v.r.add("declared.token", Fail, m("s.token", ref.tok.Serial), m("declared.token.serial", t.Serial))
		}
	}

	subject := m("s.issuer")
	if want := b.Issuer.SealSHA256; want != "" {
		switch {
		case proofSeal == nil || !proofSeal.Signed || proofSeal.Cert == nil:
			v.r.add("declared.seal", Info, subject, m("declared.seal.absent"))
		default:
			sum := sha256.Sum256(proofSeal.Cert.Raw)
			if got := hex.EncodeToString(sum[:]); got == want {
				v.r.add("declared.seal", OK, subject, m("declared.seal.ok", short(want)))
			} else {
				v.r.add("declared.seal", Fail, subject, m("declared.seal.fail", short(want), short(got)))
			}
		}
	}
	declared := map[string]string{} // network → account
	for _, a := range b.Issuer.Accounts {
		network := trust.NormalizeNetwork(strings.TrimPrefix(a.Network, "stellar-"))
		declared[network] = a.ID
		if trust.AccountOn(network, a.ID) != nil {
			v.r.add("declared.account", OK, subject, m("declared.account.known", a.ID, m("env."+trust.EnvironmentOf(network))))
		} else {
			v.r.add("declared.account", Info, subject, m("declared.account.unknown", a.ID))
		}
	}
	for _, a := range v.r.Anchorings {
		want, ok := declared[a.Network]
		if a.Account == "" || !ok {
			continue // ledger not consulted, or nothing declared for this network
		}
		if a.Account != want {
			v.r.add("declared.account", Fail, m("s.tx", short(a.Transaction)), m("declared.account.fail", a.Account, want))
		}
	}
}

// blockFile places a handed-over file by the DOCUMENT lines of the block,
// where they say more than the leaves do: the deposit receipt, which is not a
// leaf, is recognised by its fingerprint. ok is false when the lines say
// nothing about the file.
func (v *legacyRun) blockFile(in Input) (File, bool) {
	if in.SHA256 == v.blockSum {
		// Someone saved the attached file beside the dossier and handed both
		// over: it is the dossier's own data, not a document it covers.
		return File{Path: in.Path, Name: filepath.Base(in.Path), Size: in.Size, SHA256: in.SHA256,
			Role: RoleData, Status: Info, detail: m("file.data")}, true
	}
	for _, d := range v.block.Documents {
		if d.Kind == bloc.DocReceipt && d.SHA256 == in.SHA256 {
			return File{Path: in.Path, Name: filepath.Base(in.Path), Size: in.Size, SHA256: in.SHA256,
				Role: RoleReceipt, Status: OK, detail: m("file.receipt.hash")}, true
		}
	}
	return File{}, false
}

// receiptStated returns the fingerprint the block states for the deposit
// receipt, or "".
func (v *legacyRun) receiptStated() string {
	if v.block == nil {
		return ""
	}
	for _, d := range v.block.Documents {
		if d.Kind == bloc.DocReceipt {
			return d.SHA256
		}
	}
	return ""
}

// lastStatus returns the status of the last check recorded under code.
func (v *legacyRun) lastStatus(code string) (string, bool) {
	for i := len(v.r.Checks) - 1; i >= 0; i-- {
		if v.r.Checks[i].Code == code {
			return v.r.Checks[i].Status, true
		}
	}
	return Info, false
}
