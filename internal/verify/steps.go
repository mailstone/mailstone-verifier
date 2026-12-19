package verify

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"mailstone-verifier/internal/anchorevidence"
	"mailstone-verifier/internal/evidence"
	"mailstone-verifier/internal/legacy"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/timestamp"
	"mailstone-verifier/internal/trust"
)

// Step is one operation of the verification, with everything an expert needs
// to redo it without this tool: the complete values that went in, how the
// result is computed, the value obtained, the value expected, and commands
// that redo it with standard tools (sha256sum, xxd, openssl, curl).
//
// Checks summarise; steps show the work. Values are never shortened here.
type Step struct {
	Number int      `json:"number"`
	Kind   string   `json:"kind"`   // stable identifier, e.g. "merkle.path"
	Status string   `json:"status"` // OK, Fail or Info
	Title  string   `json:"title"`
	Method string   `json:"method"` // how the result is computed
	Values []Value  `json:"values"`
	Redo   []string `json:"redo,omitempty"` // shell commands; a "#" line is a comment

	title, method T
}

// Value is one named value of a step. Names are technical identifiers and
// are not translated.
type Value struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func val(name string, value any) Value { return Value{Name: name, Value: fmt.Sprint(value)} }

func (r *Report) step(kind, status string, title, method T, values []Value, redo ...string) {
	r.Steps = append(r.Steps, Step{Number: len(r.Steps) + 1, Kind: kind, Status: status, title: title, method: method, Values: values, Redo: redo})
}

// climb recomputes a Merkle path and returns every value met on the way.
func climb(leaf string, path []struct{ position, sibling string }) (values []Value, redo []string, root string) {
	cur := strings.ToLower(leaf)
	values = append(values, val("leaf", cur))
	for i, p := range path {
		sib := strings.ToLower(p.sibling)
		left, right := cur, sib
		if p.position == "LEFT" {
			left, right = sib, cur
		}
		next := "?"
		lb, err1 := hex.DecodeString(left)
		rb, err2 := hex.DecodeString(right)
		if err1 == nil && err2 == nil {
			sum := sha256.Sum256(append(lb, rb...))
			next = hex.EncodeToString(sum[:])
		}
		values = append(values,
			val(fmt.Sprintf("level_%d.sibling (%s)", i+1, p.position), sib),
			val(fmt.Sprintf("level_%d.sha256(left||right)", i+1), next))
		redo = append(redo, fmt.Sprintf("printf '%%s%%s' %s %s | xxd -r -p | sha256sum   # level %d: %s", left, right, i+1, next))
		cur = next
	}
	return values, redo, cur
}

// wrap64 cuts a base64 string into lines of 64 characters.
func wrap64(s string) []string {
	var out []string
	for len(s) > 64 {
		out, s = append(out, s[:64]), s[64:]
	}
	return append(out, s)
}

// heredoc writes text to a file from the shell.
func heredoc(file string, lines []string) []string {
	out := []string{"cat > " + file + " <<'EOF'"}
	out = append(out, lines...)
	return append(out, "EOF")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// fileStep records the fingerprint of a file handed over and where the proof
// places it.
func (v *legacyRun) fileStep(f File) {
	values := []Value{val("file", f.Name), val("size", f.Size), val("sha256", f.SHA256), val("role", f.Role)}
	if f.Root != "" {
		values = append(values, val("found.as_leaf_under_root", f.Root), val("anchoring.transaction", f.Transaction),
			val("anchoring.network", f.Network), val("timestamp", f.Timestamp))
	}
	v.r.step("file.fingerprint", f.Status, m("st.file", f.Name), m("st.file.how"), values,
		fmt.Sprintf("sha256sum %q", f.Name),
		"# the result must be the \"leaf\" of one of the Merkle steps of this record")
}

// stageStep records the recomputation of the leaf of a registered-delivery event.
func (v *legacyRun) stageStep(st legacy.Stage, res *evidence.Result, err error) {
	title := m("st.event", m("stage."+st.Kind))
	var values []Value
	for _, name := range sortedKeys(st.Fields) {
		values = append(values, val("fact."+name, st.Fields[name]))
	}
	if err != nil {
		status := Fail
		if errors.Is(err, evidence.ErrNewerFormat) {
			status = Info // a newer version of the leaf: not a defect of the document
		}
		values = append(values, val("error", err.Error()), val("leaf.stated", st.LeafHash))
		v.r.step("event.leaf", status, title, m("st.event.how"), values)
		return
	}
	status := OK
	if strings.ToLower(res.LeafHash) != st.LeafHash {
		status = Fail
	}
	values = append(values, val("hashed.text", res.Canonical))
	var redo []string
	if res.Preimage != "" {
		values = append(values, val("hashed.bytes (hex)", res.Preimage))
		redo = append(redo, fmt.Sprintf("printf '%%s' %s | xxd -r -p | sha256sum", res.Preimage))
	} else {
		redo = append(redo, "# the leaf of this event is the SHA-256 of the content proof itself: see the fingerprint of that file")
	}
	values = append(values, val("leaf.computed", res.LeafHash), val("leaf.stated", st.LeafHash))
	v.r.step("event.leaf", status, title, m("st.event.how"), values, redo...)
}

// tokenStep records a timestamp token, complete, and how to check it with OpenSSL.
func (v *legacyRun) tokenStep(der []byte, tok *timestamp.Token, ref *tokenRef, isRoot bool) {
	n := 1
	for _, s := range v.r.Steps {
		if s.Kind == "timestamp.token" {
			n++
		}
	}
	covered := "root"
	if !isRoot {
		covered = "leaf"
	}
	certSum := sha256.Sum256(tok.Signer.Raw)
	values := []Value{
		val("covers ("+covered+")", tok.Imprint), val("time", tok.Time.Format("2006-01-02T15:04:05Z07:00")), val("serial", tok.Serial),
		val("signer.subject", tok.Signer.Subject.String()), val("signer.issuer", tok.Signer.Issuer.String()),
		val("signer.certificate.sha256", hex.EncodeToString(certSum[:])),
		val("signer.valid", tok.Signer.NotBefore.UTC().Format("2006-01-02")+" .. "+tok.Signer.NotAfter.UTC().Format("2006-01-02")),
		val("authority.class", ref.class), val("authority.reached", ref.authority),
		val("token (base64 of the RFC 3161 response)", b64(der)),
	}
	file := fmt.Sprintf("token-%d", n)
	redo := heredoc(file+".b64", wrap64(b64(der)))
	redo = append(redo,
		fmt.Sprintf("base64 -d %s.b64 > %s.tsr", file, file),
		fmt.Sprintf("openssl ts -reply -in %s.tsr -text          # date, serial, hash covered", file))
	switch ref.class {
	case trust.TimestampQualified:
		redo = append(redo,
			"# authorities: internal/trust/anchors/timestamp-qualified.pem of the Verifier's source code",
			fmt.Sprintf("openssl ts -verify -digest %s -in %s.tsr -CAfile timestamp-qualified.pem -partial_chain", tok.Imprint, file))
	case trust.TimestampRecognised:
		redo = append(redo,
			"# authority: internal/trust/anchors/timestamp-recognised.pem of the Verifier's source code",
			fmt.Sprintf("openssl ts -verify -digest %s -in %s.tsr -CAfile timestamp-recognised.pem -partial_chain", tok.Imprint, file))
	default:
		redo = append(redo,
			"# self-signed authority: the token is checked against the certificate it carries, which proves no identity.",
			"# \"openssl ts -verify\" refuses that certificate (its timestamping usage is not marked critical): the signature is checked as CMS",
			fmt.Sprintf("openssl ts -reply -in %s.tsr -token_out -out %s.tst && openssl pkcs7 -inform DER -in %s.tst -print_certs -out %s.pem", file, file, file, file),
			fmt.Sprintf("openssl cms -verify -inform DER -in %s.tst -CAfile %s.pem -purpose any -out %s.tstinfo", file, file, file),
			fmt.Sprintf("openssl asn1parse -inform DER -in %s.tstinfo | grep -i 'HEX DUMP'     # must print %s", file, strings.ToUpper(tok.Imprint)))
	}
	v.r.step("timestamp.token", OK, m("st.token", tok.Serial), m("st.token.how"), values, redo...)
}

// decisionStep records the recipient's signature and how to check it with OpenSSL.
func (v *legacyRun) decisionStep(message, key, sig, status string) {
	values := []Value{
		val("message (exact bytes, hex)", hex.EncodeToString([]byte(message))),
		val("message (as text)", message),
		val("public_key (Ed25519, base64)", key), val("signature (base64)", sig),
	}
	v.r.step("decision.signature", status, m("st.decision"), m("st.decision.how"), values,
		fmt.Sprintf("printf '%%s' %s | xxd -r -p > decision.msg", hex.EncodeToString([]byte(message))),
		fmt.Sprintf("echo %s | base64 -d > decision.sig", sig),
		"# an Ed25519 public key in DER is a fixed 12-byte header followed by the 32 bytes of the key",
		fmt.Sprintf("(printf '302a300506032b6570032100' | xxd -r -p; echo %s | base64 -d) | openssl pkey -pubin -inform DER -out decision.pub", key),
		"openssl pkeyutl -verify -pubin -inkey decision.pub -rawin -in decision.msg -sigfile decision.sig")
}

// sealStep records the electronic seal of a PDF and how to check it.
func (v *legacyRun) sealStep(f File, s *seal.Result) {
	if s == nil || f.Seal == nil {
		return
	}
	title := m("st.seal", f.Name)
	if !s.Signed {
		v.r.step("seal", Info, title, m("st.seal.how"), []Value{val("file", f.Name), val("seal", "none")})
		return
	}
	br := s.ByteRange
	values := []Value{val("file", f.Name),
		val("signed.ranges (offset length offset length)", fmt.Sprintf("%d %d %d %d", br[0], br[1], br[2], br[3])),
		val("signed.ranges.cover_whole_file", s.CoversWhole), val("signature.verifies", s.SignatureOK), val("format", s.SubFilter)}
	if s.Cert != nil {
		sum := sha256.Sum256(s.Cert.Raw)
		values = append(values, val("certificate.subject", s.Cert.Subject.String()), val("certificate.issuer", s.Cert.Issuer.String()),
			val("certificate.sha256", hex.EncodeToString(sum[:])), val("certificate.organisation_identifier", s.Organisation),
			val("certificate.valid", s.Cert.NotBefore.UTC().Format("2006-01-02")+" .. "+s.Cert.NotAfter.UTC().Format("2006-01-02")))
	}
	if !s.SignedAt.IsZero() {
		values = append(values, val("sealed_at", s.SignedAt.Format("2006-01-02T15:04:05Z07:00")), val("sealed_at.from_embedded_timestamp", s.SignedAtSure))
	}
	values = append(values, val("chains_to_trusted_authority", s.Chained), val("authority.reached", s.Authority),
		val("organisation.expected", trust.SealOrganisation), val("organisation.matches", s.OrganisationOK))
	status := OK
	switch {
	case !s.Intact():
		status = Fail
	case !s.Trusted():
		status = Info
	}
	v.r.step("seal", status, title, m("st.seal.how"), values,
		fmt.Sprintf("pdfsig %q                                  # quick check, with poppler-utils", f.Name),
		"# or by hand: the signature covers the two ranges, its value lies between them, in hexadecimal",
		fmt.Sprintf("(head -c %d %q; tail -c %d %q) > signed.bin", br[1], f.Name, br[3], f.Name),
		fmt.Sprintf("tail -c +%d %q | head -c %d | tr -d '<>' | xxd -r -p > seal.p7s", br[1]+1, f.Name, br[2]-br[1]),
		"# authorities: internal/trust/anchors/seal.pem of the Verifier's source code",
		"openssl cms -verify -binary -inform DER -in seal.p7s -content signed.bin -CAfile seal.pem -purpose any -out /dev/null",
		"openssl pkcs7 -inform DER -in seal.p7s -print_certs -noout     # subject must carry organizationIdentifier="+trust.SealOrganisation)
}

// ledgerStep records what the Stellar ledger answered for an anchoring.
func (v *legacyRun) ledgerStep(a *Anchoring, memo string, successful bool) {
	status := Info
	switch a.Ledger {
	case "confirmed":
		status = OK
	case "mismatch":
		status = Fail
	}
	url := strings.TrimRight(a.Source, "/") + "/transactions/" + a.Transaction
	known := trust.AccountOn(a.Network, a.Account) != nil
	v.r.step("ledger.transaction", status, m("st.ledger", a.Transaction), m("st.ledger.how"), []Value{
		val("url", url), val("network", a.Network), val("successful", successful), val("ledger", a.LedgerNumber), val("closed_at", a.LedgerTime),
		val("memo (hex)", memo), val("root.expected", a.Root), val("source_account", a.Account), val("source_account.is_mailstone", known),
		val("outcome", a.Ledger),
	},
		fmt.Sprintf("curl -s %s | jq '{successful, ledger, created_at, source_account, memo_type, memo}'", url),
		fmt.Sprintf("curl -s %s | jq -r .memo | base64 -d | xxd -p -c 64     # must print %s", url, a.Root),
		"# source_account must be one of the anchoring accounts listed in docs/trust-anchors.md")
}

// evidenceStep records the offline verification of an anchor evidence.
func (v *legacyRun) evidenceStep(a *Anchoring, ev *anchorevidence.Evidence, rep *anchorevidence.Report, err error) {
	status := Info
	switch a.Evidence {
	case "verified":
		status = OK
	case "failed":
		status = Fail
	}
	values := []Value{
		val("carried_by", a.EvidenceFrom), val("format", ev.Format), val("network", ev.Network), val("transaction", ev.TxHash),
		val("root.expected", a.Root), val("memo (hex)", ev.MerkleRoot), val("ledger", ev.Ledger), val("ledger.hash", ev.LedgerHash),
		val("closed_at", ev.CloseTime), val("source_account", ev.Account),
		val("source_account.is_mailstone", trust.AccountOn(a.Network, ev.Account) != nil),
		val("validator_messages", len(ev.SCPEnvelopesXDR)),
	}
	if rep != nil {
		values = append(values, val("validators.confirming", strings.Join(rep.Organizations, ", ")),
			val("validators.required", fmt.Sprintf("%d of %d", rep.Threshold, rep.Known)), val("validators.unlisted", rep.Others))
	}
	if err != nil {
		values = append(values, val("error", err.Error()))
	}
	values = append(values, val("outcome", a.Evidence))
	cp := anchorevidence.Checkpoint(ev.Ledger)
	archive := map[string]string{anchorevidence.NetworkPublic: "https://history.stellar.org/prd/core-live/core_live_001",
		anchorevidence.NetworkTestnet: "https://history.stellar.org/prd/core-testnet/core_testnet_001"}[ev.Network]
	v.r.step("anchor.evidence", status, m("st.evidence", a.Transaction), m("st.evidence.how"), values,
		"# the evidence is the stream /"+anchorevidence.CatalogKey+" of the PDF catalog (format: docs/FORMAT-mailstone-stellar-anchor-2.md)",
		"# every field ending in _xdr is Stellar XDR in base64:  echo <value> | base64 -d | stellar xdr decode --type <type>",
		"# independent comparison, with the network: the ledger header of the public history archive must hash to ledger.hash",
		fmt.Sprintf("curl -s %s/ledger/%02x/%02x/%02x/ledger-%08x.xdr.gz | gunzip > ledgers.xdr     # checkpoint %d", archive, byte(cp>>24), byte(cp>>16), byte(cp>>8), cp, cp),
		"# validators and organisations: docs/trust-anchors.md")
}

func sortedKeys(mm map[string]string) []string {
	keys := make([]string, 0, len(mm))
	for k := range mm {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// orderSteps puts the steps in the order of the reasoning — the files, the
// paths, the events, the tokens, the decision, the seals, the anchor
// evidence, the ledger —
// whatever the order they were computed in, and numbers them.
func orderSteps(r *Report) {
	rank := map[string]int{"block.read": 0, "file.fingerprint": 1, "merkle.path": 2, "event.leaf": 3, "timestamp.token": 4,
		"decision.signature": 5, "seal": 6, "anchor.evidence": 7, "ledger.transaction": 8}
	sort.SliceStable(r.Steps, func(i, j int) bool { return rank[r.Steps[i].Kind] < rank[r.Steps[j].Kind] })
	for i := range r.Steps {
		r.Steps[i].Number = i + 1
	}
}
