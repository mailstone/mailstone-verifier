package verify

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"mailstone-verifier/internal/anchorevidence"
	"mailstone-verifier/internal/seal"
	"mailstone-verifier/internal/stellar"
	"mailstone-verifier/internal/trust"
)

const dateLayout = "2006-01-02 15:04:05 MST"

func leafKind(entity string) T {
	switch entity {
	case "email", "attachment", "ere", "ere_attachment":
		return m("leaf." + entity)
	}
	return m("leaf.other", entity)
}

// sealOf reports the electronic seal of a document MailStone seals: the proof
// document, the content proof, the deposit receipt. Other files (attachments) are
// the sender's own and are not expected to carry it.
func (v *legacyRun) sealOf(f *File, s *seal.Result) {
	if s == nil || (f.Role != RoleProof && f.Role != RoleContentProof && f.Role != RoleReceipt) {
		return
	}
	subject := m("s.seal", f.Name)
	if !s.Signed {
		f.Seal = &Seal{State: "absent"}
		if f.Role == RoleProof {
			v.r.add("seal.integrity", Info, subject, m("seal.none.proof"))
		} else {
			v.r.add("seal.integrity", Info, subject, m("seal.none"))
		}
		return
	}
	info := &Seal{State: "intact", Organisation: s.Organisation, Authority: s.Authority, Expired: s.Expired}
	f.Seal = info
	if s.Cert != nil {
		info.Signer = s.Cert.Subject.CommonName
		info.ValidUntil = s.Cert.NotAfter.UTC().Format("2006-01-02")
	}
	if !s.SignedAt.IsZero() {
		info.SignedAt = s.SignedAt.Format(dateLayout)
	}
	if !s.Intact() {
		info.State = "broken"
		if s.SignatureOK && !s.CoversWhole {
			v.r.add("seal.integrity", Fail, subject, m("seal.appended"))
		} else {
			v.r.add("seal.integrity", Fail, subject, m("seal.broken"))
		}
		if f.Role == RoleReceipt {
			f.Status, f.detail = Fail, m("file.receipt.seal")
		}
		return
	}
	if info.SignedAt != "" {
		v.r.add("seal.integrity", OK, subject, m("seal.intact", info.Signer, info.SignedAt))
	} else {
		v.r.add("seal.integrity", OK, subject, m("seal.intact.when", info.Signer))
	}
	if s.Trusted() {
		info.Trusted = true
		v.r.add("seal.origin", OK, subject, m("seal.trusted", s.Organisation, s.Authority, info.ValidUntil))
		if s.Expired {
			v.r.add("seal.origin", Info, subject, m("seal.expired", info.ValidUntil))
		}
		return
	}
	why := m("seal.why.chain")
	if s.Chained {
		why = m("seal.why.org")
	}
	v.r.add("seal.origin", Info, subject, m("seal.untrusted", info.Signer, why))
}

// ledger lists the anchorings of the proof and, when asked, reads each
// transaction from the Stellar ledger: its memo must be the root, and its
// sender an account of MailStone.
func (v *legacyRun) ledger() {
	byRoot := map[string]*Anchoring{}
	for _, ref := range v.leaves {
		if byRoot[ref.root] == nil {
			byRoot[ref.root] = &Anchoring{Root: ref.root, Network: trust.NormalizeNetwork(ref.net), Transaction: strings.ToLower(ref.tx), Ledger: "not-consulted"}
		}
	}
	var list []*Anchoring
	for root, a := range byRoot {
		if t := v.tokens_[root]; t != nil {
			a.tokenTime = t.tok.Time
			a.TokenTime, a.TokenSerial = t.tok.Time.Format(dateLayout), t.tok.Serial
			a.TokenSigner, a.TokenClass, a.TokenAuthority = t.tok.Signer.Subject.CommonName, t.class, t.authority
		}
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].tokenTime.Equal(list[j].tokenTime) {
			return list[i].tokenTime.Before(list[j].tokenTime)
		}
		return list[i].Root < list[j].Root
	})
	defer func() {
		for _, a := range list {
			v.r.Anchorings = append(v.r.Anchorings, *a)
		}
	}()
	for _, a := range list {
		if trust.EnvironmentOf(a.Network) == "" {
			v.unknownNetwork = true
			v.r.add("ledger.transaction", Info, m("s.tx", short(a.Transaction)), m("ledger.network", a.Network))
		}
	}
	if len(list) == 0 {
		v.evidence(nil)
		return
	}
	proven := v.evidence(list)
	if v.opt.Ledger == nil {
		if proven == len(list) {
			v.r.add("ledger.transaction", Info, m("s.proof"), m("ledger.skipped.proven", len(list)))
		} else {
			v.r.add("ledger.transaction", Info, m("s.proof"), m("ledger.skipped", len(list)))
		}
		return
	}
	v.consult(list)
}

// consult reads each anchoring transaction from the Stellar ledger: its
// memo must be the root, its sender an account of MailStone, and its ledger
// the one the anchor evidence proves when there is one.
func (v *legacyRun) consult(list []*Anchoring) {
	v.r.LedgerConsulted = true
	// A dossier has a few anchorings, an export may have many: the time
	// allowed grows with their number.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second+time.Duration(len(list))*2*time.Second)
	defer cancel()
	for _, a := range list {
		if trust.EnvironmentOf(a.Network) == "" {
			a.Ledger = "error"
			continue
		}
		subject := m("s.tx", short(a.Transaction))
		tx, err := v.opt.Ledger.Transaction(ctx, a.Network, a.Transaction)
		switch {
		case errors.Is(err, stellar.ErrNotFound):
			a.Ledger = "not-found"
			v.r.step("ledger.transaction", Info, m("st.ledger", a.Transaction), m("st.ledger.how"),
				[]Value{val("network", a.Network), val("root.expected", a.Root), val("outcome", "not-found")})
			if a.Evidence == "verified" {
				v.r.add("ledger.transaction", Info, subject, m("ledger.notfound.proven"))
			} else {
				v.r.add("ledger.transaction", Info, subject, m("ledger.notfound"))
			}
			continue
		case err != nil:
			a.Ledger = "error"
			v.r.add("ledger.transaction", Info, subject, m("ledger.error", err.Error()))
			v.r.step("ledger.transaction", Info, m("st.ledger", a.Transaction), m("st.ledger.how"),
				[]Value{val("network", a.Network), val("root.expected", a.Root), val("outcome", "error"), val("error", err.Error())})
			continue
		}
		proved := a.LedgerNumber // ledger the evidence proves, 0 without one
		a.LedgerNumber, a.Account, a.Source = tx.Ledger, tx.Account, tx.Source
		defer v.ledgerStep(a, tx.MemoHash, tx.Successful)
		closed := tx.ClosedAt.UTC().Format(dateLayout)
		a.LedgerTime = closed
		switch {
		case a.Evidence == "verified" && proved != tx.Ledger:
			// One transaction lies in one ledger: the evidence and the
			// server cannot both be right.
			a.Ledger = "mismatch"
			v.r.add("ledger.transaction", Fail, subject, m("ledger.evidence.differs", tx.Ledger, proved))
		case !tx.Successful:
			a.Ledger = "mismatch"
			v.r.add("ledger.transaction", Fail, subject, m("ledger.failed"))
		case tx.MemoHash != a.Root:
			a.Ledger = "mismatch"
			v.r.add("ledger.transaction", Fail, subject, m("ledger.memo", short(a.Root)))
		case trust.AccountOn(a.Network, tx.Account) == nil:
			a.Ledger = "foreign-account"
			v.foreignAccount = true
			v.r.add("ledger.transaction", Info, subject, m("ledger.account", short(a.Root), tx.Ledger, closed, tx.Account))
		default:
			a.Ledger = "confirmed"
			v.r.add("ledger.transaction", OK, subject, m("ledger.ok", tx.Ledger, closed, short(a.Root), m("env."+trust.EnvironmentOf(a.Network))))
			if !a.tokenTime.IsZero() && a.Evidence != "verified" {
				if d := tx.ClosedAt.Sub(a.tokenTime); d > 24*time.Hour || d < -24*time.Hour {
					v.r.add("ledger.dates", Info, subject, m("ledger.dates", closed, a.TokenTime))
				}
			}
		}
	}
}

// ledgerGone says, when it is so, that anchorings the ledger did not
// confirm are only out of the history the source keeps: their anchor
// evidence proves them, and nothing is wrong.
func (r *Report) ledgerGone() {
	gone := 0
	for _, a := range r.Anchorings {
		if a.Ledger == "not-found" && a.Evidence == "verified" {
			gone++
		}
	}
	if gone > 0 {
		r.explanation = append(r.explanation, m("why.ledger.gone", gone))
	}
}

// evidence verifies, without the network, the anchor evidence of each
// anchoring: the one the sealed dossier carries, else one handed over as a
// file. It returns how many anchorings are proven that way.
//
// The evidence proves by itself that the transaction is in a ledger the
// Stellar validators signed; what it is checked against comes from the
// proof (the root) and from this tool (the accounts of MailStone, the
// validator list), never from the evidence.
func (v *legacyRun) evidence(list []*Anchoring) int {
	if v.carriedErr != nil {
		v.r.add("anchor.evidence", Fail, m("s.proof"), m("evidence.unreadable", v.carriedErr.Error()))
	}
	proven := 0
	for _, a := range list {
		a.Evidence = "absent"
		var ev *anchorevidence.Evidence
		var from *handedEvidence
		if v.carried != nil {
			ev = v.carried.Find(a.Transaction)
		}
		if ev != nil {
			a.EvidenceFrom = "dossier"
		} else {
			for i := range v.handed {
				if ev = v.handed[i].bundle.Find(a.Transaction); ev != nil {
					from = &v.handed[i]
					from.used++
					a.EvidenceFrom = v.r.Files[from.file].Name
					break
				}
			}
		}
		if ev == nil || trust.EnvironmentOf(a.Network) == "" {
			continue
		}
		switch v.checkEvidence(a, ev) {
		case "verified":
			proven++
		case "failed":
			if from != nil {
				from.failed = true
			}
		}
	}
	// What the proof says of each evidence file handed over.
	for _, h := range v.handed {
		f := &v.r.Files[h.file]
		switch {
		case h.failed:
			f.Status, f.detail = Fail, m("file.anchor.failed")
		case h.used > 0:
			f.Status, f.detail = OK, mn("file.anchor.ok", h.used)
		default:
			f.Status, f.detail = Info, m("file.anchor.other")
		}
	}
	return proven
}

// checkEvidence verifies one anchor evidence against the anchoring it is
// given for, records the outcome in the anchoring and in the report, and
// returns that outcome (Anchoring.Evidence).
func (v *legacyRun) checkEvidence(a *Anchoring, ev *anchorevidence.Evidence) string {
	subject := m("s.tx", short(a.Transaction))
	root, _ := hex.DecodeString(a.Root)
	rep, err := anchorevidence.Verify(ev, anchorevidence.Options{ExpectedRoot: root, Accounts: []string{ev.Account}})
	if err == nil && trust.NormalizeNetwork(rep.Network) != a.Network {
		err = fmt.Errorf("the evidence is for network %q, the proof names %q", rep.Network, a.Network)
	}
	switch {
	case errors.Is(err, anchorevidence.ErrFormatNewer):
		// A version of the format this verifier does not know yet: nothing
		// is said against the evidence, the verifier is too old for it.
		a.Evidence = "newer-format"
		v.newerFormat = true
		v.r.add("anchor.evidence", Info, subject, m("evidence.newer"))
		v.evidenceStep(a, ev, nil, err)
		return a.Evidence
	case errors.Is(err, anchorevidence.ErrTrustOutdated):
		a.Evidence = "outdated-list"
		v.outdated = true
		v.r.add("anchor.evidence", Info, subject, m("evidence.outdated"))
		v.evidenceStep(a, ev, nil, err)
		return a.Evidence
	case err != nil:
		a.Evidence = "failed"
		v.r.add("anchor.evidence", Fail, subject, m("evidence.failed", err.Error()))
		v.evidenceStep(a, ev, nil, err)
		return a.Evidence
	}
	closed := rep.CloseTime.UTC().Format(dateLayout)
	a.LedgerNumber, a.LedgerTime, a.Account = int64(rep.Ledger), closed, rep.Account
	a.Validators, a.Threshold, a.TopTier = rep.Organizations, rep.Threshold, rep.Known
	if trust.AccountOn(a.Network, rep.Account) == nil {
		a.Evidence = "foreign-account"
		v.foreignAccount = true
		v.r.add("anchor.evidence", Info, subject, m("evidence.account", short(a.Root), rep.Ledger, closed, rep.Account))
		v.evidenceStep(a, ev, rep, nil)
		return a.Evidence
	}
	a.Evidence = "verified"
	v.r.add("anchor.evidence", OK, subject, m("evidence.ok", rep.Ledger, closed, short(a.Root), m("env."+trust.EnvironmentOf(a.Network)), len(rep.Organizations), rep.Known, rep.Threshold))
	if rep.Others > 0 {
		v.r.add("anchor.evidence", Info, subject, m("evidence.others", rep.Others))
	}
	if !a.tokenTime.IsZero() {
		if d := rep.CloseTime.Sub(a.tokenTime); d > 24*time.Hour || d < -24*time.Hour {
			v.r.add("ledger.dates", Info, subject, m("ledger.dates", closed, a.TokenTime))
		}
	}
	v.evidenceStep(a, ev, rep, nil)
	return a.Evidence
}

// coverage counts the documents the proof covers and those handed over.
func (v *legacyRun) coverage() {
	docs := map[string]string{} // fingerprint → role
	for h, ref := range v.leaves {
		switch {
		case ref.entity == "email" || (h == v.contentSum && v.contentSum != ""):
			docs[h] = RoleContentProof
		case ref.entity == "attachment" || ref.entity == "ere_attachment":
			docs[h] = RoleAttachment
		}
	}
	v.r.Documents = len(docs)
	for _, f := range v.r.Files {
		if _, ok := docs[f.SHA256]; ok && f.Status == OK {
			v.r.Verified++
			delete(docs, f.SHA256)
		}
	}
	for h, role := range docs {
		v.r.Missing = append(v.r.Missing, Missing{Role: role, SHA256: h})
	}
	sort.Slice(v.r.Missing, func(i, j int) bool {
		a, b := v.r.Missing[i], v.r.Missing[j]
		if a.Role != b.Role {
			return a.Role == RoleContentProof
		}
		return a.SHA256 < b.SHA256
	})
}

func join(ts []T) T {
	out := ts[0]
	for _, t := range ts[1:] {
		out = m("join.and", out, t)
	}
	return out
}

// conclude gives the verdict, the origin and the environment, and words them.
func (v *legacyRun) conclude(proofSeal *seal.Result) {
	r := v.r
	switch {
	case r.Failed():
		r.Verdict = VerdictNonConforming
	case len(v.proof.Inclusions) == 0:
		r.Verdict = VerdictNothing
		r.add("proof.empty", Info, m("s.proof"), m("proof.empty"))
	default:
		r.Verdict = VerdictConforming
	}

	// Environment: the network the proof is anchored on. Never the seal, the
	// same certificate being used everywhere.
	envs := map[string]bool{}
	confirmed, proven, attributed := 0, 0, 0
	for _, a := range r.Anchorings {
		envs[trust.EnvironmentOf(a.Network)] = true
		if a.Ledger == "confirmed" {
			confirmed++
		}
		if a.Evidence == "verified" {
			proven++
		}
		// Attributed to MailStone: the ledger or the evidence shows the
		// transaction was sent by one of its accounts.
		if a.Ledger == "confirmed" || a.Evidence == "verified" {
			attributed++
		}
	}
	if len(envs) == 1 {
		for e := range envs {
			r.Environment = e
		}
	}

	// Origin: something a forger cannot produce must vouch for the proof,
	// and nothing must contradict it.
	sealed := proofSeal != nil && proofSeal.Signed
	trusted := proofSeal != nil && proofSeal.Trusted()
	allConfirmed := len(r.Anchorings) > 0 && confirmed == len(r.Anchorings)
	allAttributed := len(r.Anchorings) > 0 && attributed == len(r.Anchorings)
	var against, basis []T
	if sealed && !trusted {
		against = append(against, m("origin.no.untrusted"))
	}
	if v.foreignAccount {
		against = append(against, m("origin.no.account"))
	}
	if v.unknownTSA {
		against = append(against, m("origin.no.tsa"))
	}
	if v.unknownNetwork || (len(envs) > 1) {
		against = append(against, m("origin.no.network"))
	}
	if trusted {
		basis = append(basis, m("origin.seal"))
	}
	if allAttributed {
		basis = append(basis, m("origin.ledger"))
	}
	if len(against) == 0 && len(basis) == 0 {
		if r.LedgerConsulted {
			against = append(against, m("origin.no.sealLedger"))
		} else {
			against = append(against, m("origin.no.seal"))
		}
	}
	r.Origin = OriginNotEstablished
	if len(against) == 0 {
		r.Origin = OriginEstablished
		r.add("origin", OK, m("s.origin"), join(basis))
	} else if r.Verdict != VerdictNothing {
		r.add("origin", Info, m("s.origin"), join(against))
	}

	switch r.Verdict {
	case VerdictNonConforming:
		r.headline = m("head.fail")
		// What failed: checks first, then files that match nothing.
		n := 0
		var subject, detail T
		note := func(sub, det T) {
			if n == 0 {
				subject, detail = sub, det
			}
			n++
		}
		for _, c := range r.Checks {
			if c.Status == Fail {
				note(c.subject, c.detail)
			}
		}
		for _, f := range r.Files {
			if f.Status == Fail && f.Role != RoleReceipt {
				note(m("leaf.other", f.Name), f.detail)
			}
		}
		r.explanation = append(r.explanation, mn("why.fail", n, subject, detail))
		return
	case VerdictNothing:
		r.headline = m("head.nothing")
		r.explanation = append(r.explanation, m("why.nothing"))
		return
	}
	switch {
	case r.Origin != OriginEstablished:
		r.headline = m("head.intact")
	case r.Environment == trust.Production:
		r.headline = m("head.production")
	default:
		r.headline = m("head.test")
	}
	if handed := len(r.Files) - 1; handed > 0 {
		r.explanation = append(r.explanation, mn("why.files.all", handed, r.Verified, r.Documents))
	} else {
		r.explanation = append(r.explanation, m("why.files.none", r.Documents))
	}
	if r.Origin == OriginEstablished {
		r.explanation = append(r.explanation, m("why.origin.yes", join(basis)))
	} else {
		r.explanation = append(r.explanation, m("why.origin.no", join(against)))
		if v.foreignAccount || v.unknownTSA || v.unknownNetwork {
			r.explanation = append(r.explanation, m("origin.update"))
		}
	}
	switch {
	case len(r.Anchorings) == 0:
	case proven == len(r.Anchorings):
		r.explanation = append(r.explanation, mn("why.evidence.yes", proven))
	case v.newerFormat:
		r.explanation = append(r.explanation, m("why.evidence.newer"))
	case v.outdated:
		r.explanation = append(r.explanation, m("why.evidence.outdated"))
	case proven > 0:
		r.explanation = append(r.explanation, m("why.evidence.part", proven, len(r.Anchorings)))
	default:
		r.explanation = append(r.explanation, m("why.evidence.none"))
	}
	if r.Environment == trust.Test {
		r.explanation = append(r.explanation, m("why.test"))
	} else if v.internalTSA {
		r.explanation = append(r.explanation, m("why.unqualified"))
	}
	if v.recognisedTSA && r.Environment != trust.Test {
		r.explanation = append(r.explanation, m("why.recognised"))
	}
	switch {
	case !r.LedgerConsulted:
		r.explanation = append(r.explanation, m("why.ledger.no"))
	case allConfirmed:
		r.explanation = append(r.explanation, mn("why.ledger.yes", confirmed))
	default:
		r.explanation = append(r.explanation, m("why.ledger.part", confirmed, len(r.Anchorings)))
		r.ledgerGone()
	}
	if v.block != nil {
		r.explanation = append(r.explanation, m("why.block"))
	} else {
		r.explanation = append(r.explanation, m("why.legacy"))
	}
}
