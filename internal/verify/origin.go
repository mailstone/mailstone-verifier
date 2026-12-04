package verify

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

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
		return
	}
	if v.opt.Ledger == nil {
		v.r.add("ledger.transaction", Info, m("s.proof"), m("ledger.skipped", len(list)))
		return
	}
	v.r.LedgerConsulted = true
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
			v.r.add("ledger.transaction", Info, subject, m("ledger.notfound"))
			continue
		case err != nil:
			a.Ledger = "error"
			v.r.add("ledger.transaction", Info, subject, m("ledger.error", err.Error()))
			v.r.step("ledger.transaction", Info, m("st.ledger", a.Transaction), m("st.ledger.how"),
				[]Value{val("network", a.Network), val("root.expected", a.Root), val("outcome", "error"), val("error", err.Error())})
			continue
		}
		a.LedgerNumber, a.Account, a.Source = tx.Ledger, tx.Account, tx.Source
		defer v.ledgerStep(a, tx.MemoHash, tx.Successful)
		closed := tx.ClosedAt.UTC().Format(dateLayout)
		a.LedgerTime = closed
		switch {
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
			if !a.tokenTime.IsZero() {
				if d := tx.ClosedAt.Sub(a.tokenTime); d > 24*time.Hour || d < -24*time.Hour {
					v.r.add("ledger.dates", Info, subject, m("ledger.dates", closed, a.TokenTime))
				}
			}
		}
	}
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
	confirmed := 0
	for _, a := range r.Anchorings {
		envs[trust.EnvironmentOf(a.Network)] = true
		if a.Ledger == "confirmed" {
			confirmed++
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
	if allConfirmed {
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
	if r.Environment == trust.Test {
		r.explanation = append(r.explanation, m("why.test"))
	} else if v.internalTSA {
		r.explanation = append(r.explanation, m("why.unqualified"))
	}
	switch {
	case !r.LedgerConsulted:
		r.explanation = append(r.explanation, m("why.ledger.no"))
	case allConfirmed:
		r.explanation = append(r.explanation, mn("why.ledger.yes", confirmed))
	default:
		r.explanation = append(r.explanation, m("why.ledger.part", confirmed, len(r.Anchorings)))
	}
	if v.block != nil {
		r.explanation = append(r.explanation, m("why.block"))
	} else {
		r.explanation = append(r.explanation, m("why.legacy"))
	}
}
