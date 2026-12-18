package anchorevidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// Check names one of the offline controls. The order of the constants is
// the order in which Verify runs them.
type Check string

const (
	CheckFormat    Check = "format"
	CheckTxHash    Check = "tx_hash"
	CheckContent   Check = "content"
	CheckSignature Check = "signature"
	CheckResult    Check = "result"
	CheckLedger    Check = "ledger"
	CheckRoot      Check = "merkle_root"
	CheckAccount   Check = "account"
	CheckInclusion Check = "inclusion"
	CheckConsensus Check = "consensus"
)

// Error is a failed control. Verify stops at the first one.
type Error struct {
	Check Check
	Err   error
}

func (e *Error) Error() string { return fmt.Sprintf("anchor evidence: %s: %v", e.Check, e.Err) }
func (e *Error) Unwrap() error { return e.Err }

// ErrTrustOutdated: the validators of the built-in list do not reach their
// threshold, while validators the list does not know signed the ledger too.
// The evidence is probably sound and the list of this verifier too old.
var ErrTrustOutdated = errors.New("the validator list of this verifier is probably out of date, update the verifier")

// ErrFormatNewer: the document names a version of the format this verifier
// does not know yet. Nothing can be said of the evidence; the verifier is
// too old for it.
var ErrFormatNewer = errors.New("this evidence uses a version of the format more recent than this verifier, update the verifier")

// newerFormat tells a version of the format above the ones known from
// anything else ("mailstone-stellar-anchor/3", not "something/1").
func newerFormat(format string) bool {
	const prefix = "mailstone-stellar-anchor/"
	if len(format) <= len(prefix) || format[:len(prefix)] != prefix {
		return false
	}
	n := 0
	for _, c := range format[len(prefix):] {
		if c < '0' || c > '9' || n > 1<<20 {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n > 2
}

func fail(c Check, format string, a ...any) error {
	return &Error{Check: c, Err: fmt.Errorf(format, a...)}
}

// Options sets what the evidence is checked against. Everything here comes
// from the verifier or from the sealed proof, never from the evidence.
type Options struct {
	// ExpectedRoot is the Merkle root recomputed from the proof being
	// verified. Required.
	ExpectedRoot []byte
	// Accounts is the list of known MailStone accounts. Required.
	Accounts []string
	// Trust overrides the built-in validator list (tests).
	Trust *TrustList
}

// Report describes a successful verification.
type Report struct {
	Network       string
	Account       string
	TxHash        string
	Ledger        uint32
	CloseTime     time.Time
	Organizations []string // organizations whose validator confirmed the ledger
	Threshold     int      // organizations required for this ledger
	Known         int      // organizations of the top tier for this ledger
	// Others counts the valid messages of validators outside the built-in
	// list: above zero, the list of this verifier is probably out of date.
	Others int
}

// Verify runs every offline control, in order, and stops at the first
// failure. It performs no network access.
func Verify(ev *Evidence, opt Options) (*Report, error) {
	d, err := decode(ev)
	if err != nil {
		return nil, err
	}

	// 2. Transaction hash.
	tx := d.env.V1.Tx
	payload, err := (&xdr.TransactionSignaturePayload{
		NetworkId: xdr.Hash(sha256.Sum256([]byte(ev.NetworkPassphrase))),
		TaggedTransaction: xdr.TransactionSignaturePayloadTaggedTransaction{
			Type: xdr.EnvelopeTypeEnvelopeTypeTx,
			Tx:   &tx,
		},
	}).MarshalBinary()
	if err != nil {
		return nil, fail(CheckTxHash, "encode payload: %v", err)
	}
	hash := sha256.Sum256(payload)
	if !bytes.Equal(hash[:], d.txHash) {
		return nil, fail(CheckTxHash, "computed %x, document says %x", hash, d.txHash)
	}

	// 3. Content: one native payment from the account to itself, with the
	// root as hash memo.
	source, pub, err := accountOf(tx.SourceAccount)
	if err != nil {
		return nil, fail(CheckContent, "source account: %v", err)
	}
	if source != ev.Account {
		return nil, fail(CheckContent, "source account %s is not %s", source, ev.Account)
	}
	if len(tx.Operations) != 1 {
		return nil, fail(CheckContent, "%d operations, one expected", len(tx.Operations))
	}
	op := tx.Operations[0]
	if op.SourceAccount != nil {
		if a, _, err := accountOf(*op.SourceAccount); err != nil || a != ev.Account {
			return nil, fail(CheckContent, "operation source is not %s", ev.Account)
		}
	}
	pay, ok := op.Body.GetPaymentOp()
	if !ok {
		return nil, fail(CheckContent, "operation is %s, payment expected", op.Body.Type)
	}
	if a, _, err := accountOf(pay.Destination); err != nil || a != ev.Account {
		return nil, fail(CheckContent, "payment destination is not %s", ev.Account)
	}
	if pay.Asset.Type != xdr.AssetTypeAssetTypeNative {
		return nil, fail(CheckContent, "payment asset is not native")
	}
	memo, ok := tx.Memo.GetHash()
	if !ok {
		return nil, fail(CheckContent, "memo is %s, hash expected", tx.Memo.Type)
	}
	if !bytes.Equal(memo[:], d.root) {
		return nil, fail(CheckContent, "memo %x is not merkle_root %x", memo, d.root)
	}

	// 4. Signature of the account on the payload hash.
	signed := false
	for _, s := range d.env.V1.Signatures {
		if bytes.Equal(s.Hint[:], pub[len(pub)-4:]) && ed25519.Verify(pub, hash[:], s.Signature) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, fail(CheckSignature, "no valid signature of %s", ev.Account)
	}

	// 5. Result. Version 2 reads it in the result set of the ledger, which
	// control 9 ties to the header.
	if d.v2 {
		r, ok := resultIn(&d.resultSet, d.txHash)
		if !ok {
			return nil, fail(CheckInclusion, "transaction is not in the ledger's result set")
		}
		d.result = *r
	}
	if d.result.Result.Code != xdr.TransactionResultCodeTxSuccess {
		return nil, fail(CheckResult, "result is %s", d.result.Result.Code)
	}

	// 6. Ledger header.
	headerHash := sha256.Sum256(d.headerRaw)
	if !bytes.Equal(headerHash[:], d.ledgerHash) {
		return nil, fail(CheckLedger, "header hash %x is not ledger_hash %x", headerHash, d.ledgerHash)
	}
	if uint32(d.header.LedgerSeq) != ev.Ledger {
		return nil, fail(CheckLedger, "header is ledger %d, document says %d", d.header.LedgerSeq, ev.Ledger)
	}
	closeTime := int64(d.header.ScpValue.CloseTime)
	if closeTime != d.closeTime.Unix() {
		return nil, fail(CheckLedger, "header close time %d is not close_time %s", closeTime, ev.CloseTime)
	}
	if ev.Checkpoint != Checkpoint(ev.Ledger) {
		return nil, fail(CheckLedger, "checkpoint %d does not hold ledger %d", ev.Checkpoint, ev.Ledger)
	}
	if tb := timeBounds(tx.Cond); tb != nil {
		if int64(tb.MinTime) > closeTime || (tb.MaxTime != 0 && int64(tb.MaxTime) < closeTime) {
			return nil, fail(CheckLedger, "close time %d outside the transaction time bounds [%d, %d]", closeTime, tb.MinTime, tb.MaxTime)
		}
	}

	// 7. Link with the proof being verified.
	if len(opt.ExpectedRoot) == 0 {
		return nil, fail(CheckRoot, "no root to compare with")
	}
	if !bytes.Equal(opt.ExpectedRoot, d.root) {
		return nil, fail(CheckRoot, "proof root %x is not merkle_root %x", opt.ExpectedRoot, d.root)
	}

	// 8. Known MailStone account.
	known := false
	for _, a := range opt.Accounts {
		if a == ev.Account {
			known = true
			break
		}
	}
	if !known {
		return nil, fail(CheckAccount, "%s is not a known MailStone account", ev.Account)
	}

	// 9. Inclusion in the ledger: the set carried by the document is the
	// one the header names, and it holds the transaction. Version 2: the
	// result set, where control 5 found the transaction by its hash.
	// Version 1: the transaction set, searched for the exact envelope.
	if d.v2 {
		setHash := sha256.Sum256(d.resultSetRaw)
		if !bytes.Equal(setHash[:], d.header.TxSetResultHash[:]) {
			return nil, fail(CheckInclusion, "result set hash %x is not the header's %x", setHash, d.header.TxSetResultHash)
		}
	} else {
		setHash := sha256.Sum256(d.txSetRaw)
		if !bytes.Equal(setHash[:], d.header.ScpValue.TxSetHash[:]) {
			return nil, fail(CheckInclusion, "transaction set hash %x is not the header's %x", setHash, d.header.ScpValue.TxSetHash)
		}
		found, err := txSetContains(&d.txSet, d.envRaw)
		if err != nil {
			return nil, fail(CheckInclusion, "%v", err)
		}
		if !found {
			return nil, fail(CheckInclusion, "transaction is not in the ledger's transaction set")
		}
	}

	// 10. Validation by the network.
	trust := opt.Trust
	if trust == nil {
		trust = DefaultTrust(ev.Network)
	}
	if trust == nil {
		return nil, fail(CheckConsensus, "no validator list for network %q", ev.Network)
	}
	epoch := trust.EpochAt(ev.Ledger)
	if epoch.Threshold == 0 {
		return nil, fail(CheckConsensus, "no validator list for ledger %d", ev.Ledger)
	}
	active := make(map[string]bool, len(epoch.Organizations))
	for _, o := range epoch.Organizations {
		active[o] = true
	}
	value, err := d.header.ScpValue.MarshalBinary()
	if err != nil {
		return nil, fail(CheckConsensus, "encode header value: %v", err)
	}
	networkID := sha256.Sum256([]byte(ev.NetworkPassphrase))
	confirmed := map[string]bool{}
	others := 0
	for i, e := range d.scp {
		ext, ok := e.Statement.Pledges.GetExternalize()
		if !ok {
			return nil, fail(CheckConsensus, "message %d is %s, externalize expected", i, e.Statement.Pledges.Type)
		}
		if uint64(e.Statement.SlotIndex) != uint64(ev.Ledger) {
			return nil, fail(CheckConsensus, "message %d is for slot %d", i, e.Statement.SlotIndex)
		}
		if !bytes.Equal(ext.Commit.Value, value) {
			return nil, fail(CheckConsensus, "message %d externalizes another value than the ledger header's", i)
		}
		node := e.Statement.NodeId
		if node.Type != xdr.PublicKeyTypePublicKeyTypeEd25519 || node.Ed25519 == nil {
			return nil, fail(CheckConsensus, "message %d: unsupported validator key", i)
		}
		statement, err := e.Statement.MarshalBinary()
		if err != nil {
			return nil, fail(CheckConsensus, "message %d: %v", i, err)
		}
		// stellar-core signs networkID ‖ ENVELOPE_TYPE_SCP ‖ statement.
		signedData := make([]byte, 0, len(networkID)+4+len(statement))
		signedData = append(signedData, networkID[:]...)
		signedData = append(signedData, 0, 0, 0, byte(xdr.EnvelopeTypeEnvelopeTypeScp))
		signedData = append(signedData, statement...)
		if !ed25519.Verify(ed25519.PublicKey(node.Ed25519[:]), signedData, e.Signature) {
			return nil, fail(CheckConsensus, "message %d: invalid validator signature", i)
		}
		id := xdr.AccountId(node)
		if org, ok := trust.organizationOf(id.Address()); ok && active[org] {
			confirmed[org] = true
		} else {
			others++
		}
	}
	if len(confirmed) < epoch.Threshold {
		if others > 0 {
			return nil, &Error{Check: CheckConsensus, Err: fmt.Errorf("%d known organizations confirmed the ledger, %d required; %d validators unknown to this verifier also did: %w", len(confirmed), epoch.Threshold, others, ErrTrustOutdated)}
		}
		return nil, fail(CheckConsensus, "%d known organizations confirmed the ledger, %d required", len(confirmed), epoch.Threshold)
	}

	rep := &Report{
		Network:   ev.Network,
		Account:   ev.Account,
		TxHash:    ev.TxHash,
		Ledger:    ev.Ledger,
		CloseTime: d.closeTime,
		Threshold: epoch.Threshold,
		Known:     len(epoch.Organizations),
		Others:    others,
	}
	for o := range confirmed {
		rep.Organizations = append(rep.Organizations, o)
	}
	sort.Strings(rep.Organizations)
	return rep, nil
}

// decoded holds the binary form of a document.
type decoded struct {
	v2                       bool // version 2: result set, no transaction set
	root, txHash, ledgerHash []byte
	closeTime                time.Time
	envRaw, headerRaw        []byte
	txSetRaw                 []byte
	resultSetRaw             []byte
	env                      xdr.TransactionEnvelope
	result                   xdr.TransactionResult
	header                   xdr.LedgerHeader
	txSet                    xdr.GeneralizedTransactionSet
	resultSet                xdr.TransactionResultSet
	scp                      []xdr.ScpEnvelope
}

// decode is control 1: known format, fields present, XDR readable.
func decode(ev *Evidence) (*decoded, error) {
	if ev == nil {
		return nil, fail(CheckFormat, "no document")
	}
	if ev.Format != FormatV1 && ev.Format != FormatV2 {
		if newerFormat(ev.Format) {
			return nil, &Error{Check: CheckFormat, Err: fmt.Errorf("format %q: %w", ev.Format, ErrFormatNewer)}
		}
		return nil, fail(CheckFormat, "unknown format %q", ev.Format)
	}
	pass, ok := Passphrase(ev.Network)
	if !ok {
		return nil, fail(CheckFormat, "unknown network %q", ev.Network)
	}
	if ev.NetworkPassphrase != pass {
		return nil, fail(CheckFormat, "passphrase does not match network %q", ev.Network)
	}
	d := &decoded{v2: ev.Format == FormatV2}
	var err error
	hash32 := func(name, s string) ([]byte, error) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return nil, fail(CheckFormat, "%s is not a 32-byte hexadecimal hash", name)
		}
		return b, nil
	}
	if d.root, err = hash32("merkle_root", ev.MerkleRoot); err != nil {
		return nil, err
	}
	if d.txHash, err = hash32("tx_hash", ev.TxHash); err != nil {
		return nil, err
	}
	if d.ledgerHash, err = hash32("ledger_hash", ev.LedgerHash); err != nil {
		return nil, err
	}
	if d.closeTime, err = time.Parse(time.RFC3339, ev.CloseTime); err != nil {
		return nil, fail(CheckFormat, "close_time: %v", err)
	}
	if ev.Account == "" || ev.Ledger == 0 {
		return nil, fail(CheckFormat, "account or ledger missing")
	}
	bin := func(name, s string, into interface{ UnmarshalBinary([]byte) error }) ([]byte, error) {
		if s == "" {
			return nil, fail(CheckFormat, "%s missing", name)
		}
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fail(CheckFormat, "%s: %v", name, err)
		}
		if err := strictUnmarshal(raw, into); err != nil {
			return nil, fail(CheckFormat, "%s: %v", name, err)
		}
		return raw, nil
	}
	if d.envRaw, err = bin("envelope_xdr", ev.EnvelopeXDR, &d.env); err != nil {
		return nil, err
	}
	if d.env.Type != xdr.EnvelopeTypeEnvelopeTypeTx || d.env.V1 == nil {
		return nil, fail(CheckFormat, "envelope_xdr is %s, a plain transaction is expected", d.env.Type)
	}
	if d.headerRaw, err = bin("ledger_header_xdr", ev.LedgerHeaderXDR, &d.header); err != nil {
		return nil, err
	}
	if d.v2 {
		// One way only to tie the transaction to the ledger: a version 2
		// document does not carry the pieces of version 1.
		if ev.ResultXDR != "" || ev.TxSetXDR != "" {
			return nil, fail(CheckFormat, "result_xdr and tx_set_xdr do not belong to %s", FormatV2)
		}
		if d.resultSetRaw, err = bin("result_set_xdr", ev.ResultSetXDR, &d.resultSet); err != nil {
			return nil, err
		}
	} else {
		if ev.ResultSetXDR != "" {
			return nil, fail(CheckFormat, "result_set_xdr does not belong to %s", FormatV1)
		}
		if _, err = bin("result_xdr", ev.ResultXDR, &d.result); err != nil {
			return nil, err
		}
		if d.txSetRaw, err = bin("tx_set_xdr", ev.TxSetXDR, &d.txSet); err != nil {
			return nil, err
		}
	}
	var qs xdr.ScpQuorumSet
	if _, err = bin("quorum_set_xdr", ev.QuorumSetXDR, &qs); err != nil {
		return nil, err
	}
	if len(ev.SCPEnvelopesXDR) == 0 {
		return nil, fail(CheckFormat, "scp_envelopes_xdr missing")
	}
	d.scp = make([]xdr.ScpEnvelope, len(ev.SCPEnvelopesXDR))
	for i, s := range ev.SCPEnvelopesXDR {
		if _, err = bin(fmt.Sprintf("scp_envelopes_xdr[%d]", i), s, &d.scp[i]); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// strictUnmarshal decodes and refuses trailing or non-canonical bytes: the
// value must encode back to exactly the same bytes, since hashes are taken
// over the stored bytes.
func strictUnmarshal(raw []byte, into interface{ UnmarshalBinary([]byte) error }) error {
	if err := into.UnmarshalBinary(raw); err != nil {
		return err
	}
	m, ok := into.(interface{ MarshalBinary() ([]byte, error) })
	if !ok {
		return errors.New("type cannot be re-encoded")
	}
	back, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	if !bytes.Equal(back, raw) {
		return errors.New("not a canonical encoding")
	}
	return nil
}

// accountOf returns the address and the ed25519 key of a plain account.
func accountOf(m xdr.MuxedAccount) (string, ed25519.PublicKey, error) {
	if m.Type != xdr.CryptoKeyTypeKeyTypeEd25519 || m.Ed25519 == nil {
		return "", nil, errors.New("not a plain ed25519 account")
	}
	return m.Address(), ed25519.PublicKey(m.Ed25519[:]), nil
}

func timeBounds(c xdr.Preconditions) *xdr.TimeBounds {
	switch c.Type {
	case xdr.PreconditionTypePrecondTime:
		return c.TimeBounds
	case xdr.PreconditionTypePrecondV2:
		if c.V2 != nil {
			return c.V2.TimeBounds
		}
	}
	return nil
}

// resultIn returns the result of a transaction in the result set of its
// ledger. A hash present twice is refused: the set would not say which
// result is the transaction's.
func resultIn(set *xdr.TransactionResultSet, txHash []byte) (*xdr.TransactionResult, bool) {
	var out *xdr.TransactionResult
	for i := range set.Results {
		if bytes.Equal(set.Results[i].TransactionHash[:], txHash) {
			if out != nil {
				return nil, false
			}
			out = &set.Results[i].Result
		}
	}
	return out, out != nil
}

// txSetContains tells whether the exact envelope bytes are one of the
// transactions of the set.
func txSetContains(set *xdr.GeneralizedTransactionSet, envelope []byte) (bool, error) {
	found := false
	err := eachTx(set, func(e *xdr.TransactionEnvelope) (bool, error) {
		b, err := e.MarshalBinary()
		if err != nil {
			return false, err
		}
		if bytes.Equal(b, envelope) {
			found = true
			return false, nil
		}
		return true, nil
	})
	return found, err
}

// eachTx walks every transaction of a generalized set, classic and
// parallel phases alike, until fn returns false.
func eachTx(set *xdr.GeneralizedTransactionSet, fn func(*xdr.TransactionEnvelope) (bool, error)) error {
	if set.V != 1 || set.V1TxSet == nil {
		return fmt.Errorf("unsupported transaction set version %d", set.V)
	}
	for _, phase := range set.V1TxSet.Phases {
		switch {
		case phase.V == 0 && phase.V0Components != nil:
			for _, c := range *phase.V0Components {
				if c.TxsMaybeDiscountedFee == nil {
					continue
				}
				for i := range c.TxsMaybeDiscountedFee.Txs {
					if more, err := fn(&c.TxsMaybeDiscountedFee.Txs[i]); err != nil || !more {
						return err
					}
				}
			}
		case phase.V == 1 && phase.ParallelTxsComponent != nil:
			for _, stage := range phase.ParallelTxsComponent.ExecutionStages {
				for _, cluster := range stage {
					for i := range cluster {
						if more, err := fn(&cluster[i]); err != nil || !more {
							return err
						}
					}
				}
			}
		default:
			return fmt.Errorf("unsupported transaction phase version %d", phase.V)
		}
	}
	return nil
}

// envelopeSource returns the source account of a raw envelope.
func envelopeSource(raw []byte) (string, error) {
	var env xdr.TransactionEnvelope
	if err := env.UnmarshalBinary(raw); err != nil {
		return "", fmt.Errorf("anchorevidence: envelope: %w", err)
	}
	if env.Type != xdr.EnvelopeTypeEnvelopeTypeTx || env.V1 == nil {
		return "", fmt.Errorf("anchorevidence: envelope is %s, a plain transaction is expected", env.Type)
	}
	a, _, err := accountOf(env.V1.Tx.SourceAccount)
	if err != nil {
		return "", fmt.Errorf("anchorevidence: envelope: %w", err)
	}
	return a, nil
}

func decodeHeader(raw []byte) (*xdr.LedgerHeader, error) {
	var h xdr.LedgerHeader
	if err := h.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("anchorevidence: ledger header: %w", err)
	}
	return &h, nil
}
