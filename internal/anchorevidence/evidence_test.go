package anchorevidence

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reference anchors, read once from the public history archives and kept
// in testdata.
var references = []struct {
	file    string
	network string
	ledger  uint32
	txHash  string
	root    string
	account string
	orgs    int
}{
	{
		file:    "public-66012533.json.gz",
		network: NetworkPublic,
		ledger:  66012533,
		txHash:  "2b29a249b9b2cf081e8a19cb8ed9e2ed8f55fb84d0db0aa76adaa839820fb777",
		root:    "c6c7f018cdb223f6f28384148c2e5fd3ca07353cefc090cfaf633ab6cecfecf1",
		orgs:    7,
	},
	{
		// First epoch of the built-in list: seven organizations, five required.
		file:    "public-62319687.json.gz",
		network: NetworkPublic,
		ledger:  62319687,
		txHash:  "c7d9c6b883e6f7a57e7caebd19d5c6526ec5a047020eeff729ea6a3631198655",
		root:    "b6e801a963a519caa190f151b7d8fa05791687517a088b4a92d83f5096cebf29",
		orgs:    5,
	},
	{
		file:    "testnet-6247475.json.gz",
		network: NetworkTestnet,
		ledger:  6247475,
		txHash:  "4354c33d6a170d81449d1867d3fad38a103c046950922cb66edbcc63918b0db8",
		root:    "fc0e222797db2ea3d4fbc32d3dd2ae88686b48dc2d7cb2ae86b917a88aa64955",
		orgs:    2,
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadReference(t *testing.T, file string) *Evidence {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "anchor-evidence", file))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestVerifyReference(t *testing.T) {
	for _, ref := range references {
		t.Run(ref.file, func(t *testing.T) {
			ev := loadReference(t, ref.file)
			if ev.TxHash != ref.txHash || ev.Ledger != ref.ledger || ev.MerkleRoot != ref.root {
				t.Fatalf("reference file does not match: %s ledger %d", ev.TxHash, ev.Ledger)
			}
			rep, err := Verify(ev, Options{ExpectedRoot: mustHex(t, ref.root), Accounts: []string{ev.Account}})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Organizations) < ref.orgs || rep.Threshold != ref.orgs {
				t.Fatalf("%d organizations, threshold %d, want threshold %d", len(rep.Organizations), rep.Threshold, ref.orgs)
			}
			// Round trip through the compressed form.
			b, err := ev.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			again, err := Unmarshal(b)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(again, Options{ExpectedRoot: mustHex(t, ref.root), Accounts: []string{ev.Account}}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// flip changes one byte of a base64 field.
func flip(t *testing.T, s string, offset int) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if offset < 0 {
		offset += len(b)
	}
	b[offset] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

func TestVerifyRejects(t *testing.T) {
	ref := references[0]
	root := mustHex(t, ref.root)
	account := loadReference(t, ref.file).Account
	other := "GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN"

	cases := []struct {
		name   string
		mutate func(ev *Evidence, opt *Options)
		check  Check
	}{
		{"unknown format", func(ev *Evidence, _ *Options) { ev.Format = "mailstone-stellar-anchor/2" }, CheckFormat},
		{"missing header", func(ev *Evidence, _ *Options) { ev.LedgerHeaderXDR = "" }, CheckFormat},
		{"trailing bytes", func(ev *Evidence, _ *Options) {
			b, _ := base64.StdEncoding.DecodeString(ev.ResultXDR)
			ev.ResultXDR = base64.StdEncoding.EncodeToString(append(b, 0, 0, 0, 0))
		}, CheckFormat},
		{"wrong network", func(ev *Evidence, _ *Options) {
			ev.Network, ev.NetworkPassphrase = NetworkTestnet, PassphraseTestnet
		}, CheckTxHash},
		{"other transaction hash", func(ev *Evidence, _ *Options) { ev.TxHash = strings.Repeat("ab", 32) }, CheckTxHash},
		{"memo is not the root", func(ev *Evidence, opt *Options) {
			ev.MerkleRoot = strings.Repeat("cd", 32)
			opt.ExpectedRoot = mustHex(t, ev.MerkleRoot)
		}, CheckContent},
		{"other account", func(ev *Evidence, opt *Options) {
			ev.Account = other
			opt.Accounts = []string{other}
		}, CheckContent},
		{"altered signature", func(ev *Evidence, _ *Options) {
			// The signature is the tail of the envelope; the transaction
			// hash does not cover it.
			ev.EnvelopeXDR = flip(t, ev.EnvelopeXDR, -1)
		}, CheckSignature},
		{"altered header", func(ev *Evidence, _ *Options) { ev.LedgerHeaderXDR = flip(t, ev.LedgerHeaderXDR, 40) }, CheckLedger},
		{"other ledger number", func(ev *Evidence, _ *Options) { ev.Ledger++ }, CheckLedger},
		{"other close time", func(ev *Evidence, _ *Options) { ev.CloseTime = "2026-12-15T17:00:00Z" }, CheckLedger},
		{"proof of another tree", func(_ *Evidence, opt *Options) { opt.ExpectedRoot = mustHex(t, strings.Repeat("ef", 32)) }, CheckRoot},
		{"no root given", func(_ *Evidence, opt *Options) { opt.ExpectedRoot = nil }, CheckRoot},
		{"unknown account", func(_ *Evidence, opt *Options) { opt.Accounts = []string{other} }, CheckAccount},
		{"too few organizations", func(ev *Evidence, _ *Options) { ev.SCPEnvelopesXDR = ev.SCPEnvelopesXDR[:6] }, CheckConsensus},
		{"same validator repeated", func(ev *Evidence, _ *Options) {
			for i := range ev.SCPEnvelopesXDR {
				ev.SCPEnvelopesXDR[i] = ev.SCPEnvelopesXDR[0]
			}
		}, CheckConsensus},
		{"altered validator signature", func(ev *Evidence, _ *Options) {
			ev.SCPEnvelopesXDR[0] = flip(t, ev.SCPEnvelopesXDR[0], -1)
		}, CheckConsensus},
		{"validators outside the list", func(_ *Evidence, opt *Options) {
			opt.Trust = &TrustList{
				Organizations: []Organization{{"Unknown", []string{other}}},
				Epochs:        []Epoch{{0, 1, []string{"Unknown"}}},
			}
		}, CheckConsensus},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := loadReference(t, ref.file)
			opt := Options{ExpectedRoot: root, Accounts: []string{account}}
			c.mutate(ev, &opt)
			_, err := Verify(ev, opt)
			var ve *Error
			if !errors.As(err, &ve) {
				t.Fatalf("expected a verification error, got %v", err)
			}
			if ve.Check != c.check {
				t.Fatalf("failed at %q, want %q (%v)", ve.Check, c.check, err)
			}
		})
	}
}

// The transaction set of another ledger cannot stand in: its hash is not
// the one the header names.
func TestVerifyRejectsForeignTxSet(t *testing.T) {
	ev := loadReference(t, references[0].file)
	ev.TxSetXDR = loadReference(t, references[1].file).TxSetXDR
	_, err := Verify(ev, Options{ExpectedRoot: mustHex(t, references[0].root), Accounts: []string{ev.Account}})
	var ve *Error
	if !errors.As(err, &ve) || ve.Check != CheckInclusion {
		t.Fatalf("want an inclusion failure, got %v", err)
	}
}

func TestEpochAt(t *testing.T) {
	for ledger, want := range map[uint32]int{62319687: 5, 63486399: 5, 63486400: 5, 64154432: 6, 64160767: 6, 64160768: 7, 66012533: 7} {
		if got := publicTrust.EpochAt(ledger).Threshold; got != want {
			t.Errorf("threshold at %d = %d, want %d", ledger, got, want)
		}
	}
	names := map[string]bool{}
	for _, o := range publicTrust.Organizations {
		names[o.Name] = true
	}
	for _, e := range publicTrust.Epochs {
		for _, o := range e.Organizations {
			if !names[o] {
				t.Errorf("epoch %d names unknown organization %q", e.FromLedger, o)
			}
		}
	}
}

func TestUnmarshalRefusesGarbage(t *testing.T) {
	if _, err := Unmarshal([]byte{0x1f, 0x8b, 0, 0}); err == nil {
		t.Fatal("truncated gzip accepted")
	}
	if _, err := Unmarshal([]byte("not json")); err == nil {
		t.Fatal("garbage accepted")
	}
}

// A list that knows too few of the validators that signed answers "update
// the verifier", which a caller can tell from an evidence that does not hold.
func TestVerifyOutdatedList(t *testing.T) {
	ref := references[0]
	ev := loadReference(t, ref.file)
	old := &TrustList{
		Organizations: publicTrust.Organizations[:3],
		Epochs:        []Epoch{{0, 3, []string{publicTrust.Organizations[0].Name, publicTrust.Organizations[1].Name, "Gone Inc."}}},
	}
	_, err := Verify(ev, Options{ExpectedRoot: mustHex(t, ref.root), Accounts: []string{ev.Account}, Trust: old})
	var ve *Error
	if !errors.As(err, &ve) || ve.Check != CheckConsensus || !errors.Is(err, ErrTrustOutdated) {
		t.Fatalf("want an outdated-list consensus failure, got %v", err)
	}
	// With no other validator in the evidence, it simply does not hold.
	ev.SCPEnvelopesXDR = nil
	if _, err := Verify(ev, Options{ExpectedRoot: mustHex(t, ref.root), Accounts: []string{ev.Account}}); err == nil || errors.Is(err, ErrTrustOutdated) {
		t.Fatalf("no message at all: %v", err)
	}
}
