package trust

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

func TestAnchorsLoad(t *testing.T) {
	roots, inter := SealPools()
	if roots == nil || inter == nil || len(sealCerts) != 2 || len(qualifiedCerts) == 0 {
		t.Fatalf("anchors missing: %d seal, %d timestamp", len(sealCerts), len(qualifiedCerts))
	}
	// The intermediate must chain to the root: a mismatched pair would make
	// every seal "unknown" without any error.
	for _, c := range sealCerts {
		if selfSigned(c) {
			continue
		}
		if _, err := c.Verify(x509Opts(roots, c.NotBefore.Add(24*time.Hour))); err != nil {
			t.Fatalf("seal intermediate does not chain to the root: %v", err)
		}
	}
}

func TestAccounts(t *testing.T) {
	if a := AccountOn("PUBLIC", "GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4"); a == nil || a.Environment != Production {
		t.Fatal("production account not recognised")
	}
	// A test account must not pass for production, nor the reverse.
	if AccountOn("public", "GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN") != nil {
		t.Fatal("the test account must not be accepted on the public network")
	}
	if AccountOn("testnet", "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF") != nil {
		t.Fatal("an unknown account must not be accepted")
	}
	if EnvironmentOf("Testnet") != Test || EnvironmentOf("public") != Production || EnvironmentOf("x") != "" {
		t.Fatal("environment of a network")
	}
}

func TestListNamesEveryAnchor(t *testing.T) {
	if got := len(List()); got != 1+len(sealCerts)+2*len(accounts)+len(qualifiedCerts)+len(recognisedCerts) {
		t.Fatalf("List: %d entries", got)
	}
}

// A timestamping unit whose certificate is issued by an authority of
// anchors/timestamp-recognised.pem is recognised, and never reported as
// qualified; outside the validity of its certificate it is unknown.
func TestClassifyTimestampRecognised(t *testing.T) {
	raw, err := os.ReadFile("testdata/tsu-certinomis.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	unit, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	class, authority := ClassifyTimestamp(unit, nil, time.Date(2026, 6, 20, 7, 0, 0, 0, time.UTC))
	if class != TimestampRecognised || authority != "Certinomis - Timestamp CA" {
		t.Fatalf("class=%q authority=%q", class, authority)
	}
	if class, _ := ClassifyTimestamp(unit, nil, unit.NotAfter.Add(24*time.Hour)); class != TimestampUnknown {
		t.Fatalf("a token dated after the certificate expired is %q", class)
	}
}

// The unit of MailStone's qualified timestamping service is pinned as the
// eIDAS trusted list gives it: it is qualified, while another unit of the
// same issuer (the one of the test environments) is only recognised.
func TestClassifyTimestampMailStoneUnit(t *testing.T) {
	raw, err := os.ReadFile("testdata/tsu-mailstone-unit11.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	unit, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	class, authority := ClassifyTimestamp(unit, nil, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if class != TimestampQualified || authority != "MailStone-TimeStamp Unit1.1" {
		t.Fatalf("class=%q authority=%q", class, authority)
	}
}
