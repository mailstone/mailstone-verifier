package anchorevidence

import (
	"strings"
	"testing"
)

// The fingerprint changes with any fact of the list and with nothing else.
func TestFingerprint(t *testing.T) {
	a := publicTrust.Fingerprint()
	if len(a) != 64 || a == testnetTrust.Fingerprint() {
		t.Fatalf("fingerprint %q", a)
	}
	c := *publicTrust
	c.Epochs = append([]Epoch(nil), publicTrust.Epochs...)
	c.Epochs[len(c.Epochs)-1].Threshold++
	if c.Fingerprint() == a {
		t.Fatal("a changed threshold kept the fingerprint")
	}
	if !strings.Contains(publicTrust.Canonical(), "epoch from-ledger 0 threshold 5 of ") {
		t.Fatalf("canonical text:\n%s", publicTrust.Canonical())
	}
	t.Logf("public %s testnet %s", a, testnetTrust.Fingerprint())
}
