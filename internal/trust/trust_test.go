package trust

import (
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
	if got := len(List()); got != 1+len(sealCerts)+2*len(accounts)+len(qualifiedCerts) {
		t.Fatalf("List: %d entries", got)
	}
}
