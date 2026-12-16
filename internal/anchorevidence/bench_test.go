package anchorevidence

import (
	"encoding/hex"
	"os"
	"testing"
)

// One evidence of the public network, from the compressed file to the
// verdict: what an export of proofs costs per anchoring.
func BenchmarkVerifyPublic(b *testing.B) {
	raw, err := os.ReadFile("testdata/anchor-evidence/public-66012533.json.gz")
	if err != nil {
		b.Fatal(err)
	}
	root, _ := hex.DecodeString("c6c7f018cdb223f6f28384148c2e5fd3ca07353cefc090cfaf633ab6cecfecf1")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ev, err := Unmarshal(raw)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Verify(ev, Options{ExpectedRoot: root, Accounts: []string{ev.Account}}); err != nil {
			b.Fatal(err)
		}
	}
}
