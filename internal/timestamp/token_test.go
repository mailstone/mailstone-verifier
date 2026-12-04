package timestamp

import "testing"

func TestOpenVerifiesARealToken(t *testing.T) {
	tok, err := Open(loadToken(t))
	if err != nil {
		t.Fatal(err)
	}
	if !tok.SignatureOK || tok.Imprint != batchRoot || tok.Signer == nil || tok.Time.IsZero() {
		t.Fatalf("token not verified: %+v", tok)
	}
}

func TestOpenRejectsAnAlteredToken(t *testing.T) {
	der := loadToken(t)
	// Flip one byte of the covered hash, well inside the signed content.
	tok, err := Open(der)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+32 <= len(der); i++ {
		if hexEq(der[i:i+32], tok.Imprint) {
			der[i] ^= 0x01
			break
		}
	}
	if got, err := Open(der); err == nil && got.SignatureOK {
		t.Fatal("an altered token must not verify")
	}
}

func hexEq(b []byte, h string) bool {
	const digits = "0123456789abcdef"
	if len(h) != 2*len(b) {
		return false
	}
	for i, c := range b {
		if h[2*i] != digits[c>>4] || h[2*i+1] != digits[c&15] {
			return false
		}
	}
	return true
}
