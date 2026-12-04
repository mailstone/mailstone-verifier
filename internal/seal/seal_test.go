package seal

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

type authority struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newAuthority(t *testing.T, name string) authority {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return authority{cert, key}
}

// issue makes a seal certificate for organisation org, valid until notAfter.
func (a authority) issue(t *testing.T, org string, notAfter time.Time) authority {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "Test seal", ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: org}}}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: subject, NotBefore: now.AddDate(-1, 0, 0), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return authority{cert, key}
}

// sealed builds a file with the layout of a signed PDF: two signed ranges
// around a hexadecimal signature value.
func sealed(t *testing.T, signer authority) []byte {
	t.Helper()
	const room = 8192
	head := "%%PDF-1.7\n1 0 obj\n<< /Type /Sig /SubFilter /ETSI.CAdES.detached /M (D:20261204110000Z)\n /ByteRange [0 %010d %010d %010d] /Contents"
	tail := ">>\nendobj\n%EOF\n"
	first := len(fmt.Sprintf(head, 0, 0, 0))
	prefix := fmt.Sprintf(head, first, first+room+2, len(tail))
	sd, err := pkcs7.NewSignedData([]byte(prefix + tail))
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.AddSigner(signer.cert, signer.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	sd.Detach()
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	value := hex.EncodeToString(der)
	if len(value) > room {
		t.Fatalf("signature of %d hex digits does not fit", len(value))
	}
	return []byte(prefix + "<" + value + strings.Repeat("0", room-len(value)) + ">" + tail)
}

func trustOf(a authority, org string) Trust {
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	return Trust{Roots: roots, Organisation: org}
}

func TestSeal(t *testing.T) {
	ca, other := newAuthority(t, "Test authority"), newAuthority(t, "Another authority")
	good := ca.issue(t, "NTRFR-000000001", now.AddDate(2, 0, 0))
	file := sealed(t, good)

	t.Run("intact and trusted", func(t *testing.T) {
		r, err := Verify(file, trustOf(ca, "NTRFR-000000001"), now)
		if err != nil || !r.Intact() || !r.Trusted() || r.Authority != "Test authority" || r.SignedAt.IsZero() || r.Expired {
			t.Fatalf("%v %+v", err, r)
		}
	})
	t.Run("one byte changed", func(t *testing.T) {
		b := append([]byte(nil), file...)
		b[3] ^= 1
		if r, _ := Verify(b, trustOf(ca, "NTRFR-000000001"), now); r.Intact() || r.Trusted() {
			t.Fatal("a changed file must not be intact")
		}
	})
	t.Run("one byte appended", func(t *testing.T) {
		r, _ := Verify(append(append([]byte(nil), file...), '\n'), trustOf(ca, "NTRFR-000000001"), now)
		if r.Intact() || !r.SignatureOK || r.CoversWhole {
			t.Fatalf("data added after the seal must be seen: %+v", r)
		}
	})
	t.Run("another authority", func(t *testing.T) {
		r, _ := Verify(file, trustOf(other, "NTRFR-000000001"), now)
		if !r.Intact() || r.Chained || r.Trusted() {
			t.Fatalf("a seal from an unknown authority is intact but not trusted: %+v", r)
		}
	})
	t.Run("another organisation of the same authority", func(t *testing.T) {
		r, _ := Verify(sealed(t, ca.issue(t, "NTRFR-999999999", now.AddDate(2, 0, 0))), trustOf(ca, "NTRFR-000000001"), now)
		if !r.Intact() || !r.Chained || r.OrganisationOK || r.Trusted() {
			t.Fatalf("the authority issues to everyone: the organisation must match: %+v", r)
		}
	})
	t.Run("certificate expired since", func(t *testing.T) {
		// Valid when it sealed (the signature states 2026-12-04), expired today.
		old := sealed(t, ca.issue(t, "NTRFR-000000001", now.AddDate(0, 1, 0)))
		r, _ := Verify(old, trustOf(ca, "NTRFR-000000001"), now.AddDate(3, 0, 0))
		if !r.Trusted() || !r.Expired {
			t.Fatalf("a seal applied while the certificate was valid stays trusted: %+v", r)
		}
	})
	t.Run("no seal", func(t *testing.T) {
		r, err := Verify([]byte("%PDF-1.7\n%%EOF\n"), trustOf(ca, "x"), now)
		if err != nil || r.Signed || r.Intact() {
			t.Fatalf("%v %+v", err, r)
		}
	})
	t.Run("ranges outside the file", func(t *testing.T) {
		r, err := Verify([]byte("/ByteRange [0 10 999999 5] /Contents<00>"), trustOf(ca, "x"), now)
		if err != nil || r.Intact() {
			t.Fatalf("%v %+v", err, r)
		}
	})
}

func TestShippedTrustLoads(t *testing.T) {
	if tr := MailStone(); tr.Roots == nil || tr.Organisation == "" {
		t.Fatal("the shipped trust is empty")
	}
}
