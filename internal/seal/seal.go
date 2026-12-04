// Package seal checks the electronic seal of a PDF: a PAdES signature that
// covers the whole file, verified against the certificate it carries, and,
// separately, whether that certificate is one the caller trusts.
//
// The two questions are kept apart. "The signature holds" says the file has
// not changed since it was sealed, by whoever sealed it. "The seal is
// trusted" says who that was: the certificate chains to an authority the
// caller gave, and names the organisation the caller expects.
//
// Not checked: revocation. The tool works without the network and the seals
// carry no revocation data.
package seal

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/smallstep/pkcs7"

	"mailstone-verifier/internal/timestamp"
	"mailstone-verifier/internal/trust"
)

// Trust is what a seal is compared with.
type Trust struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool // known intermediates, added to those the seal carries
	Organisation  string         // organisation identifier the certificate must name
}

// MailStone is the trust the tool ships with.
func MailStone() Trust {
	roots, inter := trust.SealPools()
	return Trust{Roots: roots, Intermediates: inter, Organisation: trust.SealOrganisation}
}

// Result of a check.
type Result struct {
	Signed      bool   // the file carries a signature
	Signatures  int    // how many
	SubFilter   string // e.g. ETSI.CAdES.detached
	CoversWhole bool   // the signed ranges are the whole file but the signature itself
	SignatureOK bool   // the signature verifies over the signed ranges
	Note        string // why not, when it does not

	ByteRange [4]int // the signed ranges: offset and length, twice

	Cert         *x509.Certificate // the seal certificate
	Organisation string            // its organisation identifier
	SignedAt     time.Time         // from the embedded timestamp when there is one, else the date the signature states
	SignedAtSure bool              // SignedAt comes from a verified embedded timestamp

	Chained        bool   // the certificate chains to a trusted root
	Authority      string // the root reached
	OrganisationOK bool   // the certificate names the expected organisation
	ChainNote      string
	Expired        bool // the certificate is no longer valid today
}

// Intact says the file is exactly what was sealed.
func (r *Result) Intact() bool {
	return r != nil && r.Signed && r.SignatureOK && r.CoversWhole
}

// Trusted says the seal is intact and was applied by the expected organisation.
func (r *Result) Trusted() bool {
	return r.Intact() && r.Chained && r.OrganisationOK
}

var (
	byteRangeRe = regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)
	subFilterRe = regexp.MustCompile(`/SubFilter\s*/([A-Za-z0-9.]+)`)
	dateRe      = regexp.MustCompile(`/M\s*\(D:(\d{14})([Zz]|[+-]\d{2}'?\d{2}'?)?`)
	oidTSToken  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
)

// Verify checks the last signature of the PDF, the one that must cover
// everything before it, against tr. now is the date used to say whether the
// certificate has expired since.
func Verify(data []byte, tr Trust, now time.Time) (*Result, error) {
	res := &Result{}
	ms := byteRangeRe.FindAllSubmatchIndex(data, -1)
	if len(ms) == 0 {
		return res, nil
	}
	res.Signed, res.Signatures = true, len(ms)
	m := ms[len(ms)-1]
	var r [4]int
	for i := 0; i < 4; i++ {
		n, err := strconv.Atoi(string(data[m[2+2*i]:m[3+2*i]]))
		if err != nil {
			return res, fmt.Errorf("signed ranges: %w", err)
		}
		r[i] = n
	}
	a, b, c, d := r[0], r[1], r[2], r[3]
	res.ByteRange = r
	if a < 0 || b < 0 || d < 0 || c < a+b || c+d > len(data) || c+d < c {
		res.Note = "the signed ranges fall outside the file"
		return res, nil
	}
	res.CoversWhole = a == 0 && c+d == len(data)
	around := data[max(0, m[0]-2048):min(len(data), m[1]+256)]
	if sf := subFilterRe.FindSubmatch(around); sf != nil {
		res.SubFilter = string(sf[1])
	}
	gap := bytes.TrimSpace(data[a+b : c])
	if len(gap) < 2 || gap[0] != '<' || gap[len(gap)-1] != '>' {
		res.Note = "no signature value between the signed ranges"
		return res, nil
	}
	raw, err := hex.DecodeString(string(bytes.TrimSpace(gap[1 : len(gap)-1])))
	if err != nil {
		res.Note = "the signature value is not hexadecimal"
		return res, nil
	}
	var der asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &der); err != nil {
		res.Note = "the signature value cannot be decoded"
		return res, nil
	}
	p7, err := pkcs7.Parse(der.FullBytes)
	if err != nil {
		res.Note = "the signature value cannot be decoded: " + err.Error()
		return res, nil
	}
	signed := make([]byte, 0, b+d)
	signed = append(signed, data[a:a+b]...)
	signed = append(signed, data[c:c+d]...)
	p7.Content = signed
	if err := p7.Verify(); err != nil {
		res.Note = err.Error()
	} else {
		res.SignatureOK = true
	}
	res.Cert = p7.GetOnlySigner()
	if res.Cert == nil {
		res.SignatureOK = false
		if res.Note == "" {
			res.Note = "the signature names no single signer certificate"
		}
		return res, nil
	}
	res.Organisation = trust.OrganisationIdentifier(res.Cert)

	// When was it sealed: the embedded timestamp when it verifies and covers
	// this signature, else the date the signature dictionary states (it lies
	// inside the signed ranges, so it is what the signer wrote).
	if len(p7.Signers) == 1 {
		si := p7.Signers[0]
		sum := sha256.Sum256(si.EncryptedDigest)
		for _, attr := range si.UnauthenticatedAttributes {
			if !attr.Type.Equal(oidTSToken) {
				continue
			}
			if tok, terr := timestamp.Open(attr.Value.Bytes); terr == nil && tok.SignatureOK && tok.Imprint == hex.EncodeToString(sum[:]) {
				res.SignedAt, res.SignedAtSure = tok.Time, true
			}
			break
		}
	}
	if res.SignedAt.IsZero() {
		// The signature dictionary starts at the last "obj" before the ranges.
		from := max(0, m[0]-2048)
		if i := bytes.LastIndex(data[from:m[0]], []byte(" obj")); i >= 0 {
			from += i
		} else {
			from = m[0]
		}
		if dm := dateRe.FindSubmatch(data[from:min(len(data), c+4096)]); dm != nil {
			if t, err := time.Parse("20060102150405", string(dm[1])); err == nil {
				res.SignedAt = t.UTC() // the zone offset is ignored: a day's precision is enough here
			}
		}
	}

	at := res.SignedAt
	if at.IsZero() {
		at = now
	}
	inter := x509.NewCertPool()
	if tr.Intermediates != nil {
		inter = tr.Intermediates.Clone()
	}
	for _, cert := range p7.Certificates {
		if cert != res.Cert {
			inter.AddCert(cert)
		}
	}
	if tr.Roots == nil {
		res.ChainNote = "no trusted authority to compare with"
	} else if chains, err := res.Cert.Verify(x509.VerifyOptions{Roots: tr.Roots, Intermediates: inter, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		res.ChainNote = err.Error()
	} else {
		res.Chained = true
		res.Authority = chains[0][len(chains[0])-1].Subject.CommonName
	}
	res.OrganisationOK = tr.Organisation != "" && res.Organisation == tr.Organisation
	res.Expired = now.After(res.Cert.NotAfter)
	return res, nil
}
