package timestamp

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
)

// Token is a verified RFC 3161 timestamp token, with what a caller needs to
// decide who issued it: the signer certificate and the certificates the
// token carries.
type Token struct {
	Time        time.Time
	Serial      string
	Imprint     string // hex of the hash the token covers
	SignatureOK bool
	Note        string // why the signature could not be verified, when it could not
	Signer      *x509.Certificate
	Carried     []*x509.Certificate // every certificate of the token, signer included
}

type tokenInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint struct {
		HashAlgorithm asn1.RawValue
		HashedMessage []byte
	}
	SerialNumber *big.Int
	GenTime      time.Time `asn1:"generalized"`
}

// Open verifies a timestamp given either as a full TimeStampResp (what a
// proof document prints) or as a bare TimeStampToken (what a PDF signature
// embeds). The signature is checked against the certificate the token
// carries, for RSA PKCS#1 v1.5 and RSASSA-PSS alike.
func Open(der []byte) (*Token, error) {
	token := der
	if inner, ok := tokenOfResponse(der); ok {
		token = inner
	}
	p7, err := pkcs7.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("timestamp token: %w", err)
	}
	var info tokenInfo
	if _, err := asn1.Unmarshal(p7.Content, &info); err != nil {
		return nil, fmt.Errorf("timestamp token content: %w", err)
	}
	t := &Token{Time: info.GenTime.UTC(), Imprint: hex.EncodeToString(info.MessageImprint.HashedMessage), Carried: p7.Certificates}
	if info.SerialNumber != nil {
		t.Serial = new(big.Int).Abs(info.SerialNumber).String()
	}
	t.Signer = p7.GetOnlySigner()
	if t.Signer == nil {
		t.Note = "the token carries no signer certificate"
		return t, nil
	}
	stamping := false
	for _, u := range t.Signer.ExtKeyUsage {
		if u == x509.ExtKeyUsageTimeStamping {
			stamping = true
		}
	}
	if !stamping {
		t.Note = "the signer certificate is not a timestamping certificate"
		return t, nil
	}
	switch err := p7.Verify(); {
	case err == nil:
		t.SignatureOK = true
	case strings.Contains(err.Error(), "unsupported algorithm"):
		if perr := verifyRSAPSSTimestamp(token, t.Signer); perr == nil {
			t.SignatureOK = true
		} else {
			t.Note = perr.Error()
		}
	default:
		t.Note = err.Error()
	}
	return t, nil
}

// tokenOfResponse returns the TimeStampToken of a TimeStampResp. A bare token
// is a ContentInfo whose first element is an OID; a response starts with a
// PKIStatusInfo sequence.
func tokenOfResponse(der []byte) ([]byte, bool) {
	var outer, first asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil || outer.Tag != asn1.TagSequence {
		return nil, false
	}
	rest, err := asn1.Unmarshal(outer.Bytes, &first)
	if err != nil || first.Tag != asn1.TagSequence || first.Class != asn1.ClassUniversal {
		return nil, false
	}
	if len(rest) == 0 {
		return nil, false
	}
	return rest, true
}
