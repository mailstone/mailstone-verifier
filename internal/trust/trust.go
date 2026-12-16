// Package trust holds the trust anchors of MailStone Verifier: what lets it
// say that a proof was issued by MailStone, and not merely that it is
// internally consistent.
//
// Integrity alone is not origin. Anyone can build a Merkle tree, write its
// root in a Stellar memo, buy a timestamp from any authority and sign a PDF
// with a home-made certificate named "MailStone": every recomputation would
// pass. The anchors below are what a forger cannot produce:
//
//   - the seal: a certificate issued to MailStone's organisation identifier
//     by the certification authority MailStone uses;
//   - the Stellar accounts MailStone anchors from;
//   - the timestamping authorities MailStone uses.
//
// The anchors are compiled in, and they are public data: certificates of
// authorities and public account identifiers. They cannot come from the
// document under verification, since a forger would write their own. A new
// anchor (a renewed certificate, a new account, a new authority) ships with a
// new version of the tool; old ones stay, with their dates.
package trust

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"mailstone-verifier/internal/anchorevidence"
)

//go:embed anchors/seal.pem
var sealPEM []byte

//go:embed anchors/timestamp-qualified.pem
var qualifiedPEM []byte

//go:embed anchors/timestamp-recognised.pem
var recognisedPEM []byte

// SealOrganisation is the organisation identifier (ETSI EN 319 412-1,
// attribute 2.5.4.97) of MailStone in its seal certificate. The authority
// issues certificates to many organisations: chaining to it is not enough,
// the certificate must name this one.
const SealOrganisation = "NTRFR-852381052"

// Environments a proof can come from.
const (
	Production = "production"
	Test       = "test"
)

// Stellar networks, as the proof dossiers name them.
const (
	NetworkPublic  = "public"
	NetworkTestnet = "testnet"
)

// Account is a Stellar account MailStone anchors from.
type Account struct {
	Network     string
	ID          string
	Environment string
}

// accounts lists the anchoring accounts. The environment of a proof is read
// from here and from the network, never from the seal: the same seal
// certificate is used on every environment.
var accounts = []Account{
	{Network: NetworkPublic, ID: "GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4", Environment: Production},
	{Network: NetworkTestnet, ID: "GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN", Environment: Test},
}

// AccountOn returns the anchoring account id on network, or nil when the
// account is not one of MailStone's on that network.
func AccountOn(network, id string) *Account {
	for i := range accounts {
		if accounts[i].Network == NormalizeNetwork(network) && accounts[i].ID == id {
			return &accounts[i]
		}
	}
	return nil
}

// NormalizeNetwork maps the names a proof may print to NetworkPublic or
// NetworkTestnet; anything else is returned lower-cased.
func NormalizeNetwork(n string) string {
	switch n = strings.ToLower(strings.TrimSpace(n)); n {
	case "public", "pubnet", "mainnet", "stellar", "stellar-public", "stellar-mainnet":
		return NetworkPublic
	case "testnet", "test", "stellar-testnet":
		return NetworkTestnet
	default:
		return n
	}
}

// EnvironmentOf gives the environment a network stands for.
func EnvironmentOf(network string) string {
	switch NormalizeNetwork(network) {
	case NetworkPublic:
		return Production
	case NetworkTestnet:
		return Test
	}
	return ""
}

func parsePEM(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return out
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic(fmt.Sprintf("trust: embedded anchor does not parse: %v", err))
		}
		out = append(out, c)
	}
}

var (
	sealCerts      = parsePEM(sealPEM)
	qualifiedCerts = parsePEM(qualifiedPEM)
	// Authorities whose timestamping units are recognised without being
	// reported as a qualified service.
	recognisedCerts = parsePEM(recognisedPEM)
)

func selfSigned(c *x509.Certificate) bool {
	return string(c.RawSubject) == string(c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// SealPools returns the roots and the known intermediates of the seal.
func SealPools() (roots, intermediates *x509.CertPool) {
	roots, intermediates = x509.NewCertPool(), x509.NewCertPool()
	for _, c := range sealCerts {
		if selfSigned(c) {
			roots.AddCert(c)
		} else {
			intermediates.AddCert(c)
		}
	}
	return roots, intermediates
}

var oidOrganisationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}

// OrganisationIdentifier reads the organisation identifier of a certificate
// subject ("" when it has none).
func OrganisationIdentifier(c *x509.Certificate) string {
	for _, a := range c.Subject.Names {
		if a.Type.Equal(oidOrganisationIdentifier) {
			if s, ok := a.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// Classes of timestamping authority.
const (
	TimestampQualified  = "qualified"  // chains to a qualified authority MailStone uses
	TimestampRecognised = "recognised" // its certificate is issued by an authority this version knows; not reported as qualified
	TimestampInternal   = "internal"   // MailStone's internal, self-signed authority: not qualified, and not authenticated
	TimestampUnknown    = "unknown"
)

// internalTSA is the subject of the internal authority used on the test
// environments, and in production as a fallback when the qualified service
// is unreachable. Its certificate is self-signed and regenerated at every
// start: it can only be recognised by name, which proves nothing. A token it
// signs still dates the batch for whoever trusts the rest of the proof; it
// never counts towards the origin.
const internalTSA = "CN=InternalTSA Test TSA,O=MailStone Development,C=FR"

// ClassifyTimestamp says which authority signed a token: signer is its
// certificate, carried the certificates the token embeds, at the time the
// token states. authority names the anchor reached, for display.
func ClassifyTimestamp(signer *x509.Certificate, carried []*x509.Certificate, at time.Time) (class, authority string) {
	if signer == nil {
		return TimestampUnknown, ""
	}
	inter := x509.NewCertPool()
	for _, c := range carried {
		if c != signer {
			inter.AddCert(c)
		}
	}
	reaches := func(anchors []*x509.Certificate) string {
		roots := x509.NewCertPool()
		for _, c := range anchors {
			roots.AddCert(c)
		}
		chains, err := signer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
		if err != nil {
			return ""
		}
		return chains[0][len(chains[0])-1].Subject.CommonName
	}
	if name := reaches(qualifiedCerts); name != "" {
		return TimestampQualified, name
	}
	if name := reaches(recognisedCerts); name != "" {
		return TimestampRecognised, name
	}
	if signer.Subject.String() == internalTSA && string(signer.RawSubject) == string(signer.RawIssuer) {
		return TimestampInternal, signer.Subject.CommonName
	}
	return TimestampUnknown, ""
}

// Kinds of anchor, for display.
const (
	KindSealOrganisation  = "seal-organisation"  // Value: the organisation identifier
	KindSealCertificate   = "seal-certificate"   // Label: common name; Value: SHA-256 of the certificate
	KindStellarAccount    = "stellar-account"    // Label: network; Value: account identifier
	KindTimestampCA       = "timestamp-ca"       // Label: common name; Value: SHA-256 of the certificate
	KindTimestampIssuer   = "timestamp-issuer"   // Label: common name; Value: SHA-256 of the certificate
	KindStellarValidators = "stellar-validators" // Label: network; Value: fingerprint of the validator list
)

// Entry is one anchor, as shown to the reader and published with the tool.
type Entry struct {
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Value       string `json:"value"`
	Environment string `json:"environment,omitempty"`
	ValidUntil  string `json:"validUntil,omitempty"`
}

func fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// List returns every anchor compiled into the tool.
func List() []Entry {
	out := []Entry{{Kind: KindSealOrganisation, Value: SealOrganisation}}
	for _, c := range sealCerts {
		out = append(out, Entry{Kind: KindSealCertificate, Label: c.Subject.CommonName, Value: fingerprint(c), ValidUntil: c.NotAfter.UTC().Format("2006-01-02")})
	}
	for _, a := range accounts {
		out = append(out, Entry{Kind: KindStellarAccount, Label: a.Network, Value: a.ID, Environment: a.Environment})
	}
	// The validator lists an anchor evidence is verified against: one value
	// per network, the fingerprint of the list published in
	// docs/trust-anchors.md.
	for _, a := range accounts {
		if list := anchorevidence.DefaultTrust(a.Network); list != nil {
			out = append(out, Entry{Kind: KindStellarValidators, Label: a.Network, Value: list.Fingerprint(), Environment: a.Environment})
		}
	}
	for _, c := range qualifiedCerts {
		out = append(out, Entry{Kind: KindTimestampCA, Label: c.Subject.CommonName, Value: fingerprint(c), ValidUntil: c.NotAfter.UTC().Format("2006-01-02")})
	}
	for _, c := range recognisedCerts {
		out = append(out, Entry{Kind: KindTimestampIssuer, Label: c.Subject.CommonName, Value: fingerprint(c), ValidUntil: c.NotAfter.UTC().Format("2006-01-02")})
	}
	return out
}
