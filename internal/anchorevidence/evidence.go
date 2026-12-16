// Package anchorevidence implements the Stellar anchor evidence file
// ("mailstone-stellar-anchor/1"): the data that proves, with no network
// access, that a MailStone Merkle root was written into a given ledger of
// the Stellar network and that the network validated that ledger.
//
// The package is self-contained on purpose (Stellar XDR types and the
// standard library only) so the desktop verifier can vendor it as is.
package anchorevidence

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// Format identifies the data layout. A verifier refuses a version it
	// does not know.
	Format = "mailstone-stellar-anchor/1"

	// CatalogKey is the private key of the PDF catalog that points to the
	// gzip-compressed evidence stream.
	CatalogKey = "MailStoneAnchor"

	NetworkPublic  = "public"
	NetworkTestnet = "testnet"

	PassphrasePublic  = "Public Global Stellar Network ; September 2015"
	PassphraseTestnet = "Test SDF Network ; September 2015"

	// maxDecodedSize bounds what Unmarshal accepts once inflated. The
	// largest transaction set measured is a few hundred kilobytes; the
	// bound leaves a wide margin and stops a decompression bomb.
	maxDecodedSize = 32 << 20

	// CheckpointFrequency is the number of ledgers per history archive
	// checkpoint.
	CheckpointFrequency = 64

	// maxOtherValidators bounds the messages kept from validators outside
	// the built-in list (about 250 bytes each).
	maxOtherValidators = 64
)

// Collected tells where the data came from. Informative, not verified.
type Collected struct {
	Source string `json:"source"`
	At     string `json:"at"`
}

// Evidence is the JSON document. Binary fields are standard base64, hashes
// are lower-case hexadecimal.
type Evidence struct {
	Format            string    `json:"format"`
	Network           string    `json:"network"`
	NetworkPassphrase string    `json:"network_passphrase"`
	Account           string    `json:"account"`
	MerkleRoot        string    `json:"merkle_root"`
	TxHash            string    `json:"tx_hash"`
	Ledger            uint32    `json:"ledger"`
	CloseTime         string    `json:"close_time"`
	EnvelopeXDR       string    `json:"envelope_xdr"`
	ResultXDR         string    `json:"result_xdr"`
	LedgerHeaderXDR   string    `json:"ledger_header_xdr"`
	LedgerHash        string    `json:"ledger_hash"`
	Checkpoint        uint32    `json:"checkpoint"`
	TxSetXDR          string    `json:"tx_set_xdr"`
	SCPEnvelopesXDR   []string  `json:"scp_envelopes_xdr"`
	QuorumSetXDR      string    `json:"quorum_set_xdr"`
	Collected         Collected `json:"collected"`
}

// Parts carries the raw (binary) pieces of an evidence file, as stored in
// the database. Build turns them into the JSON document.
type Parts struct {
	Network      string
	MerkleRoot   []byte
	TxHash       []byte
	Ledger       uint32
	Envelope     []byte
	Result       []byte
	LedgerHeader []byte
	LedgerHash   []byte
	TxSet        []byte
	SCPEnvelopes [][]byte
	QuorumSet    []byte
	Source       string
	CollectedAt  time.Time
	// TrustDrift is set by Collect, never stored: how the quorum sets the
	// network published for this ledger differ from the built-in validator
	// list (empty when they agree). A warning for the operator that the
	// list needs a new epoch, long before verifications are at risk.
	TrustDrift string
}

// Passphrase returns the network passphrase of a network name.
func Passphrase(network string) (string, bool) {
	switch network {
	case NetworkPublic:
		return PassphrasePublic, true
	case NetworkTestnet:
		return PassphraseTestnet, true
	}
	return "", false
}

// Checkpoint returns the history archive checkpoint that holds a ledger.
func Checkpoint(ledger uint32) uint32 {
	return (ledger/CheckpointFrequency)*CheckpointFrequency + CheckpointFrequency - 1
}

// Build assembles the JSON document from the stored pieces. The account and
// the close time are read from the envelope and the ledger header, so they
// cannot disagree with them.
func Build(p Parts) (*Evidence, error) {
	pass, ok := Passphrase(p.Network)
	if !ok {
		return nil, fmt.Errorf("anchorevidence: unknown network %q", p.Network)
	}
	account, err := envelopeSource(p.Envelope)
	if err != nil {
		return nil, err
	}
	header, err := decodeHeader(p.LedgerHeader)
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString
	ev := &Evidence{
		Format:            Format,
		Network:           p.Network,
		NetworkPassphrase: pass,
		Account:           account,
		MerkleRoot:        hex.EncodeToString(p.MerkleRoot),
		TxHash:            hex.EncodeToString(p.TxHash),
		Ledger:            p.Ledger,
		CloseTime:         time.Unix(int64(header.ScpValue.CloseTime), 0).UTC().Format(time.RFC3339),
		EnvelopeXDR:       b64(p.Envelope),
		ResultXDR:         b64(p.Result),
		LedgerHeaderXDR:   b64(p.LedgerHeader),
		LedgerHash:        hex.EncodeToString(p.LedgerHash),
		Checkpoint:        Checkpoint(p.Ledger),
		TxSetXDR:          b64(p.TxSet),
		QuorumSetXDR:      b64(p.QuorumSet),
		Collected:         Collected{Source: p.Source},
	}
	if !p.CollectedAt.IsZero() {
		ev.Collected.At = p.CollectedAt.UTC().Format(time.RFC3339)
	}
	for _, e := range p.SCPEnvelopes {
		ev.SCPEnvelopesXDR = append(ev.SCPEnvelopesXDR, b64(e))
	}
	return ev, nil
}

// Marshal returns the gzip-compressed JSON document, ready to be inserted
// in a PDF. The output is deterministic for a given document.
func (e *Evidence) Marshal() ([]byte, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Unmarshal reads an evidence document, gzip-compressed or plain JSON. It
// only decodes: call Verify to check it.
func Unmarshal(b []byte) (*Evidence, error) {
	raw := b
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("anchorevidence: gzip: %w", err)
		}
		defer zr.Close()
		raw, err = io.ReadAll(io.LimitReader(zr, maxDecodedSize+1))
		if err != nil {
			return nil, fmt.Errorf("anchorevidence: gzip: %w", err)
		}
		if len(raw) > maxDecodedSize {
			return nil, errors.New("anchorevidence: document too large")
		}
	}
	var ev Evidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("anchorevidence: json: %w", err)
	}
	return &ev, nil
}
