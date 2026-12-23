package anchorevidence

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// BundleFormat identifies the document inserted in a PDF: the evidence of
// every anchoring transaction the PDF refers to. A certified email has
// one; a registered electronic delivery has one per stage of its life
// (deposit, delivery, decision…), each anchored in its own ledger.
const BundleFormat = "mailstone-stellar-anchor-bundle/1"

// Bundle is the content of the private catalog stream CatalogKey.
type Bundle struct {
	Format  string      `json:"format"`
	Anchors []*Evidence `json:"anchors"`
}

// NewBundle wraps evidence documents.
func NewBundle(anchors ...*Evidence) *Bundle {
	return &Bundle{Format: BundleFormat, Anchors: anchors}
}

// JSON returns the uncompressed document (the PDF stream is compressed by
// the PDF writer).
func (b *Bundle) JSON() ([]byte, error) { return json.Marshal(b) }

// Find returns the evidence of a transaction, or nil.
func (b *Bundle) Find(txHash string) *Evidence {
	for _, e := range b.Anchors {
		if e != nil && e.TxHash == txHash {
			return e
		}
	}
	return nil
}

// ParseBundle reads the content of the catalog stream, gzip-compressed or
// not. A single evidence document is accepted and wrapped. It only
// decodes: each evidence still has to pass Verify.
func ParseBundle(b []byte) (*Bundle, error) {
	raw := b
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("anchorevidence: gzip: %w", err)
		}
		defer zr.Close()
		if raw, err = io.ReadAll(io.LimitReader(zr, maxDecodedSize+1)); err != nil {
			return nil, fmt.Errorf("anchorevidence: gzip: %w", err)
		}
	}
	if len(raw) > maxDecodedSize {
		return nil, errors.New("anchorevidence: document too large")
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("anchorevidence: json: %w", err)
	}
	switch head.Format {
	case BundleFormat:
		var out Bundle
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("anchorevidence: json: %w", err)
		}
		for i, e := range out.Anchors {
			if e == nil {
				return nil, fmt.Errorf("anchorevidence: anchor %d is empty", i)
			}
		}
		return &out, nil
	case FormatV1, FormatV2:
		var ev Evidence
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, fmt.Errorf("anchorevidence: json: %w", err)
		}
		return NewBundle(&ev), nil
	}
	return nil, fmt.Errorf("anchorevidence: unknown format %q", head.Format)
}
