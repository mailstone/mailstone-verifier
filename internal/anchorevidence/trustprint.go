package anchorevidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Canonical returns the validator list as text, one fact per line, in a
// fixed order: the organizations with their validator keys, then the epochs.
// Two builds that print the same text verify an evidence the same way.
func (t *TrustList) Canonical() string {
	var b strings.Builder
	orgs := append([]Organization(nil), t.Organizations...)
	sort.Slice(orgs, func(i, j int) bool { return orgs[i].Name < orgs[j].Name })
	for _, o := range orgs {
		keys := append([]string(nil), o.Validators...)
		sort.Strings(keys)
		fmt.Fprintf(&b, "organization %q %s\n", o.Name, strings.Join(keys, " "))
	}
	for _, e := range t.Epochs {
		names := append([]string(nil), e.Organizations...)
		sort.Strings(names)
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = fmt.Sprintf("%q", n)
		}
		fmt.Fprintf(&b, "epoch from-ledger %d threshold %d of %s\n", e.FromLedger, e.Threshold, strings.Join(quoted, " "))
	}
	return b.String()
}

// Fingerprint is the SHA-256 of Canonical, in hexadecimal: one value to
// compare the list of a verifier with the list of the service that collects
// the evidence, or with the published one.
func (t *TrustList) Fingerprint() string {
	sum := sha256.Sum256([]byte(t.Canonical()))
	return hex.EncodeToString(sum[:])
}
