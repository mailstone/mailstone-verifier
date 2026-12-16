package trust

import (
	"os"
	"strings"
	"testing"

	"mailstone-verifier/internal/anchorevidence"
)

// docs/trust-anchors.md is the published list: it must name every anchor
// compiled into the tool, so that a third party can compare.
func TestPublishedListIsComplete(t *testing.T) {
	b, err := os.ReadFile("../../docs/trust-anchors.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, e := range List() {
		if !strings.Contains(doc, e.Value) {
			t.Errorf("docs/trust-anchors.md does not list %s %q (%s)", e.Kind, e.Label, e.Value)
		}
	}
	// The validator lists are published in full, not only their fingerprint.
	for _, network := range []string{NetworkPublic, NetworkTestnet} {
		for _, o := range anchorevidence.DefaultTrust(network).Organizations {
			for _, key := range o.Validators {
				if !strings.Contains(doc, key) {
					t.Errorf("docs/trust-anchors.md does not list validator %s of %q (%s)", key, o.Name, network)
				}
			}
		}
	}
}
