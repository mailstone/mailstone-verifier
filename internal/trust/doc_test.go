package trust

import (
	"os"
	"strings"
	"testing"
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
}
