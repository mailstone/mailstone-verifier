package main

import (
	"os"
	"strings"
	"testing"

	"mailstone-verifier/internal"
)

// The window shows the version as "vMAJOR.MINOR" in its top bar: the three
// places that carry it must follow internal.Version.
func TestTopBarShowsTheVersion(t *testing.T) {
	parts := strings.SplitN(internal.Version, ".", 3)
	if len(parts) < 2 {
		t.Fatalf("unexpected version %q", internal.Version)
	}
	short := "v" + parts[0] + "." + parts[1]

	html, err := os.ReadFile("frontend/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `data-i18n="topbar.version">`+short+`<`) {
		t.Errorf("frontend/index.html does not show %s", short)
	}

	js, err := os.ReadFile("frontend/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	want := `'topbar.version': '` + short + `'`
	if n := strings.Count(string(js), want); n != strings.Count(string(js), `'topbar.version':`) || n == 0 {
		t.Errorf("frontend/i18n.js: every language must show %s", short)
	}
}
