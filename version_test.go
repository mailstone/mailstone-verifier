package main

import (
	"encoding/json"
	"os"
	"testing"

	"mailstone-verifier/internal"
)

// The version printed in the records is the one the binaries are built with.
func TestVersionMatchesWailsJSON(t *testing.T) {
	b, err := os.ReadFile("wails.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Info struct {
			ProductVersion string `json:"productVersion"`
		} `json:"info"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Info.ProductVersion != internal.Version {
		t.Fatalf("wails.json says %s, internal.Version says %s", cfg.Info.ProductVersion, internal.Version)
	}
}
