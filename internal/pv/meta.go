package pv

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"runtime"

	"mailstone-verifier/internal/stellar"
)

// Describe fills a Meta for the running program.
func Describe(tool, version string, sources map[string][]string) Meta {
	meta := Meta{Tool: tool, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH}
	meta.Host, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		meta.User = u.Username
	}
	if exe, err := os.Executable(); err == nil {
		if f, err := os.Open(exe); err == nil {
			h := sha256.New()
			if _, err := io.Copy(h, f); err == nil {
				meta.Executable = hex.EncodeToString(h.Sum(nil))
			}
			f.Close()
		}
	}
	if sources == nil {
		sources = stellar.Default
	}
	meta.Sources = sources
	return meta
}
