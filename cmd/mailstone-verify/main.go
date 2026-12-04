// Command mailstone-verify verifies a MailStone proof from the command line,
// with the same engine as the desktop application.
//
//	mailstone-verify [--json] <proof.pdf> [email.pdf attachment… receipt.pdf]
//
// Exit status: 0 conforming, 1 non-conforming or nothing verifiable, 2 usage
// or input error.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"mailstone-verifier/internal/verify"
)

func main() {
	asJSON := flag.Bool("json", false, "print the report as JSON")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mailstone-verify [--json] <proof.pdf> [email.pdf attachment… receipt.pdf]")
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	rep, err := verify.Run(flag.Args())
	if err != nil {
		fmt.Fprintln(os.Stderr, "mailstone-verify:", err)
		if errors.Is(err, verify.ErrNoProof) || errors.Is(err, verify.ErrSeveralProofs) {
			os.Exit(2)
		}
		os.Exit(2)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else {
		print(rep)
	}
	if rep.Verdict != verify.VerdictConforming {
		os.Exit(1)
	}
}

func print(r *verify.Report) {
	fmt.Printf("Proof: %s %s (%s format)\n\n", r.Product, r.Reference, r.Format)
	fmt.Println("Files")
	for _, f := range r.Files {
		fmt.Printf("  [%-4s] %-10s %s\n         %s\n", f.Status, f.Role, f.Name, f.Detail)
	}
	fmt.Println("\nChecks")
	for _, c := range r.Checks {
		fmt.Printf("  [%-4s] %-18s %s: %s\n", c.Status, c.Code, c.Subject, c.Detail)
	}
	fmt.Printf("\nVerdict: %s\n", r.Verdict)
}
