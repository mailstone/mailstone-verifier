// Command msnv verifies a MailStone proof from the command line,
// with the same engine as the desktop application.
//
//	msnv [options] <proof.pdf> [email.pdf attachment… receipt.pdf]
//
// Exit status: 0 conforming, 1 non-conforming or nothing verifiable, 2 usage
// or input error. "Conforming" is about integrity; the origin and the
// environment are printed and are in the JSON report.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"mailstone-verifier/internal"
	"mailstone-verifier/internal/pv"
	"mailstone-verifier/internal/stellar"
	"mailstone-verifier/internal/trust"
	"mailstone-verifier/internal/verify"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	var horizon list
	asJSON := flag.Bool("json", false, "print the report as JSON")
	lang := flag.String("lang", "en", "language of the report: en or fr")
	ledger := flag.Bool("stellar", false, "read the anchoring transactions from the Stellar ledger (uses the network)")
	flag.Var(&horizon, "horizon", "Horizon server to use instead of the default, as network=url (repeatable; network is public or testnet)")
	record := flag.String("pv", "", "write the verification record (PDF) to this `file`")
	detail := flag.String("detail", "", "write the detailed record (text: every step with its values and the commands to redo it) to this `file`")
	version := flag.Bool("version", false, "print the version and exit")
	anchors := flag.Bool("anchors", false, "print the trust anchors compiled into this version and exit")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: msnv [--json] [--lang fr] [--stellar] [--pv record.pdf] [--detail steps.txt] <proof.pdf | export.zip> [email.pdf attachment… receipt.pdf]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *version {
		fmt.Println(internal.Name, internal.Version)
		return
	}
	if *anchors {
		for _, e := range trust.List() {
			fmt.Printf("%-18s %-64s %s %s %s\n", e.Kind, e.Value, e.Label, e.Environment, e.ValidUntil)
		}
		return
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	var opt verify.Options
	sources, err := sourcesOf(horizon)
	if err != nil {
		fmt.Fprintln(os.Stderr, "msnv:", err)
		os.Exit(2)
	}
	if *ledger || len(horizon) > 0 {
		opt.Ledger = &stellar.Client{Sources: sources}
	}
	rep, err := verify.Run(flag.Args(), opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "msnv:", err)
		os.Exit(2)
	}
	rep.Localize(*lang)
	if *record != "" {
		f, err := os.Create(*record)
		if err == nil {
			err = pv.Write(f, rep, pv.Describe(internal.Name, internal.Version, sources))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "msnv: verification record:", err)
			os.Exit(2)
		}
	}
	if *detail != "" {
		f, err := os.Create(*detail)
		if err == nil {
			err = pv.WriteDetail(f, rep, pv.Describe(internal.Name, internal.Version, sources))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "msnv: detailed record:", err)
			os.Exit(2)
		}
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

// sourcesOf builds the Horizon servers per network: the defaults, replaced
// for each network named by a --horizon option.
func sourcesOf(horizon list) (map[string][]string, error) {
	sources := map[string][]string{}
	for n, s := range stellar.Default {
		sources[n] = s
	}
	given := map[string][]string{}
	for _, h := range horizon {
		network, url, ok := strings.Cut(h, "=")
		if !ok || (network != trust.NetworkPublic && network != trust.NetworkTestnet) || !strings.HasPrefix(url, "http") {
			return nil, fmt.Errorf("--horizon expects public=https://… or testnet=https://…, got %q", h)
		}
		given[network] = append(given[network], url)
	}
	for n, s := range given {
		sources[n] = s
	}
	return sources, nil
}

func print(r *verify.Report) {
	fmt.Printf("%s\n", r.Headline)
	for _, e := range r.Explanation {
		fmt.Printf("  %s\n", e)
	}
	fmt.Printf("\nProof: %s %s (%s format) · verdict=%s origin=%s environment=%s\n\n", r.Product, r.Reference, r.Format, r.Verdict, r.Origin, r.Environment)
	fmt.Println("Files")
	for _, f := range r.Files {
		fmt.Printf("  [%-4s] %-10s %s\n         %s\n", f.Status, f.Role, f.Name, f.Detail)
	}
	for _, mi := range r.Missing {
		fmt.Printf("  [    ] %-10s not handed over (%s)\n", mi.Role, mi.SHA256)
	}
	fmt.Println("\nChecks")
	for _, c := range r.Checks {
		fmt.Printf("  [%-4s] %-18s %s: %s\n", c.Status, c.Code, c.Subject, c.Detail)
	}
}
