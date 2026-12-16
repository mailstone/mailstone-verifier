package pv

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"mailstone-verifier/internal/trust"
	"mailstone-verifier/internal/verify"
)

// WriteDetail writes the detailed record of a run as plain text: every
// operation in the order it was performed, with its complete values, how the
// result is computed and the commands that redo it with standard tools. It is
// meant for an expert who wants to check the verification without trusting
// this tool, down to redoing each step by hand.
func WriteDetail(w io.Writer, r *verify.Report, meta Meta) error {
	out := bufio.NewWriter(w)
	fr := r.Language == verify.FR
	l := func(en, french string) string {
		if fr {
			return french
		}
		return en
	}
	rule := strings.Repeat("=", 78)
	p := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }

	p("%s", rule)
	p("%s", l("DETAILED VERIFICATION RECORD", "RELEVÉ DÉTAILLÉ DE VÉRIFICATION"))
	p("%s %s (%s/%s)", meta.Tool, meta.Version, meta.OS, meta.Arch)
	p("%s", rule)
	p("")
	p("%s", l(
		"This record lists every operation of the verification, in order, with the\ncomplete values that went in and came out. Each step can be redone without\nMailStone Verifier, with the commands given under \"To redo\": sha256sum, xxd,\nopenssl (3.x), curl, jq, and pdfsig (poppler-utils) for the seal. Run them in\nthe folder that holds the files. Produced by the reader's own copy of the\ntool; this is not a document issued by MailStone.",
		"Ce relevé liste chaque opération de la vérification, dans l'ordre, avec les\nvaleurs complètes en entrée et en sortie. Chaque étape peut être refaite sans\nMailStone Verifier, avec les commandes données sous « Pour refaire » :\nsha256sum, xxd, openssl (3.x), curl, jq, et pdfsig (poppler-utils) pour le\ncachet. Lancez-les dans le dossier qui contient les fichiers. Produit par\nl'exemplaire de l'outil du lecteur ; ce n'est pas un document émis par MailStone."))
	p("")
	p("%-22s %s", l("Verdict", "Verdict"), r.Headline)
	for _, e := range r.Explanation {
		for _, line := range wrap(e, 54) {
			p("%-22s %s", "", line)
		}
	}
	p("%-22s %s %s", l("Proof", "Preuve"), r.Product, r.Reference)
	p("%-22s integrity=%s origin=%s environment=%s", l("Codes", "Codes"), r.Verdict, r.Origin, r.Environment)
	p("%-22s %s", l("Started", "Début"), r.Started.Format("2006-01-02T15:04:05Z07:00"))
	p("%-22s %s", l("Finished", "Fin"), r.Finished.Format("2006-01-02T15:04:05Z07:00"))
	p("%-22s %s", l("Executable SHA-256", "SHA-256 exécutable"), meta.Executable)
	p("%-22s %s - %s", l("Machine and user", "Poste et utilisateur"), meta.Host, meta.User)
	p("%-22s %v", l("Ledger consulted", "Registre consulté"), r.LedgerConsulted)
	p("")
	p("%s", l("How the steps fit together", "Comment les étapes s'enchaînent"))
	p("%s", l(
		"  file --SHA-256--> leaf --Merkle path--> root --covered by--> timestamp token\n                                           root --memo of--> Stellar transaction\n  A file is proven when its fingerprint is a leaf, the path of that leaf leads\n  to a root, and that root is both timestamped and anchored. The seal and the\n  sending account say who issued the proof.",
		"  fichier --SHA-256--> feuille --chemin de Merkle--> racine --couverte par--> jeton d'horodatage\n                                                     racine --mémo de--> transaction Stellar\n  Un fichier est prouvé lorsque son empreinte est une feuille, que le chemin de\n  cette feuille mène à une racine, et que cette racine est à la fois horodatée\n  et ancrée. Le cachet et le compte émetteur disent qui a émis la preuve."))
	p("")

	for _, s := range r.Steps {
		p("%s", strings.Repeat("-", 78))
		p("%s %d/%d — %s", l("STEP", "ÉTAPE"), s.Number, len(r.Steps), s.Title)
		p("%s %s   [%s]", l("Result:", "Résultat :"), statusWord(s.Status, fr), s.Kind)
		p("")
		p("%s", l("Method", "Méthode"))
		for _, line := range wrap(s.Method, 76) {
			p("  %s", line)
		}
		p("")
		p("%s", l("Values", "Valeurs"))
		for _, v := range s.Values {
			if len(v.Value) > 200 && !strings.ContainsAny(v.Value, " \n") {
				p("  %s:", v.Name)
				for i := 0; i < len(v.Value); i += 64 {
					p("    %s", v.Value[i:min(len(v.Value), i+64)])
				}
				continue
			}
			if strings.Contains(v.Value, "\n") {
				p("  %s:", v.Name)
				for _, line := range strings.Split(v.Value, "\n") {
					p("    | %s", line)
				}
				continue
			}
			p("  %s: %s", v.Name, v.Value)
		}
		if len(s.Redo) > 0 {
			p("")
			p("%s", l("To redo", "Pour refaire"))
			for _, c := range s.Redo {
				p("  %s", c)
			}
		}
		p("")
	}

	if r.Export != nil {
		p("%s", strings.Repeat("-", 78))
		p("%s", l("WHAT THE EXPORT HOLDS", "CONTENU DE L'EXPORT"))
		for _, e := range r.Export.Entries {
			switch e.Kind {
			case "email":
				p("")
				p("  [%s] %s", statusWord(e.Status, fr), e.Label)
				p("      %s  %s %s  %s %s", e.Date, l("from", "de"), e.From, l("to", "à"), e.To)
				p("      %s %s", l("identifier", "identifiant"), e.ID)
			case "attachment":
				p("    [%s] %s %s (%s %s)", statusWord(e.Status, fr), l("attachment", "pièce jointe"), e.Label, e.Size, l("bytes", "octets"))
			default:
				p("    [%s] %s", statusWord(e.Status, fr), l("acknowledgement", "accusé de réception"))
			}
			indent := "      "
			if e.Kind != "email" {
				indent = "        "
			}
			p("%sSHA-256 %s", indent, e.Fingerprint)
			if e.Transaction != "" {
				p("%s%s %s", indent, l("root", "racine"), e.Root)
				p("%s%s %s", indent, l("transaction", "transaction"), e.Transaction)
			}
		}
		p("")
	}

	p("%s", strings.Repeat("-", 78))
	p("%s", l("CHECKS (summary)", "CONTRÔLES (synthèse)"))
	for _, c := range r.Checks {
		p("  [%s] %s: %s", statusWord(c.Status, fr), c.Subject, c.Detail)
	}
	p("")
	p("%s", strings.Repeat("-", 78))
	p("%s", l("TRUST ANCHORS OF THIS VERSION", "ANCRES DE CONFIANCE DE CETTE VERSION"))
	for _, e := range trust.List() {
		p("  %-18s %s %s %s", e.Kind, e.Value, e.Label, e.Environment)
	}
	p("  %s", l("Certificates: internal/trust/anchors/ in the source code of the Verifier.", "Certificats : internal/trust/anchors/ dans le code source du Verifier."))
	return out.Flush()
}

func statusWord(status string, fr bool) string {
	switch status {
	case verify.OK:
		if fr {
			return "CONFORME"
		}
		return "CONFORMING"
	case verify.Fail:
		if fr {
			return "ÉCHEC"
		}
		return "FAILED"
	}
	if fr {
		return "À NOTER"
	}
	return "NOTE"
}

// wrap cuts text into lines of at most width characters, on spaces.
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len([]rune(line))+1+len([]rune(word)) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
