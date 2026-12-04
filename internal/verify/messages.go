package verify

import "fmt"

// Languages of the report.
const (
	EN = "en"
	FR = "fr"
)

// T is a text of the report, kept as a key and its arguments so that the
// same report can be shown in either language. An argument that is itself a
// T is rendered in the same language.
type T struct {
	Key  string
	Args []any
}

func m(key string, args ...any) T { return T{Key: key, Args: args} }

// mn is m for a text that counts something. n is the first argument of the
// text; when n is one and the catalog has a singular form (key + ".1"), that
// form is used, and it does not take n.
func mn(key string, n int, args ...any) T {
	if _, ok := catalog[key+".1"]; ok && n == 1 {
		return T{Key: key + ".1", Args: args}
	}
	return T{Key: key, Args: append([]any{n}, args...)}
}

// In renders the text.
func (t T) In(lang string) string {
	if t.Key == "" {
		return ""
	}
	pair, ok := catalog[t.Key]
	if !ok {
		return t.Key
	}
	format := pair[0]
	if lang == FR {
		format = pair[1]
	}
	if len(t.Args) == 0 {
		return format
	}
	args := make([]any, len(t.Args))
	for i, a := range t.Args {
		if sub, ok := a.(T); ok {
			args[i] = sub.In(lang)
		} else {
			args[i] = a
		}
	}
	return fmt.Sprintf(format, args...)
}

// catalog holds every text of a report: English, then French.
var catalog = map[string][2]string{
	// Subjects
	"s.proof":    {"proof document", "document de preuve"},
	"s.leaf":     {"leaf %s", "feuille %s"},
	"s.event":    {"event: %s", "étape : %s"},
	"s.token":    {"timestamp token %s", "jeton d'horodatage %s"},
	"s.tokenAt":  {"timestamp token (page %d)", "jeton d'horodatage (page %d)"},
	"s.root":     {"root %s", "racine %s"},
	"s.decision": {"recipient's decision", "décision du destinataire"},
	"s.seal":     {"seal of %s", "cachet de %s"},
	"s.tx":       {"Stellar transaction %s", "transaction Stellar %s"},
	"s.origin":   {"origin", "origine"},

	// Events of a registered delivery
	"stage.deposit":      {"deposit", "dépôt"},
	"stage.content":      {"content", "contenu"},
	"stage.emission":     {"emission", "émission"},
	"stage.delivery":     {"first presentation", "première présentation"},
	"stage.presentation": {"new presentation", "nouvelle présentation"},
	"stage.decision":     {"decision", "décision"},
	"stage.abort":        {"cancellation", "annulation"},
	"stage.expiry":       {"expiry", "expiration"},

	// Kinds of leaf
	"leaf.email":          {"Email PDF", "PDF Email"},
	"leaf.attachment":     {"attachment", "pièce jointe"},
	"leaf.ere":            {"event", "étape"},
	"leaf.ere_attachment": {"attachment", "pièce jointe"},
	"leaf.other":          {"%s", "%s"},

	// Reading
	"read.text.ok":   {"text read without loss (%d pages)", "texte lu sans perte (%d pages)"},
	"read.text.fail": {"%d character(s) could not be decoded: the values that contain them are unreliable", "%d caractère(s) n'ont pas pu être décodés : les valeurs qui les contiennent ne sont pas fiables"},
	"read.incident":  {"%s", "%s"},

	// Merkle
	"merkle.ok":   {"%s: the path leads to root %s (%d step(s))", "%s : le chemin mène à la racine %s (%d étape(s))"},
	"merkle.fail": {"the printed path does not lead to root %s", "le chemin imprimé ne mène pas à la racine %s"},

	// Events
	"event.hash.err":      {"the facts cannot be hashed: %v", "les faits ne peuvent pas être hachés : %v"},
	"event.hash.fail":     {"the printed facts hash to %s, the document states %s", "les faits imprimés donnent %s, le document annonce %s"},
	"event.hash.ok":       {"leaf %s recomputed from its %d printed fact(s)", "feuille %s recalculée à partir de ses %d fait(s) imprimés"},
	"event.anchor.none":   {"no Merkle proof is printed for leaf %s", "aucune preuve de Merkle n'est imprimée pour la feuille %s"},
	"event.anchor.broken": {"the Merkle proof of leaf %s does not hold", "la preuve de Merkle de la feuille %s ne tient pas"},

	// Timestamp tokens
	"token.decode":    {"cannot be decoded: %v", "illisible : %v"},
	"token.signature": {"the signature does not verify (%s)", "la signature n'est pas valide (%s)"},
	"token.foreign":   {"covers %s, which is neither a root nor a leaf of this proof", "porte sur %s, qui n'est ni une racine ni une feuille de cette preuve"},
	"token.ok":        {"valid signature by %q, covers the %s %s, dated %s — %s", "signature valide de « %s », porte sur la %s %s, daté du %s — %s"},
	"token.root":      {"root", "racine"},
	"token.leaf":      {"leaf", "feuille"},
	"token.none":      {"no timestamp token in the document covers this root", "aucun jeton d'horodatage du document ne porte sur cette racine"},
	"tsa.qualified":   {"qualified timestamping authority (%s)", "autorité d'horodatage qualifiée (%s)"},
	"tsa.internal":    {"internal authority of MailStone, self-signed: not a qualified timestamp", "autorité interne de MailStone, autosignée : horodatage non qualifié"},
	"tsa.unknown":     {"authority unknown to this version of the Verifier", "autorité inconnue de cette version du Verifier"},

	// Recipient's decision
	"decision.unprinted": {"a decision event is anchored but the signed message is not printed", "une étape de décision est ancrée mais le message signé n'est pas imprimé"},
	"decision.other":     {"the signed message names another delivery", "le message signé désigne un autre envoi"},
	"decision.ok":        {"valid Ed25519 signature, for key %s, over %q, %q", "signature Ed25519 valide, pour la clé %s, sur « %s », « %s »"},
	"decision.pending":   {"the decision is signed, but its anchoring is not in this document yet: download it again later for the complete proof", "la décision est signée, mais son ancrage n'est pas encore dans ce document : téléchargez-le de nouveau plus tard pour la preuve complète"},
	"decision.fail":      {"the signature does not verify with any key printed in the document", "la signature n'est valide avec aucune des clés imprimées dans le document"},

	// Seal
	"seal.none":        {"this file carries no electronic seal", "ce fichier ne porte pas de cachet électronique"},
	"seal.none.proof":  {"the proof document carries no electronic seal: it may have been saved again by another program. Its origin can only be established by the ledger", "le document de preuve ne porte pas de cachet électronique : il a peut-être été réenregistré par un autre logiciel. Son origine ne peut être établie que par le registre"},
	"seal.appended":    {"the file was changed after it was sealed: data was added after the seal", "le fichier a été modifié après avoir été cacheté : des données ont été ajoutées après le cachet"},
	"seal.broken":      {"the file was changed after it was sealed: its content no longer matches the seal", "le fichier a été modifié après avoir été cacheté : son contenu ne correspond plus au cachet"},
	"seal.intact":      {"the file is exactly what was sealed by %q on %s", "le fichier est exactement celui qui a été cacheté par « %s » le %s"},
	"seal.intact.when": {"the file is exactly what was sealed by %q", "le fichier est exactement celui qui a été cacheté par « %s »"},
	"seal.trusted":     {"seal of MailStone: certificate issued to organisation %s by %q, valid until %s", "cachet de MailStone : certificat délivré à l'organisation %s par « %s », valide jusqu'au %s"},
	"seal.expired":     {"the seal certificate expired on %s. The seal was valid when it was applied; the anchoring dates the document before that", "le certificat du cachet a expiré le %s. Le cachet était valide lorsqu'il a été apposé ; l'ancrage date le document avant cette échéance"},
	"seal.untrusted":   {"sealed by %q, which is not the seal of MailStone (%s)", "cacheté par « %s », qui n'est pas le cachet de MailStone (%s)"},
	"seal.why.chain":   {"its certificate was not issued by the authority MailStone uses", "son certificat n'a pas été délivré par l'autorité qu'utilise MailStone"},
	"seal.why.org":     {"its certificate does not name the organisation of MailStone", "son certificat ne désigne pas l'organisation de MailStone"},
	"seal.unread":      {"the seal was not examined", "le cachet n'a pas été examiné"},

	// Ledger
	"ledger.skipped":  {"the Stellar ledger was not consulted (%d transaction(s)): the anchoring is the one the document states", "le registre Stellar n'a pas été consulté (%d transaction(s)) : l'ancrage est celui qu'annonce le document"},
	"ledger.ok":       {"found in ledger %d, closed on %s: its memo is root %s, sent by the %s account of MailStone", "trouvée dans le bloc %d, clos le %s : son mémo est la racine %s, émise par le compte de %s de MailStone"},
	"ledger.memo":     {"its memo is not root %s: this transaction does not anchor this proof", "son mémo n'est pas la racine %s : cette transaction n'ancre pas cette preuve"},
	"ledger.failed":   {"the transaction exists but did not succeed", "la transaction existe mais n'a pas abouti"},
	"ledger.account":  {"its memo is root %s (ledger %d, closed on %s), but it was sent by account %s, which is not an account of MailStone", "son mémo est la racine %s (bloc %d, clos le %s), mais elle a été émise par le compte %s, qui n'est pas un compte de MailStone"},
	"ledger.notfound": {"not found on the source consulted. It may be older than the history that source keeps (one year for the public server), or the test network may have been reset: not verifiable on this source", "introuvable sur la source consultée. Elle peut être plus ancienne que l'historique que conserve cette source (un an pour le serveur public), ou le réseau de test a pu être réinitialisé : non vérifiable sur cette source"},
	"ledger.error":    {"the ledger could not be consulted: %v", "le registre n'a pas pu être consulté : %v"},
	"ledger.network":  {"the document names network %q, which this version does not know", "le document désigne le réseau « %s », que cette version ne connaît pas"},
	"ledger.dates":    {"the ledger closed on %s and the timestamp token is dated %s: more than a day apart", "le bloc a été clos le %s et le jeton d'horodatage est daté du %s : plus d'un jour d'écart"},
	"env.production":  {"production", "production"},
	"env.test":        {"test", "test"},

	// Origin
	"origin.seal":          {"the proof document carries the seal of MailStone", "le document de preuve porte le cachet de MailStone"},
	"origin.ledger":        {"every anchoring transaction was sent by an account of MailStone", "chaque transaction d'ancrage a été émise par un compte de MailStone"},
	"origin.no.seal":       {"the proof document carries no seal and the ledger was not consulted", "le document de preuve ne porte pas de cachet et le registre n'a pas été consulté"},
	"origin.no.sealLedger": {"the proof document carries no seal and the ledger did not confirm every anchoring", "le document de preuve ne porte pas de cachet et le registre n'a pas confirmé tous les ancrages"},
	"origin.no.untrusted":  {"the seal of the proof document is not the seal of MailStone", "le cachet du document de preuve n'est pas celui de MailStone"},
	"origin.no.account":    {"an anchoring transaction was sent by an account that is not one of MailStone", "une transaction d'ancrage a été émise par un compte qui n'est pas un compte de MailStone"},
	"origin.no.tsa":        {"a timestamp token was signed by an authority this version does not know", "un jeton d'horodatage a été signé par une autorité que cette version ne connaît pas"},
	"origin.no.network":    {"the anchoring network is not one this version knows", "le réseau d'ancrage n'est pas connu de cette version"},
	"origin.update":        {"If the document is recent, a newer version of the Verifier may know this anchor.", "Si le document est récent, une version plus récente du Verifier connaît peut-être cette ancre."},

	// Files
	"file.proof":        {"proof document, in the format issued until now: its values are read back from the printed text", "document de preuve, au format émis jusqu'à présent : ses valeurs sont relues dans le texte imprimé"},
	"file.early":        {"cannot be checked yet: the proof document holds no anchored fingerprint", "ne peut pas encore être contrôlé : le document de preuve ne contient aucune empreinte ancrée"},
	"file.path":         {"its fingerprint is in the proof, but the Merkle path does not hold", "son empreinte figure dans la preuve, mais le chemin de Merkle ne tient pas"},
	"file.untimed":      {"its fingerprint is anchored, but no valid timestamp token covers it", "son empreinte est ancrée, mais aucun jeton d'horodatage valide ne la couvre"},
	"file.ok":           {"identical to the original: fingerprint found in the proof, anchored under root %s (transaction %s, Stellar %s), timestamped %s", "identique à l'original : empreinte retrouvée dans la preuve, ancrée sous la racine %s (transaction %s, Stellar %s), horodatée le %s"},
	"file.unanchored":   {"its fingerprint is the content of this delivery, but no Merkle proof anchors it in the document", "son empreinte est celle du contenu de cet envoi, mais aucune preuve de Merkle ne l'ancre dans le document"},
	"file.receipt":      {"deposit receipt of this delivery: it states the delivery identifier, the content fingerprint and the deposit leaf", "récépissé de dépôt de cet envoi : il porte l'identifiant de l'envoi, l'empreinte du contenu et la feuille de dépôt"},
	"file.receipt.seal": {"it reads as the deposit receipt of this delivery, but it was changed after it was sealed", "il se lit comme le récépissé de dépôt de cet envoi, mais il a été modifié après avoir été cacheté"},
	"file.unknown":      {"different from the original: its fingerprint matches no document of this proof", "différent de l'original : son empreinte ne correspond à aucun document de cette preuve"},

	"proof.empty": {"nothing is anchored yet in this document: download it again once the delivery has been timestamped and anchored", "rien n'est encore ancré dans ce document : téléchargez-le de nouveau lorsque l'envoi aura été horodaté et ancré"},

	// Headlines and explanations
	"head.production":  {"Conforming — issued by MailStone", "Conforme — émis par MailStone"},
	"head.test":        {"Conforming — test document, without probative value", "Conforme — document de test, sans valeur probante"},
	"head.intact":      {"Intact — origin not established", "Intègre — origine non établie"},
	"head.fail":        {"Not conforming", "Non conforme"},
	"head.nothing":     {"Nothing to verify yet", "Rien de vérifiable pour l'instant"},
	"why.files.all":    {"The %d files handed over match the proof: %d of the %d document(s) it covers were found by their fingerprint, exactly as they were timestamped and anchored.", "Les %d fichiers déposés correspondent à la preuve : %d des %d document(s) qu'elle couvre ont été retrouvés par leur empreinte, tels qu'ils ont été horodatés et ancrés."},
	"why.files.all.1":  {"The file handed over matches the proof: %d of the %d document(s) it covers was found by its fingerprint, exactly as it was timestamped and anchored.", "Le fichier déposé correspond à la preuve : %d des %d document(s) qu'elle couvre a été retrouvé par son empreinte, tel qu'il a été horodaté et ancré."},
	"why.files.none":   {"The proof document is consistent: every fingerprint, path, token and signature it prints was recomputed. No other file was handed over: add the Email PDF or the attachments to check them (%d document(s) in the proof).", "Le document de preuve est cohérent : chaque empreinte, chemin, jeton et signature qu'il imprime a été recalculé. Aucun autre fichier n'a été déposé : ajoutez le PDF Email ou les pièces jointes pour les contrôler (%d document(s) dans la preuve)."},
	"why.nothing":      {"Nothing is anchored yet in this document. Download it again once the delivery has been timestamped and anchored, then verify again.", "Rien n'est encore ancré dans ce document. Téléchargez-le de nouveau lorsque l'envoi aura été horodaté et ancré, puis vérifiez de nouveau."},
	"why.test":         {"It was produced on a test environment of MailStone (Stellar test network).", "Il a été produit par un environnement de test de MailStone (réseau de test Stellar)."},
	"why.unqualified":  {"At least one timestamp comes from MailStone's internal authority: it is not a qualified timestamp.", "Au moins un horodatage provient de l'autorité interne de MailStone : ce n'est pas un horodatage qualifié."},
	"why.origin.no":    {"The files match the proof, but this version of the Verifier cannot establish that MailStone issued it: %s.", "Les fichiers correspondent à la preuve, mais cette version du Verifier ne peut pas établir que MailStone l'a émise : %s."},
	"why.origin.yes":   {"Origin: %s.", "Origine : %s."},
	"why.fail":         {"%d failures. The first: %s — %s", "%d échecs. Le premier : %s — %s"},
	"why.fail.1":       {"One failure (%s): %s", "Un échec (%s) : %s"},
	"why.legacy":       {"Proof in the format issued until now: the values were read back from the printed text.", "Preuve au format émis jusqu'à présent : les valeurs ont été relues dans le texte imprimé."},
	"why.ledger.no":    {"The Stellar ledger was not consulted.", "Le registre Stellar n'a pas été consulté."},
	"why.ledger.part":  {"The Stellar ledger confirmed %d of the %d anchoring(s).", "Le registre Stellar a confirmé %d des %d ancrage(s)."},
	"why.ledger.yes":   {"The Stellar ledger confirmed the %d anchorings.", "Le registre Stellar a confirmé les %d ancrages."},
	"why.ledger.yes.1": {"The Stellar ledger confirmed the anchoring.", "Le registre Stellar a confirmé l'ancrage."},
	"join.and":         {"%s; %s", "%s ; %s"},
}
