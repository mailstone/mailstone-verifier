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
	"s.proof":    {"proof dossier", "Dossier de preuve"},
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
	"leaf.email":          {"content proof", "Preuve de contenu"},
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
	"event.hash.refined":  {"leaf %s recomputed from its facts; the instant of the presentation was hashed to the nanosecond (%s) and is stated to the microsecond", "feuille %s recalculée à partir de ses faits ; l'instant de la présentation a été haché à la nanoseconde (%s) et il est énoncé à la microseconde"},
	"event.newer":         {"this event is sealed in a version (%s) more recent than this version of MailStone Verifier: update MailStone Verifier to recompute its leaf", "cet événement est scellé dans une version (%s) plus récente que cette version de MailStone Verifier : mettez à jour MailStone Verifier pour recalculer sa feuille"},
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
	"tsa.recognised":  {"authority \"%s\", whose certificate is issued by %s: not reported as a qualified timestamp by this version", "autorité « %s », dont le certificat est émis par %s : horodatage non présenté comme qualifié par cette version"},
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
	"seal.none.proof":  {"the proof dossier carries no electronic seal: it may have been saved again by another program. Its origin can only be established by the ledger", "le Dossier de preuve ne porte pas de cachet électronique : il a peut-être été réenregistré par un autre logiciel. Son origine ne peut être établie que par le registre"},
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
	"ledger.skipped":          {"the Stellar ledger was not consulted (%d transaction(s)): the anchoring is the one the document states", "le registre Stellar n'a pas été consulté (%d transaction(s)) : l'ancrage est celui qu'annonce le document"},
	"ledger.ok":               {"found in ledger %d, closed on %s: its memo is root %s, sent by the %s account of MailStone", "trouvée dans le bloc %d, clos le %s : son mémo est la racine %s, émise par le compte de %s de MailStone"},
	"ledger.memo":             {"its memo is not root %s: this transaction does not anchor this proof", "son mémo n'est pas la racine %s : cette transaction n'ancre pas cette preuve"},
	"ledger.failed":           {"the transaction exists but did not succeed", "la transaction existe mais n'a pas abouti"},
	"ledger.account":          {"its memo is root %s (ledger %d, closed on %s), but it was sent by account %s, which is not an account of MailStone", "son mémo est la racine %s (bloc %d, clos le %s), mais elle a été émise par le compte %s, qui n'est pas un compte de MailStone"},
	"ledger.notfound":         {"not found on the source consulted. It may be older than the history that source keeps (one year for the public server), or the test network may have been reset: not verifiable on this source", "introuvable sur la source consultée. Elle peut être plus ancienne que l'historique que conserve cette source (un an pour le serveur public), ou le réseau de test a pu être réinitialisé : non vérifiable sur cette source"},
	"ledger.notfound.proven":  {"no longer in the history of the source consulted (one year for the public server; the test network is reset from time to time). This is not an error: the anchoring is proven by its anchor evidence, which does not depend on that history", "plus dans l'historique de la source consultée (un an pour le serveur public ; le réseau de test est réinitialisé de temps à autre). Ce n'est pas une erreur : l'ancrage est prouvé par son dossier d'ancrage, qui ne dépend pas de cet historique"},
	"ledger.error":            {"the ledger could not be consulted: %v", "le registre n'a pas pu être consulté : %v"},
	"ledger.network":          {"the document names network %q, which this version does not know", "le document désigne le réseau « %s », que cette version ne connaît pas"},
	"ledger.dates":            {"the ledger closed on %s and the timestamp token is dated %s: more than a day apart", "le bloc a été clos le %s et le jeton d'horodatage est daté du %s : plus d'un jour d'écart"},
	"ledger.skipped.proven":   {"the Stellar ledger was not consulted (%d transaction(s)): the anchoring is proven by its anchor evidence", "le registre Stellar n'a pas été consulté (%d transaction(s)) : l'ancrage est prouvé par son dossier d'ancrage"},
	"ledger.evidence.differs": {"the server places it in ledger %d, the anchor evidence in ledger %d: they cannot both be right", "le serveur la place dans le bloc %d, le dossier d'ancrage dans le bloc %d : les deux ne peuvent pas être vrais"},
	"ledger.export.many":      {"the Stellar ledger was not consulted: the export refers to %d transactions, more than the %d this tool looks up at once. Each anchoring is proven by its anchor evidence; a smaller export can be confirmed on the ledger", "le registre Stellar n'a pas été consulté : l'export cite %d transactions, plus que les %d que l'outil consulte en une fois. Chaque ancrage est prouvé par son dossier d'ancrage ; un export plus petit peut être confirmé dans le registre"},
	"ledger.export.unknown":   {"the Stellar ledger was not consulted: the export holds no anchor evidence, and names no network to look the transactions up on", "le registre Stellar n'a pas été consulté : l'export ne contient pas de dossier d'ancrage et ne nomme aucun réseau où chercher les transactions"},
	"evidence.ok":             {"proven without the network: in ledger %d, closed on %s, with root %s as its memo, sent by the %s account of MailStone; the ledger is signed by the validators of %d of the %d organisations of the Stellar top tier (%d required)", "prouvée sans le réseau : dans le bloc %d, clos le %s, avec la racine %s pour mémo, émise par le compte de %s de MailStone ; le bloc est signé par les validateurs de %d des %d organisations de premier rang du réseau Stellar (%d requises)"},
	"evidence.others":         {"%d validator(s) this version does not list signed that ledger too: a newer version of the Verifier may list them", "%d validateur(s) que cette version ne recense pas ont aussi signé ce bloc : une version plus récente du Verifier les recense peut-être"},
	"evidence.account":        {"its memo is root %s (ledger %d, closed on %s, proven without the network), but it was sent by account %s, which is not an account of MailStone", "son mémo est la racine %s (bloc %d, clos le %s, prouvé sans le réseau), mais elle a été émise par le compte %s, qui n'est pas un compte de MailStone"},
	"evidence.newer":          {"the anchor evidence is in a version of its format more recent than this version of MailStone Verifier: update MailStone Verifier to verify it", "le dossier d'ancrage est dans une version de son format plus récente que cette version de MailStone Verifier : mettez à jour MailStone Verifier pour le vérifier"},
	"evidence.outdated":       {"the anchor evidence could not be verified with the validator list of this version, which is probably out of date: update MailStone Verifier", "le dossier d'ancrage n'a pas pu être vérifié avec la liste de validateurs de cette version, probablement périmée : mettez à jour MailStone Verifier"},
	"evidence.failed":         {"the anchor evidence does not hold: %v", "le dossier d'ancrage ne tient pas : %v"},
	"evidence.unreadable":     {"the dossier carries an anchor evidence that cannot be read: %v", "le document porte un dossier d'ancrage illisible : %v"},
	"file.anchor.ok":          {"anchor evidence of %d anchorings of this proof: verified without the network", "dossier d'ancrage de %d ancrages de cette preuve : vérifié sans le réseau"},
	"file.anchor.ok.1":        {"anchor evidence of an anchoring of this proof: verified without the network", "dossier d'ancrage d'un ancrage de cette preuve : vérifié sans le réseau"},
	"file.anchor.failed":      {"anchor evidence of an anchoring of this proof, but it does not hold", "dossier d'ancrage d'un ancrage de cette preuve, mais il ne tient pas"},
	"file.anchor.other":       {"anchor evidence of a transaction this proof does not refer to, or that the dossier already carries: not used", "dossier d'ancrage d'une transaction que cette preuve ne cite pas, ou que le document porte déjà : non utilisé"},
	"file.anchor.unreadable":  {"it reads as an anchor evidence, but cannot be decoded: %v", "il se lit comme un dossier d'ancrage, mais ne peut pas être décodé : %v"},
	"st.evidence":             {"Anchor evidence of Stellar transaction %s", "Dossier d'ancrage de la transaction Stellar %s"},
	"st.evidence.how":         {"Verified without the network, from the data the evidence holds. The transaction hash is recomputed from its envelope; the envelope is one payment from the account to itself with the Merkle root as memo, signed by that account; its result is a success; the hash of the ledger header is recomputed, and the header commits to the transaction set that holds the transaction; the validators' messages externalise that header's value for that ledger and each signature is checked; the organisations of the validator list of this version must reach their threshold.", "Vérifié sans le réseau, à partir des données que porte le dossier. L'identifiant de la transaction est recalculé depuis son enveloppe ; l'enveloppe est un paiement du compte à lui-même avec la racine de Merkle pour mémo, signé par ce compte ; son résultat est un succès ; l'empreinte de l'en-tête du bloc est recalculée, et l'en-tête engage le jeu de transactions qui contient la transaction ; les messages des validateurs entérinent la valeur de cet en-tête pour ce bloc et chaque signature est contrôlée ; les organisations de la liste de validateurs de cette version doivent atteindre leur seuil."},
	"why.evidence.yes":        {"The %d anchorings are proven without the network, each by its anchor evidence: this result does not depend on any server.", "Les %d ancrages sont prouvés sans le réseau, chacun par son dossier d'ancrage : ce résultat ne dépend d'aucun serveur."},
	"why.evidence.yes.1":      {"The anchoring is proven without the network, by its anchor evidence: this result does not depend on any server.", "L'ancrage est prouvé sans le réseau, par son dossier d'ancrage : ce résultat ne dépend d'aucun serveur."},
	"why.evidence.part":       {"%d of the %d anchorings are proven without the network by an anchor evidence.", "%d des %d ancrages sont prouvés sans le réseau par un dossier d'ancrage."},
	"why.evidence.none":       {"The dossier carries no anchor evidence (those issued before it existed do not): without the network, the anchoring is the one the document states. Downloading the dossier again from MailStone gives one that carries it.", "Le document ne porte pas de dossier d'ancrage (ceux émis avant son existence n'en ont pas) : sans le réseau, l'ancrage est celui qu'annonce le document. Le télécharger à nouveau depuis MailStone en donne un qui le porte."},
	"why.evidence.newer":      {"An anchor evidence is in a format more recent than this version: update MailStone Verifier.", "Un dossier d'ancrage est dans un format plus récent que cette version : mettez à jour MailStone Verifier."},
	"why.evidence.outdated":   {"An anchor evidence needs a validator list more recent than this version's: update MailStone Verifier.", "Un dossier d'ancrage demande une liste de validateurs plus récente que celle de cette version : mettez à jour MailStone Verifier."},
	"s.export.email":          {"certified email \"%s\" (%s)", "mail certifié « %s » (%s)"},
	"s.export.attachment":     {"attachment \"%s\" (%s)", "pièce jointe « %s » (%s)"},
	"s.export.ack":            {"acknowledgement of \"%s\" (%s)", "accusé de réception de « %s » (%s)"},
	"export.item":             {"%s; %s; %s", "%s ; %s ; %s"},
	"export.unanchored":       {"not anchored yet when the export was made: nothing to verify", "pas encore ancré au moment de l'export : rien à vérifier"},
	"export.path.ok":          {"fingerprint %s leads to root %s (%d step(s))", "l'empreinte %s mène à la racine %s (%d étape(s))"},
	"export.path.fail":        {"the Merkle path of fingerprint %s does not lead to root %s", "le chemin de Merkle de l'empreinte %s ne mène pas à la racine %s"},
	"export.path.unreadable":  {"the Merkle path cannot be read", "le chemin de Merkle est illisible"},
	"export.path.none":        {"the export gives no Merkle path: the link between the fingerprint and the root is not verified", "l'export ne donne pas de chemin de Merkle : le lien entre l'empreinte et la racine n'est pas vérifié"},
	"export.token.ok":         {"timestamped %s, %s", "horodaté le %s, %s"},
	"export.token.fail":       {"the timestamp token does not hold: %v", "le jeton d'horodatage ne tient pas : %v"},
	"export.token.foreign":    {"the timestamp token covers %s, neither the root nor the fingerprint", "le jeton d'horodatage porte sur %s, ni la racine ni l'empreinte"},
	"export.token.none":       {"no timestamp token in the export", "pas de jeton d'horodatage dans l'export"},
	"export.anchor.ok":        {"anchoring proven without the network (ledger %d, closed on %s)", "ancrage prouvé sans le réseau (bloc %d, clos le %s)"},
	"export.anchor.fail":      {"the anchor evidence does not hold", "le dossier d'ancrage ne tient pas"},
	"export.anchor.other":     {"transaction %s anchors another root (%s)", "la transaction %s ancre une autre racine (%s)"},
	"export.anchor.foreign":   {"anchored, but not by an account of MailStone", "ancré, mais pas par un compte de MailStone"},
	"export.anchor.outdated":  {"anchor evidence not verifiable with this version: update MailStone Verifier", "dossier d'ancrage non vérifiable avec cette version : mettez à jour MailStone Verifier"},
	"export.anchor.none":      {"no anchor evidence in the export: the anchoring is the one the export states", "pas de dossier d'ancrage dans l'export : l'ancrage est celui qu'annonce l'export"},
	"file.export":             {"export of proofs: each row is verified from the archive alone", "export de preuves : chaque ligne est vérifiée à partir de l'archive seule"},
	"file.export.ok":          {"identical to the original: its fingerprint is that of \"%s\" in the export, which is verified", "identique à l'original : son empreinte est celle de « %s » dans l'export, qui est vérifié"},
	"file.export.partial":     {"its fingerprint is that of \"%s\" in the export, whose row could not be verified completely", "son empreinte est celle de « %s » dans l'export, dont la ligne n'a pas pu être vérifiée complètement"},
	"file.export.fail":        {"its fingerprint is that of \"%s\" in the export, whose row does not hold", "son empreinte est celle de « %s » dans l'export, dont la ligne ne tient pas"},
	"file.export.unknown":     {"different from the original: its fingerprint matches no row of this export", "différent de l'original : son empreinte ne correspond à aucune ligne de cet export"},
	"head.export.partial":     {"Conforming for what could be verified — export incomplete", "Conforme pour ce qui a pu être vérifié — export incomplet"},
	"why.export.all":          {"The %d rows of the export are verified, each from the archive alone: the Merkle path leads from the fingerprint to the root, a timestamp token covers the root, and the anchor evidence proves the anchoring without the network.", "Les %d lignes de l'export sont vérifiées, chacune à partir de l'archive seule : le chemin de Merkle mène de l'empreinte à la racine, un jeton d'horodatage couvre la racine, et le dossier d'ancrage prouve l'ancrage sans le réseau."},
	"why.export.partial":      {"%d of the %d rows are verified completely; nothing is wrong in the %d others, but a link of the chain is not in the archive.", "%d des %d lignes sont vérifiées complètement ; rien n'est faux dans les %d autres, mais un maillon de la chaîne n'est pas dans l'archive."},
	"why.export.fail":         {"%d of the %d rows of the export do not hold: see the checks marked as failed.", "%d des %d lignes de l'export ne tiennent pas : voir les contrôles en échec."},
	"why.export.nothing":      {"The export holds no anchored proof yet.", "L'export ne contient encore aucune preuve ancrée."},
	"why.export.rows":         {"The export lists %d certified email(s), %d attachment(s) and %d acknowledgement(s), in %d anchoring(s).", "L'export recense %d mail(s) certifié(s), %d pièce(s) jointe(s) et %d accusé(s) de réception, dans %d ancrage(s)."},
	"why.export.nopath":       {"%d row(s) come without their Merkle path: the export was made before paths were included. Downloading it again from MailStone gives a complete one.", "%d ligne(s) n'ont pas leur chemin de Merkle : l'export a été produit avant que les chemins n'y figurent. Le télécharger à nouveau depuis MailStone en donne un complet."},
	"why.export.noevidence":   {"%d row(s) come without anchor evidence: their anchoring is the one the export states.", "%d ligne(s) n'ont pas de dossier d'ancrage : leur ancrage est celui qu'annonce l'export."},
	"why.export.unanchored":   {"%d row(s) were not anchored yet when the export was made.", "%d ligne(s) n'étaient pas encore ancrées au moment de l'export."},
	"why.export.files":        {"The export holds fingerprints, not the files: hand over a content proof or an attachment with it to have it compared with its fingerprint.", "L'export contient des empreintes, pas les fichiers : déposez avec lui une Preuve de contenu ou une pièce jointe pour la comparer à son empreinte."},
	"env.production":          {"production", "production"},
	"env.test":                {"test", "test"},

	// Origin
	"origin.seal":          {"the proof dossier carries the seal of MailStone", "le Dossier de preuve porte le cachet de MailStone"},
	"origin.ledger":        {"every anchoring transaction was sent by an account of MailStone", "chaque transaction d'ancrage a été émise par un compte de MailStone"},
	"origin.no.seal":       {"the proof dossier carries no seal and the ledger was not consulted", "le Dossier de preuve ne porte pas de cachet et le registre n'a pas été consulté"},
	"origin.no.sealLedger": {"the proof dossier carries no seal and the ledger did not confirm every anchoring", "le Dossier de preuve ne porte pas de cachet et le registre n'a pas confirmé tous les ancrages"},
	"origin.no.untrusted":  {"the seal of the proof dossier is not the seal of MailStone", "le cachet du Dossier de preuve n'est pas celui de MailStone"},
	"origin.no.account":    {"an anchoring transaction was sent by an account that is not one of MailStone", "une transaction d'ancrage a été émise par un compte qui n'est pas un compte de MailStone"},
	"origin.no.tsa":        {"a timestamp token was signed by an authority this version does not know", "un jeton d'horodatage a été signé par une autorité que cette version ne connaît pas"},
	"origin.no.network":    {"the anchoring network is not one this version knows", "le réseau d'ancrage n'est pas connu de cette version"},
	"origin.update":        {"If the document is recent, a newer version of the Verifier may know this anchor.", "Si le document est récent, une version plus récente du Verifier connaît peut-être cette ancre."},

	// Files
	"file.proof":        {"proof dossier, in the format issued until now: its values are read back from the printed text", "Dossier de preuve, au format émis jusqu'à présent : ses valeurs sont relues dans le texte imprimé"},
	"file.early":        {"cannot be checked yet: the proof dossier holds no anchored fingerprint", "ne peut pas encore être contrôlé : le Dossier de preuve ne contient aucune empreinte ancrée"},
	"file.path":         {"its fingerprint is in the proof, but the Merkle path does not hold", "son empreinte figure dans la preuve, mais le chemin de Merkle ne tient pas"},
	"file.untimed":      {"its fingerprint is anchored, but no valid timestamp token covers it", "son empreinte est ancrée, mais aucun jeton d'horodatage valide ne la couvre"},
	"file.ok":           {"identical to the original: fingerprint found in the proof, anchored under root %s (transaction %s, Stellar %s), timestamped %s", "identique à l'original : empreinte retrouvée dans la preuve, ancrée sous la racine %s (transaction %s, Stellar %s), horodatée le %s"},
	"file.unanchored":   {"its fingerprint is the content of this delivery, but no Merkle proof anchors it in the document", "son empreinte est celle du contenu de cet envoi, mais aucune preuve de Merkle ne l'ancre dans le document"},
	"file.receipt":      {"deposit receipt of this delivery: it states the delivery identifier, the content fingerprint and the deposit leaf", "récépissé de dépôt de cet envoi : il porte l'identifiant de l'envoi, l'empreinte du contenu et la feuille de dépôt"},
	"file.receipt.seal": {"it reads as the deposit receipt of this delivery, but it was changed after it was sealed", "il se lit comme le récépissé de dépôt de cet envoi, mais il a été modifié après avoir été cacheté"},
	"file.unknown":      {"different from the original: its fingerprint matches no document of this proof", "différent de l'original : son empreinte ne correspond à aucun document de cette preuve"},

	// Steps of the detailed record
	"st.file":         {"Fingerprint of the file %s", "Empreinte du fichier %s"},
	"st.file.how":     {"SHA-256 of the bytes of the file. The file is a document of the proof when this fingerprint is the leaf of a Merkle path printed in the proof dossier.", "SHA-256 des octets du fichier. Le fichier est un document de la preuve lorsque cette empreinte est la feuille d'un chemin de Merkle imprimé dans le Dossier de preuve."},
	"st.block":        {"Verification data of the dossier (mailstone-preuve/1 block)", "Données de vérification du dossier (bloc mailstone-preuve/1)"},
	"st.block.how":    {"The dossier carries its verification data as a block of ASCII lines, attached to the PDF as mailstone-preuve.txt and printed in its annex. Both copies are read and compared. The CONTROLE line is the SHA-256 of the lines before it: it shows that the block was read whole. The block is believed in nothing: each of its values is recomputed in the steps that follow, or compared with what is observed.", "Le dossier porte ses données de vérification sous la forme d'un bloc de lignes ASCII, joint au PDF (mailstone-preuve.txt) et imprimé dans son annexe. Les deux exemplaires sont lus et comparés. La ligne CONTROLE est l'empreinte SHA-256 des lignes qui la précèdent : elle montre que le bloc a été lu en entier. Rien n'est cru du bloc : chacune de ses valeurs est recalculée dans les étapes qui suivent, ou comparée à ce qui est observé."},
	"st.merkle":       {"Merkle path of a leaf (%s) up to the root of its batch", "Chemin de Merkle d'une feuille (%s) jusqu'à la racine de son lot"},
	"st.merkle.how":   {"At each level, the node is SHA-256(left || right), on the 32 raw bytes of each hash, not on their hexadecimal text. The sibling is placed on the side the proof states (LEFT or RIGHT). The last node must equal the root the proof states; that root is what the timestamp token covers and what the Stellar memo carries.", "À chaque niveau, le nœud est SHA-256(gauche || droite), sur les 32 octets bruts de chaque empreinte et non sur leur écriture hexadécimale. Le voisin se place du côté qu'indique la preuve (LEFT ou RIGHT). Le dernier nœud doit être égal à la racine annoncée par la preuve ; cette racine est ce que couvre le jeton d'horodatage et ce que porte le mémo Stellar."},
	"st.event":        {"Leaf of the event: %s", "Feuille de l'étape : %s"},
	"st.event.how":    {"The facts printed for the event are assembled into a canonical text, in a fixed order; the leaf is the SHA-256 of that text. The bytes hashed are given in hexadecimal so that no character can be mistaken. The leaf computed must equal the leaf the proof states, which must itself have a Merkle path.", "Les faits imprimés pour l'étape sont assemblés en un texte canonique, dans un ordre fixe ; la feuille est le SHA-256 de ce texte. Les octets hachés sont donnés en hexadécimal pour qu'aucun caractère ne prête à confusion. La feuille calculée doit être égale à la feuille annoncée par la preuve, qui doit elle-même avoir un chemin de Merkle."},
	"st.token":        {"Timestamp token %s (RFC 3161)", "Jeton d'horodatage %s (RFC 3161)"},
	"st.token.how":    {"The token is a signed statement by a timestamping authority: \"this hash existed at this time\". Three things are checked: the signature of the token against the certificate of its signer, that the hash it covers is a root (or a leaf) of this proof, and which authority the signer's certificate chains to.", "Le jeton est une déclaration signée d'une autorité d'horodatage : « cette empreinte existait à cette date ». Trois choses sont contrôlées : la signature du jeton par rapport au certificat de son signataire, que l'empreinte couverte est une racine (ou une feuille) de cette preuve, et à quelle autorité se rattache le certificat du signataire."},
	"st.decision":     {"Recipient's decision: Ed25519 signature", "Décision du destinataire : signature Ed25519"},
	"st.decision.how": {"The recipient signed the message below with a private key that never left their device. The signature is verified over the exact bytes of the message with the public key printed in the proof.", "Le destinataire a signé le message ci-dessous avec une clé privée qui n'a jamais quitté son appareil. La signature est vérifiée sur les octets exacts du message, avec la clé publique imprimée dans la preuve."},
	"st.seal":         {"Electronic seal of %s", "Cachet électronique de %s"},
	"st.seal.how":     {"A PDF signature covers two ranges of the file: everything before the signature value and everything after it. Checked: the ranges cover the whole file, the signature verifies over them, the certificate chains to the authority MailStone uses and names MailStone's organisation identifier. Revocation is not checked.", "La signature d'un PDF couvre deux plages du fichier : tout ce qui précède la valeur de signature et tout ce qui la suit. Sont contrôlés : les plages couvrent tout le fichier, la signature est valide sur ces plages, le certificat se rattache à l'autorité qu'utilise MailStone et porte l'identifiant d'organisation de MailStone. La révocation n'est pas contrôlée."},
	"st.ledger":       {"Stellar transaction %s", "Transaction Stellar %s"},
	"st.ledger.how":   {"The transaction is read from a Horizon server. Its memo (type hash, given in base64 by the server) must be the Merkle root, it must have succeeded, and its source account must be an anchoring account of MailStone on that network.", "La transaction est lue sur un serveur Horizon. Son mémo (de type hash, donné en base64 par le serveur) doit être la racine de Merkle, elle doit avoir abouti, et son compte source doit être un compte d'ancrage de MailStone sur ce réseau."},

	"proof.empty": {"nothing is anchored yet in this document: download it again once the delivery has been timestamped and anchored", "rien n'est encore ancré dans ce document : téléchargez-le de nouveau lorsque l'envoi aura été horodaté et ancré"},

	// Headlines and explanations
	"head.production": {"Conforming — issued by MailStone", "Conforme — émis par MailStone"},
	"head.test":       {"Conforming — test document, without probative value", "Conforme — document de test, sans valeur probante"},
	"head.intact":     {"Intact — origin not established", "Intègre — origine non établie"},
	"head.fail":       {"Not conforming", "Non conforme"},
	"head.nothing":    {"Nothing to verify yet", "Rien de vérifiable pour l'instant"},
	"why.files.all":   {"The %d files handed over match the proof: %d of the %d document(s) it covers were found by their fingerprint, exactly as they were timestamped and anchored.", "Les %d fichiers déposés correspondent à la preuve : %d des %d document(s) qu'elle couvre ont été retrouvés par leur empreinte, tels qu'ils ont été horodatés et ancrés."},
	"why.files.all.1": {"The file handed over matches the proof: %d of the %d document(s) it covers was found by its fingerprint, exactly as it was timestamped and anchored.", "Le fichier déposé correspond à la preuve : %d des %d document(s) qu'elle couvre a été retrouvé par son empreinte, tel qu'il a été horodaté et ancré."},
	"why.files.none":  {"The proof dossier is consistent: every fingerprint, path, token and signature it prints was recomputed. No other file was handed over: add the content proof or the attachments to check them (%d document(s) in the proof).", "Le Dossier de preuve est cohérent : chaque empreinte, chemin, jeton et signature qu'il imprime a été recalculé. Aucun autre fichier n'a été déposé : ajoutez la Preuve de contenu ou les pièces jointes pour les contrôler (%d document(s) dans la preuve)."},
	"why.nothing":     {"Nothing is anchored yet in this document. Download it again once the delivery has been timestamped and anchored, then verify again.", "Rien n'est encore ancré dans ce document. Téléchargez-le de nouveau lorsque l'envoi aura été horodaté et ancré, puis vérifiez de nouveau."},
	"why.test":        {"It was produced on a test environment of MailStone (Stellar test network).", "Il a été produit par un environnement de test de MailStone (réseau de test Stellar)."},
	"why.unqualified": {"At least one timestamp comes from MailStone's internal authority: it is not a qualified timestamp.", "Au moins un horodatage provient de l'autorité interne de MailStone : ce n'est pas un horodatage qualifié."},
	"why.recognised":  {"At least one timestamp comes from an authority recognised by the issuer of its certificate: this version does not report it as a qualified timestamp.", "Au moins un horodatage provient d'une autorité reconnue par l'émetteur de son certificat : cette version ne le présente pas comme un horodatage qualifié."},
	"why.origin.no":   {"The files match the proof, but this version of the Verifier cannot establish that MailStone issued it: %s.", "Les fichiers correspondent à la preuve, mais cette version du Verifier ne peut pas établir que MailStone l'a émise : %s."},
	"why.origin.yes":  {"Origin: %s.", "Origine : %s."},
	"why.fail":        {"%d failures. The first: %s — %s", "%d échecs. Le premier : %s — %s"},
	"why.fail.1":      {"One failure (%s): %s", "Un échec (%s) : %s"},
	"s.block":         {"verification data", "données de vérification"},
	"s.issuer":        {"issuer declaration", "déclaration de l'émetteur"},

	"block.both":           {"read from the file attached to the dossier and from its printed annex: the two are identical (%d lines)", "lues dans le fichier joint au dossier et dans son annexe imprimée : les deux sont identiques (%d lignes)"},
	"block.differ":         {"the file attached to the dossier and its printed annex do not say the same thing", "le fichier joint au dossier et son annexe imprimée ne disent pas la même chose"},
	"block.attached":       {"read from the file attached to the dossier (%d lines)", "lues dans le fichier joint au dossier (%d lignes)"},
	"block.attached.only":  {"read from the file attached to the dossier; the printed annex could not be compared (%s)", "lues dans le fichier joint au dossier ; l'annexe imprimée n'a pas pu être comparée (%s)"},
	"block.annex.only":     {"read from the printed annex: the dossier carries no attached file (it may have been printed or re-saved)", "lues dans l'annexe imprimée : le dossier ne porte pas de fichier joint (il a pu être imprimé ou réenregistré)"},
	"block.annex.only.err": {"read from the printed annex: the attached file does not read (%s)", "lues dans l'annexe imprimée : le fichier joint ne se lit pas (%s)"},
	"block.unknown":        {"%d lines that this version does not know were kept and not checked", "%d lignes que cette version ne connaît pas ont été conservées sans être contrôlées"},
	"block.unknown.1":      {"one line that this version does not know was kept and not checked", "une ligne que cette version ne connaît pas a été conservée sans être contrôlée"},
	"block.unknown.event":  {"an event of a kind this version does not know (%s) cannot be recomputed", "un événement d'un type que cette version ne connaît pas (%s) ne peut pas être recalculé"},

	"declared.token.fail":      {"the dossier declares this token qualified, and its authority is not a qualified one this version knows", "le dossier déclare ce jeton qualifié, or son autorité n'est pas une autorité qualifiée connue de cette version"},
	"declared.token.serial":    {"the dossier declares another serial number for this token (%s)", "le dossier déclare un autre numéro de série pour ce jeton (%s)"},
	"declared.seal.ok":         {"the certificate the dossier says it is sealed with (%s) is the one that seals it", "le certificat avec lequel le dossier dit être cacheté (%s) est bien celui qui le cachette"},
	"declared.seal.fail":       {"the dossier says it is sealed with certificate %s, and it is sealed with another one (%s)", "le dossier dit être cacheté avec le certificat %s, or il l'est avec un autre (%s)"},
	"declared.seal.absent":     {"the dossier declares the certificate of its seal, and it carries no seal to compare it with", "le dossier déclare le certificat de son cachet, et il ne porte pas de cachet auquel le comparer"},
	"declared.account.known":   {"declared anchoring account %s: an account of MailStone (%s)", "compte d'ancrage déclaré %s : un compte de MailStone (%s)"},
	"declared.account.unknown": {"declared anchoring account %s: not an account of MailStone this version knows", "compte d'ancrage déclaré %s : ce n'est pas un compte de MailStone connu de cette version"},
	"declared.account.fail":    {"the ledger says the transaction was sent by %s, and the dossier declares %s", "le registre indique que la transaction a été envoyée par %s, or le dossier déclare %s"},

	"file.proof.block":   {"proof dossier, format mailstone-preuve/1: its verification data are stated without ambiguity", "Dossier de preuve, format mailstone-preuve/1 : ses données de vérification sont énoncées sans ambiguïté"},
	"file.data":          {"the verification data of this dossier, as its attached file holds them: nothing to verify in it", "les données de vérification de ce dossier, telles que son fichier joint les porte : rien à y vérifier"},
	"file.receipt.hash":  {"deposit receipt of this delivery: its fingerprint is the one the dossier states", "récépissé de dépôt de cet envoi : son empreinte est celle que le dossier énonce"},
	"file.receipt.other": {"it reads as the deposit receipt of this delivery, but its fingerprint is not the one the dossier states", "il se lit comme le récépissé de dépôt de cet envoi, mais son empreinte n'est pas celle que le dossier énonce"},
	"why.block":          {"Proof in the format mailstone-preuve/1: the values were read from the verification data of the dossier.", "Preuve au format mailstone-preuve/1 : les valeurs ont été lues dans les données de vérification du dossier."},
	"why.legacy":         {"Proof in the format issued until now: the values were read back from the printed text.", "Preuve au format émis jusqu'à présent : les valeurs ont été relues dans le texte imprimé."},
	"why.ledger.no":      {"The Stellar ledger was not consulted.", "Le registre Stellar n'a pas été consulté."},
	"why.ledger.part":    {"The Stellar ledger confirmed %d of the %d anchoring(s).", "Le registre Stellar a confirmé %d des %d ancrage(s)."},
	"why.ledger.gone":    {"%d anchoring(s) are no longer in the history the source consulted keeps: this is not an error, their anchor evidence proves them.", "%d ancrage(s) ne sont plus dans l'historique que conserve la source consultée : ce n'est pas une erreur, leur dossier d'ancrage les prouve."},
	"why.ledger.yes":     {"The Stellar ledger confirmed the %d anchorings.", "Le registre Stellar a confirmé les %d ancrages."},
	"why.ledger.yes.1":   {"The Stellar ledger confirmed the anchoring.", "Le registre Stellar a confirmé l'ancrage."},
	"join.and":           {"%s; %s", "%s ; %s"},
}
