// Sample read by the tests of pdftext: a page laid out by Typst, every line
// placed with its own transformation, as the Dossier de preuve is.
#set document(date: none)
#set page(paper: "a4", margin: 20mm)
#set text(font: "Liberation Sans", size: 9.6pt, lang: "fr", hyphenate: false)
Identifier *59218090-9cff-4ad3-8325-4fed440bb491* office affluent

Objet : mise en demeure — contrat n° 2026-118, « été »

#let lignes = (
  "-----DEBUT DONNEES MAILSTONE-----",
  "FAIT E1 content_hash: 59140e2b17349ee93a3d95a51220169f7c5341e2383cc933e4be6f32f139d863",
  "FAIT-b64 E1 subject: 0pu85evPuhmR3uaOXY+Kmgn4NC/r9YucajolOQgq5FA=",
  "CHEMIN E1: D z9wO0AeLCxfpWFXAQ==",
)
#let bloc(ls) = {
  set text(font: "DejaVu Sans Mono", size: 7.3pt, ligatures: false, lang: "en")
  for l in ls { block(width: 100%, height: 1.25 * 7.3pt, spacing: 0pt, box(width: 1000pt, l)) }
}
#bloc(lignes)
#pagebreak()
#bloc(("ANCRE E1: A1", "-----FIN DONNEES MAILSTONE-----"))

Second page
