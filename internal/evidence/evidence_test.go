package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// Every vector below is a real leaf read from a MailStone platform
// (merkle_proofs.leaf_hash) next to the facts the proof document prints for
// that event. Recomputing the leaf from the facts is the whole point.
const ereID = "0fce8041-5a07-4737-9fc0-6f774a64c29f"

func mustCompute(t *testing.T, stage string, fields map[string]string) string {
	t.Helper()
	r, err := Compute(stage, fields)
	if err != nil {
		t.Fatalf("Compute(%s): %v", stage, err)
	}
	return r.LeafHash
}

func TestDepositLeafRecomputedFromTheReceipt(t *testing.T) {
	got := mustCompute(t, StageDeposit, map[string]string{
		FieldEREID:          ereID,
		FieldSenderEmail:    "contact@mailstone.fr",
		FieldRecipientEmail: "p.durand@exemple.fr",
		FieldSubject:        "Révision de nos tarifs au 1er janvier 2027",
		FieldContentHash:    "4e824a1d478d9160b8d2983a724650dc1aedb1b9c8bf1f3e077946547edd89f4",
	})
	if got != "284b32ce4b42b2ffc23c758a47e03dd5eab6aba0feb257dc8eb95f3d22fed474" {
		t.Fatalf("deposit leaf = %s", got)
	}
}

// TestEmissionLeafFormat locks the canonical format of the dispatch leaf.
// No platform vector here, deliberately: the platform hashes the hand-over
// instant at nanosecond precision while its database keeps microseconds,
// so the leaf cannot be recomputed from any stored or printed value today.
// The format below is the platform's; the vector will come once the
// platform truncates the instant before hashing and prints it.
func TestEmissionLeafFormat(t *testing.T) {
	r, err := Compute(StageEmission, map[string]string{
		FieldEREID:       ereID,
		FieldMessageID:   "92c50a67-1531-4b0a-8948-b1b34a6122ec",
		FieldSubmittedAt: "2026-09-29T12:56:03.551849Z",
	})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	want := "ere-emission:v1\n" + ereID + "\n92c50a67-1531-4b0a-8948-b1b34a6122ec\n2026-09-29T12:56:03.551849Z"
	if r.Canonical != want {
		t.Fatalf("canonical = %q, want %q", r.Canonical, want)
	}
	if len(r.LeafHash) != 64 {
		t.Fatalf("leaf hash = %q", r.LeafHash)
	}
}

func TestDeliveryLeafRecomputedFromTheProviderConfirmation(t *testing.T) {
	got := mustCompute(t, StageDelivery, map[string]string{
		FieldEREID:       ereID,
		FieldDeliveredAt: "2026-09-29T12:56:05Z",
		FieldMessageID:   "92c50a67-1531-4b0a-8948-b1b34a6122ec",
	})
	if got != "571067d6b5740d878a4a5f733ae0c02866f7e3624f00cf2c7964c6dbc42191e5" {
		t.Fatalf("delivery leaf = %s", got)
	}
	// Same instant written with a zone: the platform hashes UTC.
	again := mustCompute(t, StageDelivery, map[string]string{
		FieldEREID:       ereID,
		FieldDeliveredAt: "2026-09-29T14:56:05+02:00",
		FieldMessageID:   "92c50a67-1531-4b0a-8948-b1b34a6122ec",
	})
	if again != got {
		t.Fatal("a zoned time must hash like its UTC equivalent")
	}
}

func TestPresentationLeafRecomputed(t *testing.T) {
	got := mustCompute(t, StagePresentation, map[string]string{
		FieldEREID:       "f3354663-57a6-421f-b134-fc485187b4ba",
		FieldOrdinal:     "3",
		FieldPresentedAt: "2026-10-05T06:46:46Z",
		FieldMessageID:   "edb6ad98-bce8-4c1e-ae90-dc45765b1900",
	})
	if got != "0c5a0ee1ce503434de2b40791ad3b6beba6d3876ccf89d362d839a800aaa1d28" {
		t.Fatalf("presentation leaf = %s", got)
	}
}

func TestDecisionLeafBindsSignatureAndReceiptTime(t *testing.T) {
	got := mustCompute(t, StageDecision, map[string]string{
		FieldSignature:  "c2yaX5pLnAmt2QjlScurK2jgMkFZ3GFH2/1Nsv5CslBDmFTJpgg+oRl9Xs/mnruh3xLb8lwIy5OwJAnkJ5rbBQ==",
		FieldReceivedAt: "2026-09-29T13:00:09Z",
	})
	if got != "90054fd6feecec12aa6aa9c2e3651741f8acb325d471890873915fb274fc24fd" {
		t.Fatalf("decision leaf = %s", got)
	}
}

func TestMissingFieldIsAClearError(t *testing.T) {
	if _, err := Compute(StageDeposit, map[string]string{FieldEREID: ereID}); err == nil {
		t.Fatal("missing fields must be reported")
	}
	if _, err := Compute(StageContent, nil); err == nil {
		t.Fatal("the content stage needs the file hash")
	}
	if r, err := Compute(StageContent, map[string]string{FieldContentHash: "4E824A1D478D9160B8D2983A724650DC1AEDB1B9C8BF1F3E077946547EDD89F4"}); err != nil || r.LeafHash != "4e824a1d478d9160b8d2983a724650dc1aedb1b9c8bf1f3e077946547edd89f4" {
		t.Fatalf("the content leaf is the file hash itself, lower-cased (got %v, %v)", r, err)
	}
	if _, err := Compute("teleportation", nil); err == nil {
		t.Fatal("unknown stage must be an error")
	}
}

// A hash copied from the proof's "Envoi" table arrives with the break the
// page inserted where the 64 characters wrapped; the ere_id can too. Real
// staging delivery 493da761…: the leaf anchored on 2026-09-30.
func TestValuesCopiedFromThePageWithWraps(t *testing.T) {
	want := "5dd81caa0b3e82e25a3a37a3cbbd35e1704e32fa7fc0820d143d5c6b38a0a893"
	got := mustCompute(t, StageDeposit, map[string]string{
		FieldEREID:          "493da761-3473-4572-\na9f4-d8f39d92b451",
		FieldSenderEmail:    " jr.quiriconi@mailstone.fr",
		FieldRecipientEmail: "jr@cyberialabs.io\n",
		FieldSubject:        "ere 1",
		FieldContentHash:    "ae0713e023a8d1c20e9902dab814ceb0e8b30603cb06c473b0 229afd63c71a59\n",
	})
	if got != want {
		t.Fatalf("deposit leaf = %s, want %s", got, want)
	}
}

// A deposit of the staging platform (ERE 493da761…, 2026-09-30), read back
// from ere_envelopes and merkle_proofs. The same facts with the ere_id
// missing its last character — a copy that lost one character — must be
// refused with the reason, not hashed into an unexplainable mismatch.
func TestComputeDepositStagingAndTruncatedID(t *testing.T) {
	fields := map[string]string{
		FieldEREID:          "493da761-3473-4572-a9f4-d8f39d92b451",
		FieldSenderEmail:    "jr.quiriconi@mailstone.fr",
		FieldRecipientEmail: "jr@cyberialabs.io",
		FieldSubject:        "ere 1",
		FieldContentHash:    "ae0713e023a8d1c20e9902dab814ceb0e8b30603cb06c473b0229afd63c71a59",
	}
	res, err := Compute(StageDeposit, fields)
	if err != nil {
		t.Fatal(err)
	}
	if want := "5dd81caa0b3e82e25a3a37a3cbbd35e1704e32fa7fc0820d143d5c6b38a0a893"; res.LeafHash != want {
		t.Fatalf("deposit leaf = %s, want %s", res.LeafHash, want)
	}
	// Uppercase UUID, as a reader might retype it: hashed lowercase, same leaf.
	fields[FieldEREID] = strings.ToUpper(fields[FieldEREID])
	if res2, err := Compute(StageDeposit, fields); err != nil || res2.LeafHash != res.LeafHash {
		t.Fatalf("uppercase ere_id: err=%v leaf=%v", err, res2)
	}
	fields[FieldEREID] = "493da761-3473-4572-a9f4-d8f39d92b45"
	if _, err := Compute(StageDeposit, fields); err == nil || !strings.Contains(err.Error(), "36 characters") || !strings.Contains(err.Error(), "got 35") {
		t.Fatalf("truncated ere_id must be refused with its length, got err=%v", err)
	}
	fields[FieldEREID] = "493da761-3473-4572-a9f4-d8f39d92b451"
	fields[FieldContentHash] = fields[FieldContentHash][:63]
	if _, err := Compute(StageDeposit, fields); err == nil || !strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("truncated content_hash must be refused, got err=%v", err)
	}
}

// Version 2 of the leaves of the mails sent to the recipient. The vectors
// are those of the platform (shared/pkg/ereoutbox, TestEvidenceV2Vectors):
// both sides must produce the same leaves from the same facts.
func v2Submission() map[string]string {
	return map[string]string{
		FieldSubmittedAt:    "2026-12-19T08:15:04.123456Z",
		FieldMailService:    "TEM",
		FieldMessageFrom:    "service@example.org",
		FieldMessageTo:      "destinataire@example.net",
		FieldMessageSubject: "Vous avez reçu un Envoi Recommandé Électronique",
		FieldTemplate:       "ere_recipient_notification",
		FieldTemplateSHA256: strings.Repeat("ab", 32),
		FieldLanguage:       "fr",
		FieldAttachments:    "1ceb10d6ba0cb05ae9f5a2eec3fcf8fb5e44e2a5d1f8d8f0ec4f3f8a6a4fa0c3 notice.pdf",
		FieldRelayResponse:  "250 2.0.0 Ok: queued as 4c1b2a\r\n",
	}
}

func v2Facts(base map[string]string, submission bool) map[string]string {
	out := map[string]string{}
	if submission {
		for k, v := range v2Submission() {
			out[k] = v
		}
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

func TestVersion2Vectors(t *testing.T) {
	const (
		ere    = "3f0c2a0e-7f43-4d59-9c1b-0a4a5d3a9b10"
		msg    = "0b6f3c52-1111-4222-8333-444455556666"
		at     = "2026-12-19T08:15:09.654321Z"
		server = "250 2.0.0 OK 1766132109 a1-20020a05600c.41 - gsmtp"
	)
	sum := sha256.Sum256([]byte("notice"))
	attachments := hex.EncodeToString(sum[:]) + " notice.pdf"
	cases := []struct {
		name, stage string
		fields      map[string]string
		want        string
	}{
		{"emission", StageEmission, v2Facts(map[string]string{FieldFormat: FormatEmissionV2, FieldEREID: ere, FieldMessageID: msg, FieldAttachments: attachments}, true),
			"295604cff1f031815c008087773a717c9eb041d2f38b06da50fbececbd068cf1"},
		{"delivery with submission", StageDelivery, v2Facts(map[string]string{FieldFormat: FormatDeliveryV2, FieldEREID: ere, FieldMessageID: msg,
			FieldDeliveredAt: at, FieldServerResponse: server, FieldAttachments: attachments}, true),
			"e527cba2f28cc8ebee368c3bfba2c44dd9074e95214c24bc99277f88f79e1672"},
		{"delivery without submission", StageDelivery, map[string]string{FieldFormat: FormatDeliveryV2, FieldEREID: ere, FieldMessageID: msg,
			FieldDeliveredAt: at, FieldServerResponse: server},
			"d8a1863fe87c8920042e01c84d9201a3b676f7db044f228fa8aa85d4b0528369"},
		{"delivery without answer", StageDelivery, map[string]string{FieldFormat: FormatDeliveryV2, FieldEREID: ere, FieldMessageID: msg, FieldDeliveredAt: at},
			"615afa7f4d42e3b587927c130a1769c9350f6409d65e0f16edededbf0ac6ceb5"},
		{"presentation", StagePresentation, v2Facts(map[string]string{FieldFormat: FormatPresentationV2, FieldEREID: ere,
			FieldMessageID: "7a7a7a7a-1111-4222-8333-444455556666", FieldOrdinal: "2", FieldPresentedAt: at, FieldServerResponse: server,
			FieldAttachments: attachments}, true),
			"31a7ceb2e784bdc821b036c66afcde62db2de4d99223ec11a28406a5b0ead56e"},
	}
	for _, c := range cases {
		res, err := Compute(c.stage, c.fields)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if res.LeafHash != c.want {
			t.Errorf("%s: leaf %s, want %s\n%s", c.name, res.LeafHash, c.want, res.Canonical)
		}
	}
}

// Every fact of a version 2 leaf is committed: one altered byte anywhere
// changes the leaf.
func TestVersion2EveryFactCounts(t *testing.T) {
	base := v2Facts(map[string]string{FieldFormat: FormatPresentationV2, FieldEREID: "3f0c2a0e-7f43-4d59-9c1b-0a4a5d3a9b10",
		FieldMessageID: "msg", FieldOrdinal: "2", FieldPresentedAt: "2026-12-19T08:15:09.654321Z", FieldServerResponse: "250 OK"}, true)
	ref, err := Compute(StagePresentation, base)
	if err != nil {
		t.Fatal(err)
	}
	alter := map[string]string{FieldEREID: "3f0c2a0e-7f43-4d59-9c1b-0a4a5d3a9b11", FieldOrdinal: "3",
		FieldPresentedAt: "2026-12-19T08:15:09.654322Z", FieldSubmittedAt: "2026-12-19T08:15:04.123457Z"}
	for name, value := range base {
		if name == FieldFormat {
			continue
		}
		altered := map[string]string{}
		for k, v := range base {
			altered[k] = v
		}
		if v, ok := alter[name]; ok {
			altered[name] = v
		} else {
			altered[name] = value + "x"
		}
		res, err := Compute(StagePresentation, altered)
		if err != nil {
			t.Errorf("%s altered: %v", name, err)
			continue
		}
		if res.LeafHash == ref.LeafHash {
			t.Errorf("altering %s leaves the leaf unchanged", name)
		}
	}
	// A free text is hashed to the byte: a trailing space counts.
	spaced := map[string]string{}
	for k, v := range base {
		spaced[k] = v
	}
	spaced[FieldServerResponse] += " "
	if res, _ := Compute(StagePresentation, spaced); res == nil || res.LeafHash == ref.LeafHash {
		t.Error("a trailing space in an answer leaves the leaf unchanged")
	}
}

func TestVersion2Formats(t *testing.T) {
	base := map[string]string{FieldEREID: "3f0c2a0e-7f43-4d59-9c1b-0a4a5d3a9b10", FieldMessageID: "msg", FieldDeliveredAt: "2026-12-19T08:15:09Z"}
	with := func(format string) map[string]string {
		out := map[string]string{FieldFormat: format}
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	if _, err := Compute(StageDelivery, with("ere-delivery:v3")); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("a version 3 leaf: %v, want ErrNewerFormat", err)
	}
	for _, format := range []string{"ere-emission:v2", "ere-delivery:v1", "ere-delivery:v0", "something", "ere-delivery:v2x"} {
		_, err := Compute(StageDelivery, with(format))
		if err == nil || errors.Is(err, ErrNewerFormat) {
			t.Errorf("format %q on a delivery: %v, want a plain refusal", format, err)
		}
	}
	// Without the fact, the leaf is of version 1, as before.
	v1, err := Compute(StageDelivery, base)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := Compute(StageDelivery, with(FormatDeliveryV2))
	if err != nil {
		t.Fatal(err)
	}
	if v1.LeafHash == v2.LeafHash || !strings.HasPrefix(v1.Canonical, "ere-delivery:v1\n") {
		t.Errorf("version 1 and 2 are not told apart: %s / %s", v1.Canonical, v2.Canonical)
	}
}
