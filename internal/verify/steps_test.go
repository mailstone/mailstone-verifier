package verify

import (
	"strings"
	"testing"
)

// The detailed record shows the work: every kind of step is there, in the
// order of the reasoning, with complete values and a way to redo it.
func TestSteps(t *testing.T) {
	s := loadSet(t, "ere-accepted")
	r := runWith(t, s.with(sealTrusted, "email.pdf", "receipt.pdf"), honest(run(t, s.inputs("email.pdf")), testAccount))
	seen := map[string]int{}
	last := 0
	rank := map[string]int{"file.fingerprint": 1, "merkle.path": 2, "event.leaf": 3, "timestamp.token": 4, "decision.signature": 5, "seal": 6, "ledger.transaction": 7}
	for i, st := range r.Steps {
		seen[st.Kind]++
		if st.Number != i+1 || rank[st.Kind] < last {
			t.Errorf("step %d (%s) is out of order", st.Number, st.Kind)
		}
		last = rank[st.Kind]
		if st.Title == "" || st.Method == "" || len(st.Values) == 0 {
			t.Errorf("step %d (%s) is incomplete: %+v", st.Number, st.Kind, st)
		}
		for _, v := range st.Values {
			if strings.Contains(v.Value, "…") {
				t.Errorf("step %d: value %s is shortened: %s", st.Number, v.Name, v.Value)
			}
		}
		if st.Kind != "seal" && len(st.Redo) == 0 {
			t.Errorf("step %d (%s) cannot be redone", st.Number, st.Kind)
		}
	}
	for _, kind := range []string{"file.fingerprint", "merkle.path", "event.leaf", "timestamp.token", "decision.signature", "ledger.transaction"} {
		if seen[kind] == 0 {
			t.Errorf("no %s step", kind)
		}
	}
	// A Merkle step carries each level, and ends on the root the proof states.
	for _, st := range r.Steps {
		if st.Kind != "merkle.path" {
			continue
		}
		got := map[string]string{}
		for _, v := range st.Values {
			got[v.Name] = v.Value
		}
		if got["root.computed"] == "" || got["root.computed"] != got["root.stated"] || len(got["leaf"]) != 64 {
			t.Errorf("merkle step %d: %v", st.Number, got)
		}
	}
	r.Localize(FR)
	if !strings.HasPrefix(r.Steps[0].Title, "Empreinte du fichier") {
		t.Errorf("steps are not localised: %q", r.Steps[0].Title)
	}
}
