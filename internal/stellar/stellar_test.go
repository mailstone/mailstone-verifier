package stellar

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tx = "55e3983c5cd7b07d2362abe9a608ac1993230c5c5b99b4295180f4bf0b1594e9"

func server(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/transactions/"+tx) {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

const answer = `{"hash":"` + tx + `","ledger":65807312,"created_at":"2026-12-03T18:31:24Z","successful":true,
"source_account":"GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4","memo_type":"hash","memo":"JzZg4rxDmo/xyyBywGVE3N7yZfP3pnVjBjSDjwtONpc="}`

func TestTransaction(t *testing.T) {
	s := server(t, 200, answer)
	c := &Client{Sources: map[string][]string{"public": {s.URL}}}
	got, err := c.Transaction(context.Background(), "public", strings.ToUpper(tx))
	if err != nil {
		t.Fatal(err)
	}
	if got.MemoHash != "273660e2bc439a8ff1cb2072c06544dcdef265f3f7a675630634838f0b4e3697" || got.Ledger != 65807312 ||
		!got.Successful || !strings.HasPrefix(got.Account, "GDAZ") || got.ClosedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
}

func TestNotFoundIsNotAnError(t *testing.T) {
	gone := server(t, 404, `{"status":404}`)
	c := &Client{Sources: map[string][]string{"public": {gone.URL}}}
	if _, err := c.Transaction(context.Background(), "public", tx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestSecondSourceAnswers(t *testing.T) {
	gone, ok := server(t, 404, `{}`), server(t, 200, answer)
	c := &Client{Sources: map[string][]string{"public": {gone.URL, ok.URL}}}
	got, err := c.Transaction(context.Background(), "public", tx)
	if err != nil || got.Source != ok.URL {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestUnreachableSourceIsAnError(t *testing.T) {
	down := server(t, 503, ``)
	c := &Client{Sources: map[string][]string{"public": {down.URL}}}
	if _, err := c.Transaction(context.Background(), "public", tx); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("a failing server must not read as \"not found\": %v", err)
	}
}

func TestAnswerForAnotherTransactionIsRefused(t *testing.T) {
	s := server(t, 200, strings.Replace(answer, tx, strings.Repeat("a", 64), 1))
	c := &Client{Sources: map[string][]string{"public": {s.URL}}}
	if _, err := c.Transaction(context.Background(), "public", tx); err == nil {
		t.Fatal("an answer for another hash must be refused")
	}
}

func TestBadInput(t *testing.T) {
	c := &Client{}
	if _, err := c.Transaction(context.Background(), "public", "../accounts/x"); err == nil {
		t.Fatal("a hash that is not one must be refused before any request")
	}
	if _, err := c.Transaction(context.Background(), "moon", tx); err == nil {
		t.Fatal("unknown network")
	}
}
