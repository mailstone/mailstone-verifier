// Package stellar reads an anchoring transaction from the Stellar ledger,
// through Horizon servers: that it exists and succeeded, the hash its memo
// carries, the account that sent it and the date of its ledger.
//
// This is the only part of the tool that uses the network, and only when the
// reader asks for it. What is sent is the transaction hash, which is public;
// nothing about the documents leaves the machine.
//
// A transaction a server does not know is not an absent transaction: the
// public Horizon of the Stellar Development Foundation serves one year of
// history, and the test network is reset from time to time. ErrNotFound is
// therefore "not verifiable on these sources", never "forged".
package stellar

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Default Horizon servers, per network.
var Default = map[string][]string{
	"public":  {"https://horizon.stellar.org"},
	"testnet": {"https://horizon-testnet.stellar.org"},
}

// Transaction is what the ledger says of a transaction.
type Transaction struct {
	Hash       string
	Source     string // Horizon server that answered
	Ledger     int64
	ClosedAt   time.Time
	Successful bool
	Account    string // source account
	MemoHash   string // hex of a MEMO_HASH, "" for any other memo
}

// ErrNotFound: no source knows the transaction.
var ErrNotFound = errors.New("transaction not found on the sources consulted")

// Client queries Horizon servers.
type Client struct {
	Sources map[string][]string // network → servers, tried in order; nil means Default
	HTTP    *http.Client
}

var txHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Transaction fetches a transaction by hash on network ("public" or
// "testnet"). It returns ErrNotFound when every source answered that it does
// not know it, and another error when no source could be reached.
func (c *Client) Transaction(ctx context.Context, network, hash string) (*Transaction, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !txHashRe.MatchString(hash) {
		return nil, fmt.Errorf("not a transaction hash: %q", hash)
	}
	sources := c.Sources
	if sources == nil {
		sources = Default
	}
	servers := sources[network]
	if len(servers) == 0 {
		return nil, fmt.Errorf("no Horizon server configured for network %q", network)
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	var lastErr error
	for _, server := range servers {
		tx, err := fetch(ctx, client, server, hash)
		switch {
		case err == nil:
			return tx, nil
		case errors.Is(err, ErrNotFound):
			// try the next source
		default:
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNotFound
}

func fetch(ctx context.Context, client *http.Client, server, hash string) (*Transaction, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(server, "/")+"/transactions/"+hash, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mailstone-verifier")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", server, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: HTTP %d", server, resp.StatusCode)
	}
	var body struct {
		Hash       string `json:"hash"`
		Ledger     int64  `json:"ledger"`
		CreatedAt  string `json:"created_at"`
		Successful bool   `json:"successful"`
		Account    string `json:"source_account"`
		MemoType   string `json:"memo_type"`
		Memo       string `json:"memo"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("%s: %w", server, err)
	}
	if !strings.EqualFold(body.Hash, hash) {
		return nil, fmt.Errorf("%s: answered for another transaction", server)
	}
	tx := &Transaction{Hash: hash, Source: server, Ledger: body.Ledger, Successful: body.Successful, Account: body.Account}
	tx.ClosedAt, _ = time.Parse(time.RFC3339, body.CreatedAt)
	if body.MemoType == "hash" {
		if b, err := base64.StdEncoding.DecodeString(body.Memo); err == nil {
			tx.MemoHash = hex.EncodeToString(b)
		}
	}
	return tx, nil
}
