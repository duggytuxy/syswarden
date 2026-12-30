package barracuda

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"time"
)

const (
	pairSchema = "syswarden.barracuda-exports.v1"
	// Two bounded exports, escaped line endings, scope and receipt metadata.
	maxPairBytes = 2*maxBatchBytes + 4096
)

type exportPair struct {
	Schema      string `json:"schema"`
	Account     string `json:"account"`
	Application string `json:"application"`
	Endpoint    string `json:"endpoint"`
	FirstAt     string `json:"first_received_at"`
	First       string `json:"first"`
	NextAt      string `json:"next_received_at"`
	Next        string `json:"next"`
}

// Pair retains the first receipt for each unique record across two exports.
// These are private replay inputs. The supplied scope is not a trusted identity.
type Pair struct {
	first, next     Batch
	firstAt, nextAt time.Time
	inputSHA256     string
	comparison      Comparison
}

// Comparison can be shown to the operator without disclosing any subject.
// A reported lock is a log field, even when the same client appears twice.
type Comparison struct {
	Schema           string `json:"schema"`
	FirstUnique      int    `json:"first_unique"`
	NewRecords       int    `json:"new_records"`
	Duplicates       int    `json:"duplicate_deliveries"`
	CrossExport      int    `json:"repeated_ids_across_exports"`
	ReturningClients int    `json:"returning_clients_with_new_records"`
	NewDenials       int    `json:"new_request_denials"`
	NewReportedLocks int    `json:"new_reported_locks"`
}

func receiptTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 1970 || t.UTC().Format(time.RFC3339Nano) != s {
		return time.Time{}, errInput
	}
	return t.UTC(), nil
}

// ReadPair accepts a single canonical JSON line. Both exports retain their
// existing size and row limits. Any conflict invalidates the entire comparison.
func ReadPair(input io.Reader) (Pair, error) {
	if input == nil {
		return Pair{}, errInput
	}
	data, err := io.ReadAll(io.LimitReader(input, maxPairBytes+1))
	if err != nil || len(data) > maxPairBytes || len(data) == 0 || data[len(data)-1] != '\n' {
		return Pair{}, errInput
	}
	var raw exportPair
	if json.Unmarshal(data, &raw) != nil || raw.Schema != pairSchema {
		return Pair{}, errInput
	}
	canonical, err := json.Marshal(raw)
	if err != nil || !bytes.Equal(canonical, data[:len(data)-1]) {
		return Pair{}, errInput
	}
	firstAt, err := receiptTime(raw.FirstAt)
	if err != nil {
		return Pair{}, err
	}
	nextAt, err := receiptTime(raw.NextAt)
	if err != nil || !nextAt.After(firstAt) {
		return Pair{}, errInput
	}
	scope := Scope{Account: raw.Account, Application: raw.Application, Endpoint: raw.Endpoint}
	first, err := ReadScoped(bytes.NewBufferString(raw.First), scope)
	if err != nil {
		return Pair{}, err
	}
	next, err := ReadScoped(bytes.NewBufferString(raw.Next), scope)
	if err != nil {
		return Pair{}, err
	}
	p := Pair{first: first, next: next, firstAt: firstAt, nextAt: nextAt, inputSHA256: digest(data)}
	if err := p.compare(); err != nil {
		return Pair{}, err
	}
	return p, nil
}

func (p *Pair) compare() error {
	seen := make(map[string]string, len(p.first.rows))
	clients := make(map[netip.Addr]bool, len(p.first.rows))
	for _, row := range p.first.rows {
		seen[row.eventID] = row.original
		clients[row.client] = true
	}
	c := Comparison{Schema: "syswarden.barracuda-comparison.v1", FirstUnique: len(p.first.rows), Duplicates: p.first.duplicates + p.next.duplicates}
	fresh := p.next.rows[:0]
	for _, row := range p.next.rows {
		if prior, ok := seen[row.eventID]; ok {
			if prior != row.original {
				return errCollision
			}
			c.CrossExport++
			c.Duplicates++
			continue
		}
		if clients[row.client] {
			c.ReturningClients++
			delete(clients, row.client)
		}
		if row.action == "DENY" {
			c.NewDenials++
		}
		if row.lockReported {
			c.NewReportedLocks++
		}
		fresh = append(fresh, row)
	}
	p.next.rows = fresh
	c.NewRecords = len(fresh)
	p.comparison = c
	return nil
}

func (p Pair) Comparison() Comparison { return p.comparison }
