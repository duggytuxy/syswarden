package v5

import "bytes"

const CoverageTriageSchema = "syswarden.fleet-triage.v2"

// CoverageTriage adds historical source coverage for the same selected peers
// and time window as the events. It conveys no current enforcement state.
type CoverageTriage struct {
	Triage
	Coverage TriageCoverage
}

// TriageCoverage accounts for every selected peer. Missing includes all gaps.
// Each source counts only the peers in NotRequested and Deferred.
type TriageCoverage struct {
	Missing, NotRequested, Deferred                       int
	Logs, Audit, Notifications, Reconciliation, Filtering SourceCounts
}

// SourceCounts records one observation state per peer for a single source.
type SourceCounts struct {
	Observed, Degraded, Unavailable, Unknown int
}

// Subtract bounded counts so even malicious integers cannot wrap a sum.
func triagePartition(total int, counts ...int) bool {
	for _, count := range counts {
		if count < 0 || count > total {
			return false
		}
		total -= count
	}
	return total == 0
}

func (c TriageCoverage) valid(peers, gaps int) bool {
	if c.Missing < gaps || !triagePartition(peers, c.Missing, c.NotRequested, c.Deferred) {
		return false
	}
	for _, s := range [...]SourceCounts{c.Logs, c.Audit, c.Notifications, c.Reconciliation, c.Filtering} {
		if !triagePartition(peers-c.Missing, s.Observed, s.Degraded, s.Unavailable, s.Unknown) {
			return false
		}
	}
	return true
}

// EncodeCoverageTriage emits compact v2 JSON with explicit coverage counts.
func EncodeCoverageTriage(t CoverageTriage) ([]byte, error) {
	if !t.Triage.valid(CoverageTriageSchema) || !t.Coverage.valid(t.Peers, t.Gaps) {
		return nil, ErrInvalidTriage
	}
	return marshalTriage(t)
}

// DecodeCoverageTriage accepts only canonical v2 bytes. Authentication,
// selection authorization and freshness checks remain the caller's responsibility.
func DecodeCoverageTriage(raw []byte) (CoverageTriage, error) {
	t, err := parseTriage(raw, CoverageTriageSchema)
	if err != nil {
		return CoverageTriage{}, err
	}
	canonical, err := EncodeCoverageTriage(t)
	if err != nil || !bytes.Equal(raw, canonical) {
		return CoverageTriage{}, ErrInvalidTriage
	}
	return t, nil
}
