package v5

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// BlockDisclosure is a separate, authenticated decision for one private
// terminal read. The trusted resolver must bind the exact investigation
// bytes, selected node, attempt and each disclosed field to this viewer.
type BlockDisclosure struct {
	Selection                            BlockSelection    `json:"-"`
	InvestigationSHA256                  [sha256.Size]byte `json:"-"`
	Scope                                string            `json:"-"`
	Revision                             uint64            `json:"-"`
	ValidFrom, ValidUntil                time.Time         `json:"-"`
	ReadAddress, ReadReason, ReadControl bool              `json:"-"`
	// Opt in only for a terminal that understands the v2 attachment.
	CompareExpiry bool `json:"-"`
	// The v3 attachment also requires explicit access to the precise
	// outcome timestamp. A v1 or v2 grant cannot disclose that field.
	ReadOutcomeTime bool `json:"-"`
}

type blockDetail struct {
	Schema, Scope, Investigation  string
	Revision                      uint64
	At, Until                     int64
	Cluster, Node, Epoch          string
	Action, Attempt, History      string
	Address, Layer, Reason, State string
	Observed, Expires             string
	AttemptUntil                  int64  `json:",omitempty"`
	ExpiryRelation                string `json:",omitempty"`
	RecordedAt                    string `json:",omitempty"`
}

func (g BlockDisclosure) permits(now time.Time) bool {
	from, end := g.ValidFrom.UTC(), g.ValidUntil.UTC()
	if !g.ReadAddress || !g.ReadReason || !g.ReadControl || g.Revision == 0 ||
		g.ReadOutcomeTime && !g.CompareExpiry ||
		g.InvestigationSHA256 == [sha256.Size]byte{} || !digest(g.Scope) || strings.Trim(g.Scope, "0") == "" ||
		!timestamp(from.Format(time.RFC3339Nano)) || !timestamp(end.Format(time.RFC3339Nano)) ||
		now.Before(from) || !now.Before(end) || end.Sub(from) > TriageSeconds*time.Second {
		return false
	}
	return true
}

// ProjectBlockDetail emits a bounded attachment, never a stand-alone verdict.
// Authenticate its digest independently on every delivery. A historical
// outcome remains available through the ordinary investigation if this fails.
func ProjectBlockDetail(r BlockRecords, g BlockDisclosure, now time.Time) ([]byte, error) {
	now = now.UTC()
	if g.ValidateForRead(now) != nil {
		return nil, ErrBlockReview
	}
	end := g.ValidUntil.UTC()
	view, err := ReviewBlock(r, g.Selection, now)
	if err != nil || view.Current == "unverified" || view.Outcome == "unknown" || r.Event.Layer.State != Present {
		return nil, ErrBlockReview
	}
	// The investigation clock has second precision. Never round up a lease
	// or keep a current measurement for a partial last second.
	until := min(end.Unix(), view.EvidenceUntil.Unix())
	if now.Unix() <= 0 || until <= now.Unix() {
		return nil, ErrBlockReview
	}
	identity := r.Outcome.Identity
	detail := blockDetail{
		Schema: "syswarden.block-detail.v1", Scope: g.Scope, Investigation: hex.EncodeToString(g.InvestigationSHA256[:]),
		Revision: g.Revision, At: now.Unix(), Until: until,
		Cluster: identity.ClusterID, Node: identity.NodeID, Epoch: identity.Epoch,
		Action: r.Outcome.ActionID, Attempt: r.Outcome.AttemptID, History: view.Outcome,
		Address: view.Address, Layer: view.Layer, Reason: view.Reason, State: view.Current,
		Observed: view.ObservedAt, Expires: view.ExpiresAt,
	}
	if g.CompareExpiry {
		detail.Schema = "syswarden.block-detail.v2"
		detail.AttemptUntil = g.Selection.AttemptUntil
		detail.ExpiryRelation = view.ExpiryRelation
	}
	if g.ReadOutcomeTime {
		detail.Schema = "syswarden.block-detail.v3"
		detail.RecordedAt = view.RecordedAt
	}
	return json.Marshal(detail)
}
