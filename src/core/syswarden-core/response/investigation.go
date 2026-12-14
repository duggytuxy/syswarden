package response

import (
	"encoding/json"
	"errors"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

var ErrProjection = errors.New("invalid investigation input")

// Selection pairs an authorized point-in-time node read with optional,
// independently authorized action history. No state implies live enforcement.
type Selection struct {
	Peer    peerread.Row
	History Receipt
}

type investigation struct {
	Schema   string
	Scope    string
	Revision uint64
	At       int64
	Rows     []summary
}

type summary struct {
	Cluster, Reason                          string
	Collected                                int64
	Node, Epoch, Report, Reachability, Clock string
	Cached                                   bool
	Until                                    int64
	Incident, Action, Attempt, History, Head string
	EffectUntil                              int64
}

// ProjectInvestigation is a private disclosure for a single authorized viewer.
// The caller authenticates the complete ordered population, scope and revision,
// authorizes each field, and delivers a separate digest pin. No target, device
// path, operational evidence or credential is included.
func ProjectInvestigation(scope string, revision uint64, at time.Time, items []Selection) ([]byte, error) {
	if !nonzeroPin(scope) || revision == 0 || at.Unix() <= 0 || at.Unix() > maxPlanTime || len(items) > peerread.MaxPeers {
		return nil, ErrProjection
	}
	frame := investigation{"syswarden.investigation.v1", scope, revision, at.Unix(), make([]summary, 0, len(items))}
	seen := make(map[string]bool, len(items))
	var cluster string
	for _, item := range items {
		e, ok := item.Peer.Entry()
		if !ok || seen[e.Identity.NodeID] || cluster != "" && cluster != e.Identity.ClusterID {
			return nil, ErrProjection
		}
		cluster = e.Identity.ClusterID
		seen[e.Identity.NodeID] = true
		row, err := projectSummary(e, item.Peer.Cached(), item.Peer.CurrentUntil(), item.History, at)
		if err != nil {
			return nil, err
		}
		frame.Rows = append(frame.Rows, row)
	}
	return json.Marshal(frame)
}

func projectSummary(e v5.NodeStateInventoryEntry, cached bool, until time.Time, h Receipt, at time.Time) (summary, error) {
	if e.Identity.Validate() != nil {
		return summary{}, ErrProjection
	}
	s := summary{Cluster: e.Identity.ClusterID, Reason: e.Reason, Node: e.Identity.NodeID, Epoch: e.Identity.Epoch, Report: e.ReportState, Cached: cached, Reachability: "unknown", Clock: "unknown"}
	if e.ReportState == v5.Present || e.ReportState == v5.Stale {
		collected, err := time.Parse(time.RFC3339Nano, e.CollectedAt)
		if err != nil || collected.After(at) || collected.Unix() <= 0 {
			return summary{}, ErrProjection
		}
		s.Collected = collected.Unix()
	}
	switch e.ReportState {
	case v5.Present:
		if cached || until.IsZero() {
			return summary{}, ErrProjection
		}
		// Round the expiry down. The projection may lose a fraction of a second
		// of freshness but must never extend the original read authorization.
		if until.Unix() <= at.Unix() {
			s.Report = v5.Stale
			s.Reason = "report_expired"
		} else {
			s.Until = until.Unix()
			s.Reachability = e.CurrentReachability
			if e.CurrentReachability == "reachable" && e.ClockQuality.State == v5.Present {
				s.Clock = e.ClockQuality.Reported.Value
			}
		}
	case v5.Stale, v5.Unavailable, v5.Rejected:
	default:
		return summary{}, ErrProjection
	}
	if h != (Receipt{}) {
		if e.Identity != h.plan.Identity || h.at > at.Unix() || !nonzeroPin(h.head) {
			return summary{}, ErrProjection
		}
		s.Incident = h.plan.IncidentID
		s.Action = h.plan.ActionID
		s.Attempt = h.plan.AttemptID
		s.History = h.State()
		s.Head = h.head
		s.EffectUntil = h.plan.EffectExpiresAt
	}
	return s, nil
}
