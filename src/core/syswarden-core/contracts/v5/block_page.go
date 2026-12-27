package v5

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Investigation is the private, ordered investigation wire format. Authorize
// the entire population before projecting it. A block page permits one row.
type Investigation struct {
	Schema   string
	Scope    string
	Revision uint64
	At       int64
	Rows     []InvestigationRow
}

// InvestigationRow describes a point-in-time read, never authority to act.
type InvestigationRow struct {
	Cluster, Reason                          string
	Collected                                int64
	Node, Epoch, Report, Reachability, Clock string
	Cached                                   bool
	Until                                    int64
	Incident, Action, Attempt, History, Head string
	EffectUntil                              int64
}

type blockPage struct {
	Schema                string
	Until                 int64
	Investigation, Detail json.RawMessage
}

const MaxBlockInvestigationBytes = 4096

// ValidateForRead checks the grant before lookup. It cannot authenticate it.
func (g BlockDisclosure) ValidateForRead(now time.Time) error {
	if !g.permits(now.UTC()) || g.Selection.Validate() != nil {
		return ErrBlockReview
	}
	return nil
}

// CheckInvestigation checks the exact authorized bytes against the current
// peer and attempt before any private address lookup. Limit the parent to
// one node, even if the viewer may see other summaries elsewhere.
func (g BlockDisclosure) CheckInvestigation(raw []byte, now time.Time, collected, until time.Time) error {
	_, err := g.investigation(raw, now, collected, until)
	return err
}

// InvestigationSelection takes the attempt deadline from the exact
// authorized parent. The underlying grant remains immutable for rechecks.
func (g BlockDisclosure) InvestigationSelection(raw []byte, now, collected, until time.Time) (BlockSelection, error) {
	f, err := g.investigation(raw, now, collected, until)
	if err != nil {
		return BlockSelection{}, err
	}
	g.Selection.AttemptUntil = f.Rows[0].EffectUntil
	return g.Selection, nil
}

func (g BlockDisclosure) investigation(raw []byte, now, collected, until time.Time) (Investigation, error) {
	if len(raw) == 0 || len(raw) > MaxBlockInvestigationBytes || sha256.Sum256(raw) != g.InvestigationSHA256 || g.ValidateForRead(now) != nil {
		return Investigation{}, ErrBlockReview
	}
	var f Investigation
	if json.Unmarshal(raw, &f) != nil || len(f.Rows) != 1 || f.Schema != "syswarden.investigation.v1" ||
		f.Scope != g.Scope || f.Revision != g.Revision || f.At <= 0 || f.At > now.Unix() || now.Unix() >= f.At+TriageSeconds {
		return Investigation{}, ErrBlockReview
	}
	encoded, err := json.Marshal(f)
	r, a := f.Rows[0], g.Selection.Attempt
	id := NodeIdentity{ClusterID: r.Cluster, NodeID: r.Node, Epoch: r.Epoch}
	if err != nil || !bytes.Equal(encoded, raw) || id != a.ExpectedIdentity || r.Action != a.ActionID || r.Attempt != a.AttemptID ||
		!member("pending", "applied", "verified", "partial", "failed", "expired", "rolled_back")(r.History) ||
		!identifier(r.Incident) || !triageDigest(r.Head) || r.Report != Present || r.Reason != "" || r.Cached ||
		r.Reachability != "reachable" || r.Clock != "synchronized" || collected.After(now) ||
		r.Collected != collected.Unix() || r.Collected <= 0 || r.Collected > f.At ||
		r.Until != until.Unix() || r.Until <= now.Unix() || r.Until > f.At+TriageSeconds || r.EffectUntil < 0 || r.EffectUntil > 253402300799 {
		return Investigation{}, ErrBlockReview
	}
	// Refuse an impossible expiry before the private address lookup.
	// An elapsed deadline alone never changes another recorded state.
	if g.Selection.AttemptUntil != 0 && g.Selection.AttemptUntil != r.EffectUntil ||
		r.History == "expired" && (r.EffectUntil == 0 || r.EffectUntil > f.At) {
		return Investigation{}, ErrBlockReview
	}
	return f, nil
}

// ProjectBlockPage combines two independently authorized documents. Bind
// the resulting page and detail hashes to a separate private launcher grant.
func ProjectBlockPage(records BlockRecords, g BlockDisclosure, raw []byte, now, collected, until time.Time) ([]byte, error) {
	result, err := ProjectBlockDelivery(records, g, raw, now, collected, until)
	return result.Page, err
}

// BlockDelivery contains two private documents for one trusted launcher.
// Neither is a bearer credential. Keep the grant separate from the page and
// authenticate the launch channel. Do not send the pair to a remote viewer.
type BlockDelivery struct {
	Page, Grant []byte `json:"-"`
	Until       int64  `json:"-"`
}

// ProjectBlockDelivery accepts the independently authorized records, never
// a terminal page or digest supplied by a viewer. The launcher can only
// deliver the exact detail selected under the disclosure and its parent.
func ProjectBlockDelivery(records BlockRecords, g BlockDisclosure, raw []byte, now, collected, until time.Time) (BlockDelivery, error) {
	f, err := g.investigation(raw, now, collected, until)
	if err != nil || f.Rows[0].History != records.Outcome.State {
		return BlockDelivery{}, ErrBlockReview
	}
	// A later observation may refresh the control, but it cannot insert a
	// later outcome into the history of an earlier investigation. The frame
	// records whole seconds. Do not round the outcome down to make it fit.
	recorded, err := time.Parse(time.RFC3339Nano, records.Outcome.RecordedAt)
	if err != nil || recorded.After(time.Unix(f.At, 0)) {
		return BlockDelivery{}, ErrBlockReview
	}
	g.Selection.AttemptUntil = f.Rows[0].EffectUntil
	detail, err := ProjectBlockDetail(records, g, now)
	if err != nil {
		return BlockDelivery{}, ErrBlockReview
	}
	var bound struct{ Until int64 }
	if json.Unmarshal(detail, &bound) != nil {
		return BlockDelivery{}, ErrBlockReview
	}
	end := min(bound.Until, until.Unix(), f.At+TriageSeconds)
	page, err := json.Marshal(blockPage{Schema: "syswarden.block-page.v1", Until: end, Investigation: raw, Detail: detail})
	if err != nil || len(page) > 8192 {
		return BlockDelivery{}, ErrBlockReview
	}
	selection, digest := sha256.Sum256(detail), sha256.Sum256(page)
	grant, err := json.Marshal(struct {
		Schema, Scope, Selection string
		Revision                 uint64
		SHA256                   string
	}{"syswarden.block-page-grant.v1", g.Scope, hex.EncodeToString(selection[:]), g.Revision, hex.EncodeToString(digest[:])})
	if err != nil || len(grant) > 1024 {
		return BlockDelivery{}, ErrBlockReview
	}
	return BlockDelivery{Page: page, Grant: grant, Until: end}, nil
}
