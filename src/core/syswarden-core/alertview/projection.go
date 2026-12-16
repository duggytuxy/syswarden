// Package alertview projects an authorized page of historical observations.
// It performs no ingestion, reference resolution, authentication or enforcement.
package alertview

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	Authorized = "authorized"
	Disabled   = "disabled"
	Revoked    = "revoked"
	Unknown    = "unknown"
	MaxInputs  = v5.MaxJournalScanFrames
)

var (
	ErrUnavailable = errors.New("alert read unavailable")
	ErrInvalidView = errors.New("invalid alert selection or observation")
)

// Pin comes from independent, authorized selection. SHA256 binds the complete
// v5.EncodeEvent bytes, separate from the original sensor or journal payload.
type Pin struct {
	Identity v5.NodeIdentity
	EventID  string
	SourceID string
	SHA256   string
}

// ReadContext must be resolved again for each read, including retries. Access
// covers this selection, the complete ordered Pins and all projected fields.
// An unexpired deadline cannot override a revoked grant.
type ReadContext struct {
	Access     string
	Selection  v5.RateReference
	Now        time.Time
	ValidUntil time.Time
	MaxAge     time.Duration
	Pins       []Pin
}

// Input pairs an event with its authenticated ingestion identity. The
// envelope alone cannot establish cluster or epoch.
type Input struct {
	Identity v5.NodeIdentity
	Event    v5.Event
}

// Row contains only a local selection key, canonical times and closed values.
// ReceiptState measures receipt age alone. ObservationState describes the
// availability of the withheld observation code, never a policy verdict.
type Row struct {
	Key              string
	Format           string
	ReceivedAt       string
	ReceiptState     string
	ObservedAt       v5.Field
	ClockQuality     string
	ObservationState string
	SubjectKind      string
	AddressState     string
	Layer            v5.Field
	Severity         v5.Field
	EvidenceRefState string
}

// View owns its rows. Only successful reads include selection metadata.
type View struct {
	Access          string
	Group           string
	SelectionSHA256 string
	ReadAt          string
	Rows            []Row
}

type eventKey struct {
	identity v5.NodeIdentity
	id       string
}

// Project validates every input, including retries, before returning any row.
// Do not modify the supplied slices during a call. A denial discloses only its
// fixed state. Invalid selections and incomplete pages return the zero view.
func Project(c ReadContext, fleet v5.FleetStateView, inputs []Input) (View, error) {
	switch c.Access {
	case Authorized:
	case Disabled, Revoked, v5.Stale:
		return View{Access: c.Access}, ErrUnavailable
	default:
		return View{Access: Unknown}, ErrUnavailable
	}
	now, until := c.Now.UTC(), c.ValidUntil.UTC()
	if now.Year() < 1970 || now.Year() > 9999 || until.Year() < 1970 || until.Year() > 9999 ||
		c.MaxAge <= 0 || c.MaxAge > v5.MaxSnapshotLifetime || len(c.Pins) > MaxInputs || len(inputs) > MaxInputs {
		return View{}, ErrInvalidView
	}
	if !now.Before(until) {
		return View{Access: v5.Stale}, ErrUnavailable
	}
	selection, err := fleet.Reference(c.Selection.Ref)
	if err != nil || selection != c.Selection {
		return View{}, ErrInvalidView
	}
	members := make(map[v5.NodeIdentity]bool)
	for _, entry := range fleet.Entries() {
		members[entry.NodeState.Identity] = true
	}

	// Keep the first authorized position for identical overlapping selections.
	slots := make(map[eventKey]int, len(c.Pins))
	pins := make([]Pin, 0, len(c.Pins))
	for _, p := range c.Pins {
		if p.Identity.Validate() != nil || !members[p.Identity] || len(p.EventID) > v5.MaxIdentifierBytes ||
			len(p.SourceID) > v5.MaxIdentifierBytes || len(p.SHA256) != 2*sha256.Size {
			return View{}, ErrInvalidView
		}
		key := eventKey{p.Identity, p.EventID}
		if pos, exists := slots[key]; exists {
			if pins[pos] != p {
				return View{}, ErrInvalidView
			}
			continue
		}
		slots[key] = len(pins)
		pins = append(pins, p)
	}

	rows := make([]Row, len(pins))
	remaining := len(pins)
	for _, input := range inputs {
		e := input.Event
		if input.Identity.Validate() != nil || len(e.EventID.Value) > v5.MaxIdentifierBytes {
			return View{}, ErrInvalidView
		}
		pos, selected := slots[eventKey{input.Identity, e.EventID.Value}]
		if !selected {
			return View{}, ErrInvalidView
		}
		row, err := projectRow(pins[pos], e, now, c.MaxAge)
		if err != nil {
			return View{}, err
		}
		if rows[pos].Key == "" {
			rows[pos] = row
			remaining--
		}
	}
	if remaining != 0 {
		return View{}, ErrInvalidView
	}
	return View{Access: Authorized, Group: fleet.Group(), SelectionSHA256: selection.SHA256,
		ReadAt: now.Format(time.RFC3339Nano), Rows: rows}, nil
}

func projectRow(p Pin, e v5.Event, now time.Time, maxAge time.Duration) (Row, error) {
	// Bound variable-size parser inputs even for directly constructed events.
	if len(e.ReceivedAt) > len(time.RFC3339Nano) || len(e.ObservedAt.Value) > len(time.RFC3339Nano) ||
		len(e.Subject.Address.Value) > v5.MaxIdentifierBytes || e.NodeID.Value != p.Identity.NodeID ||
		e.Provenance.SourceID.State != v5.Present || e.Provenance.SourceID.Value != p.SourceID {
		return Row{}, ErrInvalidView
	}
	// The shared digest helper validates the envelope and requires present
	// event and node IDs. This read does not resolve a decision.
	hash, err := v5.DecisionEventSHA256(e)
	if err != nil || hash != p.SHA256 {
		return Row{}, ErrInvalidView
	}
	received, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
	if err != nil || received.After(now) {
		return Row{}, ErrInvalidView
	}
	state := v5.Present
	if now.Sub(received) >= maxAge {
		state = v5.Stale
	}
	return Row{Key: rowKey(p), Format: e.Provenance.Format,
		ReceivedAt: e.ReceivedAt, ReceiptState: state, ObservedAt: e.ObservedAt,
		ClockQuality: e.ClockQuality, ObservationState: e.ObservationCode.State,
		SubjectKind: e.Subject.Kind, AddressState: e.Subject.Address.State,
		Layer: e.Layer, Severity: e.Severity, EvidenceRefState: e.EvidenceRef.State}, nil
}

func rowKey(p Pin) string {
	// Validated identifiers cannot contain NUL. The key is private and
	// reproducible across page order changes, never an access credential.
	id := p.Identity
	key := sha256.Sum256([]byte("syswarden.alert.v1\x00" + id.ClusterID + "\x00" + id.NodeID + "\x00" + id.Epoch + "\x00" + p.EventID))
	return hex.EncodeToString(key[:])
}
