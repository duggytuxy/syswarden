package alertview

import (
	"crypto/sha256"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// A TopologyPin is supplied by the independently authorized acquisition
// channel. A zero digest explicitly records the lack of a receipt. It is
// never a wildcard for any bytes sent by a node.
type TopologyPin struct {
	Identity v5.NodeIdentity
	Digest   [sha256.Size]byte
	// Trusted lower bound for this exact read. Never use delivery time.
	EarliestUnixMS int64
}

type TopologyRead struct {
	Access          string
	Selection       v5.RateReference
	Now, ValidUntil time.Time
	Pins            []TopologyPin
}

type TopologyInput struct {
	Identity v5.NodeIdentity
	Wire     []byte
}

// Rows use the order of the selected fleet manifest. Do not retain or
// correlate a position across selection changes. No row carries a node
// name, generation, raw report or a verdict about historical events.
type TopologyPage struct {
	Access, Group, SelectionSHA256 string
	ReadAt                         time.Time
	Rows                           []v5.NativeTopologyView
}

// ProjectTopology produces a read-only page for the current authorized
// selection. Every member must be accounted for, even when acquisition
// failed. Dropping an expected report invalidates the entire page.
func ProjectTopology(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput) (TopologyPage, error) {
	switch c.Access {
	case Authorized:
	case Disabled, Revoked, v5.Stale:
		return TopologyPage{Access: c.Access}, ErrUnavailable
	default:
		return TopologyPage{Access: Unknown}, ErrUnavailable
	}
	now, until := c.Now.UTC(), c.ValidUntil.UTC()
	if now.Year() < 1970 || now.Year() > 9999 || until.Year() < 1970 || until.Year() > 9999 ||
		len(c.Pins) > v5.MaxNodeStateInventoryMembers || len(inputs) != len(c.Pins) {
		return TopologyPage{}, ErrInvalidView
	}
	if !now.Before(until) {
		return TopologyPage{Access: v5.Stale}, ErrUnavailable
	}
	selection, err := fleet.Reference(c.Selection.Ref)
	if err != nil || c.Selection != selection || !fleet.AssessedAt().Equal(now) {
		return TopologyPage{}, ErrInvalidView
	}
	members := fleet.Entries()
	if len(members) != len(inputs) {
		return TopologyPage{}, ErrInvalidView
	}
	rows := make([]v5.NativeTopologyView, len(inputs))
	for i, member := range members {
		pin, in := c.Pins[i], inputs[i]
		if pin.Identity != member.NodeState.Identity || in.Identity != pin.Identity || len(in.Wire) > v5.MaxNativeTopologyBytes {
			return TopologyPage{}, ErrInvalidView
		}
		if pin.Digest == ([sha256.Size]byte{}) {
			if len(in.Wire) != 0 || pin.EarliestUnixMS != 0 {
				return TopologyPage{}, ErrInvalidView
			}
			rows[i].Status = Unknown
			continue
		}
		if sha256.Sum256(in.Wire) != pin.Digest {
			return TopologyPage{}, ErrInvalidView
		}
		receipt, err := v5.DecodeNativeTopology(in.Wire)
		if err != nil {
			return TopologyPage{}, ErrInvalidView
		}
		rows[i] = receipt.Evaluate(now, pin.EarliestUnixMS)
	}
	return TopologyPage{Access: Authorized, Group: fleet.Group(), SelectionSHA256: selection.SHA256, ReadAt: now, Rows: rows}, nil
}
