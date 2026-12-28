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

// TopologyRead requires a fresh grant for the requested projection, its
// complete ordered selection and every field disclosed by that projection.
type TopologyRead struct {
	Access          string
	Selection       v5.RateReference
	Now, ValidUntil time.Time
	Pins            []TopologyPin
	// IncludeForward is an independent field grant from the read authority.
	// The zero value allows only the original local topology projection.
	IncludeForward bool
	// IncludeDeclared must accompany IncludeForward for the v3 projection.
	IncludeDeclared bool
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

// ForwardPage follows the same selection order as TopologyPage. Forward
// describes the forwarding chain independently of the local layer status.
type ForwardPage struct {
	Access, Group, SelectionSHA256 string
	ReadAt                         time.Time
	Rows                           []v5.NativeForwardView
}

// ProjectTopology produces a read-only page for the current authorized
// selection. Every member must be accounted for, even when acquisition
// failed. Dropping an expected report invalidates the entire page.
func ProjectTopology(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput) (TopologyPage, error) {
	access, rows, err := projectTopologyRows(c, fleet, inputs, v5.DecodeNativeTopology, v5.NativeTopology.Evaluate,
		v5.NativeTopologyView{Status: Unknown})
	if err != nil {
		return TopologyPage{Access: access}, err
	}
	return TopologyPage{Access: access, Group: fleet.Group(), SelectionSHA256: c.Selection.SHA256,
		ReadAt: c.Now.UTC(), Rows: rows}, nil
}

// ProjectForward requires explicit authorization for the v2 forwarding
// scope. Never reuse a grant for ProjectTopology or substitute v1 receipts.
func ProjectForward(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput) (ForwardPage, error) {
	if c.Access == Authorized && !c.IncludeForward {
		return ForwardPage{}, ErrUnavailable
	}
	access, rows, err := projectTopologyRows(c, fleet, inputs, v5.DecodeNativeForward, v5.NativeForward.Evaluate,
		v5.NativeForwardView{Status: Unknown, Forward: Unknown})
	if err != nil {
		return ForwardPage{Access: access}, err
	}
	return ForwardPage{Access: access, Group: fleet.Group(), SelectionSHA256: c.Selection.SHA256,
		ReadAt: c.Now.UTC(), Rows: rows}, nil
}

// DeclaredPage omits identities, generations and rule contents. Positions
// are meaningful only in the independently authenticated selection.
type DeclaredPage struct {
	Access, Group, SelectionSHA256 string
	ReadAt                         time.Time
	Rows                           []v5.NativeDeclaredView
}

// ProjectDeclared requires independent forwarding and declaration access.
// The entire page is withheld on any substituted input or malformed receipt.
func ProjectDeclared(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput) (DeclaredPage, error) {
	if c.Access == Authorized && (!c.IncludeForward || !c.IncludeDeclared) {
		return DeclaredPage{}, ErrUnavailable
	}
	absent := v5.NativeDeclaredView{NativeForwardView: v5.NativeForwardView{Status: Unknown, Forward: Unknown}, Declared: Unknown}
	access, rows, err := projectTopologyRows(c, fleet, inputs, v5.DecodeNativeDeclared, v5.NativeDeclared.Evaluate, absent)
	if err != nil {
		return DeclaredPage{Access: access}, err
	}
	return DeclaredPage{Access: access, Group: fleet.Group(), SelectionSHA256: c.Selection.SHA256, ReadAt: c.Now.UTC(), Rows: rows}, nil
}

func projectTopologyRows[Row, Receipt any](
	c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput, decode func([]byte) (Receipt, error),
	evaluate func(Receipt, time.Time, int64) Row, absent Row,
) (string, []Row, error) {
	switch c.Access {
	case Authorized:
	case Disabled, Revoked, v5.Stale:
		return c.Access, nil, ErrUnavailable
	default:
		return Unknown, nil, ErrUnavailable
	}
	now, until := c.Now.UTC(), c.ValidUntil.UTC()
	if now.Year() < 1970 || now.Year() > 9999 || until.Year() < 1970 || until.Year() > 9999 ||
		len(c.Pins) > v5.MaxNodeStateInventoryMembers || len(inputs) != len(c.Pins) {
		return "", nil, ErrInvalidView
	}
	if !now.Before(until) {
		return v5.Stale, nil, ErrUnavailable
	}
	selection, err := fleet.Reference(c.Selection.Ref)
	if err != nil || c.Selection != selection || !fleet.AssessedAt().Equal(now) {
		return "", nil, ErrInvalidView
	}
	members := fleet.Entries()
	if len(members) != len(inputs) {
		return "", nil, ErrInvalidView
	}
	rows := make([]Row, len(inputs))
	for i, member := range members {
		pin, in := c.Pins[i], inputs[i]
		if pin.Identity != member.NodeState.Identity || in.Identity != pin.Identity || len(in.Wire) > v5.MaxNativeTopologyBytes {
			return "", nil, ErrInvalidView
		}
		if pin.Digest == ([sha256.Size]byte{}) {
			if len(in.Wire) != 0 || pin.EarliestUnixMS != 0 {
				return "", nil, ErrInvalidView
			}
			rows[i] = absent
			continue
		}
		if sha256.Sum256(in.Wire) != pin.Digest {
			return "", nil, ErrInvalidView
		}
		receipt, err := decode(in.Wire)
		if err != nil {
			return "", nil, ErrInvalidView
		}
		rows[i] = evaluate(receipt, now, pin.EarliestUnixMS)
	}
	return Authorized, rows, nil
}
