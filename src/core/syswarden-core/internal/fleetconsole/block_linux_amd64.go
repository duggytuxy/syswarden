package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

// BlockGrant is a server-side disclosure decision for an authenticated
// source-address control. A receipt position, IP or summary grant cannot
// select a block. Resolve the plan target independently before granting it.
type BlockGrant struct {
	Principal                                               Principal         `json:"-"`
	SessionSHA256                                           [sha256.Size]byte `json:"-"`
	Role                                                    string            `json:"-"`
	Policy                                                  v5.RateReference  `json:"-"`
	Selection                                               v5.BlockSelection `json:"-"`
	ValidFrom, ValidUntil                                   time.Time         `json:"-"`
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound bool              `json:"-"`
	ReadBlock, ReadAddress, ReadReason, ReadControl         bool              `json:"-"`
}

type BlockAccess struct {
	Session SessionEvidence `json:"-"`
	Grant   BlockGrant      `json:"-"`
}

func (a BlockAccess) utc() BlockAccess {
	a.Session = a.Session.utc()
	a.Grant.ValidFrom, a.Grant.ValidUntil = a.Grant.ValidFrom.UTC(), a.Grant.ValidUntil.UTC()
	return a
}

func (a BlockAccess) authorize(now time.Time) (string, bool) {
	g := a.Grant
	if !g.Enabled || g.Revoked || !g.ReadBlock || !g.ReadAddress || !g.ReadReason || !g.ReadControl ||
		!g.Policy.WellFormed() || strings.Trim(g.Policy.SHA256, "0") == "" || g.Policy != a.Session.Policy ||
		g.ValidFrom.IsZero() || now.Before(g.ValidFrom) || !now.Before(g.ValidUntil) ||
		g.ValidUntil.Sub(g.ValidFrom) > v5.TriageSeconds*time.Second {
		return "", false
	}
	return a.Session.readRole(now, g.Principal, g.SessionSHA256, g.Role, g.AllowPasswordTOTP, g.RequireDeviceBound)
}

// RenderBlock returns a private point-in-time review. The caller must enforce
// authorization again on delivery and discard the page on expiry or revocation.
// Never cache this document. It cannot authorize a change to the control.
func RenderBlock(records v5.BlockRecords, current func() (BlockAccess, time.Time, error)) ([]byte, error) {
	if current == nil {
		return nil, alertview.ErrUnavailable
	}
	first, at, err := current()
	first, at = first.utc(), at.UTC()
	role, ok := first.authorize(at)
	if err != nil || !ok {
		return nil, alertview.ErrUnavailable
	}
	review, err := v5.ReviewBlock(records, first.Grant.Selection, at)
	if err != nil {
		return nil, alertview.ErrUnavailable
	}
	var out bytes.Buffer
	view := panelData{Role: role, ReadAt: at.Format(time.RFC3339Nano), Block: &review}
	if ratesPage.Execute(&out, view) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, err := current()
	last, end = last.utc(), end.UTC()
	if err != nil || first != last || end.Before(at) {
		return nil, alertview.ErrUnavailable
	}
	if _, ok := last.authorize(end); !ok {
		return nil, alertview.ErrUnavailable
	}
	// Reject a transition in either direction, including a future-dated
	// snapshot becoming eligible while the document was being built.
	again, err := v5.ReviewBlock(records, last.Grant.Selection, end)
	if err != nil || again != review {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}
