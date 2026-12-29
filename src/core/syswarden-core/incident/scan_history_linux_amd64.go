package incident

import (
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
)

// IntegrityScanAccess requires separate permission for every group in
// the approved window, including interruptions outside the selected event.
type IntegrityScanAccess struct {
	Review         IntegrityAccess
	AllowScanAudit bool
}

// IntegrityScanReview stays private. The frame uses the same canonical
// projection as an ordinary review. The extra rows are for local audit.
type IntegrityScanReview struct {
	Frame []byte                 `json:"-"`
	Scans []integrity.ScanReport `json:"-"`
}

// ReviewScanHistory checks the selected incident and every monitor receipt
// against the same signed publication. Leave Evidence.Files nil and retain
// the exclusive read lease for the complete operation.
func (p IntegrityPublication) ReviewScanHistory(access IntegrityScanAccess, h integrity.ScanHistory) (IntegrityScanReview, error) {
	if !access.AllowScanAudit || !access.Review.Authorized {
		return IntegrityScanReview{}, ErrIntegrityRead
	}
	p, cursor, err := p.selectScan(h)
	if err != nil {
		return IntegrityScanReview{}, ErrIntegrityRead
	}
	replay, _, err := readIntegrityPublication(p.Directory, p.Name, access.Review, p.Plan, p.Evidence)
	if err != nil {
		return IntegrityScanReview{}, ErrIntegrityRead
	}
	scans, err := p.auditHistory(h, cursor, replay)
	if err != nil {
		return IntegrityScanReview{}, ErrIntegrityRead
	}
	frame, err := v5.EncodeIntegrityReview(replay.IntegrityReview)
	if err != nil {
		return IntegrityScanReview{}, ErrIntegrityRead
	}
	return IntegrityScanReview{Frame: frame, Scans: scans}, nil
}

func (p IntegrityPublication) selectScan(h integrity.ScanHistory) (IntegrityPublication, v5.JournalCursor, error) {
	files, cursor, err := h.Comparison(p.Plan.Event)
	if err != nil || p.Evidence.Files != nil {
		return IntegrityPublication{}, v5.JournalCursor{}, ErrIntegrityRead
	}
	p.Evidence.Files = files
	return p, cursor, nil
}

func (p IntegrityPublication) auditHistory(h integrity.ScanHistory, cursor v5.JournalCursor, replay *integrityReplay) ([]integrity.ScanReport, error) {
	if replay.end != cursor {
		return nil, ErrIntegrityRead
	}
	t := p.Plan.Trust
	return h.VerifyAudit(p.Evidence.Approval, t.Source.Anchor.Cursor, t.ExpectedNext.Cursor, replay.window.Data)
}
