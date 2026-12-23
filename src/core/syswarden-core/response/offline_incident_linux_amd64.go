//go:build linux && amd64

package response

import (
	"os"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/incident"
)

// OfflineIncidentReport is a private local comparison. Explanation comes
// from independent journal replay. The received capsule does not supply
// display text or attest to ongoing protection.
type OfflineIncidentReport struct {
	Evidence    capsule.Report `json:"-"`
	History     string         `json:"-"`
	Explanation []string       `json:"-"`
}

// VerifyReceivedIncident binds one redacted capsule to a local transaction
// and its signed incident journal without a peer connection. Authorize the
// private reads separately and hold the original inputs under one immutable
// lease. Resolve current authorization, independent pins and trusted time
// before and after replay. No receipt or transferable frame is issued.
func (v OfflineReview) VerifyReceivedIncident(directory, incoming *os.File, basis incident.ResponseBasis, current func() (IncidentPins, time.Time, error)) (OfflineIncidentReport, error) {
	if current == nil || directory == nil || incoming == nil || !nonzeroPin(v.CapsuleSHA256) {
		return OfflineIncidentReport{}, ErrProjection
	}
	raw, first, ok := readReceived(incoming)
	if !ok || fingerprint(raw) != v.CapsuleSHA256 {
		return OfflineIncidentReport{}, ErrProjection
	}
	source := IncidentReview{Directory: directory, Request: v.Request, Trust: v.Trust, Capsule: raw, Basis: basis}
	r, unchanged := source.freezeRead()
	if unchanged == nil || !r.separateJournalSigner() {
		return OfflineIncidentReport{}, ErrProjection
	}
	same := func() bool { return unchanged() && sameReceived(incoming, raw, first) }
	pins, start, err := current()
	if err != nil || !same() || pins.PlanSHA256 != r.Request.Trust.PlanSHA256 || pins.IncidentSHA256 != r.Request.Trust.Expected.IncidentSHA256 {
		return OfflineIncidentReport{}, ErrProjection
	}
	receipt, err := RecoverReviewed(directory, r.Request, v.ApprovalSHA256, v.HeadSHA256, start.Unix())
	if err != nil {
		return OfflineIncidentReport{}, ErrProjection
	}
	report, err := verifyReview(receipt, r.Request, r.Trust, r.Capsule, RedactedOnly, start.Unix())
	if err != nil || report.Complete {
		return OfflineIncidentReport{}, ErrProjection
	}
	alert, err := pins.match(r.Request, r.Basis)
	if err != nil {
		return OfflineIncidentReport{}, ErrProjection
	}
	latest, end, err := current()
	if err != nil || latest != pins || end.UTC().Before(start.UTC()) || !same() {
		return OfflineIncidentReport{}, ErrProjection
	}
	// Report expiry at the end of replay, even when the signature and pins
	// are unchanged. A trust interval that ended during replay stops output.
	if end.Unix() != start.Unix() {
		report, err = verifyReview(receipt, r.Request, r.Trust, r.Capsule, RedactedOnly, end.Unix())
		if err != nil || report.Complete {
			return OfflineIncidentReport{}, ErrProjection
		}
	}
	return OfflineIncidentReport{Evidence: report, History: receipt.State(), Explanation: incidentExplanation(alert)}, nil
}
