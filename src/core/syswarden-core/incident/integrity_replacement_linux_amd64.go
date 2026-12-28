package incident

import (
	"os"
	"reflect"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/observation"
)

// IntegrityReplacementGrant authorizes the ordered comparisons, both full
// scan audits, their relationship and the two native assessments together.
// Resolve each assessment and its exact checkpoint anchors independently.
type IntegrityReplacementGrant struct {
	AllowReplacement bool                               `json:"-"`
	Pages            []IntegrityPageGrant               `json:"-"`
	Assessments      [2]integrity.PublicationAssessment `json:"-"`
}

// IntegrityGeneration joins the incident explanation for each completed
// comparison to every scan by terminal sequence. An interrupted scan has
// no review. Whole-window counts in Reviews apply to this generation only.
type IntegrityGeneration struct {
	Reviews  []v5.IntegrityReview       `json:"-"`
	Report   integrity.GenerationReport `json:"-"`
	Coverage observation.LocalCoverage  `json:"-"`
}

// IntegrityReplacement discloses no restart position, proof or file rows.
// Keep both generations private and discard together at the first expiry.
type IntegrityReplacement struct {
	Previous, Replacement IntegrityGeneration `json:"-"`
	Until                 int64               `json:"-"`
}

// ReviewIntegrityReplacement requires separate prior read custody of the
// enrolled location and both publications. Supply every completed comparison
// from two adjacent approval windows in journal order, at most four in total.
// Resolve the joint grant and trusted clock anew on every call.
func ReviewIntegrityReplacement(parent *os.File, policy integrity.LocationPolicy, points []IntegrityPoint,
	resolve func() (IntegrityReplacementGrant, error)) (IntegrityReplacement, error) {
	if resolve == nil {
		return IntegrityReplacement{}, ErrIntegrityRead
	}
	selection := pinIntegritySelection(points)
	if selection == nil {
		return IntegrityReplacement{}, ErrIntegrityRead
	}
	previous := selection.saved[0].Publication
	boundary := 1
	for boundary < len(points) && selection.saved[boundary].Publication.Evidence.Approval.Expected == previous.Evidence.Approval.Expected {
		boundary++
	}
	if boundary == len(points) {
		return IntegrityReplacement{}, ErrIntegrityRead
	}
	replacement := selection.saved[boundary].Publication
	if previous.Evidence.Approval.Expected != replacement.Evidence.Approval.Before ||
		previous.Plan.Trust.ExpectedNext != replacement.Plan.Trust.Source.Anchor {
		return IntegrityReplacement{}, ErrIntegrityRead
	}

	// Both independently approved records must identify the same enrolled
	// scope. Check this before consulting the supplied directory bindings.
	for _, p := range []IntegrityPublication{previous, replacement} {
		a := p.Evidence.Approval
		if _, err := integrity.VerifyBaseline(a.Document, a.Signature, a.Authority, a.Before, a.Expected); err != nil {
			return IntegrityReplacement{}, ErrIntegrityRead
		}
	}
	var out IntegrityReplacement
	err := policy.ReviewLocation(parent, previous.Evidence.Approval.Authority.Scope, func(check func() error) error {
		var assessments [2]integrity.PublicationAssessment
		refresh := func() bool {
			g, err := resolve()
			if err != nil || !g.AllowReplacement || check() != nil ||
				selection.grants != nil && g.Assessments != assessments || !selection.accept(g.Pages, boundary) {
				return false
			}
			assessments = g.Assessments
			return true
		}
		before, err := selection.reviewGeneration(0, boundary, refresh, &out.Previous, &out.Until)
		if err != nil {
			return err
		}
		after, err := selection.reviewGeneration(boundary, len(points), refresh, &out.Replacement, &out.Until)
		if err != nil || out.Previous.Reviews[0].IncidentSHA256 != out.Replacement.Reviews[0].IncidentSHA256 {
			return ErrIntegrityRead
		}
		audit, err := integrity.VerifyReplacementAudit(before, after)
		if err != nil {
			return ErrIntegrityRead
		}
		coverage, ok := audit.CoverageByGeneration(assessments[0], assessments[1])
		if !ok {
			return ErrIntegrityRead
		}
		out.Previous.Report, out.Replacement.Report = audit.Reports()
		for i, row := range []*IntegrityGeneration{&out.Previous, &out.Replacement} {
			row.Coverage = observation.LocalCoverage{
				ReducedCoverage: true, Disposition: coverage[i].Disposition, Native: coverage[i].Native,
			}
		}
		if !refresh() || selection.last.Unix() >= out.Until {
			return ErrIntegrityRead
		}
		return nil
	})
	if err != nil {
		return IntegrityReplacement{}, ErrIntegrityRead
	}
	return out, nil
}

// Reuse the authenticated bytes from the page replay. The full audit
// verifies all comparisons and any incomplete tail under those exact pins.
func (s *integritySelection) reviewGeneration(start, end int, refresh func() bool, out *IntegrityGeneration, until *int64) (integrity.AuditPublication, error) {
	first := s.saved[start].Publication
	audit := integrity.AuditPublication{Approval: first.Evidence.Approval, Trust: first.Plan.Trust}
	for i := start; i < end; i++ {
		p := s.saved[i].Publication
		if !reflect.DeepEqual(audit.Approval, p.Evidence.Approval) || !reflect.DeepEqual(audit.Trust, p.Plan.Trust) {
			return integrity.AuditPublication{}, ErrIntegrityRead
		}
		page, replay, err := s.page(i, refresh)
		if err != nil || i > start && page.Review.IncidentSHA256 != out.Reviews[0].IncidentSHA256 {
			return integrity.AuditPublication{}, ErrIntegrityRead
		}
		if i == 0 || page.Until < *until {
			*until = page.Until
		}
		out.Reviews = append(out.Reviews, page.Review)
		audit.Window = replay.window
		audit.Comparisons = append(audit.Comparisons, integrity.AuditComparison{
			Sequence: page.Review.Sequence, Files: p.Evidence.Files, Package: p.Evidence.Package,
		})
	}
	return audit, nil
}
