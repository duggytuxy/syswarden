//go:build linux && amd64

package sshpolicy

import (
	"context"
	"errors"
	"time"
)

// HybridActivationAccessPins binds the signed exchange to the original
// activation writer's acknowledged issuance. RecoverySHA256 must be empty.
type HybridActivationAccessPins struct {
	HybridAccessPins                    `json:"-"`
	IssuanceSHA256, IssuanceImageSHA256 string `json:"-"`
}

func validHybridIssuance(mode HybridMode, pins HybridAccessPins, issuance, image string, receipt []byte, hops []HybridAccessHop) bool {
	return mode <= HybridRequireKEX && len(hops) > 0 && len(hops) <= 2*MaxAccessContexts &&
		len(receipt) > 0 && len(receipt) <= maxSSHAccessReceiptBytes && digestBytes(receipt) == pins.ReceiptSHA256 &&
		lowerDigest.MatchString(issuance) && lowerDigest.MatchString(image) &&
		lowerDigest.MatchString(pins.RequestSHA256) && lowerDigest.MatchString(pins.ChallengeSHA256)
}

// AssessSystemdHybridActivationAccess compares a pending observed activation
// exchange with protected target state. The caller authenticates the receipt
// delivery and hop evidence. Review neither consumes a slot nor accepts policy.
func AssessSystemdHybridActivationAccess(ctx context.Context, mode HybridMode, pins HybridActivationAccessPins,
	receipt []byte, hops []HybridAccessHop) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if err := validateSSHAccessAdapter(ctx, pins.PlanSHA256, pins.EnrollmentSHA256, true); err != nil {
		return nil, err
	}
	return assessSystemdHybridActivationAccess(ctx, mode, pins, receipt, hops, openSSHAccessSession)
}

func assessSystemdHybridActivationAccess(ctx context.Context, mode HybridMode, pins HybridActivationAccessPins,
	receipt []byte, hops []HybridAccessHop, open sshAccessSessionOpen) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if open == nil || pins.RecoverySHA256 != "" ||
		!validHybridIssuance(mode, pins.HybridAccessPins, pins.IssuanceSHA256, pins.IssuanceImageSHA256, receipt, hops) {
		return nil, ErrHybridEvidence
	}
	var reviews []HybridHopReview
	var policy error
	err := withSSHAccessSession(ctx, pins.PlanSHA256, pins.EnrollmentSHA256, open, func(s *sshAccessSession) error {
		record, issuance, err := readSSHAccessIssuance(ctx, s.journal, pins.PlanSHA256, s.parser, s.authority,
			pins.IssuanceSHA256, pins.IssuanceImageSHA256, s.clock)
		if err != nil || digestBytes(record.Request) != pins.RequestSHA256 || digestBytes(record.Challenge) != pins.ChallengeSHA256 {
			return errors.Join(ErrHybridEvidence, err)
		}
		input := sshAccessReceiptInput{record.Request, record.Challenge, receipt, pins.ChallengeSHA256, s.authority.controller}
		live := make(hybridLiveConfigs)
		_, err = withSSHIssuedAccessReceipt(ctx, s.journal, pins.PlanSHA256, s.parser, live.capture(s.run), s.check,
			s.observe, s.authority.pins, input, s.clock, s.authority.recheck, issuance,
			func(a *sshActivationAssessment, frozen sshAccessReceiptInput, now time.Time, guard func() error) error {
				// The guarded comparison has regenerated the exact request.
				// Legacy requests do not bind the post-reload generation.
				if a.observation == nil {
					return ErrHybridEvidence
				}
				exchange := HybridAccessExchange{
					Enrollment: s.authority.image.data, Request: frozen.Request, Challenge: frozen.Challenge, Receipt: frozen.Receipt, Hops: hops,
				}
				reviews, policy = AssessHybridAccessReceipt(mode, pins.HybridAccessPins, exchange, now)
				if policy != nil && !errors.Is(policy, ErrHybridKEXPolicy) {
					return policy
				}
				if !live.matches(a.owned.plan.intent.Contexts, hops) {
					return ErrHybridEvidence
				}
				return guard()
			})
		return err
	})
	// No partial diagnostics on a late listener, storage or authority failure.
	if err != nil {
		return nil, err
	}
	return reviews, policy
}
