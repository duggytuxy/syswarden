//go:build linux && amd64

package sshpolicy

import (
	"context"
	"errors"
)

// HybridRestoredAccessPins binds the signed exchange to an acknowledged
// restoration issuance. Only a separately approved retry has a generation.
type HybridRestoredAccessPins struct {
	HybridAccessPins                    `json:"-"`
	IssuanceSHA256, IssuanceImageSHA256 string `json:"-"`
	GenerationSHA256                    string `json:"-"`
}

// AssessSystemdHybridRestoredAccess checks an unanswered restoration issuance
// against the current protected enrollment, journal, parser and listeners.
// The caller authenticates the receipt delivery and independent hop evidence.
// No challenge, evidence or completion record is created or consumed.
func AssessSystemdHybridRestoredAccess(ctx context.Context, mode HybridMode, pins HybridRestoredAccessPins,
	receipt []byte, hops []HybridAccessHop) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if err := validateSSHRestoredAccessAdapter(ctx, pins.PlanSHA256, pins.RecoverySHA256, pins.EnrollmentSHA256, true); err != nil {
		return nil, err
	}
	return assessSystemdHybridRestoredAccess(ctx, mode, pins, receipt, hops, openSSHRestoredAccessSession)
}

func assessSystemdHybridRestoredAccess(ctx context.Context, mode HybridMode, pins HybridRestoredAccessPins,
	receipt []byte, hops []HybridAccessHop, open sshRestoredAccessSessionOpen) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if mode > HybridRequireKEX || open == nil || len(hops) == 0 || len(hops) > 2*MaxAccessContexts ||
		len(receipt) == 0 || len(receipt) > maxSSHAccessReceiptBytes || digestBytes(receipt) != pins.ReceiptSHA256 ||
		!lowerDigest.MatchString(pins.IssuanceSHA256) || !lowerDigest.MatchString(pins.IssuanceImageSHA256) ||
		!lowerDigest.MatchString(pins.RequestSHA256) || !lowerDigest.MatchString(pins.ChallengeSHA256) ||
		(pins.GenerationSHA256 != "" && !lowerDigest.MatchString(pins.GenerationSHA256)) {
		return nil, ErrHybridEvidence
	}
	var reviews []HybridHopReview
	var policy error
	err := withSSHRestoredAccessSession(ctx, pins.PlanSHA256, pins.RecoverySHA256, pins.EnrollmentSHA256,
		sshRestorationGenerationOpener(open, pins.GenerationSHA256), func(s *sshAccessSession) error {
			var challenge []byte
			authorize, now := sshRestoredAccessClockGuard(ctx, s.authority, s.clock, &challenge)
			record, image, err := readSSHRestoredAccessIssuance(s.journal, s.authority, pins.IssuanceSHA256, pins.IssuanceImageSHA256, *now)
			if err != nil || record.Schema != sshRestorationExchangeVersion(s.journal) ||
				digestBytes(record.Request) != pins.RequestSHA256 || digestBytes(record.Challenge) != pins.ChallengeSHA256 {
				return errors.Join(ErrHybridEvidence, err)
			}
			challenge = record.Challenge
			check := func() error { return errors.Join(s.check(), authorize()) }
			live := make(hybridRestoredConfigs)
			_, err = withSSHRestoredAccessAssessment(ctx, s.journal, pins.PlanSHA256, pins.RecoverySHA256, s.parser, live.capture(s.run),
				check, s.observe, &image, nil, func(a *sshRestoredAccessAssessment, summary RecoveryAssessment, guard func() error) error {
					if err := matchSSHRestoredAccessIssuance(a, summary, s.parser, s.authority, record); err != nil {
						return err
					}
					exchange := HybridAccessExchange{
						Enrollment: s.authority.image.data, Request: record.Request, Challenge: challenge, Receipt: receipt, Hops: hops,
					}
					reviews, policy = AssessHybridAccessReceipt(mode, pins.HybridAccessPins, exchange, *now)
					if policy != nil && !errors.Is(policy, ErrHybridKEXPolicy) {
						return policy
					}
					if !live.matches(a.plan.intent.Contexts, hops) {
						return ErrHybridEvidence
					}
					return guard()
				})
			return err
		})
	// A policy refusal may retain diagnostics only after the final guards
	// and session close succeed. Storage uncertainty invalidates all hops.
	if err != nil {
		return nil, err
	}
	return reviews, policy
}

type hybridRestoredConfigs map[string]string

// Capture only the live per-context output from the existing guarded
// comparison with the sealed original. Candidate dumps and global defaults
// cannot substitute for a restored administrator context.
func (live hybridRestoredConfigs) capture(run sshParserRun) sshParserRun {
	return func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := run(ctx, image, mode, access)
		if err == nil && image == nil && mode == "effective" && access != "" {
			digest := digestBytes(out)
			if previous, ok := live[access]; ok && previous != digest {
				return nil, ErrInventoryChanged
			}
			live[access] = digest
		}
		return out, err
	}
}

// AssessHybridAccessReceipt has already matched every hop to its approved
// route. A jump daemon runs elsewhere and needs independent verification.
func (live hybridRestoredConfigs) matches(contexts []accessContext, hops []HybridAccessHop) bool {
	expected := make(map[string]string, len(contexts))
	for _, access := range contexts {
		expected[access.ID] = live[access.sshdArgument()]
	}
	for _, hop := range hops {
		if !hop.Jump && digestBytes(hop.ServerConfig) != expected[hop.ContextID] {
			return false
		}
	}
	return true
}
