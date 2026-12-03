//go:build linux

package system

import (
	"strings"
	"syscall"
	"testing"

	"syswarden-cli/config"
)

func historicalLauncherFixture() (apkTransitionPlan, apkLauncherTargetProposal) {
	source := &apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract, APKChecksum: "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", RegistrationSHA256: strings.Repeat("3", 64)}
	source.Source.Version = "v4.10.4"
	source.Source.ManifestSHA256 = strings.Repeat("4", 64)
	source.Source.Artifact.SHA256 = strings.Repeat("5", 64)
	plan := apkTransitionPlan{PackageName: "syswarden", InstalledVersion: "v4.10.4", CandidateVersion: "v5.00.1", ManagedHookParent: &apkManagedHookParent{}, HistoricalSource: source}
	plan.Policy.LifecycleMode = apkInactivePreservationMode
	proposal := apkLauncherTargetProposal{OriginalObjects: &apkLauncherTargetObjects{AliasHandleSHA256: [2]string{strings.Repeat("6", 64), strings.Repeat("7", 64)}}}
	for i, path := range apkLauncherPaths {
		target := apkLauncherTargets[i]
		proposal.Aliases[i] = apkLauncherEvidence{Identity: apkTransitionIdentity{Device: 3, Inode: uint64(10 + i), Mode: syscall.S_IFLNK | 0777, Links: 1, Size: int64(len(target))}, LinkTarget: target}
		source.Source.Archive.Members = append(source.Source.Archive.Members, nativeUpdateMember{Path: path, Kind: "symlink", Size: int64(len(target)), SHA256: apkTransitionDigest([]byte(target)), Target: target})
	}
	return plan, proposal
}

func TestAPKHistoricalLauncherOwnershipRequiresBothSignedOriginals(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*apkTransitionPlan, *apkLauncherTargetProposal)
	}{
		{"exact", nil},
		{"administrator-relative", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) {
			q.Aliases[0].LinkTarget = "../../../opt/syswarden/bin/syswarden-cli"
		}},
		{"missing-signed-link", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) {
			p.HistoricalSource.Source.Archive.Members = p.HistoricalSource.Source.Archive.Members[:1]
		}},
		{"modified-signed-target", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) {
			p.HistoricalSource.Source.Archive.Members[1].Target = "/opt/other"
		}},
		{"candidate-owns-link", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) {
			p.Inventory = []apkTransitionMember{{Path: apkLauncherPaths[1]}}
		}},
		{"same-handle", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) {
			q.OriginalObjects.AliasHandleSHA256[1] = q.OriginalObjects.AliasHandleSHA256[0]
		}},
		{"modified-owner", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) { q.Aliases[1].Identity.UID = 1001 }},
		{"second-hard-link", func(p *apkTransitionPlan, q *apkLauncherTargetProposal) { q.Aliases[1].Identity.Links++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, q := historicalLauncherFixture()
			if test.mutate != nil {
				test.mutate(&p, &q)
			}
			if (historicalLauncherSource(p, &q) != nil) != (test.mutate == nil) {
				t.Fatal("unexpected source ownership decision")
			}
		})
	}
}

func TestAPKHistoricalLauncherOwnershipClaimsAcrossLifecycle(t *testing.T) {
	const sourceChecksum = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const candidateChecksum = "Q1AQEBAQEBAQEBAQEBAQEBAQEBAQE="
	original := apkLauncherRegistration{raw: "authenticated native row", architecture: "x86_64", version: "4.10.4", checksum: sourceChecksum, entries: map[string]apkLauncherRegisteredEntry{apkLauncherPaths[0]: {}, apkLauncherPaths[1]: {}}}
	candidate := apkLauncherRegistration{architecture: "x86_64", version: "5.00.1-r0", checksum: candidateChecksum, entries: map[string]apkLauncherRegisteredEntry{}}
	proof := config.APKHistoricalLauncherOwnership{SourceRegistrationSHA256: apkTransitionDigest([]byte(original.raw)), SourceAPKChecksum: sourceChecksum}
	for _, test := range []struct {
		name           string
		phase          historicalLauncherPhase
		registration   *apkLauncherRegistration
		competitor, ok bool
	}{
		{"exclusive-original", historicalLauncherReview, &original, false, true},
		{"competing-original", historicalLauncherReview, &original, true, false},
		{"candidate-before-review", historicalLauncherReview, &candidate, false, false},
		{"candidate-at-commit", historicalLauncherCommitted, &candidate, false, true},
		{"original-at-commit", historicalLauncherCommitted, &original, false, false},
		{"candidate-competing-at-removal", historicalLauncherCommitted, &candidate, true, false},
		{"premature-erasure", historicalLauncherCommitted, nil, false, false},
		{"original-after-erasure", historicalLauncherRetiring, &original, false, false},
		{"retired", historicalLauncherRetiring, nil, false, true},
		{"competing-after-erasure", historicalLauncherRetiring, nil, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			records := map[string]apkLauncherRegistration{}
			if test.registration != nil {
				records["syswarden"] = *test.registration
			}
			if test.competitor {
				records["another-package"] = apkLauncherRegistration{entries: map[string]apkLauncherRegisteredEntry{apkLauncherPaths[1]: {}}}
			}
			err := checkHistoricalLauncherClaims(records, proof, candidateChecksum, "v5.00.1", test.phase)
			if (err == nil) != test.ok {
				t.Fatalf("unexpected native decision: %v", err)
			}
		})
	}
}
