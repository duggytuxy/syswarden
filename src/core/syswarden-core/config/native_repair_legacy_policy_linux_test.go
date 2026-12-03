//go:build linux

package config

import (
	"strings"
	"testing"
)

func TestNativeRepairDebtLegacyAdmissionMember(t *testing.T) {
	plan := newNativeRepairDebtFixture(t, false).plan
	if err := validateNativeRepairDebtExecution(plan); err != nil {
		t.Fatalf("historical archive without an admission member: %v", err)
	}

	preInvoke, _, found := strings.Cut(nativeRepairDebtTestPolicy, "\n")
	if !found {
		t.Fatal("missing newline after the fixture's Debian pre-invoke policy")
	}
	wire := []byte(preInvoke + "\n")
	policy := nativeRepairDebtMember{
		Path:   "etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission",
		Kind:   "file",
		Mode:   0644,
		Size:   int64(len(wire)),
		SHA256: nativeDebtDigest(wire),
	}
	archive := &plan.Source.Origin.Artifact.Archive
	archive.Members = append([]nativeRepairDebtMember{policy}, archive.Members...)
	if err := validateNativeRepairDebtExecution(plan); err != nil {
		t.Fatalf("historical archive with the original admission member: %v", err)
	}

	for _, tc := range []struct {
		name   string
		change func(*nativeRepairDebtMember)
	}{
		{"kind", func(m *nativeRepairDebtMember) { m.Kind = "directory" }},
		{"mode", func(m *nativeRepairDebtMember) { m.Mode = 0664 }},
		{"size", func(m *nativeRepairDebtMember) { m.Size++ }},
		{"target", func(m *nativeRepairDebtMember) { m.Target = "another-file" }},
		{"digest", func(m *nativeRepairDebtMember) { m.SHA256 = strings.Repeat("a", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			member := policy
			tc.change(&member)
			archive.Members[0] = member
			if err := validateNativeRepairDebtExecution(plan); err == nil {
				t.Fatal("accepted a changed historical admission member")
			}
		})
	}
}
