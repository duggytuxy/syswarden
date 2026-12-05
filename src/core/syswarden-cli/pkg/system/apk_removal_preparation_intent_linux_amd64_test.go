//go:build linux && amd64

package system

import (
	"context"
	"strings"
	"testing"
)

func apkPreparationRecordFixture() (apkRemovalSourceExecPacket, apkNativeProcess, apkRemovalPreparationRecord) {
	p, current := sourceExecPacketFixture()
	selected, _, _, _, _ := apkRemovalTestState("syswarden-base")
	p.Entry.Selected = selected
	p.Entry.Version = selected.InstalledVersion
	p.Entry.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	r := apkRemovalPreparationRecord{DeadlineBootNano: 1, Schema: apkRemovalPreparationIntentSchema, Operation: "assess", Challenge: strings.Repeat("e", 64), BootID: p.Entry.BootID, Creator: p.Entry.Outside, Selected: selected, Version: selected.InstalledVersion, ManifestSHA256: apkTransitionDigest(p.Entry.Manifest), SignatureSHA256: apkTransitionDigest(p.Entry.Signature), ArchiveSHA256: strings.Repeat("f", 64), CLISHA256: current.Executable.SHA256}
	return p, current, r
}

func TestAPKPreparationSchemaDoesNotBroadenOriginalSourceRoute(t *testing.T) {
	p, current, record := apkPreparationRecordFixture()
	if err := validateAPKRemovalPreparationRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := validateAPKRemovalSourceExecPacket(p, current); err != nil {
		t.Fatal(err)
	}
	p.Entry.Preparation = &record
	if err := validateAPKRemovalSourceExecPacket(p, current); err == nil {
		t.Fatal("original schema accepted preparation intent")
	}
	p.Schema = apkRemovalPreparationSourceExecSchema
	p.Entry.Schema = apkRemovalKeeperPreparationEntrySchema
	if err := validateAPKRemovalSourceExecPacket(p, current); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"creator-start", "creator-parent", "creator-image", "boot", "selected", "manifest", "approval", "erase-operation"} {
		t.Run(kind, func(t *testing.T) {
			q := p
			copy := record
			q.Entry.Preparation = &copy
			switch kind {
			case "creator-start":
				copy.Creator.Start++
			case "creator-parent":
				copy.Creator.ParentPID++
			case "creator-image":
				copy.Creator.Executable.SHA256 = strings.Repeat("b", 64)
			case "boot":
				copy.BootID = "11111111-1111-1111-1111-111111111111"
			case "selected":
				copy.Selected.PackageName = "syswarden"
			case "manifest":
				copy.ManifestSHA256 = strings.Repeat("b", 64)
			case "approval":
				copy.Approval = strings.Repeat("b", 64)
			case "erase-operation":
				copy.Operation = "erase"
			}
			if err := validateAPKRemovalSourceExecPacket(q, current); err == nil {
				t.Fatal("changed preparation binding accepted")
			}
		})
	}
}

func TestAPKPreparationApplyConsumesOriginalAttemptWithoutDataAuthority(t *testing.T) {
	_, _, record := apkPreparationRecordFixture()
	record.Operation = "apply"
	record.Approval = strings.Repeat("a", 64)
	p := &apkRemovalPreparationIntent{record: record}
	p.owner = p
	copy := &apkRemovalPreparationIntent{owner: p, record: record}
	if err := copy.claimApply(context.Background(), nil, apkRemovalPreparationScope{}); err == nil || p.claimed {
		t.Fatal("copied intent consumed original claim")
	}
	if err := p.claimApply(context.Background(), nil, apkRemovalPreparationScope{}); err == nil || !p.claimed || !p.failed {
		t.Fatal("data-only original intent granted apply or retained reusable attempt")
	}
	if err := p.claimApply(context.Background(), nil, apkRemovalPreparationScope{}); err == nil {
		t.Fatal("failed original intent replayed")
	}
}

func TestAPKPreparationRequestHasNoImplicitApplyOrPackageSelection(t *testing.T) {
	valid := APKRemovalPreparationRequest{Operation: "assess", PackageName: "syswarden-base", SourceBundle: "/protected/bundle", SourceVersion: "v5.00.1"}
	if err := validateAPKRemovalPreparationRequest(valid); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"operation", "package", "bundle", "version", "assessment-approval", "apply-no-approval", "apply-invalid-approval"} {
		t.Run(kind, func(t *testing.T) {
			r := valid
			switch kind {
			case "operation":
				r.Operation = ""
			case "package":
				r.PackageName = ""
			case "bundle":
				r.SourceBundle = ""
			case "version":
				r.SourceVersion = ""
			case "assessment-approval":
				r.Approval = strings.Repeat("a", 64)
			case "apply-no-approval":
				r.Operation = "apply"
			case "apply-invalid-approval":
				r.Operation = "apply"
				r.Approval = "saved-record"
			}
			if err := validateAPKRemovalPreparationRequest(r); err == nil {
				t.Fatal("implicit or incomplete operation admitted")
			}
		})
	}
}

func TestAPKPreparationPublicApplyRequiresOriginalContextBeforeSourceOpening(t *testing.T) {
	request := APKRemovalPreparationRequest{Operation: "apply", PackageName: "syswarden-base", SourceBundle: "/path-that-must-not-be-opened", SourceVersion: "v5.00.1", Approval: strings.Repeat("a", 64)}
	err := PrepareAPKRemoval(nil, request) //nolint:staticcheck // SA1012: An incomplete root invocation must fail before acquiring preparation authority.
	if err == nil || err.Error() != "APK preparation requires the original root Linux AMD64 Alpine invocation" {
		t.Fatalf("apply without its original context reached source opening: %v", err)
	}
}
