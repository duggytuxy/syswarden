//go:build linux

package system

import (
	"strings"
	"testing"
)

func nativeRepairContractFixture() nativeRepairExecution {
	sum := strings.Repeat("a", 64)
	artifact := nativeUpdatePairFixture().Candidate
	artifact.Artifact = updateArtifact{PackageName: "syswarden-base", OS: "linux", Architecture: "amd64", Format: "deb", Filename: "syswarden-base_5.00.1_amd64.deb", Size: 4096, SHA256: sum}
	artifact.ManifestSHA256, artifact.SignatureSHA256 = sum, sum
	artifact.Archive.MetadataSHA256 = sum
	artifact.Archive.identity = nativePackageHeaderIdentity{"syswarden-base", "5.00.1", "amd64"}
	for _, name := range []string{"postinst", "postrm", "preinst", "prerm"} {
		artifact.Archive.Scripts = append(artifact.Archive.Scripts, nativeUpdateScript{Name: name, Size: 128, SHA256: sum})
	}
	cli, _ := nativeUpdateArchiveMember(artifact.Archive, qualificationPackageCLIPath)
	core, _ := nativeUpdateArchiveMember(artifact.Archive, nativeActivationCorePath)
	tool := apkNativeProcess{PID: 42, ParentPID: 1, Start: 11, Executable: nativeActivationRuntimeFile{SHA256: cli.SHA256, Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: 0100750, Links: 1, Size: cli.Size}}}
	process := apkNativeProcess{PID: 43, ParentPID: 1, Start: 12, Executable: nativeActivationRuntimeFile{SHA256: core.SHA256, Identity: apkTransitionIdentity{Device: 1, Inode: 3, Mode: 0100750, Links: 1, Size: core.Size}}}
	observed := nativeUpdateObservation{HostSHA256: sum, AdministratorSHA256: sum, PackagesSHA256: sum, ReasonsSHA256: sum, SourcePayloadSHA256: sum, PayloadMetadataSHA256: sum, NativeScriptsSHA256: sum, Core: &process}
	source := nativeRepairSource{Schema: "syswarden-native-repair-source/v1", Operation: nativeRepairOperation, Mode: "active", PackageName: "syswarden-base", Format: "deb", Origin: nativeRepairOrigin{Schema: "syswarden-native-repair-update-origin/v1", UpdateExecutionSHA256: sum, UpdatePreparationSHA256: sum, TerminalClosureSHA256: sum, Artifact: artifact}, Tool: tool, Observation: observed}
	return nativeRepairExecution{Schema: nativeRepairExecutionSchema, Operation: nativeRepairOperation, PreparationSHA256: sum, Source: source, Registration: nativeRepairRegistration{"syswarden-base", "install", "ok", "installed", "5.00.1", "amd64"}, NativeManager: nativeActivationRuntimeFile{SHA256: sum, Identity: apkTransitionIdentity{Device: 1, Inode: 4, Mode: 0100755, Links: 1, Size: 100}}, ActivationAuthorityUnchanged: true}
}

func TestNativeRepairExecutionSeparatesExactInstalledAuthority(t *testing.T) {
	for _, state := range []string{"active", "inactive", "update-schema", "update-operation", "preparation", "activation", "source-schema", "origin-schema", "origin-closure", "different-identity", "different-version", "different-architecture", "pending-configure", "reinstreq", "hold-selection", "fresh-state", "foreign-artifact-name", "foreign-artifact-architecture", "artifact-digest", "foreign-tool", "shared-tool", "old-protocol", "manager-mode", "manager-digest", "manager-inode", "source-core-missing"} {
		t.Run(state, func(t *testing.T) {
			plan := nativeRepairContractFixture()
			switch state {
			case "inactive":
				plan.Source.Mode, plan.Source.Observation.Core = "inactive", nil
			case "update-schema":
				plan.Schema = "syswarden-native-update-execution/v1"
			case "update-operation":
				plan.Operation = "upgrade"
			case "preparation":
				plan.PreparationSHA256 = ""
			case "activation":
				plan.ActivationAuthorityUnchanged = false
			case "source-schema":
				plan.Source.Schema = "syswarden-native-update-preparation/v1"
			case "origin-schema":
				plan.Source.Origin.Schema = "fresh-install"
			case "origin-closure":
				plan.Source.Origin.TerminalClosureSHA256 = ""
			case "different-identity":
				plan.Registration.Name = "syswarden"
			case "different-version":
				plan.Registration.Version = "5.00.2"
			case "different-architecture":
				plan.Registration.Architecture = "arm64"
			case "pending-configure":
				plan.Registration.State = "half-configured"
			case "reinstreq":
				plan.Registration.Flag = "reinstreq"
			case "hold-selection":
				plan.Registration.Selection = "hold"
			case "fresh-state":
				plan.Registration.State = "not-installed"
			case "foreign-artifact-name":
				plan.Source.Origin.Artifact.Artifact.PackageName = "syswarden"
			case "foreign-artifact-architecture":
				plan.Source.Origin.Artifact.Artifact.Architecture = "arm64"
			case "artifact-digest":
				plan.Source.Origin.Artifact.Artifact.SHA256 = ""
			case "foreign-tool":
				plan.Source.Tool.Executable.SHA256 = strings.Repeat("f", 64)
			case "shared-tool":
				plan.Source.Tool.Executable.Identity.Links = 2
			case "old-protocol":
				plan.Source.Origin.Artifact.Archive.descriptor.descriptor.NativePayloadProtocol = ""
			case "manager-mode":
				plan.NativeManager.Identity.Mode = 0100777
			case "manager-digest":
				plan.NativeManager.SHA256 = ""
			case "manager-inode":
				plan.NativeManager.Identity.Inode = 0
			case "source-core-missing":
				plan.Source.Observation.Core = nil
			}
			err := validateNativeRepairExecution(plan)
			if (err == nil) != (state == "active" || state == "inactive") {
				t.Fatal("wrong exact repair admission", state, err)
			}
		})
	}
	update := nativeUpdatePairFixture()
	update.Candidate.Version = update.Source.Version
	if err := validateNativeUpdatePair(update); err == nil {
		t.Fatal("exact repair weakened strictly-newer update admission")
	}
}

func TestNativeRepairReviewRejectsSameVersionDifferentBytesAndSourceDrift(t *testing.T) {
	for _, state := range []string{"exact", "new-review-process", "archive-bytes", "manifest", "signature", "origin-execution", "origin-preparation", "origin-closure", "tool-inode", "tool-mode", "administrator", "host", "packages", "reasons-and-holds", "payload", "scripts", "core-process", "core-image"} {
		t.Run(state, func(t *testing.T) {
			original := nativeRepairContractFixture().Source
			current := nativeRepairContractFixture().Source
			changed := strings.Repeat("d", 64)
			switch state {
			case "new-review-process":
				current.Tool.PID, current.Tool.ParentPID, current.Tool.Start = 71, 70, 88
			case "archive-bytes":
				current.Origin.Artifact.Artifact.SHA256 = changed
			case "manifest":
				current.Origin.Artifact.ManifestSHA256 = changed
			case "signature":
				current.Origin.Artifact.SignatureSHA256 = changed
			case "origin-execution":
				current.Origin.UpdateExecutionSHA256 = changed
			case "origin-preparation":
				current.Origin.UpdatePreparationSHA256 = changed
			case "origin-closure":
				current.Origin.TerminalClosureSHA256 = changed
			case "tool-inode":
				current.Tool.Executable.Identity.Inode++
			case "tool-mode":
				current.Tool.Executable.Identity.Mode = 0100777
			case "administrator":
				current.Observation.AdministratorSHA256 = changed
			case "host":
				current.Observation.HostSHA256 = changed
			case "packages":
				current.Observation.PackagesSHA256 = changed
			case "reasons-and-holds":
				current.Observation.ReasonsSHA256 = changed
			case "payload":
				current.Observation.SourcePayloadSHA256 = changed
			case "scripts":
				current.Observation.NativeScriptsSHA256 = changed
			case "core-process":
				current.Observation.Core.Start++
			case "core-image":
				current.Observation.Core.Executable.SHA256 = changed
			}
			err := attestNativeRepairReviewedSource(original, current)
			if (err == nil) != (state == "exact" || state == "new-review-process") {
				t.Fatal("source drift was not independently refused", state, err)
			}
		})
	}
}

func TestNativeRepairPostconditionPreservesOriginalCoreAndExactScripts(t *testing.T) {
	for _, state := range []string{"same", "exact-unlink", "payload-replacement", "payload-before-native", "scripts", "core-restart", "core-image", "core-inode", "core-size", "core-mtime", "core-shared", "core-disappeared", "administrator", "packages", "reasons", "metadata", "rpm-build-id"} {
		t.Run(state, func(t *testing.T) {
			original := nativeRepairContractFixture().Source.Observation
			current := nativeRepairContractFixture().Source.Observation
			after := true
			changed := strings.Repeat("d", 64)
			switch state {
			case "exact-unlink":
				current.Core.Executable.Identity.Links = 0
				current.Core.Executable.Identity.ChangedSec++
			case "payload-replacement":
				current.SourcePayloadSHA256 = changed
			case "payload-before-native":
				current.SourcePayloadSHA256 = changed
				after = false
			case "scripts":
				current.NativeScriptsSHA256 = changed
			case "core-restart":
				current.Core.Start++
			case "core-image":
				current.Core.Executable.SHA256 = changed
			case "core-inode":
				current.Core.Executable.Identity.Inode++
			case "core-size":
				current.Core.Executable.Identity.Size++
			case "core-mtime":
				current.Core.Executable.Identity.ModifiedSec++
			case "core-shared":
				current.Core.Executable.Identity.Links = 2
			case "core-disappeared":
				current.Core = nil
			case "administrator":
				current.AdministratorSHA256 = changed
			case "packages":
				current.PackagesSHA256 = changed
			case "reasons":
				current.ReasonsSHA256 = changed
			case "metadata":
				current.PayloadMetadataSHA256 = changed
			case "rpm-build-id":
				current.BuildIDUnrelatedSHA256 = changed
			}
			err := attestNativeRepairObservation(original, current, "active", after)
			if (err == nil) != (state == "same" || state == "exact-unlink" || state == "payload-replacement") {
				t.Fatal("incorrect exact reinstall preservation postcondition", state, err)
			}
		})
	}
}

func TestNativeRepairDispatcherCannotRouteUpdateAuthority(t *testing.T) {
	for _, digest := range []string{"", strings.Repeat("A", 64), "../execution", strings.Repeat("a", 63)} {
		if _, err := nativeRepairGate(digest); err == nil {
			t.Fatal("foreign repair dispatcher digest accepted")
		}
	}
	digest := strings.Repeat("a", 64)
	gate, err := nativeRepairGate(digest)
	if err != nil || !strings.Contains(string(gate), "/var/backups/syswarden-native-repairs-v1/execution-"+digest+"/repair-helper internal-native-repair-hook") || strings.Contains(string(gate), "internal-native-update-hook") {
		t.Fatal("repair dispatcher crossed into update authority", err)
	}
	if strings.Join(nativeRepairPhases(false), ",") != "pre-remove,pre-install,post-remove,post-install" {
		t.Fatal("exact reinstall forward callback order changed")
	}
}

func TestNativeRepairPostInvokeRequiresAuthenticatedExactProfile(t *testing.T) {
	for _, state := range []string{"original", "unclassified", "missing-policy", "foreign-policy", "extra-script", "missing-script", "unordered"} {
		t.Run(state, func(t *testing.T) {
			plan := nativeRepairContractFixture()
			archive := &plan.Source.Origin.Artifact.Archive
			historical := archive.Scripts
			archive.Scripts = append(historical[:1:1], historical[2:]...)
			archive.debPostInvoke = true
			wire, err := nativeDEBRemovalFinishPolicy(plan.Source.Tool.Executable.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			plan.Source.DEBRemovalPolicy = wire
			policy := nativeUpdateMember{Path: nativeRemovalAdmissionPath, Kind: "file", Mode: 0644, Size: int64(len(wire)), SHA256: apkTransitionDigest([]byte(wire))}
			archive.Members = append([]nativeUpdateMember{policy}, archive.Members...)
			switch state {
			case "unclassified":
				archive.debPostInvoke = false
			case "missing-policy":
				plan.Source.DEBRemovalPolicy = ""
			case "foreign-policy":
				plan.Source.DEBRemovalPolicy, err = nativeDEBRemovalFinishPolicy(strings.Repeat("d", 64))
				if err != nil {
					t.Fatal(err)
				}
			case "extra-script":
				archive.Scripts = historical
			case "missing-script":
				archive.Scripts = archive.Scripts[:2]
			case "unordered":
				archive.Scripts[1], archive.Scripts[2] = archive.Scripts[2], archive.Scripts[1]
			}
			if err := validateNativeRepairExecution(plan); (err == nil) != (state == "original") {
				t.Fatalf("profile admission: %v", err)
			}
			if state == "original" {
				inputs, err := nativeObservationInputsForRepair(&plan.Source)
				if err != nil || inputs.SourceContract != nativeUpdateDEBPostInvokeSource || !inputs.Source.Archive.debPostInvoke || !inputs.Candidate.Archive.debPostInvoke {
					t.Fatalf("repair observation lost authenticated profile: %v", err)
				}
				if strings.Join(nativeRepairPhases(archive.debPostInvoke), ",") != "pre-remove,pre-install,post-install" {
					t.Fatal("incorrect post-invoke repair phase order")
				}
			}
		})
	}
}
