//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"syswarden-cli/config"
)

// These are the kernel protection and service-manager properties meaningful
// across a reboot. Process IDs, boot IDs and namespace inodes have separate
// identity checks at the boundaries where they apply.
func rpmRescueRunningProtection(ctx context.Context, input *nativePayloadObservationInputs, host nativeUpdateHostWitness) (string, error) {
	ssh, _, pending, err := observeNativeUpdateUnitInputs(ctx, input, "sshd.service")
	if err != nil || pending {
		return "", errors.Join(errors.New("RPM rescue SSH service state is unavailable or needs a reload"), err)
	}
	states := map[string]map[string]string{}
	selectProps := func(unit, observed string) error {
		values := map[string]string{}
		for row := range strings.SplitSeq(observed, "\n") {
			k, v, ok := strings.Cut(row, "=")
			switch k {
			case "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "DropInPaths":
				if !ok {
					return errors.New("incomplete RPM rescue service observation")
				}
				values[k] = v
			}
		}
		if len(values) != 6 {
			return errors.New("RPM rescue service properties are incomplete")
		}
		states[unit] = values
		return nil
	}
	for unit, observed := range host.States {
		if err := selectProps(unit, observed); err != nil {
			return "", err
		}
	}
	if err := selectProps("sshd.service", ssh); err != nil {
		return "", err
	}
	return nativeRPMStateDigest(struct {
		Services   map[string]map[string]string
		NFT        string
		Legacy     map[string]string
		Interfaces []activationHostInterface
	}{states, host.NFT, host.Kernel.LegacyTables, host.Interfaces})
}

type RPMRescueColdResult struct {
	Execution            string `json:"execution"`
	PendingSHA256        string `json:"pending_sha256"`
	ColdProtectionSHA256 string `json:"cold_protection_sha256"`
	ClosureSHA256        string `json:"closure_sha256,omitempty"`
}

// Keep the field order of the original sorted-map journal. Its exact bytes
// and digest are retained independently across the reboot.
type rpmRescuePending struct {
	Candidate  string            `json:"candidate_sha256"`
	Execution  string            `json:"execution"`
	Files      map[string]string `json:"files"`
	Ordinary   string            `json:"ordinary_sha256"`
	RescueBoot string            `json:"rescue_boot_sha256"`
	Schema     string            `json:"schema"`
	Scope      string            `json:"scope_sha256"`
}

var rpmRescueJournalFiles = []string{"execution-plan.json", "execution-approval.json", "stopped-target-approval.json", "stopped-helper-volume.json", "armed.json", "native-started.json", "native-hook-pre-install.json", "native-hook-post-install.json", "native-hook-pre-remove.json", "native-hook-post-remove.json", "native-result.json", "resources-closed.json", "native-output.log", "stopped-dnf4-resolved.json", "stopped-dnf4-pre-transaction.json"}

// VerifyNativeRPMRescueReturn checks the independently retained pending digest,
// the installed candidate, unrelated registrations and running protection.
func VerifyNativeRPMRescueReturn(ctx context.Context, ordinaryFile, ordinarySHA, executionID, pendingSHA string, nft func(context.Context) (string, error)) (_ *RPMRescueColdResult, result error) {
	return verifyRPMRescueReturn(ctx, ordinaryFile, ordinarySHA, executionID, pendingSHA, nft, false)
}

// FinalizeNativeRPMRescueReturn records the witnessed cold return after the
// operator has explicitly selected publication of the terminal receipt.
func FinalizeNativeRPMRescueReturn(ctx context.Context, ordinaryFile, ordinarySHA, executionID, pendingSHA string, nft func(context.Context) (string, error)) (*RPMRescueColdResult, error) {
	return verifyRPMRescueReturn(ctx, ordinaryFile, ordinarySHA, executionID, pendingSHA, nft, true)
}

func verifyRPMRescueReturn(ctx context.Context, ordinaryFile, ordinarySHA, executionID, pendingSHA string, nft func(context.Context) (string, error), publish bool) (_ *RPMRescueColdResult, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if !validSHA256(executionID) || !validSHA256(pendingSHA) || nft == nil {
		return nil, errors.New("RPM rescue cold return requires the retained execution and pending receipt")
	}
	ordinary, err := readRPMRescuePreparation(ordinaryFile, ordinarySHA)
	if err != nil || !validSHA256(ordinary.ControllerSHA256) {
		return nil, errors.Join(errors.New("RPM rescue cold return requires the original controller"), err)
	}
	if err := verifyRPMRescueCoordinator(ctx, ordinary.coordinator()); err != nil {
		return nil, err
	}
	machine, err := captureRPMRescueMachine(false)
	if err != nil {
		return nil, err
	}
	if err = checkRPMRescueBootBinding(ordinary.Machine, machine); err != nil {
		return nil, err
	}
	var catalog *pinnedServiceDirectory
	if publish {
		catalog, err = openNativeUpdateRoot(false)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(catalog)) }()
		if err := config.VerifyRPMRescueReturnOtherDebt(ctx, executionID); err != nil {
			return nil, err
		}
	}
	d, archived, err := openRPMRescueReturnDirectory(ctx, executionID, ordinary.Repair)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	var pending rpmRescuePending
	raw, err := nativeUpdateRead(d, "stopped-target-pending.json", &pending)
	if err != nil || apkTransitionDigest(raw) != pendingSHA || pending.Schema != "syswarden-rpm-rescue-pending/v1" || pending.Execution != executionID || pending.Ordinary != ordinarySHA || pending.Candidate != ordinary.Native.Candidate.Artifact.SHA256 || !validSHA256(pending.Scope) || !validSHA256(pending.RescueBoot) || pending.RescueBoot == machine.BootSHA256 || len(pending.Files) != len(rpmRescueJournalFiles) {
		return nil, errors.Join(errors.New("cold RPM receipt differs from the original stopped execution"), err)
	}
	for _, name := range rpmRescueJournalFiles {
		b, e := readAPKTransitionBytes(d, name, 16<<20)
		if e != nil || apkTransitionDigest(b) != pending.Files[name] {
			return nil, errors.Join(errors.New("original stopped RPM journal changed"), e)
		}
	}
	var origin rpmRescueHelperVolume
	if _, err := nativeUpdateRead(d, "stopped-helper-volume.json", &origin); err != nil {
		return nil, err
	}
	current, err := observeRPMRescueHelperVolume(d, executionID, machine.RootFilesystemSHA256)
	if err != nil || !origin.matchesCold(current) {
		return nil, errors.Join(errors.New("cold helper differs from the original generation, volume or contents"), err)
	}
	var execution nativeUpdateExecution
	raw, err = nativeUpdateRead(d, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != executionID || !validSHA256(execution.PreparationSHA256) || execution.Mode != "stopped-target" || execution.CandidateArtifactSHA256 != pending.Candidate {
		return nil, errors.Join(errors.New("cold RPM execution plan differs"), err)
	}
	var preservation map[string]string
	if _, err := nativeUpdateRead(d, "stopped-target-approval.json", &preservation); err != nil {
		return nil, err
	}
	if preservation["controller_session_sha256"] != ordinary.ControllerSHA256 || preservation["ordinary_sha256"] != ordinarySHA || preservation["scope_sha256"] != pending.Scope {
		return nil, errors.New("cold RPM approval differs from the original scope")
	}
	var completed nativeUpdateNativeResult
	if _, err := nativeUpdateRead(d, "native-result.json", &completed); err != nil || !completed.Completed || completed.ExitCode != 0 || completed.ExecutionSHA256 != executionID {
		return nil, errors.Join(errors.New("native RPM transaction did not complete"), err)
	}
	prepPath := filepath.Join(nativeUpdateRoot, "preparation-"+execution.PreparationSHA256)
	prep, err := openNativeUpdateDirectory(prepPath)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(prep)) }()
	raw, err = readAPKTransitionBytes(prep, "plan.json", 16<<20)
	var plan nativeUpdatePreparation
	if err != nil || apkTransitionDigest(raw) != execution.PreparationSHA256 || json.Unmarshal(raw, &plan) != nil || plan.RPMRepairAuthoritySHA256 != ordinary.Native.RepairAuthoritySHA256 {
		return nil, errors.Join(errors.New("cold RPM preparation changed"), err)
	}
	var cold, closure string
	req := NativeUpdateRequest{rpmRepair: ordinary.Repair, Mode: "inactive", SourceVersion: ordinary.Native.Source.Version, CandidateVersion: ordinary.Native.Candidate.Version, SourceBundle: filepath.Join(prepPath, "source"), CandidateBundle: filepath.Join(prepPath, "candidate")}
	err = withRetainedRPMRescuePair(ctx, req, ordinary.Native.Source.Artifact.PackageName, prepPath, func(p *nativeUpdatePreparation, state *nativeRPMStateObservation, lease *nativeRPMConsumerCustody) error {
		if p.Source.Artifact.SHA256 != ordinary.Native.Source.Artifact.SHA256 || p.Candidate.Artifact.SHA256 != pending.Candidate {
			return errors.New("cold retained RPM pair differs")
		}
		others, reasons, e := rpmRescueUnrelated(p, state, true)
		if e != nil || others != preservation["unrelated_packages"] || reasons != preservation["reasons"] {
			return errors.Join(errors.New("cold RPM registrations or reasons changed"), e)
		}
		p.rpmState = state
		p.RPMBuildIDs = plan.RPMBuildIDs
		p.RPMHeaders = plan.RPMHeaders
		stopped := *p
		stopped.Mode = "stopped-target"
		_, _, metadata, e := captureNativeUpdatePayloadWith(ctx, &stopped, true, true)
		if e != nil || metadata != execution.Original.PayloadMetadataSHA256 {
			return errors.Join(errors.New("cold RPM installed payload differs"), e)
		}
		shared, e := observeNativeUpdateBuildIDs(ctx, &stopped, true, true)
		if e != nil || shared != execution.Original.BuildIDUnrelatedSHA256 {
			return errors.Join(errors.New("cold unrelated RPM build IDs differ"), e)
		}
		disk, e := observeRPMRescueDiskAdministrator(ctx)
		if e != nil || disk != ordinary.DiskAdministratorSHA256 {
			return errors.Join(errors.New("cold RPM administrator files differ"), e)
		}
		input := nativeObservationInputsForUpdate(p)
		input.rpmState = state
		host, _, _, e := captureNativeUpdateHostWitnessInputs(ctx, input, nft)
		if e != nil {
			return e
		}
		cold, e = rpmRescueRunningProtection(ctx, input, host)
		if e != nil || cold != ordinary.ColdProtectionSHA256 {
			return errors.Join(errors.New("cold RPM running services or network protection differ"), e)
		}
		if err := lease.source.revalidate(ctx); err != nil {
			return err
		}
		if !publish {
			_, err := captureRPMRescueSession(ctx, "return", machine, ordinary.Native, pending.Scope, ordinary.ControllerSHA256)
			return err
		}
		closure, e = recordRPMRescueReturn(ctx, d, executionID, pendingSHA, pending.Scope, cold, machine, ordinary, func() error {
			if err := attestRetainedDirectoryParent(nativeUpdateRoot, catalog, false); err != nil {
				return err
			}
			if err := config.VerifyRPMRescueReturnOtherDebt(ctx, executionID); err != nil {
				return err
			}
			return lease.source.revalidate(ctx)
		})
		return e
	})
	if err != nil {
		return nil, err
	}
	if publish && ordinary.Repair != nil {
		if !archived {
			if err := archiveRPMRescueRepair(ctx, catalog, prep, d, executionID, closure); err != nil {
				return nil, err
			}
		}
		if err := errors.Join(prep.sync(), catalog.sync()); err != nil {
			return nil, err
		}
		found, err := config.FindArchivedRPMRepair(ctx, executionID, ordinary.Repair.OriginExecution)
		if err != nil || found != execution.PreparationSHA256 {
			return nil, errors.Join(errors.New("closed RPM repair archive differs from the original preparation"), err)
		}
		if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
			return nil, err
		}
	}
	return &RPMRescueColdResult{Execution: executionID, PendingSHA256: pendingSHA, ColdProtectionSHA256: cold, ClosureSHA256: closure}, nil
}
