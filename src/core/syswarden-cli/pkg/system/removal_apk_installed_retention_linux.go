//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"syswarden-cli/config"
)

// VerifyInstalledAPKRetirementForPreparation checks the completed historical
// launcher retirement before retrying only the native package preparation.
// During an APK script the manager already owns its database lock.
func VerifyInstalledAPKRetirementForPreparation(ctx context.Context) error {
	return withInstalledAPKRetirement(ctx, false, func(func() error) error { return nil })
}

// RetainInstalledAPKOperatorConfiguration holds the lifecycle and native locks
// during review or publication. The grant preserves only the reviewed TOMLs.
func RetainInstalledAPKOperatorConfiguration(ctx context.Context, apply bool, digest string) (plan OperatorConfigurationRetentionPlan, decision string, result error) {
	if apply != validSHA256(digest) || !apply && digest != "" {
		return plan, "", errors.New("APK configuration retention requires the exact reviewed digest")
	}
	result = withInstalledAPKRetirement(ctx, true, func(guard func() error) error {
		const directory = "/etc/syswarden/config"
		if apply {
			var err error
			plan, decision, err = applyOperatorConfigurationRetention(directory, "/var/backups", digest, guard)
			return err
		}
		var err error
		plan, err = inspectOperatorConfigurationRetention(directory)
		if err != nil {
			return err
		}
		return guard()
	})
	return plan, decision, result
}

func withInstalledAPKRetirement(ctx context.Context, acquireNative bool, visit func(func() error) error) (result error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !IsAlpine() {
		return errors.New("installed APK retirement requires a live Alpine root")
	}
	owner, err := inspectAPKLauncherLifecycleAt(ctx, "/", true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, owner.close()) }()
	execution := owner.execution
	if execution == nil || execution.historical == nil || owner.reference != owner.currentReference || owner.reference.Kind != "execution" || len(execution.retirement) == 0 || execution.transfer != nil {
		return errors.New("installed APK retention requires both retired prospective source launchers")
	}
	raw, err := execution.readRecord("execution-plan.json")
	var original apkExecutionPlan
	if err != nil || apkTransitionDigest(raw) != owner.reference.PlanSHA256 || decodeAPKTransitionJSON(raw, &original) != nil || original.DatabaseLock == nil || original.ManagedHookParent == nil || original.SourceExecutableFence != nativeHistoricalExecutionFence {
		return errors.New("installed APK retention lacks its closed native execution")
	}
	prepPath := filepath.Join("/", strings.TrimPrefix(apkTransitionRoot, "/"), original.PreparationSHA256)
	if !validSHA256(original.PreparationSHA256) {
		return errors.New("installed APK retention lacks its authenticated preparation")
	}
	prepared, err := openExistingPinnedServiceDirectory(prepPath)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(prepared)) }()
	prepRaw, err := readAPKTransitionBytes(prepared, "plan.json", 1<<20)
	var prep apkTransitionPlan
	if err != nil || apkTransitionDigest(prepRaw) != original.PreparationSHA256 || decodeAPKTransitionJSON(prepRaw, &prep) != nil || prep.Artifact.SHA256 != original.CandidateSHA256 || prep.CandidateAPKChecksum != original.CandidateAPKChecksum {
		return errors.New("installed APK retention candidate inventory has changed")
	}
	lock, err := openAPKDatabaseLock(ctx, "/", original.DatabaseLock, acquireNative)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	guard := func() error {
		if err := config.VerifyAPKRecoveryOtherNativeDebt(ctx); err != nil {
			return err
		}
		if err := owner.revalidate(); err != nil {
			return err
		}
		if err := owner.attestTerminal(); err != nil {
			return err
		}
		observed, err := config.VerifyAPKOperatorRetentionJournal(ctx, owner.reference.PlanSHA256, apkTransitionDigest(execution.retirement), original.CandidateCLISHA256)
		if err != nil {
			return err
		}
		originalWorld, originalDatabase, err := committedAPKOperatorConfiguration(observed)
		if err != nil {
			return err
		}
		database, err := captureAPKHookDatabase(ctx, "/")
		if err != nil {
			return err
		}
		_, world, err := apkLauncherReadFile(ctx, owner.store.anchor, "etc/apk/world", 1<<20, syscall.S_IFREG|0644, true)
		if err != nil || !bytes.Equal(database, originalDatabase) || !bytes.Equal(world, originalWorld) {
			return errors.Join(errors.New("installed APK world or registrations differ from the original committed state"), err)
		}
		records, err := parseAPKLauncherRegistrations(database)
		if err != nil {
			return err
		}
		payload, err := captureAPKLauncherPayload(ctx, owner.store.anchor)
		if err != nil {
			return err
		}
		native, err := attestAPKLauncherCommittedRegistration(records, payload)
		if err != nil || native.Name != "syswarden" || native.Checksum != original.CandidateAPKChecksum || native.Version != observed.CandidateVersion {
			return errors.Join(errors.New("installed APK payload differs from the original registered candidate"), err)
		}
		cli, err := verifyInstalledAPKRetentionPayload(prep.Inventory, payload, original.CandidateCLISHA256)
		if err != nil {
			return err
		}
		active, statErr := os.Stat("/proc/self/exe")
		named, nameErr := owner.store.anchor.Lstat(qualificationPackageCLIPath)
		identity, idErr := apkLauncherIdentity(named)
		if statErr != nil || nameErr != nil || idErr != nil || identity != cli || !os.SameFile(active, named) {
			return errors.New("installed APK retention must run from the exact committed CLI inode")
		}
		if err := operatorConfigurationRetentionGuard(); err != nil {
			return err
		}
		return lock.Revalidate(ctx)
	}
	if err := guard(); err != nil {
		return err
	}
	return visit(guard)
}

func verifyInstalledAPKRetentionPayload(inventory []apkTransitionMember, files []apkLauncherPayloadFile, cliSHA string) (apkTransitionIdentity, error) {
	var cli apkTransitionIdentity
	expected := make(map[string]apkTransitionMember, len(files))
	for _, member := range inventory {
		if member.Stream != "apk-data" || member.Directory {
			continue
		}
		if _, already := expected[member.Path]; already {
			return cli, errors.New("installed APK retention inventory contains duplicate files")
		}
		expected[member.Path] = member
	}
	for _, file := range files {
		member, ok := expected[file.Path]
		if !ok || member.SHA256 != file.SHA256 || member.Size != file.Identity.Size || member.Mode != int64(file.Identity.Mode&07777) {
			return cli, errors.New("installed APK retention payload differs from the signed candidate inventory")
		}
		if file.Path == qualificationPackageCLIPath && file.SHA256 == cliSHA {
			cli = file.Identity
		}
		delete(expected, file.Path)
	}
	if cli.Inode == 0 || len(expected) != 0 {
		return cli, errors.New("installed APK retention candidate payload inventory is incomplete")
	}
	return cli, nil
}
