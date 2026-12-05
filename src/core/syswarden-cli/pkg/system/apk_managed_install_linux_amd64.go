//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// InstallManagedAPK starts the fixed first-installation transaction. Resume
// only consumes an existing positive native exit recorded for the same intent.
func InstallManagedAPK(ctx context.Context, bundle, name, version string, resume bool) (result error) {
	if ctx == nil || os.Geteuid() != 0 || os.Getegid() != 0 || !IsAlpine() {
		return errors.New("managed APK installation requires root on Linux AMD64 Alpine")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return err
	}
	source, err := openAPKManagedInstallSource(ctx, bundle, name, version, keys, verifyAPKTransitionNativeSignature)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, source.file.Close()) }()
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || self.Executable.SHA256 != source.release.CLISHA256 {
		return errors.Join(errors.New("installer CLI differs from the signed target archive"), err)
	}
	var launched *apkManagedInstallWitness
	var originalParent *apkManagedHookParent
	if !resume {
		if err := requireFreshAPKManagedHost(ctx, source.inventory); err != nil {
			return err
		}
		originalParent, err = captureManagedHookOriginAt(ctx, "/")
		if err != nil {
			return err
		}
		if err := preflightAPKManagedHookMounts(ctx, "/", *originalParent, checkAPKManagedMounts); err != nil {
			return err
		}
		launched, err = dispatchManagedAPK(ctx, source, self)
		if err != nil {
			return err
		}
	}
	called := false
	authority := func(check context.Context, intent apkFreshLauncherIntent, native apkLauncherNativeRecord) (string, error) {
		called = true
		if launched != nil && (intent.HookParent == nil || originalParent == nil || *originalParent != *intent.HookParent) {
			return "", errors.New("shared APK hook directory changed between signed submission and the native witness")
		}
		return source.authorizeCompletion(check, intent, native, launched)
	}
	err = completeFreshAPKLaunchersWithAuthorityAt(ctx, "/", nil, authority)
	if err == nil && !called {
		return errors.New("no pending managed APK installation with a witnessed submission")
	}
	return err
}

func requireFreshAPKManagedHost(ctx context.Context, inventory []apkTransitionMember) (result error) {
	root, err := openAPKLauncherLifecycleAnchor(ctx, "/")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	_, raw, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(raw)
	if err != nil {
		return err
	}
	for name := range records {
		if validNativeProductPackageName(name) {
			return errors.New("APK first installation requires product absence from the native database")
		}
	}
	if err := refuseAPKManagedHookClaim(records); err != nil {
		return err
	}
	if err := requireAbsentAPKManagedPayload(ctx, root, records, inventory); err != nil {
		return err
	}
	for _, path := range []string{apkRecoveryHookInstalledPath, "var/backups/syswarden-apk-launchers-v1/pending.json"} {
		if _, err := root.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("APK first installation requires original absence at %s", path), err)
		}
	}
	return preflightAPKManagedPredecessor(ctx, "/")
}

// APK can create every signed regular member. Existing files and conflicting
// directory metadata must be preserved before giving the manager the archive.
func requireAbsentAPKManagedPayload(ctx context.Context, root *os.Root, records map[string]apkLauncherRegistration, inventory []apkTransitionMember) error {
	for _, member := range inventory {
		if member.Stream != "apk-data" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !member.Directory {
			for _, record := range records {
				if _, claimed := record.entries[member.Path]; claimed {
					return fmt.Errorf("APK first installation found an existing package claim at %s", member.Path)
				}
			}
		}
		info, err := root.Lstat(member.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !member.Directory || !info.IsDir() || !serviceFileOwnedByCurrentUser(info) || int64(info.Sys().(*syscall.Stat_t).Mode&07777) != member.Mode {
			return fmt.Errorf("APK first installation would replace an existing object or directory metadata at %s", member.Path)
		}
	}
	return nil
}

func dispatchManagedAPK(ctx context.Context, source *apkManagedInstallSource, self apkNativeProcess) (_ *apkManagedInstallWitness, result error) {
	if err := validateResolvedFirewallExecutable("/sbin/apk"); err != nil {
		return nil, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	workspace, err := createSecureWorkspace("/var/tmp", 0)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(workspace, "exact.apk")
	if err := os.Symlink("/proc/self/fd/3", path); err != nil {
		return nil, errors.Join(err, os.Remove(workspace))
	}
	dir, alias, err := apkManagedInstallAlias(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		currentDir, currentAlias, err := apkManagedInstallAlias(path)
		if err != nil || currentDir != dir || currentAlias != alias {
			result = errors.Join(result, errors.New("private APK argument changed and was preserved"), err)
			return
		}
		if err := os.Remove(path); err != nil {
			result = errors.Join(result, err)
			return
		}
		result = errors.Join(result, os.Remove(workspace))
	}()
	managerFile, err := os.Open("/sbin/apk")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, managerFile.Close()) }()
	managerImage, err := historicalNativeFile(managerFile)
	if err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, "/sbin/apk", apkManagedInstallArgs(path)...) // #nosec G204 -- The fixed native action opens only the sealed descriptor through an exclusive private argument.
	command.Dir = "/"
	command.Env = nativeRetentionEnvironment()
	command.ExtraFiles = []*os.File{source.file}
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		return nil, err
	}
	pid := command.Process.Pid
	// Start can return before the child finishes exec. The frozen archive
	// remains attached through Wait; a missing live manager observation refuses.
	manager, observed := observeAPKNativeProcess(ctx, pid)
	waitErr := command.Wait()
	if waitErr != nil || observed != nil || manager.PID != pid || manager.ParentPID != self.PID || manager.Executable != managerImage {
		return nil, errors.Join(errors.New("APK first installation lacks a successful exact native process"), waitErr, observed)
	}
	binding, err := attestAPKRemovalLaunchArchiveFile(source.file)
	if err != nil || binding != source.binding {
		return nil, errors.Join(errors.New("submitted APK descriptor changed"), err)
	}
	return &apkManagedInstallWitness{boot, manager, self, binding.Identity, path, dir, alias}, ctx.Err()
}

func (source *apkManagedInstallSource) authorizeCompletion(ctx context.Context, intent apkFreshLauncherIntent, native apkLauncherNativeRecord, launched *apkManagedInstallWitness) (_ string, result error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if intent.ManagedInstall == nil || intent.HookParent == nil || !intent.ConfigurationRequired {
		return "", errors.New("original fresh APK script did not witness the submitted archive")
	}
	if err := source.attestPayload(intent.Payload, native); err != nil {
		return "", err
	}
	raw, err := apkLauncherCanonical(intent)
	if err != nil {
		return "", err
	}
	plan := apkTransitionDigest(raw)
	journalPath := filepath.Join(apkLauncherLifecycleRoot, "fresh-"+plan)
	journal, err := openExistingPinnedServiceDirectory(journalPath)
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(journal)) }()
	proposal := apkManagedInstallClosed{"syswarden-apk-managed-install-closed/v1", plan, source.release, native, *intent.ManagedInstall, intent.ManagedInstall.Manager.PID}
	record, err := apkLauncherCanonical(proposal)
	if err != nil {
		return "", err
	}
	if launched != nil {
		if *launched != *intent.ManagedInstall {
			return "", errors.New("fresh APK script did not run under the manager that consumed the submitted archive")
		}
		if err := retainAPKManagedArchive(ctx, journal, source.file, source.release.Artifact); err != nil {
			return "", err
		}
		if err := writeBoundedAPKHookDirectoryRecord(journal, apkManagedInstallRecord, record, maxAPKManagedInstallRecord); err != nil {
			return "", err
		}
	}
	digest := apkTransitionDigest(record)
	if err := validateAPKManagedInstallRecord(journal, plan, intent.ManagedInstall, native, digest); err != nil {
		return "", err
	}
	return digest, ctx.Err()
}
