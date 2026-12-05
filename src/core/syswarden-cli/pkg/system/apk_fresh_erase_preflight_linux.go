//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"syswarden-cli/config"
)

// A commit hook receives the phase but no solver changeset. Recognize only an
// explicit, single, unversioned product deletion. Option operands are never
// package names. Other invocations retain their existing recovery-copy path.
func directAPKProductErase(args []string) string {
	if len(args) < 3 || (args[0] != "apk" && args[0] != "/sbin/apk") {
		return ""
	}
	del, positional, selected := false, false, ""
	for n := 1; n < len(args); n++ {
		arg := args[n]
		if !positional {
			switch arg {
			case "--no-cache", "--no-network", "--purge":
				continue
			case "--repositories-file":
				n++
				if n == len(args) || args[n] != "/dev/null" {
					return ""
				}
				continue
			case "--":
				if !del {
					return ""
				}
				positional = true
				continue
			}
		}
		if !del {
			if arg != "del" {
				return ""
			}
			del = true
		} else {
			if selected != "" || !validNativeProductPackageName(arg) {
				return ""
			}
			selected = arg
		}
	}
	return selected
}

func preflightFreshAPKDirectErase(ctx context.Context, root *os.Root) (result error) {
	pid := os.Getppid()
	if pid <= 1 {
		return nil
	}
	procName := "/proc/" + strconv.Itoa(pid)
	processImage, err := os.Stat(procName + "/exe")
	if err != nil {
		return err
	}
	manager, err := root.Lstat("sbin/apk")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !manager.Mode().IsRegular() || !os.SameFile(processImage, manager) {
		return nil
	}
	proc, err := os.OpenRoot(procName)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	raw, err := readBoundedFirewallRemovalProcFile(proc, "cmdline", maximumFirewallRemovalCmdlineSize)
	if err != nil {
		return err
	}
	args, err := parseFirewallRemovalProcessArguments(raw)
	if err != nil {
		return err
	}
	name := directAPKProductErase(args)
	if name == "" {
		return nil
	}
	return preflightAppliedFreshAPKOrigin(ctx, root, name, func() error {
		return attestDirectAPKManager(ctx, root, proc, pid, raw)
	})
}

func attestDirectAPKManager(ctx context.Context, root, proc *os.Root, pid int, raw []byte) error {
	native, err := observeAPKNativeProcess(ctx, pid)
	if err != nil {
		return err
	}
	image, _, err := apkLauncherReadFile(ctx, root, "sbin/apk", maximumAPKExecutionHelperBytes, syscall.S_IFREG|0755, false)
	if err != nil || native.Executable.Identity != image.Identity || native.Executable.SHA256 != image.SHA256 {
		return errors.Join(errors.New("APK direct erase manager identity changed"), err)
	}
	lock, err := captureAPKDatabaseLock(ctx, "/")
	if err != nil {
		return err
	}
	if _, err = observeAPKRemovalDescriptorFlock(ctx, "/", native, lock); err != nil {
		return err
	}
	current, err := readBoundedFirewallRemovalProcFile(proc, "cmdline", maximumFirewallRemovalCmdlineSize)
	if err != nil || !bytes.Equal(current, raw) || os.Getppid() != pid {
		return errors.Join(errors.New("APK direct erase manager request changed"), err)
	}
	return nil
}

// A fresh receipt starts after extraction. The receipt cannot distinguish a
// directory created by APK from an existing, unregistered administrator directory.
func preflightAppliedFreshAPKOrigin(ctx context.Context, root *os.Root, name string, attestManager func() error) (result error) {
	active, err := historicalRemovalCandidatePresent(root, "/var/lib/syswarden/activation", 0, 0, func() {})
	if err != nil || !active {
		return err
	}
	exists, err := historicalRemovalCandidatePresent(root, apkLauncherLifecycleRoot+"/current.json", 0, 0, func() {})
	if err != nil || !exists {
		return err
	}
	store, err := openAPKLauncherLifecycleReadOnlyStore(ctx, "/")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.close()) }()
	owner, err := inspectAPKLauncherLifecycleSource(store, false, nil, true, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, owner.closeAuxiliary()) }()
	if owner.currentReference.Kind == "execution" || owner.receipt.Native.Name != name {
		return nil
	}
	if owner.reference.Kind != "fresh" || len(owner.retirement) != 0 || len(owner.terminal) != 0 {
		return errors.New("APK direct erase differs from the original fresh registration")
	}
	if err := attestManager(); err != nil {
		return err
	}
	files, err := captureAPKLauncherPayload(ctx, root)
	if err != nil || !slices.Equal(files, owner.intent.Payload) {
		return errors.Join(errors.New("APK direct erase differs from the enrolled fresh payload"), err)
	}
	_, database, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return err
	}
	registration, err := attestAPKLauncherCommittedRegistration(records, files)
	if err != nil || registration != owner.receipt.Native {
		return errors.Join(errors.New("APK direct erase registration differs from the fresh receipt"), err)
	}
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return err
	}
	approval, err := policy.VerifyApproved(ctx)
	if err != nil {
		return fmt.Errorf("APK direct erase cannot establish the original activation: %w", err)
	}
	review := approval.Review()
	if !review.Applied || review.Operation != "install" {
		return errors.New("APK direct erase has unresolved activation evidence")
	}
	if apkPayloadUsesManagedHook(files) {
		return owner.admitManagedFreshAPKErase(records, attestManager)
	}
	return errors.New("APK direct erase stopped before package changes: the applied fresh installation has no pre-install origin for /etc/apk/commit_hooks.d; preserve the registered package, administrator configuration and original directory")
}

func (h *apkLauncherLifecycleRemoval) admitManagedFreshAPKErase(records map[string]apkLauncherRegistration, attestManager func() error) error {
	if err := refuseAPKManagedHookClaim(records); err != nil {
		return err
	}
	if err := h.checkManagedRecoveryHook(false); err != nil {
		return err
	}
	// APK can erase the registered package even when both deinstall scripts
	// refuse. Check existing retention decisions while the hook can still veto.
	if err := nativeRemovalOperatorAdmissionAt(filepath.Join(h.store.host, "etc/syswarden/config"), filepath.Join(h.store.host, operatorRetentionRecordsPath)); err != nil {
		return fmt.Errorf("APK direct erase stopped before package changes: %w", err)
	}
	return attestManager()
}
