//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
)

// A closed legacy fresh lineage can precede a new managed enrollment. Its old
// hook is never adopted. The native database must have forgotten the old package
// and no registration may claim the public leaf. The signed APK subsequently
// publishes an independent inode under an independently recorded intent.
func preflightAPKManagedPredecessor(ctx context.Context, host string) (result error) {
	root, err := openAPKLauncherLifecycleAnchor(ctx, host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	store, err := openAPKLauncherLifecycleStore(ctx, host, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.close()) }()
	if _, err := store.directory.root.Lstat("pending.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("resolve the existing APK fresh pending intent before native dispatch"), err)
	}
	raw, err := readAPKTransitionBytes(store.directory, "current.json", 4096)
	if errors.Is(err, os.ErrNotExist) {
		file, err := store.directory.root.Open(".")
		if err != nil {
			return err
		}
		names, readErr := file.Readdirnames(1)
		closeErr := file.Close()
		if closeErr != nil || !errors.Is(readErr, io.EOF) || len(names) != 0 {
			return errors.Join(errors.New("APK launcher evidence without a terminal reference requires bounded recovery"), closeErr)
		}
		return store.check()
	}
	if err != nil {
		return err
	}
	var ref apkLauncherLifecycleReference
	if decodeAPKTransitionJSON(raw, &ref) != nil || ref.Schema != apkFreshLauncherSchema || !validSHA256(ref.ReceiptSHA256) || !validSHA256(ref.PlanSHA256) {
		return errors.New("APK predecessor reference is invalid; preserve its original journal")
	}
	if ref.Kind != "fresh" {
		return errors.New("APK execution lineage requires its original terminal recovery and separate ownership handoff; preserve its journal and shared hook directory")
	}
	old, err := inspectAPKLauncherLifecycleRemovalStore(store, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, old.closeAuxiliary()) }()
	if err := old.attestTerminal(); err != nil {
		return errors.Join(errors.New("APK predecessor removal is incomplete; recover the exact prior removal before installing the new profile"), err)
	}
	if err := store.verifyPreviousFreshLineageBound(old.journal, old.intent, 31); err != nil {
		return err
	}
	_, database, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, 0, true)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return err
	}
	for name := range records {
		if validNativeProductPackageName(name) {
			return errors.New("APK predecessor still has a registered product; preserve the native package and complete its original removal")
		}
	}
	if err := refuseAPKManagedHookClaim(records); err != nil {
		return err
	}
	if _, err := root.Lstat(apkRecoveryHookInstalledPath); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("historical recovery hook or administrator entry remains; a new managed installation requires its original absence"), err)
	}
	return old.revalidateEvidence()
}
