//go:build linux

package system

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
)

// Observe persistent administrator inputs through the target root. The full
// ordinary witness separately covers runtime state, including procfs and /run.
func observeRPMRescueDiskAdministrator(ctx context.Context) (_ string, result error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	return rpmRescueDiskAdministrator(ctx, &r)
}

func rpmRescueDiskAdministrator(ctx context.Context, r *nativeOpenRCRead) (string, error) {
	rootInfo, err := r.root.Stat(".")
	if err != nil {
		return "", err
	}
	rootDevice := rootInfo.Sys().(*syscall.Stat_t).Dev
	entries := make(map[string][]nativeUpdateDataEntry)
	count := 0
	for _, group := range [][]string{nativeUpdateAdministratorTrees, nativeUpdateAdministratorFiles, {"var/spool/cron"}} {
		for _, name := range group {
			if strings.HasPrefix(name, "proc/") || strings.HasPrefix(name, "run/") {
				continue
			}
			_, parent, err := r.entry(name)
			if errors.Is(err, fs.ErrNotExist) {
				entries[name] = nil
				continue
			}
			if err != nil {
				return "", err
			}
			records, err := captureNativeUpdateDataEntries(ctx, parent, path.Base(name))
			if err = errors.Join(err, parent.Close()); err != nil {
				return "", err
			}
			count += len(records)
			if count > nativeOpenRCInventoryLimit {
				return "", errors.New("RPM rescue administrator inventory exceeds its bound")
			}
			if err := bindRPMRescueAdministratorVolume(records, rootDevice); err != nil {
				return "", err
			}
			entries[name] = records
		}
	}
	return nativeRPMStateDigest(entries)
}

// The approved target binds one filesystem UUID across boots. Device numbers
// can change on reboot and are comparable only within one observation.
func bindRPMRescueAdministratorVolume(records []nativeUpdateDataEntry, rootDevice uint64) error {
	for i := range records {
		if records[i].Identity.Device != rootDevice || rootDevice == 0 {
			return errors.New("RPM rescue administrator data requires an additional verified filesystem")
		}
		records[i].Identity.Device = 0
	}
	return nil
}

// A stopped-target plan spans boots, so its persistent observations identify
// objects on the verified root by inode after checking the live device.
func rpmRescueObservationDevice(mode string) (uint64, error) {
	if mode != "stopped-target" {
		return 0, nil
	}
	var st syscall.Stat_t
	if err := syscall.Stat("/", &st); err != nil {
		return 0, err
	}
	if st.Dev == 0 {
		return 0, errors.New("stopped RPM observation has no root volume")
	}
	return st.Dev, nil
}

func rpmRescueObservedDevice(device, expected uint64) (uint64, error) {
	if expected == 0 {
		return device, nil
	}
	if device != expected {
		return 0, errors.New("stopped RPM observation crosses the approved root volume")
	}
	return 0, nil
}
