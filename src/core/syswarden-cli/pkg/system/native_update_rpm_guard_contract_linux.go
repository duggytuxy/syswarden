//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

func nativeRPMGuardEnvironment() []string {
	return []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

func prepareNativeRPMGuardContract(ctx context.Context, lease *nativeRPMConsumerCustody) (_ *nativeRPMGuardContract, result error) {
	if lease == nil || lease.state == nil || lease.source == nil || lease.source.root != "/" {
		return nil, errors.New("RPM guard review lacks native custody")
	}
	if err := lease.Revalidate(ctx); err != nil {
		return nil, err
	}
	if lease.startup == nil {
		var err error
		lease.startup, err = holdNativeRPMStartup(ctx, lease.state)
		if err != nil {
			return nil, err
		}
	}
	loader, err := prepareNativeRPMLoaderContract(ctx, lease)
	if err != nil {
		return nil, err
	}
	installer, err := historicalNativeFile(lease.startup.files["/usr/bin/rpm"])
	if err != nil {
		return nil, err
	}
	directory := lease.source.dirs[filepath.Dir(nativeRPMTransactionLockPath)]
	if directory == nil {
		return nil, errors.New("RPM guard review lost the native database directory")
	}
	// Keep this descriptor until the consumer closes. Closing an O_RDWR native
	// lock descriptor would itself generate IN_CLOSE_WRITE in the watched RPM
	// database directory, even when review never changes the lock's bytes.
	// The source watch remains strict; no close event is discarded or exempted.
	if lease.guardLock == nil {
		lease.guardLock, err = directory.root.OpenFile(filepath.Base(nativeRPMTransactionLockPath), os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		lease.guardLockIdentity, err = nativeRPMGuardLockIdentity(lease.guardLock)
		if err != nil {
			return nil, err
		}
	}
	identity := lease.guardLockIdentity
	contract := &nativeRPMGuardContract{LoaderSHA256: loader.SHA256, Loader: loader, Schema: "syswarden-rpm-native-guard-contract/v2", Installer: installer, LockPath: nativeRPMTransactionLockPath, Lock: identity, RuntimeSHA256: lease.state.RuntimeSHA256, StartupSHA256: lease.startup.contract.SHA256, Startup: lease.startup.contract, Environment: nativeRPMGuardEnvironment(), WorkingDirectory: "/"}
	return contract, errors.Join(validateNativeRPMGuardContract(contract, lease.state), lease.Revalidate(ctx))
}

func validateNativeRPMGuardContract(contract *nativeRPMGuardContract, state *nativeRPMStateObservation) error {
	if contract == nil || state == nil || (contract.Schema != "syswarden-rpm-native-guard-contract/v1" && contract.Schema != "syswarden-rpm-native-guard-contract/v2") || contract.LockPath != nativeRPMTransactionLockPath || contract.RuntimeSHA256 != state.RuntimeSHA256 || !validSHA256(contract.RuntimeSHA256) || !reflect.DeepEqual(contract.Environment, nativeRPMGuardEnvironment()) || contract.WorkingDirectory != "/" {
		return errors.New("RPM guard contract lacks exact runtime and environment bindings")
	}
	lock := contract.Lock
	if lock.Inode == 0 || lock.Links != 1 || lock.Size != 0 || lock.Mode != 0644 || lock.UID != 0 || lock.GID != 0 {
		return errors.New("RPM guard contract has an invalid native lock identity")
	}
	startup := contract.Startup
	if startup == nil || startup.Schema != "syswarden-rpm-startup-census/v1" || startup.RuntimeSHA256 != state.RuntimeSHA256 || startup.SHA256 != contract.StartupSHA256 || !validSHA256(startup.SHA256) || len(startup.Files) == 0 || len(startup.Files) > 1024 || len(startup.Parents) == 0 || len(startup.Parents) > 1024 {
		return errors.New("RPM guard startup census is incomplete")
	}
	digest, err := nativeRPMStartupDigest(startup)
	if err != nil || digest != startup.SHA256 {
		return errors.Join(errors.New("RPM guard startup census digest changed"), err)
	}
	if len(startup.Absent) != len(nativeRPMStartupForbidden()) {
		return errors.New("RPM guard startup absence contract changed")
	}
	for _, name := range nativeRPMStartupForbidden() {
		if !startup.Absent[name] {
			return errors.New("RPM guard admits an unclassified startup customization")
		}
	}
	for _, name := range nativeRPMStartupTrees() {
		if _, ok := startup.Directories[name]; !ok {
			return errors.New("RPM guard lacks an exact startup tree census")
		}
	}
	if len(startup.Directories["/etc/popt.d"]) != 0 {
		return errors.New("RPM guard admits unreviewed popt configuration membership")
	}
	var total int64
	for name, image := range startup.Files {
		allowed := name == "/usr/bin/rpm" || name == "/etc/ld.so.cache"
		for _, tree := range nativeRPMStartupTrees() {
			allowed = allowed || strings.HasPrefix(name, tree+"/")
		}
		id := image.Identity
		if !allowed || filepath.Clean(name) != name || image.Path != name || !validSHA256(image.SHA256) || id.UID != 0 || id.GID != 0 || id.Inode == 0 || id.Links != 1 || id.Mode&0022 != 0 || id.Size < 0 || id.Size > nativeRPMQueryFileLimit {
			return errors.New("RPM guard startup file binding is invalid")
		}
		total += id.Size
		if total > nativeRPMQueryLimit {
			return errors.New("RPM guard startup files exceed their aggregate bound")
		}
		if _, ok := startup.Parents[filepath.Dir(name)]; !ok {
			return errors.New("RPM guard startup file lacks parent custody")
		}
	}
	parents := map[string]bool{}
	addParents := func(name string) {
		for current := name; ; current = filepath.Dir(current) {
			parents[current] = true
			if current == "/" {
				break
			}
		}
	}
	for name := range startup.Files {
		addParents(filepath.Dir(name))
	}
	for name := range startup.Absent {
		addParents(filepath.Dir(name))
	}
	if len(startup.Directories) > 1024 {
		return errors.New("RPM guard startup directory inventory exceeds its bound")
	}
	for directory, names := range startup.Directories {
		allowed := false
		for _, root := range nativeRPMStartupTrees() {
			allowed = allowed || directory == root || strings.HasPrefix(directory, root+"/")
		}
		if !allowed || filepath.Clean(directory) != directory || len(names) > 1024 {
			return errors.New("RPM guard startup directory is outside its exact census")
		}
		addParents(directory)
		previous := ""
		for _, name := range names {
			if name <= previous || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsRune(name, 0) {
				return errors.New("RPM guard startup membership is noncanonical")
			}
			previous = name
			exact := filepath.Join(directory, name)
			_, file := startup.Files[exact]
			_, child := startup.Directories[exact]
			if file == child {
				return errors.New("RPM guard startup membership has an unbound entry")
			}
		}
	}
	for name := range startup.Files {
		for _, root := range nativeRPMStartupTrees() {
			if strings.HasPrefix(name, root+"/") {
				names, ok := startup.Directories[filepath.Dir(name)]
				index := sort.SearchStrings(names, filepath.Base(name))
				if !ok || index == len(names) || names[index] != filepath.Base(name) {
					return errors.New("RPM guard startup file is outside held membership")
				}
			}
		}
	}
	if len(parents) != len(startup.Parents) {
		return errors.New("RPM guard startup parent inventory is incomplete")
	}
	for name, id := range startup.Parents {
		if !parents[name] || id.Inode == 0 || id.UID != 0 || id.GID != 0 || id.Mode&0022 != 0 {
			return errors.New("RPM guard startup parent protection differs")
		}
	}
	image, ok := startup.Files["/usr/bin/rpm"]
	id := contract.Installer.Identity
	if !ok || image.SHA256 != contract.Installer.SHA256 || image.Identity.Device != id.Device || image.Identity.Inode != id.Inode || image.Identity.Mode != id.Mode&0777 || image.Identity.UID != id.UID || image.Identity.GID != id.GID || image.Identity.Links != id.Links || image.Identity.Size != id.Size || image.Identity.Modified != id.ModifiedSec*1e9+id.ModifiedNS || image.Identity.Changed != id.ChangedSec*1e9+id.ChangedNS || id.Mode&0111 == 0 {
		return errors.New("RPM guard installer differs from its startup census")
	}
	if _, ok := startup.Files["/etc/ld.so.cache"]; !ok {
		return errors.New("RPM guard startup lacks the dynamic loader cache")
	}
	if contract.Schema == "syswarden-rpm-native-guard-contract/v1" {
		if contract.Loader != nil || contract.LoaderSHA256 != "" {
			return errors.New("historical RPM guard gained loader authority")
		}
	} else {
		if contract.Loader == nil || contract.LoaderSHA256 != contract.Loader.SHA256 {
			return errors.New("RPM guard loader binding is absent")
		}
		if err := validateNativeRPMLoaderContract(contract.Loader, state, startup); err != nil {
			return err
		}
	}
	return validateNativeRPMStartupQueryOverlap(startup, state)
}
