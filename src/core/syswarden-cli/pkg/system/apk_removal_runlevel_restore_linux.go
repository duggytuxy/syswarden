//go:build linux

package system

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
)

// This review explicitly authorizes restoration of original boot membership.
// It never starts a service or declares runtime rules or recovery debt resolved.
type apkRemovalRunlevelEffects struct {
	RestoresBootMembership bool `json:"restores_boot_membership"`
	StartsServices         bool `json:"starts_services"`
	ReplaysRuntimeRules    bool `json:"replays_runtime_rules"`
	ClosesRecoveryDebt     bool `json:"closes_recovery_debt"`
}

func apkRemovalDormantRunlevelPath(name string) bool {
	return name == "etc/runlevels/default/syswarden-core" || name == "etc/runlevels/default/syswarden-firewall"
}

func (r *apkRemovalHostRestorer) restoreEligible(e apkRemovalHostEntry) bool {
	if apkRemovalHostRestoreEligible(e) {
		return true
	}
	return r.dormant != nil && r.checkServices != nil && e.Kind == "symlink" && apkRemovalDormantRunlevelPath(e.Path) && validSHA256(e.AttributesSHA256)
}

func (r *apkRemovalHostRestorer) validateRunlevelLink(e apkRemovalHostEntry) error {
	if r.dormant == nil || r.checkServices == nil || r.journal.record.Schema != apkRemovalKeeperDormantJournalSchema || !slices.Contains(r.dormant.RunlevelLinks, e.Path) || e.Kind != "symlink" {
		return errors.New("APK runlevel link requires prospective dormant-service custody")
	}
	service := path.Base(e.Path)
	if e.Target != "../../init.d/"+service && e.Target != "/etc/init.d/"+service {
		return errors.New("APK runlevel link has an unaccounted service target")
	}
	definition := r.entries["etc/init.d/"+service]
	definitions := []string{openRCCoreService, historicalV4104OpenRCCoreService, historicalV4028OpenRCCoreService}
	if service == "syswarden-firewall" {
		definitions = []string{openRCFirewallService, historicalV4104OpenRCFirewallService, historicalV4028OpenRCFirewallService}
	}
	if definition.Kind != "file" || definition.Identity.Mode&07777 != 0755 || !slices.Contains(definitions, string(definition.Content)) || !apkRemovalHostRestoreEligible(definition) {
		return errors.New("APK runlevel target requires a separate definition or dependency contract")
	}
	parent := r.entries[path.Dir(e.Path)]
	if parent.Kind != "directory" || !parent.Inventoried || !apkRemovalRestorableAttributes(parent) {
		return errors.New("APK runlevel restoration requires its existing protected original directory")
	}
	return nil
}

// The full host observer already checks every captured configuration/service
// entry, permitting only reviewed missing entries and exact durable new inodes.
// Recheck all additional manager inputs here. No host entry is inferred from a
// name or silently exempted from the independent full host comparison.
func apkRemovalDormantInputCoveredByHost(name string) bool {
	if strings.HasSuffix(name, "/membership") {
		name = strings.TrimSuffix(name, "/membership")
		_, inside, _ := apkRemovalHostScope(name)
		return inside
	}
	if name == "/" {
		return false
	}
	name = strings.TrimSuffix(name, "/")
	selected, inside, _ := apkRemovalHostScope(name)
	return selected || inside
}

func (r *apkRemovalHostRestorer) checkDormantServices(ctx context.Context) error {
	if r.dormant == nil && r.checkServices == nil {
		return nil
	}
	if r.dormant == nil || r.checkServices == nil || ctx == nil {
		return errors.New("APK runlevel restoration lost independent service custody")
	}
	if err := r.checkServices(ctx); err != nil {
		return err
	}
	retained, err := r.journal.readDormantServices()
	if err != nil || !reflect.DeepEqual(retained, r.dormant) {
		return errors.Join(errors.New("APK runlevel restoration original witness changed"), err)
	}
	for _, name := range r.dormant.RunlevelLinks {
		if err := r.validateRunlevelLink(r.entries[name]); err != nil {
			return err
		}
	}
	for range 2 {
		if err := r.checkAdditionalDormantInputs(ctx); err != nil {
			return err
		}
	}
	return errors.Join(ctx.Err(), r.checkServices(ctx))
}

func (r *apkRemovalHostRestorer) checkAdditionalDormantInputs(ctx context.Context) (result error) {
	root, err := os.OpenRoot(r.host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	observer, err := apkRemovalOpenRCObserver(r.host)
	if err != nil {
		return err
	}
	reader := &nativeOpenRCRead{host: observer, root: root, proofs: map[string]nativeOpenRCProof{}}
	for _, expected := range r.dormant.Inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if apkRemovalDormantInputCoveredByHost(expected.Path) {
			continue
		}
		current, err := observeAPKRemovalDormantInput(reader, expected)
		if err != nil || current != expected {
			return errors.Join(errors.New("APK runlevel restoration refuses changed manager or dependency inputs"), err)
		}
	}
	return nil
}

func observeAPKRemovalDormantInput(r *nativeOpenRCRead, expected apkRemovalDormantInput) (apkRemovalDormantInput, error) {
	current := apkRemovalDormantInput{Path: expected.Path, Kind: expected.Kind, ContentSHA256: apkTransitionDigest(nil)}
	relative := strings.TrimSuffix(expected.Path, "/")
	if expected.Path == "/" {
		relative = "."
	}
	var info os.FileInfo
	var content []byte
	var err error
	switch expected.Kind {
	case "absent":
		err = r.absent(relative)
	case "membership":
		var entries []os.DirEntry
		entries, err = r.entries(strings.TrimSuffix(relative, "/membership"))
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		content = []byte(strings.Join(names, "\n"))
	case "directory":
		var directory *os.Root
		directory, err = r.directory(relative)
		if err == nil {
			info, err = directory.Stat(".")
			err = errors.Join(err, directory.Close())
		}
	case "file":
		content, err = r.file(relative, 1<<20)
		info = r.proofs[relative].identity
	case "symlink":
		var directory *os.Root
		info, directory, err = r.entry(relative)
		if err == nil {
			var target string
			target, err = directory.Readlink(path.Base(relative))
			err = errors.Join(err, directory.Close())
			if err == nil {
				var linked bool
				linked, err = r.link(relative, target)
				if err == nil && !linked {
					err = fs.ErrNotExist
				}
			}
			content = []byte(target)
			info = r.proofs[relative].identity
		}
	default:
		return current, errors.New("APK dormant input kind is unsupported")
	}
	if err != nil {
		return current, err
	}
	current.ContentSHA256 = apkTransitionDigest(content)
	if info != nil {
		current.Identity = apkRemovalHostIdentity(info)
		current.AttributesSHA256, err = nativeUpdateDataAttributes(r.root, relative)
		if err != nil {
			return current, err
		}
		after, err := r.root.Lstat(relative)
		if err != nil || apkRemovalHostIdentity(after) != current.Identity {
			return current, errors.Join(errors.New("APK dormant input changed during metadata observation"), err)
		}
	}
	return current, nil
}
