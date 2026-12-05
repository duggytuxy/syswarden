//go:build linux

package system

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
)

// These distribution definitions and defaults belong to Alpine's
// iptables-openrc 1.8.11-r1 and 1.8.13-r0 packages. Native checksums are checked separately.
// Recognition never executes, starts, stops or removes a compatibility service.
const activationIPTablesDefinitionSHA256 = "48803a5a092ca1ee48ac9d208aaa38a742f1db21e31f4d7f18ac2298906207e7"

var activationIPTablesConfigurationSHA256 = map[string]string{
	"iptables":  "421acbcd310f9c51e20e22e59af9452b1ba5d0db33e8960eba0095271060c3db",
	"ip6tables": "31ef5d759c64afd0ecbcb56b3982ed2bdb5ed9c8553c628c13d4a3b5687118a3",
}

func activationOpenRCDormantIPTables(r *nativeOpenRCRead, backend string, levels []os.DirEntry) ([]activationHostService, error) {
	names := []string{"iptables", "ip6tables"}
	states := make([]installationServiceState, 0, len(names))
	present := 0
	for _, name := range names {
		state, err := r.service(name, levels)
		if err != nil {
			return nil, err
		}
		states = append(states, state)
		if state.load != "not-found" {
			present++
		}
	}
	if present == 0 {
		return nil, nil
	}
	if backend != "keep" || present != len(names) {
		return nil, errors.New("OpenRC compatibility service coexistence requires the complete stock inactive pair and the keep backend")
	}
	for _, state := range states {
		if state.active != "inactive" || state.enabled != "disabled" || state.runlevels != "" {
			return nil, errors.New("OpenRC compatibility services must remain inactive and disabled")
		}
	}
	if err := activationOpenRCCompatibilityNamespaces(r, levels, names); err != nil {
		return nil, err
	}
	required := map[string]string{"usr/sbin/xtables-nft-multi": "iptables"}
	modes := map[string]fs.FileMode{}
	for _, name := range names {
		definition := "etc/init.d/" + name
		configuration := "etc/conf.d/" + name
		for file, expected := range map[string]string{definition: activationIPTablesDefinitionSHA256, configuration: activationIPTablesConfigurationSHA256[name]} {
			wire, err := r.file(file, 64<<10)
			if err != nil || !activationOpenRCHashAllowed(string(wire), []string{expected}) {
				return nil, errors.Join(errors.New("OpenRC compatibility service definition or defaults require separate review"), err)
			}
			required[file] = "iptables-openrc"
		}
		modes[configuration] = 0644
		for _, prefix := range []string{"usr/local/etc/init.d/", "run/openrc/daemons/", "run/openrc/options/"} {
			if err := r.absent(prefix + name); err != nil {
				return nil, err
			}
		}
		for _, suffix := range []string{"", "-save", "-restore"} {
			linked, err := r.link("usr/sbin/"+name+suffix, "xtables-nft-multi")
			if err != nil || !linked {
				return nil, errors.Join(errors.New("OpenRC compatibility frontend requires the observed native nft-backed layout"), err)
			}
		}
	}
	for _, file := range []string{"etc/iptables/rules-save", "etc/iptables/rules6-save"} {
		if err := r.absent(file); err != nil {
			return nil, errors.New("retained compatibility firewall rules require separate review")
		}
	}
	versions, err := activationOpenRCPackageFilesWithModes(r, required, modes)
	if err != nil {
		return nil, err
	}
	if versions["iptables"] != versions["iptables-openrc"] {
		return nil, errors.New("OpenRC compatibility executable and service package provenance disagree")
	}
	switch versions["iptables"] {
	case "1.8.11-r1", "1.8.13-r0":
	default:
		return nil, errors.New("OpenRC compatibility package version requires separate review")
	}
	services := make([]activationHostService, 0, len(names))
	for _, name := range names {
		services = append(services, activationHostService{Name: name, Load: "loaded", Active: "inactive", Enabled: "disabled"})
	}
	return services, nil
}

// These exact BusyBox OpenRC definitions are retained without execution.
// Although the stock service is named crond, its selected executable path is
// occupied by Cronie. Native file provenance below and the capture's existing
// Cronie process-to-installed-inode proof must both succeed before acceptance.
const activationDormantCronDefinitionSHA256 = "9c7955d5227326ea4a1e55c225606e34d148a831cca3e05b23ad5c58f525c8e0"
const activationDormantCronConfigurationSHA256 = "d058d9ed0824f877b4e88158fe25d71ad76fca4b71542c4c6d7991ee2ecd20f8"

func activationOpenRCDormantCron(r *nativeOpenRCRead, backend string, levels []os.DirEntry) ([]activationHostService, error) {
	state, err := r.service("crond", levels)
	if err != nil {
		return nil, err
	}
	if err := activationOpenRCCompatibilityNamespaces(r, levels, []string{"crond"}); err != nil {
		return nil, err
	}
	for _, name := range []string{"usr/local/etc/init.d/crond", "run/openrc/daemons/crond", "run/openrc/options/crond"} {
		if err := r.absent(name); err != nil {
			return nil, err
		}
	}
	if state.load == "not-found" && state.active == "inactive" && state.enabled == "disabled" {
		for _, name := range []string{"etc/conf.d/crond", "run/crond.pid"} {
			if err := r.absent(name); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	if backend != "keep" || state.active != "inactive" || state.enabled != "disabled" || state.runlevels != "" {
		return nil, errors.New("OpenRC stock crond coexistence requires an inactive disabled service and the keep backend")
	}
	for name, digest := range map[string]string{
		"etc/init.d/crond": activationDormantCronDefinitionSHA256,
		"etc/conf.d/crond": activationDormantCronConfigurationSHA256,
	} {
		wire, err := r.file(name, 64<<10)
		if err != nil || !activationOpenRCHashAllowed(string(wire), []string{digest}) {
			return nil, errors.Join(errors.New("OpenRC stock crond definition or defaults require separate review"), err)
		}
	}
	versions, err := activationOpenRCPackageFilesWithModes(r, map[string]string{
		"etc/init.d/crond": "busybox-openrc",
		"etc/conf.d/crond": "busybox-openrc",
		"usr/sbin/crond":   "cronie",
	}, map[string]fs.FileMode{"etc/conf.d/crond": 0644})
	if err != nil {
		return nil, err
	}
	switch versions["busybox-openrc"] {
	case "1.37.0-r20", "1.37.0-r31":
	default:
		return nil, errors.New("OpenRC stock crond package version requires separate review")
	}
	// Cronie itself may retain this daemon pidfile in addition to OpenRC's
	// cronie.pid. Only the live provider observer can prove its held inode and
	// kernel lock; file presence alone does not identify the owning service.
	if _, err := r.file("run/crond.pid", 32); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return []activationHostService{{Name: "crond", Load: "loaded", Active: "inactive", Enabled: "disabled"}}, nil
}

func activationOpenRCCompatibilityNamespaces(r *nativeOpenRCRead, levels []os.DirEntry, names []string) error {
	directories := []string{"etc/init.d", "usr/local/etc/init.d", "etc/conf.d", "etc/runlevels", "run/openrc"}
	for _, level := range levels {
		directories = append(directories, "etc/runlevels/"+level.Name())
	}
	for _, state := range []string{"started", "stopped", "starting", "stopping", "inactive", "wasinactive", "failed", "crashed", "hotplugged", "exclusive", "daemons", "options"} {
		directories = append(directories, "run/openrc/"+state)
	}
	scheduled, err := r.entries("run/openrc/scheduled")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, dependency := range scheduled {
		if !dependency.IsDir() {
			return errors.New("OpenRC compatibility scheduling is ambiguous")
		}
		directories = append(directories, "run/openrc/scheduled/"+dependency.Name())
	}
	for _, directory := range directories {
		entries, err := r.entries(directory)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, entry := range entries {
			for _, name := range names {
				if strings.HasPrefix(entry.Name(), name+".") {
					return errors.New("OpenRC compatibility service variants require separate review")
				}
				if entry.Name() == name && directory != "etc/init.d" && directory != "etc/conf.d" {
					return errors.New("OpenRC dormant service has retained manager state or an override")
				}
			}
			if entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			if err := activationOpenRCCompatibilityAlias(r, path.Join(directory, entry.Name()), names); err != nil {
				return err
			}
		}
	}
	return nil
}

// Inspect only protected symlink identities, with no shell interpretation or
// executable lookup. Unresolved and cyclic chains remain ambiguous.
func activationOpenRCCompatibilityAlias(r *nativeOpenRCRead, relative string, names []string) error {
	for depth := 0; depth < 16; depth++ {
		for _, name := range names {
			if relative == "etc/init.d/"+name {
				return errors.New("OpenRC compatibility service aliases require separate review")
			}
		}
		info, held, err := r.entry(relative)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			closeErr := held.Close()
			if !r.trusted(info, false, false) {
				return errors.Join(errors.New("OpenRC compatibility alias has an unsupported endpoint"), closeErr)
			}
			if _, exists := r.proofs[relative]; !exists {
				r.proofs[relative] = nativeOpenRCProof{identity: info}
			}
			return closeErr
		}
		target, readErr := held.Readlink(path.Base(relative))
		closeErr := held.Close()
		if readErr != nil || closeErr != nil {
			return errors.Join(readErr, closeErr)
		}
		if linked, err := r.link(relative, target); err != nil || !linked {
			return errors.Join(errors.New("OpenRC compatibility namespace link changed"), err)
		}
		if strings.HasPrefix(target, "/") {
			relative = strings.TrimPrefix(path.Clean(target), "/")
		} else {
			relative = path.Clean(path.Join(path.Dir(relative), target))
		}
	}
	return errors.New("OpenRC compatibility alias chain exceeds its bound")
}
