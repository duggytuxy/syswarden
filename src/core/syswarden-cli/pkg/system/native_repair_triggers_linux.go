//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"regexp"
	"strings"
)

const nativeRepairTriggerQueueFormat = "--showformat=${binary:Package}\t${db:Status-Status}\t${Triggers-Pending}\t${Triggers-Awaited}\n"

var nativeRepairBinaryPackageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$`)

// dpkg incorporates trigger work into individual package records. Unincorp can
// already be empty when a foreign postinst is still scheduled for execution.
func attestNativeRepairTriggerQueue(ctx context.Context, inputs *nativePayloadObservationInputs) (result error) {
	selected := inputs.PackageName
	raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg", "--show", nativeRepairTriggerQueueFormat)
	if err != nil {
		return err
	}
	if err := validateNativeRepairTriggerQueue(raw, selected); err != nil {
		return err
	}
	listed, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg", "--listfiles", selected)
	if err != nil {
		return err
	}
	if err := validateNativeRepairInstalledPaths(listed, inputs.Source.Archive); err != nil {
		return err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	return attestNativeRepairInstalledTriggers(reader, selected)
}

func validateNativeRepairTriggerQueue(raw []byte, selected string) error {
	rows, err := nativeUpdateStableLines(raw)
	if err != nil {
		return err
	}
	found := false
	previous := ""
	for _, row := range rows {
		fields := strings.Split(row, "\t")
		if len(fields) != 4 || !nativeRepairBinaryPackageName.MatchString(fields[0]) || fields[0] == previous {
			return errors.New("native repair dpkg trigger inventory is ambiguous")
		}
		previous = fields[0]
		if fields[2] != "" || fields[3] != "" {
			return errors.New("native repair refuses pending or awaited dpkg triggers")
		}
		switch fields[1] {
		case "triggers-pending", "triggers-awaited":
			return errors.New("native repair refuses pending or awaited dpkg triggers")
		case "installed", "not-installed", "config-files", "half-installed", "unpacked", "half-configured":
		default:
			return errors.New("native repair dpkg trigger inventory contains an unknown package state")
		}
		name, architecture, qualified := strings.Cut(fields[0], ":")
		if name == selected {
			if found || (qualified && architecture != "amd64") || fields[1] != "installed" {
				return errors.New("native repair dpkg trigger inventory requires the unique installed product")
			}
			found = true
		}
	}
	if !found {
		return errors.New("native repair dpkg trigger inventory lacks the selected product")
	}
	return nil
}

// A registered old-only file can activate a trigger during unpack even if
// the new archive has no such path. dpkg may also list the root marker and
// shared ancestors of archive members, whose trigger interests are already
// covered by the member paths.
func validateNativeRepairInstalledPaths(raw []byte, archive nativeUpdateArchive) error {
	rows, err := nativeUpdateStableLines(raw)
	if err != nil {
		return err
	}
	required := make(map[string]bool, len(archive.Members))
	parents := map[string]bool{"/.": true}
	for _, member := range archive.Members {
		full := "/" + member.Path
		required[full] = true
		for dir := path.Dir(full); dir != "/"; dir = path.Dir(dir) {
			parents[dir] = true
		}
	}
	for _, row := range rows {
		if required[row] {
			delete(required, row)
			continue
		}
		if !parents[row] {
			return errors.New("native repair refuses a registered dpkg path outside the authenticated archive")
		}
	}
	if len(required) != 0 {
		return errors.New("native repair dpkg file list omits an authenticated archive member")
	}
	return nil
}

// Unpack activates trigger declarations from both the installed package and
// the new archive. The authenticated repair archive contains no triggers file.
func attestNativeRepairInstalledTriggers(reader *nativeOpenRCRead, selected string) (result error) {
	if !validNativeProductPackageName(selected) {
		return errors.New("native repair trigger observation requires a known product")
	}
	dir, err := reader.directory("var/lib/dpkg/info")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	for _, suffix := range []string{".triggers", ":amd64.triggers"} {
		_, err := dir.Lstat(selected + suffix)
		if err == nil {
			return errors.New("native repair refuses an unreviewed installed package trigger declaration")
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Recheck native configuration, matching file interests and incorporated work
// before starting dpkg and in its pre-invoke admission before package scripts.
func attestNativeRepairDispatchInputs(ctx context.Context, inputs *nativePayloadObservationInputs) error {
	if inputs == nil {
		return errors.New("native repair requires authenticated dispatch inputs")
	}
	if err := attestNativePayloadDPKGConfiguration(ctx, inputs.Source.Archive); err != nil {
		return err
	}
	if _, err := observeNativeUpdateTriggersInputs(ctx, inputs); err != nil {
		return err
	}
	return attestNativeRepairTriggerQueue(ctx, inputs)
}
