//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func nativeUpdateReadCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("native update query requires a context")
	}
	switch name {
	case "/usr/bin/busctl":
		if !nativeUpdateBusctlReadArguments(args) {
			return nil, errors.New("native typed manager query is outside its read-only contract")
		}
	case "/usr/bin/dpkg-query", "/usr/bin/dpkg-deb", "/usr/bin/apt-mark", "/usr/bin/rpm", "/usr/bin/rpmkeys", "/usr/bin/dnf", "/usr/bin/yum", "/usr/bin/systemctl", "/usr/sbin/matchpathcon":
	default:
		return nil, errors.New("native update query tool is unsupported")
	}
	if err := validateResolvedFirewallExecutable(name); err != nil {
		return nil, err
	}
	command := exec.Command(name, args...) // #nosec G204 -- internal fixed query programs and validated native names only
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	stdout := qualificationBoundedBuffer{limit: 16 << 20}
	stderr := qualificationBoundedBuffer{limit: 64 << 10}
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := runQualificationProcessGroup(ctx, command)
	if stdout.overflow || stderr.overflow {
		return nil, errors.New("native update observation exceeds its bounded output")
	}
	if err != nil {
		return nil, fmt.Errorf("native update read-only %s observation failed: %w", path.Base(name), err)
	}
	if len(stderr.Bytes()) != 0 {
		return nil, fmt.Errorf("native update %s observation emitted unexpected diagnostics", path.Base(name))
	}
	return stdout.Bytes(), ctx.Err()
}

func nativeUpdateStableLines(raw []byte) ([]string, error) {
	if len(raw) == 0 || len(raw) > 16<<20 || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\x00\r") {
		return nil, errors.New("native update package observation is malformed")
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	sort.Strings(lines)
	for index, line := range lines {
		if line == "" || index > 0 && line == lines[index-1] {
			return nil, errors.New("native update package observation contains empty or duplicate rows")
		}
	}
	return lines, nil
}

func observeNativeUpdateDatabaseInputs(ctx context.Context, plan *nativePayloadObservationInputs, after bool) (string, string, error) {
	return observeNativeUpdateDatabaseWithReaderInputs(ctx, plan, after, nativeUpdateReadCommand)
}

func observeNativeUpdateDatabaseWithReader(ctx context.Context, plan *nativeUpdatePreparation, after bool, read func(context.Context, string, ...string) ([]byte, error)) (string, string, error) {
	return observeNativeUpdateDatabaseWithReaderInputs(ctx, nativeObservationInputsForUpdate(plan), after, read)
}

func observeNativeUpdateDatabaseWithReaderInputs(ctx context.Context, plan *nativePayloadObservationInputs, after bool, read func(context.Context, string, ...string) ([]byte, error)) (string, string, error) {
	if ctx == nil || plan == nil || read == nil || plan.Format != packageFormatDEB && plan.Format != packageFormatRPM {
		return "", "", errors.New("native database observation is incomplete")
	}
	if plan.Format == packageFormatRPM {
		return observeNativeRPMDatabase(ctx, plan, after)
	}
	var triggers string
	expected := plan.Source.Version
	if after {
		expected = plan.Candidate.Version
	}
	var raw, reasons []byte
	var err error
	if plan.Format == packageFormatDEB {
		if err := nativeUpdateDEBSelectedRegistration(ctx, plan.PackageName, expected, read); err != nil {
			return "", "", err
		}
		raw, err = read(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${Package}\t${db:Status-Status}\t${Version}\t${Architecture}\n")
		if err == nil {
			reasons, err = read(ctx, "/usr/bin/apt-mark", "showauto")
			if err == nil {
				var holds []byte
				holds, err = read(ctx, "/usr/bin/apt-mark", "showhold")
				if err == nil {
					autoRows := strings.Split(strings.TrimSuffix(string(reasons), "\n"), "\n")
					holdRows := strings.Split(strings.TrimSuffix(string(holds), "\n"), "\n")
					reasons = nil
					for _, row := range autoRows {
						if row != "" {
							reasons = append(reasons, []byte("automatic\t"+row+"\n")...)
						}
					}
					for _, row := range holdRows {
						if row != "" {
							reasons = append(reasons, []byte("hold\t"+row+"\n")...)
						}
					}
				}
			}
		}
	}
	if err != nil {
		return "", "", err
	}
	rows, err := nativeUpdateStableLines(raw)
	if err != nil {
		return "", "", err
	}
	selected := 0
	unrelated := make([]string, 0, len(rows))
	version := strings.TrimPrefix(expected, "v")
	architecture := "amd64"
	if plan.Format == packageFormatRPM {
		version += "-1"
		architecture = "x86_64"
	}
	for _, row := range rows {
		fields := strings.Split(row, "\t")
		if len(fields) != 4 {
			return "", "", errors.New("native update database row is ambiguous")
		}
		if fields[0] == plan.PackageName {
			selected++
			if fields[1] != "installed" || fields[2] != version || fields[3] != architecture {
				return "", "", errors.New("native update selected registration differs from authenticated artifact")
			}
		} else {
			if validNativeProductPackageName(fields[0]) {
				return "", "", errors.New("native update refuses a second product identity")
			}
			unrelated = append(unrelated, row)
		}
	}
	if selected != 1 {
		return "", "", errors.New("native update requires exactly one fully installed selected package")
	}
	if plan.Format == packageFormatRPM {
		reasons, err = nativeUpdateRPMReasons(reasons, rows, plan.PackageName, version)
		if err != nil {
			return "", "", err
		}
	}
	if len(reasons) > 0 {
		rows, err = nativeUpdateStableLines(reasons)
		if err != nil {
			return "", "", err
		}
		reasons = []byte(strings.Join(rows, "\n") + "\n")
	}
	if plan.Format == packageFormatDEB {
		triggers, err = observeNativeUpdateTriggersInputs(ctx, plan)
		if err != nil {
			return "", "", err
		}
	}
	return apkTransitionDigest([]byte(strings.Join(unrelated, "\n") + "\ntriggers=" + triggers + "\n")), apkTransitionDigest(reasons), ctx.Err()
}

func observeNativeUpdateAdministrator(ctx context.Context, plan *nativeUpdatePreparation, after, during bool) (_ string, result error) {
	return observeNativeUpdateAdministratorInputs(ctx, nativeObservationInputsForUpdate(plan), after, during)
}

var nativeUpdateAdministratorTrees = []string{"etc/syswarden", "var/lib/syswarden/activation", "etc/ssh", "etc/systemd/system", "run/systemd/system", "etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "etc/nftables.d", "etc/wireguard", "etc/sysctl.d", "etc/apt", "etc/dpkg", "etc/dnf", "etc/yum", "etc/yum.repos.d"}
var nativeUpdateAdministratorFiles = []string{"opt/syswarden/syswarden-auto.conf", "opt/syswarden/syswarden-auto.conf.migration_backup", "opt/syswarden/syswarden-auto.conf.migration_backup.migrated", "opt/syswarden/syswarden-auto.conf.bak", "var/lib/syswarden/removal-in-progress-v1", "var/lib/syswarden/removed-awaiting-purge-v1", "var/lib/.syswarden-removal-finalizing-v1", "etc/crontab", "etc/anacrontab", "etc/nftables.conf", "etc/sysctl.conf", "etc/selinux/config", "etc/yum.conf", "proc/sys/net/ipv4/ip_forward", "proc/sys/net/ipv4/conf/all/rp_filter", "proc/sys/net/ipv4/conf/default/rp_filter", "proc/sys/net/ipv6/conf/all/forwarding"}

// AlmaLinux provides /etc/yum.conf as a relative compatibility link to DNF.
func observeNativeRPMYumConfig(r *nativeOpenRCRead) error {
	const name = "etc/yum.conf"
	before, parent, err := r.entry(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := parent.Close(); err != nil {
		return err
	}
	if before.Mode()&os.ModeSymlink == 0 {
		_, err = r.file(name, 1<<20)
		return err
	}
	found, err := r.link(name, "dnf/dnf.conf")
	if err != nil || !found {
		return errors.Join(errors.New("RPM YUM compatibility link changed"), err)
	}
	original := r.proofs[name]
	if _, err := r.file("etc/dnf/dnf.conf", 1<<20); err != nil {
		return err
	}
	found, err = r.link(name, "dnf/dnf.conf")
	if err != nil || !found || !sameWireGuardDefinitionIdentity(original.identity, r.proofs[name].identity) {
		return errors.Join(errors.New("RPM YUM compatibility link changed while observing its DNF configuration"), err)
	}
	return nil
}

func observeNativeUpdateAdministratorInputs(ctx context.Context, plan *nativePayloadObservationInputs, after, during bool) (_ string, result error) {
	if ctx == nil || plan == nil {
		return "", errors.New("native update administrator observation is incomplete")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	remaining := nativeOpenRCInventoryLimit
	observeFile := reader.observeTreeFile
	if plan.Format == packageFormatDEB {
		feed := &nativeDEBFeedObservation{reader: reader}
		observeFile = feed.observeAdministratorFile
	}
	for _, name := range nativeUpdateAdministratorTrees {
		if err := captureNativeActiveTreeFiles(ctx, reader, name, 0, &remaining, observeFile); err != nil {
			return "", err
		}
	}
	if err := captureNativeUpdateCronSpool(ctx, reader); err != nil {
		return "", err
	}
	for _, name := range nativeUpdateAdministratorFiles {
		if plan.Format == packageFormatRPM && name == "etc/yum.conf" {
			if err := observeNativeRPMYumConfig(reader); err != nil {
				return "", err
			}
			continue
		}
		if _, err := reader.file(name, 1<<20); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	if err := normalizeNativeUpdateAdmissionProofsInputs(plan, after, during, reader.proofs); err != nil {
		return "", err
	}
	return activationOpenRCProofDigest(reader.proofs)
}

func observeNativeUpdateHostInputs(ctx context.Context, plan *nativePayloadObservationInputs, nft func(context.Context) (string, error)) (string, *apkNativeProcess, []nativeUpdateUnitDefinition, []string, error) {
	witness, core, pending, err := captureNativeUpdateHostWitnessInputs(ctx, plan, nft)
	if err != nil {
		return "", nil, nil, nil, err
	}
	digest, err := witness.digest()
	return digest, core, witness.Definitions, pending, errors.Join(err, ctx.Err())
}

func captureNativeUpdateHostWitness(ctx context.Context, plan *nativeUpdatePreparation, nft func(context.Context) (string, error)) (nativeUpdateHostWitness, *apkNativeProcess, []string, error) {
	return captureNativeUpdateHostWitnessInputs(ctx, nativeObservationInputsForUpdate(plan), nft)
}

func captureNativeUpdateHostWitnessInputs(ctx context.Context, plan *nativePayloadObservationInputs, nft func(context.Context) (string, error)) (nativeUpdateHostWitness, *apkNativeProcess, []string, error) {
	if ctx == nil || nft == nil || plan == nil || (plan.Mode != "active" && plan.Mode != "inactive") {
		return nativeUpdateHostWitness{}, nil, nil, errors.New("native host preservation mode is incomplete")
	}
	mode := plan.Mode
	if err := requireActivationServiceManager(false, classifyServiceManagerRuntime); err != nil {
		return nativeUpdateHostWitness{}, nil, nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	kernel, err := captureNativeInactiveKernel(ctx)
	if err != nil {
		return nativeUpdateHostWitness{}, nil, nil, err
	}
	states := map[string]string{}
	var definitions []nativeUpdateUnitDefinition
	var reloadPending []string
	for _, unit := range []string{"syswarden-core.service", "syswarden-firewall.service", "nftables.service", "firewalld.service", "iptables.service", "ip6tables.service", "cron.service", "crond.service"} {
		loaded, definition, pending, err := observeNativeUpdateUnitInputs(ctx, plan, unit)
		if err != nil {
			return nativeUpdateHostWitness{}, nil, nil, err
		}
		states[unit] = loaded
		if definition != nil {
			definitions = append(definitions, *definition)
		}
		if pending {
			reloadPending = append(reloadPending, unit)
		}
		if strings.HasPrefix(unit, "syswarden-") {
			if mode == "active" && !strings.Contains(loaded, "ActiveState=active\n") {
				return nativeUpdateHostWitness{}, nil, nil, errors.New("active native mode requires both existing product services active")
			}
			if mode == "inactive" && (!strings.Contains(loaded, "ActiveState=inactive\n") || strings.Contains(loaded, "UnitFileState=enabled\n")) {
				return nativeUpdateHostWitness{}, nil, nil, errors.New("inactive native mode refuses active or enabled product services")
			}
		}
	}
	var core *apkNativeProcess
	if mode == "active" {
		raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--value", "syswarden-core.service")
		if err != nil {
			return nativeUpdateHostWitness{}, nil, nil, err
		}
		pid, err := strconv.Atoi(strings.TrimSuffix(string(raw), "\n"))
		if err != nil || pid <= 1 {
			return nativeUpdateHostWitness{}, nil, nil, errors.New("native update core MainPID is unavailable")
		}
		process, err := observeAPKNativeProcess(ctx, pid)
		if err != nil {
			return nativeUpdateHostWitness{}, nil, nil, err
		}
		core = &process
	} else {
		scanner := productionFirewallRemovalProcessScanner()
		if plan.historical != nil {
			check := withHistoricalNativeObservation(ctx, plan.historical)
			scanner.validateCLI = historicalNativeProcessInventoryValidator(check, scanner.validateCLI)
		}
		scanner.rejectCore = true
		scanner.inspectAllUsers = true
		if err := scanner.scan(); err != nil {
			return nativeUpdateHostWitness{}, nil, nil, err
		}
	}
	firewall, err := nft(ctx)
	if err != nil || !validSHA256(firewall) {
		return nativeUpdateHostWitness{}, nil, nil, errors.Join(errors.New("native update firewall observation is incomplete"), err)
	}
	interfaces, err := nativeActiveInterfaces()
	if err != nil {
		return nativeUpdateHostWitness{}, nil, nil, err
	}
	confirmed, err := captureNativeInactiveKernel(ctx)
	if err != nil || !reflect.DeepEqual(kernel, confirmed) {
		return nativeUpdateHostWitness{}, nil, nil, errors.Join(errors.New("native update kernel context changed"), err)
	}
	witness := nativeUpdateHostWitness{states, definitions, firewall, kernel, interfaces}
	sort.Strings(reloadPending)
	return witness, core, reloadPending, ctx.Err()
}

func nativeUpdateArchiveMember(archive nativeUpdateArchive, name string) (nativeUpdateMember, bool) {
	for _, member := range archive.Members {
		if member.Path == name {
			return member, true
		}
	}
	return nativeUpdateMember{}, false
}

func attestNativeUpdateObservation(original, current nativeUpdateObservation, mode string, after bool) error {
	if err := attestNativeUpdateUnitEvidence(original, current, after); err != nil {
		return err
	}
	for _, witness := range []struct{ before, after, failure string }{
		{original.HostSHA256, current.HostSHA256, "native update changed independently retained host protection"},
		{original.AdministratorSHA256, current.AdministratorSHA256, "native update changed independently retained administrator state"},
		{original.PackagesSHA256, current.PackagesSHA256, "native update changed independently retained package registrations"},
		{original.ReasonsSHA256, current.ReasonsSHA256, "native update changed independently retained dependency reasons"},
		{original.PayloadMetadataSHA256, current.PayloadMetadataSHA256, "native update changed original payload ancestry or administrator attributes"},
	} {
		if !validSHA256(witness.before) || witness.before != witness.after {
			return errors.New(witness.failure)
		}
	}
	if original.BuildIDUnrelatedSHA256 != current.BuildIDUnrelatedSHA256 || original.BuildIDUnrelatedSHA256 != "" && !validSHA256(original.BuildIDUnrelatedSHA256) {
		return errors.New("native update changed unrelated shared build-ID state")
	}
	if !validSHA256(current.SourcePayloadSHA256) || !validSHA256(current.NativeScriptsSHA256) {
		return errors.New("native update payload observation is incomplete")
	}
	if !after && (original.SourcePayloadSHA256 != current.SourcePayloadSHA256 || original.NativeScriptsSHA256 != current.NativeScriptsSHA256) {
		return errors.New("native update source ownership changed after review")
	}
	if mode == "inactive" {
		if original.Core != nil || current.Core != nil {
			return errors.New("inactive native update acquired running-core evidence")
		}
	} else if mode == "active" {
		if original.Core == nil || current.Core == nil {
			return errors.New("active native update lost its original process")
		}
		before := nativeActiveProtection{Schema: nativeActiveProtectionSchema, HostSHA256: original.HostSHA256, Core: *original.Core}
		now := nativeActiveProtection{Schema: nativeActiveProtectionSchema, HostSHA256: current.HostSHA256, Core: *current.Core}
		if err := attestNativeActiveProtection(&before, &now, after); err != nil {
			return err
		}
	} else {
		return errors.New("native update preservation mode is invalid")
	}
	return nil
}

func captureNativeUpdatePayloadInputs(ctx context.Context, plan *nativePayloadObservationInputs, after bool) (string, string, string, error) {
	return captureNativeUpdatePayloadWithInputs(ctx, plan, after, true)
}

func captureNativeUpdatePayloadWith(ctx context.Context, plan *nativeUpdatePreparation, after, nativeOwnership bool) (_, _, _ string, result error) {
	return captureNativeUpdatePayloadWithInputs(ctx, nativeObservationInputsForUpdate(plan), after, nativeOwnership)
}

func captureNativeUpdatePayloadWithInputs(ctx context.Context, plan *nativePayloadObservationInputs, after, nativeOwnership bool) (_, _, _ string, result error) {
	omitted, err := nativeDEBOmittedParents(plan.Format, plan.Source.Archive, plan.Candidate.Archive)
	if err != nil {
		return "", "", "", err
	}
	archive := plan.Source.Archive
	if after {
		archive = plan.Candidate.Archive
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", "", "", err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	// Absence checks have their own proof map so newly required shared ancestry
	// does not enter the comparison of original payload directory identities.
	added := &nativeOpenRCRead{host: reader.host, root: root, proofs: map[string]nativeOpenRCProof{}}
	if !after {
		if err := verifyNativeUpdateAddedDestinationsInputs(ctx, plan, added); err != nil {
			return "", "", "", err
		}
	} else if err := verifyNativeUpdateAddedDirectoryMembershipInputs(ctx, plan, added); err != nil {
		return "", "", "", err
	}
	volume, err := rpmRescueObservationDevice(plan.Mode)
	if err != nil {
		return "", "", "", err
	}
	var observations []nativeUpdateObservedMember
	attributes := map[string]string{}
	members := archive.Members
	if after && len(omitted) != 0 {
		// Observe the released ancestors exactly as before. They are outside
		// the candidate's native ownership and its payload digest.
		members = append(slices.Clone(members), omitted...)
	}
	for index, member := range members {
		if err := ctx.Err(); err != nil {
			return "", "", "", err
		}
		before, parent, err := reader.entry(member.Path)
		if err != nil {
			return "", "", "", err
		}
		status, ok := before.Sys().(*syscall.Stat_t)
		if !ok {
			return "", "", "", errors.Join(errors.New("native update payload metadata unavailable"), parent.Close())
		}
		identity := apkTransitionStat(status)
		physical := identity
		identity.Device, err = rpmRescueObservedDevice(identity.Device, volume)
		if err != nil {
			return "", "", "", err
		}
		if !after && member.Path == qualificationPackageCLIPath && plan.historical != nil {
			identity, err = normalizeNativeHistoricalPayload(plan.historical, identity)
			if err != nil {
				return "", "", "", errors.Join(err, parent.Close())
			}
		}
		if status.Uid != 0 || status.Gid != 0 || int64(identity.Mode&07777) != member.Mode {
			return "", "", "", errors.Join(errors.New("native update refuses administrator-modified payload ownership or permissions"), parent.Close())
		}
		attribute, err := nativeUpdatePathAttributes(ctx, parent, path.Base(member.Path), "/"+member.Path)
		if err != nil {
			return "", "", "", errors.Join(err, parent.Close())
		}
		if _, original := nativeUpdateArchiveMember(plan.Source.Archive, member.Path); original && nativeUpdateBuildIDKind(member.Path) == "" {
			attributes[member.Path] = attribute
		}
		switch member.Kind {
		case "directory":
			if !before.IsDir() {
				err = errors.New("native update payload directory was replaced")
			}
		case "symlink":
			var target string
			target, err = parent.Readlink(path.Base(member.Path))
			if err == nil && (before.Mode()&os.ModeSymlink == 0 || status.Nlink != 1 || target != member.Target) {
				err = errors.New("native update launcher ownership changed")
			}
		case "file":
			if !before.Mode().IsRegular() || status.Nlink != 1 || status.Size != member.Size {
				err = errors.New("native update payload has modified type, length or hardlink ownership")
				break
			}
			var file *os.File
			file, err = parent.OpenFile(path.Base(member.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err == nil {
				opened, e := file.Stat()
				if e != nil || !os.SameFile(before, opened) {
					err = errors.New("native update payload changed while opening")
				} else {
					digest := sha256.New()
					var n int64
					var copyErr error
					n, copyErr = io.Copy(digest, io.LimitReader(file, member.Size+1))
					err = errors.Join(err, copyErr)
					if err == nil && (n != member.Size || hex.EncodeToString(digest.Sum(nil)) != member.SHA256) {
						err = errors.New("native update refuses modified immutable payload bytes")
					}
				}
				err = errors.Join(err, file.Close())
			}
		default:
			err = errors.New("native update payload kind has no contract")
		}
		current, recheck := parent.Lstat(path.Base(member.Path))
		if recheck != nil || apkTransitionStat(current.Sys().(*syscall.Stat_t)) != physical {
			err = errors.Join(err, errors.New("native update payload changed during verification"))
		}
		err = errors.Join(err, parent.Close())
		if err != nil {
			return "", "", "", err
		}
		if nativeOwnership && member.Kind != "directory" {
			for _, suffix := range []string{".dpkg-new", ".dpkg-old", ".dpkg-tmp", ".rpmnew", ".rpmsave", ".rpmorig"} {
				if _, err := root.Lstat(member.Path + suffix); !errors.Is(err, fs.ErrNotExist) {
					return "", "", "", errors.New("native update preserves an ambiguous package temporary or administrator file")
				}
			}
		}
		if member.Kind != "directory" && nativeOwnership {
			var owner []byte
			if plan.Format == packageFormatDEB {
				owner, err = nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--search", "/"+member.Path)
				if err == nil && string(owner) != plan.PackageName+": /"+member.Path+"\n" {
					err = errors.New("native update payload has ambiguous dpkg ownership")
				}
			} else {
				err = attestNativeRPMFileOwner(plan, after, "/"+member.Path)
			}
			if err != nil {
				return "", "", "", err
			}
		}
		if index < len(archive.Members) {
			observations = append(observations, nativeUpdateObservedMember{member, identity})
		}
	}
	raw, err := json.Marshal(observations)
	if err != nil {
		return "", "", "", err
	}
	parentProofs, err := nativeUpdatePayloadParentProofsInputs(plan, after, reader.proofs)
	if err != nil {
		return "", "", "", err
	}
	if len(omitted) != 0 {
		if err := nativeDEBSharedRootProof(ctx, root, parentProofs, attributes); err != nil {
			return "", "", "", err
		}
	}
	parents, err := activationOpenRCProofDigestOnVolume(parentProofs, volume)
	if err != nil {
		return "", "", "", err
	}
	metadata, err := json.Marshal(struct {
		Parents    string
		Attributes map[string]string
	}{parents, attributes})
	if err != nil {
		return "", "", "", err
	}
	metadataSHA := apkTransitionDigest(metadata)
	if !nativeOwnership {
		return apkTransitionDigest(raw), apkTransitionDigest([]byte("native-hook-payload-only")), metadataSHA, ctx.Err()
	}
	scriptSHA, err := observeNativeInstalledScripts(reader, plan, after, archive.Scripts)
	if err != nil {
		return "", "", "", err
	}
	return apkTransitionDigest(raw), scriptSHA, metadataSHA, ctx.Err()
}

func observeNativeInstalledScripts(reader *nativeOpenRCRead, plan *nativePayloadObservationInputs, after bool, declared []nativeUpdateScript) (string, error) {
	if plan.Format == packageFormatDEB {
		missing := undeclaredDEBScriptNames(declared)
		if len(missing) != 0 {
			return nativeDEBInstalledScriptProof(reader, plan.PackageName, declared, missing)
		}
	}
	scripts := make([]nativeUpdateScript, 0, 4)
	for _, script := range declared {
		var actual []byte
		var err error
		if plan.Format == packageFormatDEB {
			actual, err = reader.file("var/lib/dpkg/info/"+plan.PackageName+"."+script.Name, maximumAPKLifecycleScriptBytes)
		} else {
			actual, err = nativeRPMInstalledScript(plan, after, script.Name)
		}
		if err != nil {
			return "", err
		}
		observed := nativeUpdateScript{script.Name, int64(len(actual)), apkTransitionDigest(actual)}
		if observed != script {
			return "", errors.New("native update refuses modified installed lifecycle scripts")
		}
		scripts = append(scripts, observed)
	}
	scriptRaw, err := json.Marshal(scripts)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(scriptRaw), nil
}

func undeclaredDEBScriptNames(declared []nativeUpdateScript) []string {
	var missing []string
	for _, name := range nativeMaintainerScriptNames() {
		if !slices.ContainsFunc(declared, func(script nativeUpdateScript) bool { return script.Name == name }) {
			missing = append(missing, name)
		}
	}
	return missing
}

// Keep physical identities local to this observation. Reinstall can replace
// an inode while preserving the authenticated script contents and absences.
func nativeDEBInstalledScriptProof(reader *nativeOpenRCRead, packageName string, declared []nativeUpdateScript, missing []string) (_ string, result error) {
	if !validNativeProductPackageName(packageName) {
		return "", errors.New("invalid Debian package for installed script observation")
	}
	const directory = "var/lib/dpkg/info"
	info, err := reader.directory(directory)
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, info.Close()) }()
	original := reader.proofs[directory+"/"]
	local := &nativeOpenRCRead{host: reader.host, root: info, proofs: map[string]nativeOpenRCProof{}, bytes: reader.bytes}
	for _, script := range declared {
		content, err := local.file(packageName+"."+script.Name, maximumAPKLifecycleScriptBytes)
		if err != nil {
			return "", err
		}
		if int64(len(content)) != script.Size || apkTransitionDigest(content) != script.SHA256 {
			return "", errors.New("native update refuses modified installed lifecycle scripts")
		}
	}
	for _, phase := range missing {
		name := packageName + "." + phase
		if err := local.absent(name); err != nil {
			return "", fmt.Errorf("cannot confirm absence of undeclared Debian maintainer script %s: %w", name, err)
		}
	}
	if err := revalidateDEBScriptDirectory(reader, original); err != nil {
		return "", err
	}
	absent := make([]string, 0, len(missing))
	for name, proof := range local.proofs {
		if proof.identity == nil {
			absent = append(absent, name)
		}
	}
	slices.Sort(absent)
	if len(absent) != len(missing) {
		return "", errors.New("incomplete Debian maintainer script absence evidence")
	}
	raw, err := json.Marshal(struct {
		Scripts []nativeUpdateScript `json:"scripts"`
		Absent  []string             `json:"absent"`
	}{declared, absent})
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func revalidateDEBScriptDirectory(reader *nativeOpenRCRead, original nativeOpenRCProof) (result error) {
	const directory = "var/lib/dpkg/info"
	named, err := reader.directory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, named.Close()) }()
	if !sameWireGuardDefinitionIdentity(original.identity, reader.proofs[directory+"/"].identity) {
		return errors.New("Debian maintainer script directory changed during observation")
	}
	return nil
}

// Package replacement must not strip administrator ACLs or capabilities. A
// native SELinux label is admissible only when it equals the installed policy's
// default for this exact immutable path; no policy or label is changed here.
func nativeUpdatePathAttributes(ctx context.Context, parent *os.Root, name, absolute string) (_ string, result error) {
	directory, err := parent.Open(".")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	// The fixed procfs descriptor link names the pinned parent, and L* queries
	// inspect the final link itself. No package-provided symlink is followed.
	protected := fmt.Sprintf("/proc/self/fd/%d/%s", directory.Fd(), name)
	count, err := unix.Llistxattr(protected, nil)
	if errors.Is(err, unix.ENOTSUP) {
		return apkTransitionDigest(nil), nil
	}
	if err != nil {
		return "", err
	}
	if count == 0 {
		return apkTransitionDigest(nil), nil
	}
	if count < 0 || count > 8192 {
		return "", errors.New("native payload attributes exceed their bound")
	}
	names := make([]byte, count)
	n, err := unix.Llistxattr(protected, names)
	if err != nil || n != count {
		return "", errors.New("native payload attributes changed during inventory")
	}
	if string(names) != "security.selinux\x00" {
		return "", errors.New("native payload has administrator ACLs, capabilities or unknown attributes; preserve it for separate recovery")
	}
	size, err := unix.Lgetxattr(protected, "security.selinux", nil)
	if err != nil || size <= 0 || size > 4096 {
		return "", errors.New("native SELinux label is unavailable")
	}
	label := make([]byte, size)
	n, err = unix.Lgetxattr(protected, "security.selinux", label)
	if err != nil || n != size {
		return "", errors.New("native SELinux label changed")
	}
	if err := attestNativeDefaultSELinuxLabel(ctx, absolute, label); err != nil {
		return "", err
	}
	return apkTransitionDigest(label), ctx.Err()
}

func attestNativeDefaultSELinuxLabel(ctx context.Context, absolute string, label []byte) error {
	expected, err := nativeUpdateReadCommand(ctx, "/usr/sbin/matchpathcon", "-n", absolute)
	if err != nil {
		return err
	}
	if strings.TrimSuffix(string(label), "\x00") != strings.TrimSuffix(string(expected), "\n") {
		return errors.New("native payload has a nondefault administrator SELinux label")
	}
	return ctx.Err()
}
