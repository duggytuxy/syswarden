//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const nativeRemovalAdmissionPath = "etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission"
const nativeRemovalAdmissionConfiguration = "pre-invoke=if test ! -e /opt/syswarden/bin/syswarden-cli && test ! -L /opt/syswarden/bin/syswarden-cli; then :; else /opt/syswarden/bin/syswarden-cli internal-native-removal-admission; fi\n"
const nativeDEBRegistrationFormat = "--showformat=${Package}\t${Status}\t${Version}\t${Architecture}\n"

type nativeDEBRegistration struct {
	Name, Selection, Flag, State, Version, Architecture string
}

// Retain selection, error flag and actual installation state independently.
// A requested deinstall/purge selection is not a half-configured package.
func parseNativeDEBRegistration(raw []byte, name string) (nativeDEBRegistration, error) {
	var empty nativeDEBRegistration
	if !validNativeProductPackageName(name) || len(raw) == 0 || len(raw) > 4096 || bytes.ContainsAny(raw, "\x00\r") || bytes.Count(raw, []byte("\n")) != 1 || raw[len(raw)-1] != '\n' {
		return empty, errors.New("native selected registration is incomplete")
	}
	fields := strings.Split(string(raw[:len(raw)-1]), "\t")
	if len(fields) != 4 || fields[0] != name || fields[2] == "" || len(fields[2]) > 128 || fields[3] != "amd64" {
		return empty, errors.New("native selected registration identity is ambiguous")
	}
	status := strings.Split(fields[1], " ")
	if len(status) != 3 {
		return empty, errors.New("native selected registration status is ambiguous")
	}
	switch status[0] {
	case "install", "hold", "deinstall", "purge", "unknown":
	default:
		return empty, errors.New("native selection is unsupported")
	}
	switch status[1] {
	case "ok", "reinstreq":
	default:
		return empty, errors.New("native error flag is unsupported")
	}
	switch status[2] {
	case "not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed":
	default:
		return empty, errors.New("native package state is unsupported")
	}
	for _, value := range fields[2] {
		if !(value >= '0' && value <= '9' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || strings.ContainsRune(".+:~-", value)) {
			return empty, errors.New("native package version is malformed")
		}
	}
	if fields[2][0] < '0' || fields[2][0] > '9' {
		return empty, errors.New("native package version is malformed")
	}
	return nativeDEBRegistration{name, status[0], status[1], status[2], fields[2], fields[3]}, nil
}

// This selector grants no removal authority. Unsupported product invocations
// refuse; unrelated dpkg operations do not inspect or change SYSwarden state.
func nativeRemovalAdmissionSelection(arguments []string) (string, bool, error) {
	if len(arguments) < 2 || len(arguments) > 4096 {
		return "", false, errors.New("native invocation is incomplete")
	}
	action, selected, pending, redirected := "", "", false, false
	for index := 1; index < len(arguments); index++ {
		arg := arguments[index]
		switch arg {
		case "--status-fd", "--status-logger", "--log", "--pre-invoke", "--post-invoke", "--ignore-depends", "--debug", "-D":
			if index+1 >= len(arguments) {
				return "", false, errors.New("native option value is missing")
			}
			index++
			continue
		}
		switch arg {
		case "-r", "--remove":
			if action != "" {
				return "", false, errors.New("native removal action is ambiguous")
			}
			action = "remove"
		case "-P", "--purge":
			if action != "" {
				return "", false, errors.New("native removal action is ambiguous")
			}
			action = "purge"
		case "-a", "--pending":
			pending = true
		}
		for _, name := range nativeProductPackageNames {
			if arg == name || arg == name+":amd64" {
				if selected != "" {
					return "", false, errors.New("native removal selects multiple product identities")
				}
				selected = name
			}
		}
		for _, option := range []string{"--root", "--admindir", "--instdir", "--force-script-chrootless", "--force-not-root"} {
			if arg == option || strings.HasPrefix(arg, option+"=") {
				redirected = true
			}
		}
		if strings.HasPrefix(arg, "-R") || strings.HasPrefix(arg, "--recursive") {
			redirected = true
		}
	}
	if action == "" || selected == "" && !pending {
		return "", false, nil
	}
	if redirected {
		return "", false, errors.New("native product removal requires the original host package database")
	}
	if pending {
		return "", true, nil
	}
	return selected, false, nil
}

func nativeRemovalAdmissionWith(ctx context.Context, arguments []string, read func(context.Context, string, ...string) ([]byte, error), preflight func() error) error {
	if ctx == nil || read == nil || preflight == nil {
		return errors.New("native removal admission is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	selected, pending, err := nativeRemovalAdmissionSelection(arguments)
	if err != nil || selected == "" && !pending {
		return err
	}
	raw, err := read(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat)
	if err != nil {
		return err
	}
	var registrations []nativeDEBRegistration
	for _, row := range bytes.SplitAfter(raw, []byte("\n")) {
		name, _, _ := strings.Cut(string(row), "\t")
		if !validNativeProductPackageName(name) {
			continue
		}
		value, err := parseNativeDEBRegistration(row, name)
		if err != nil {
			return err
		}
		if value.State != "not-installed" && value.State != "config-files" {
			registrations = append(registrations, value)
		}
	}
	if pending {
		for _, value := range registrations {
			if value.Selection == "deinstall" || value.Selection == "purge" {
				if selected != "" {
					return errors.New("pending native removal selects multiple product identities")
				}
				selected = value.Name
			}
		}
		if selected == "" {
			return nil
		}
	}
	if len(registrations) != 1 || registrations[0].Name != selected || registrations[0].Flag != "ok" || registrations[0].State != "installed" || registrations[0].Selection == "unknown" {
		return errors.New("native removal admission requires one healthy installed product; preserve incomplete state for bounded recovery")
	}
	if err := preflight(); err != nil {
		return fmt.Errorf("native removal refused before package deconfiguration: %w", err)
	}
	after, err := read(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, after) {
		return errors.New("native package registration changed during removal admission")
	}
	return ctx.Err()
}

func nativeRemovalAdmissionProcess(ctx context.Context) (apkNativeProcess, []byte, error) {
	var empty apkNativeProcess
	if err := validateResolvedFirewallExecutable("/usr/bin/dpkg"); err != nil {
		return empty, nil, err
	}
	expected, err := os.Stat("/usr/bin/dpkg")
	if err != nil {
		return empty, nil, err
	}
	shell, err := os.Stat("/bin/sh")
	if err != nil {
		return empty, nil, err
	}
	pid := os.Getppid()
	for depth := 0; depth < 3; depth++ {
		current, err := observeAPKNativeProcess(ctx, pid)
		if err != nil {
			return empty, nil, err
		}
		if current.Executable.Identity == apkTransitionStat(expected.Sys().(*syscall.Stat_t)) {
			process, err := os.OpenRoot("/proc/" + strconv.Itoa(pid))
			if err != nil {
				return empty, nil, err
			}
			raw, err := readBoundedFirewallRemovalProcFile(process, "cmdline", 64<<10)
			err = errors.Join(err, process.Close())
			return current, raw, err
		}
		if current.Executable.Identity != apkTransitionStat(shell.Sys().(*syscall.Stat_t)) {
			return empty, nil, errors.New("native admission has an unrelated process ancestor")
		}
		pid = current.ParentPID
	}
	return empty, nil, errors.New("native admission has no bounded live dpkg ancestor")
}

// NativeRemovalAdmission runs as dpkg's pre-invoke child. The v2 policy arms
// only the original signed installation for a single verified removal action.
func NativeRemovalAdmission(ctx context.Context) error {
	if ctx == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("native admission requires a bounded root Linux AMD64 context")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	process, raw, err := nativeRemovalAdmissionProcess(ctx)
	if err != nil {
		return err
	}
	arguments, err := parseFirewallRemovalProcessArguments(raw)
	if err != nil {
		return err
	}
	var finishDigest, selected string
	preflight := func() (result error) {
		root, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
		guard, err := readNativeRemovalAdmissionPolicyBytes(reader)
		if err != nil {
			return err
		}
		if string(guard) != nativeRemovalAdmissionConfiguration {
			self, err := observeAPKNativeProcess(ctx, os.Getpid())
			if err != nil {
				return err
			}
			expected, err := nativeDEBRemovalFinishPolicy(self.Executable.SHA256)
			if err != nil || string(guard) != expected {
				return errors.Join(errors.New("native removal policy differs from the installed CLI; preserve administrator dpkg configuration"), err)
			}
			selected, _, err = nativeDEBFinishSelection(arguments)
			if err != nil {
				return err
			}
			finishDigest = self.Executable.SHA256
		}
		if guardRoot := os.Getenv("DPKG_ROOT"); guardRoot != "" && guardRoot != "/" {
			return errors.New("native admission refuses an alternate root")
		}
		if database := os.Getenv("DPKG_ADMINDIR"); database != "" && database != "/var/lib/dpkg" {
			return errors.New("native admission refuses an alternate database")
		}
		cron, err := acquireNativeCronWriterCustody()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, cron.Close()) }()
		if err := cron.Revalidate(false); err != nil {
			return err
		}
		// Enrolled removals check SSH under the exclusive lifecycle before
		// publishing the finisher. Older policies have no such publication.
		if finishDigest == "" {
			if err := PreflightSSHPolicyRemoval(); err != nil {
				return err
			}
		}
		if err := preflightPackagedLauncherPaths("/", 0, 0); err != nil {
			return err
		}
		if err := nativeRemovalOperatorAdmission(); err != nil {
			return err
		}
		confirmed := &nativeOpenRCRead{host: reader.host, root: root, proofs: map[string]nativeOpenRCProof{}}
		after, err := readNativeRemovalAdmissionPolicyBytes(confirmed)
		if err != nil || !bytes.Equal(guard, after) || !sameNativeOpenRCProofs(reader.proofs, confirmed.proofs) {
			return errors.Join(errors.New("native admission policy changed during preflight"), err)
		}
		return ctx.Err()
	}
	if err := nativeRemovalAdmissionWith(ctx, arguments, nativeUpdateReadCommand, preflight); err != nil {
		return err
	}
	if err := nativeAdmissionInstallWith(ctx, arguments, nativeUpdateReadCommand,
		func(name string) (string, error) { return nativeAdmissionClassifyArchive(ctx, process, name) },
		func(source nativeDEBRegistration, name, archive string) error {
			return authorizeNativeInstallAdmission(ctx, process, arguments, source, name, archive)
		}); err != nil {
		return err
	}
	confirmed, argv, err := nativeRemovalAdmissionProcess(ctx)
	if err != nil || !reflect.DeepEqual(confirmed, process) || !bytes.Equal(argv, raw) {
		return errors.Join(errors.New("native admission manager custody changed"), err)
	}
	if finishDigest != "" {
		return withProductRemovalReadiness(ctx, func() error {
			return prepareNativeDEBFinish(ctx, process, raw, selected, finishDigest, readNativeDEBFinishInstallationOrigin)
		})
	}
	return ctx.Err()
}

func nativeUpdateDEBSelectedRegistration(ctx context.Context, name, version string, read func(context.Context, string, ...string) ([]byte, error)) error {
	if ctx == nil || read == nil || !validNativeProductPackageName(name) {
		return errors.New("native selected registration observation is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := read(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat, name)
	if err != nil {
		return err
	}
	value, err := parseNativeDEBRegistration(raw, name)
	if err != nil {
		return err
	}
	if value.Selection != "install" || value.Flag != "ok" || value.State != "installed" || version != "" && value.Version != strings.TrimPrefix(version, "v") {
		return errors.New("native update requires the exact healthy selected installed source or candidate registration")
	}
	return ctx.Err()
}

func readNativeRemovalAdmissionPolicy(reader *nativeOpenRCRead) ([]byte, error) {
	wire, err := readNativeRemovalAdmissionPolicyBytes(reader)
	if err != nil || string(wire) != nativeRemovalAdmissionConfiguration {
		return nil, errors.Join(errors.New("native admission policy differs from the expected installed profile"), err)
	}
	return wire, nil
}

func readNativeRemovalAdmissionPolicyBytes(reader *nativeOpenRCRead) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("native admission policy reader is unavailable")
	}
	wire, err := reader.file(nativeRemovalAdmissionPath, 4096)
	if err != nil {
		return nil, err
	}
	proof := reader.proofs[nativeRemovalAdmissionPath]
	if proof.identity == nil || proof.identity.Mode() != 0644 {
		return nil, errors.New("native admission policy differs from exact installed metadata")
	}
	stat, ok := proof.identity.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return nil, errors.New("native admission policy must have exactly one link")
	}
	return wire, nil
}
