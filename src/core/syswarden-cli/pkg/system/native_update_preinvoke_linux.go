//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
)

func nativeAdmissionInstallPaths(arguments []string) ([]string, bool, error) {
	if len(arguments) < 2 || len(arguments) > 4096 {
		return nil, false, errors.New("native install invocation is incomplete")
	}
	var paths []string
	install, unsupported, end := false, false, false
	for index := 1; index < len(arguments); index++ {
		value := arguments[index]
		if !end {
			switch value {
			case "--":
				end = true
				continue
			case "-i", "--install", "--unpack":
				if install {
					return nil, false, errors.New("native install action is ambiguous")
				}
				install = true
				continue
			case "--status-fd", "--status-logger", "--log", "--pre-invoke", "--post-invoke", "--ignore-depends", "--debug", "-D":
				if index+1 >= len(arguments) {
					return nil, false, errors.New("native install option value is missing")
				}
				index++
				continue
			case "--root", "--instdir", "--admindir":
				if index+1 >= len(arguments) {
					return nil, false, errors.New("native install root option is missing")
				}
				index++
				unsupported = true
				continue
			case "-R", "--recursive":
				unsupported = true
				continue
			}
			if strings.HasPrefix(value, "-") {
				if strings.HasPrefix(value, "--root=") || strings.HasPrefix(value, "--admindir=") || strings.HasPrefix(value, "--instdir=") || strings.HasPrefix(value, "--force-script-chrootless") || strings.HasPrefix(value, "--force-not-root") {
					unsupported = true
				}
				continue
			}
		}
		paths = append(paths, value)
	}
	if !install {
		return nil, false, nil
	}
	if len(paths) == 0 || len(paths) > 128 {
		return nil, false, errors.New("native install archive set is empty or excessive")
	}
	return paths, unsupported, nil
}

func nativeAdmissionInstalledProducts(ctx context.Context, read func(context.Context, string, ...string) ([]byte, error)) ([]nativeDEBRegistration, error) {
	raw, err := read(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat)
	if err != nil {
		return nil, err
	}
	var values []nativeDEBRegistration
	for _, row := range strings.SplitAfter(string(raw), "\n") {
		name, _, _ := strings.Cut(row, "\t")
		if !validNativeProductPackageName(name) {
			continue
		}
		value, err := parseNativeDEBRegistration([]byte(row), name)
		if err != nil {
			return nil, err
		}
		if value.State != "not-installed" && value.State != "config-files" {
			values = append(values, value)
		}
	}
	return values, ctx.Err()
}

func nativeAdmissionInstallWith(ctx context.Context, arguments []string, read func(context.Context, string, ...string) ([]byte, error), classify func(string) (string, error), authorize func(nativeDEBRegistration, string, string) error) error {
	if ctx == nil || read == nil || classify == nil || authorize == nil {
		return errors.New("native install admission is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	paths, unsupported, err := nativeAdmissionInstallPaths(arguments)
	if err != nil || len(paths) == 0 {
		return err
	}
	sources, err := nativeAdmissionInstalledProducts(ctx, read)
	if err != nil || len(sources) == 0 {
		return err
	}
	product, path := "", ""
	for _, candidate := range paths {
		name, err := classify(candidate)
		if err != nil {
			return err
		}
		if validNativeProductPackageName(name) {
			if product != "" {
				return errors.New("native install selects multiple product archives")
			}
			product, path = name, candidate
		}
	}
	if product == "" {
		return nil
	}
	if unsupported || len(paths) != 1 || len(sources) != 1 || sources[0].Name != product || sources[0].Flag != "ok" || sources[0].State != "installed" || sources[0].Selection != "install" {
		return errors.New("native product replacement requires one healthy same-identity source and one exact approved archive")
	}
	if err := authorize(sources[0], product, path); err != nil {
		return fmt.Errorf("native product replacement refused before source deconfiguration: %w", err)
	}
	current, err := nativeAdmissionInstalledProducts(ctx, read)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(sources, current) {
		return errors.New("native source registration changed during install admission")
	}
	return ctx.Err()
}

func nativeAdmissionClassifyArchive(ctx context.Context, native apkNativeProcess, name string) (string, error) {
	return nativeAdmissionClassifyArchiveWith(ctx, native, name, nativeUpdateReadCommand)
}

func nativeAdmissionClassifyArchiveWith(ctx context.Context, native apkNativeProcess, name string, read func(context.Context, string, ...string) ([]byte, error)) (string, error) {
	if ctx == nil || read == nil {
		return "", errors.New("native archive classification requires a bounded reader")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", native.PID))
	if err != nil || !filepath.IsAbs(cwd) {
		return "", errors.New("native installer working directory is unavailable")
	}
	selected := name
	if !filepath.IsAbs(selected) {
		selected = filepath.Join(cwd, selected)
	}
	// Following a path is permitted only for read-only package classification.
	// Product authorization binds the retained pathname or the approved repair descriptor.
	file, err := os.OpenFile(selected, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- Read-only nonblocking classification grants no authority; product dispatch independently authenticates the selected archive.
	if err != nil {
		return "", err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maxPackageBytes {
		return "", errors.New("native archive classification requires a bounded regular file")
	}
	raw, err := read(ctx, "/usr/bin/dpkg-deb", "--field", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd()), "Package")
	if err != nil {
		return "", err
	}
	product := strings.TrimSuffix(string(raw), "\n")
	if !nativeHeaderValue(product) || string(raw) != product+"\n" {
		return "", errors.New("native archive package identity is ambiguous")
	}
	after, err := file.Stat()
	named, namedErr := os.Stat(selected)
	if err != nil || namedErr != nil || !sameWireGuardDefinitionIdentity(before, after) || !sameWireGuardDefinitionIdentity(before, named) {
		return "", errors.New("native archive changed during classification")
	}
	if validNativeProductPackageName(product) {
		info, err := os.Lstat(selected)
		if err != nil || !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return "", errors.New("native product archive requires an exact absolute regular pathname")
		}
		// The classifier identifies package bytes only. A candidate proc link
		// still needs the exact descriptor recorded by a live, approved v2 repair.
		if info.Mode()&os.ModeSymlink != 0 && !nativeRepairCoordinatorDescriptor(name, native.ParentPID) {
			return "", errors.New("native product archive requires an exact absolute regular pathname")
		}
	}
	return product, ctx.Err()
}

func nativeAdmissionExecutionDigest(raw []byte) (string, error) {
	pieces := strings.Split(string(raw), "/execution-")
	if len(pieces) != 2 {
		return "", errors.New("native admission has no exact active execution gate")
	}
	digest, _, found := strings.Cut(pieces[1], "/")
	if !found {
		return "", errors.New("native admission active execution gate is incomplete")
	}
	expected, err := nativeUpdateGate(digest)
	if err != nil || string(expected) != string(raw) {
		return "", errors.New("native admission active execution gate differs")
	}
	return digest, nil
}

func authorizeNativeInstallAdmission(ctx context.Context, native apkNativeProcess, arguments []string, source nativeDEBRegistration, name, archive string) (result error) {
	root, err := openNativeUpdateDirectory(nativeUpdateRoot)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	active, err := readAPKNativeHookMode(root.root, "active-hook", 0700)
	if err != nil {
		return err
	}
	if repairDigest, repairErr := nativeRepairAdmissionExecutionDigest(active.Content); repairErr == nil {
		return authorizeNativeRepairInstallAdmission(ctx, root, active, repairDigest, native, arguments, source, name, archive)
	}
	digest, err := nativeAdmissionExecutionDigest(active.Content)
	if err != nil {
		return err
	}
	d, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, digest)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(d), closeAPKExecutionDirectory(preparation))
	}()
	expected := filepath.Join(nativeUpdateRoot, "preparation-"+execution.PreparationSHA256, "candidate", plan.Candidate.Artifact.Filename)
	if plan.Format != packageFormatDEB || plan.PackageName != name || source.Name != name || source.Version != strings.TrimPrefix(plan.Source.Version, "v") || archive != expected || len(arguments) != 3 || arguments[1] != "--install" || arguments[2] != expected {
		return errors.New("native admission differs from the exact authenticated source/candidate invocation")
	}
	var armed nativeUpdateArmed
	if _, err := nativeUpdateRead(d, "armed.json", &armed); err != nil {
		return err
	}
	if armed.Schema != nativeUpdateHandoffSchema || armed.ExecutionSHA256 != digest || armed.Dispatcher.Path != active.Path || !reflect.DeepEqual(armed.Dispatcher, active) || native.ParentPID != armed.Coordinator.PID {
		return errors.New("native admission is not the original coordinator's package child")
	}
	if err := nativeUpdateValidateAuthority(d, digest, armed, false); err != nil {
		return err
	}
	coordinator, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil || coordinator != armed.Coordinator {
		return errors.New("native admission original coordinator changed")
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return err
	}
	sourceCLI, ok := nativeUpdateArchiveMember(plan.Source.Archive, qualificationPackageCLIPath)
	if !ok || self.Executable.SHA256 != sourceCLI.SHA256 {
		return errors.New("native admission helper is not the authenticated installed source")
	}
	if err := nativeUpdateDescends(ctx, self, native); err != nil {
		return err
	}
	file, err := os.OpenFile(expected, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- Authenticated candidate path rejects a symlink leaf and its held bytes are independently verified.
	if err != nil {
		return err
	}
	err = verifySecurePackageForInstallation(file, expected, plan.Candidate.Artifact, 0)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	confirmed, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil || confirmed != coordinator {
		return errors.New("native admission coordinator changed during archive authentication")
	}
	return ctx.Err()
}
