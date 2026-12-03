//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Launch source custody establishes only independently signed code and the
// pinned native/runtime/boot inputs. No database snapshot, installed-origin
// assertion, consumer exclusion or mutation grant is accepted or produced.
// The retained CLI descriptor must be this process's executing external image,
// distinct from the fixed installed CLI inode. There is no caller path input.
type apkRemovalLaunchSource struct {
	preparation    *apkRemovalPreparationIntent
	state          *apkRemovalLaunchSourceState
	source, native *os.File
	archive        *os.File
	sealedArchive  *apkRemovalLaunchArchive
	sourceIdentity nativeActivationRuntimeFile
	nativeIdentity nativeActivationRuntimeFile
	original       *authenticatedAPKCandidate
	creator        apkNativeProcess
	selected       apkRemovalNativeIdentity
	inputs         []apkRemovalRuntimeBinding
	startup        *apkRemovalStartupCustody
	boot           string
	launch         *apkRemovalKeeperSupervisorLaunch
	keeperLaunch   *apkRemovalOutsideKeeperLaunch
}

type apkRemovalLaunchSourceState struct {
	mu              sync.Mutex
	owner           *apkRemovalLaunchSource
	original        *authenticatedAPKCandidate
	source          *os.File
	native          *os.File
	archive         *os.File
	manifestSHA256  string
	signatureSHA256 string
	claimed         bool
	failed          bool
	closed          bool
	closeErr        error
}

func retainAPKRemovalLaunchSource(ctx context.Context, source *os.File, archive *apkRemovalLaunchArchive, selected apkRemovalNativeIdentity, inputs []apkRemovalRuntimeBinding) (owned *apkRemovalLaunchSource, result error) {
	if ctx == nil || source == nil || archive == nil || archive.source != nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK guarded launch requires original root signed-source custody")
	}
	if err := archive.check(ctx); err != nil {
		return nil, err
	}
	original := archive.original
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK guarded source retention requires a finite deadline")
	}
	if _, err := apkRemovalStoppedNativeArguments(selected.PackageName); err != nil {
		return nil, err
	}
	creator, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(source, creator.Executable); err != nil {
		return nil, err
	}
	if archive.creator != creator {
		return nil, errors.New("APK sealed archive belongs to another original source process")
	}
	s := &apkRemovalLaunchSource{original: original, creator: creator, selected: selected, sourceIdentity: creator.Executable, inputs: append([]apkRemovalRuntimeBinding(nil), inputs...), archive: archive.file, sealedArchive: archive}
	archive.source = s
	s.state = &apkRemovalLaunchSourceState{owner: s, original: original, manifestSHA256: apkTransitionDigest(original.manifest), signatureSHA256: apkTransitionDigest(original.signature)}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.closeReferences())
			owned = nil
		}
	}()
	fd, err := unix.FcntlInt(source.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	s.source = os.NewFile(uintptr(fd), "apk-original-signed-launch-source")
	s.state.source = s.source
	s.state.archive = s.archive
	s.startup, err = inspectAPKRemovalStartup(ctx, "/", s.inputs)
	if err != nil {
		return nil, err
	}
	s.nativeIdentity = s.startup.loader.expected["/sbin/apk"]
	s.native, err = os.Open("/sbin/apk")
	if err != nil {
		return nil, err
	}
	s.state.native = s.native
	s.boot, err = observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *apkRemovalLaunchSource) check(ctx context.Context) error {
	if s == nil || s.state == nil || s.state.owner != s || s.state.failed || s.state.closed || ctx == nil || s.state.original != s.original || s.original == nil || s.original.file == nil || s.source == nil || s.native == nil || s.state.source != s.source || s.state.native != s.native || s.startup == nil {
		return errors.New("APK guarded launch lost original signed-source ownership")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.archive == nil || s.state.archive != s.archive || s.sealedArchive == nil || s.sealedArchive.source != s || s.sealedArchive.original != s.original || s.sealedArchive.file != s.archive || s.sealedArchive.creator != s.creator {
		return errors.New("APK guarded launch lost its original retained archive descriptor")
	}
	actual, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || actual != s.creator || actual.Executable != s.sourceIdentity {
		return errors.Join(errors.New("APK guarded source belongs to another original process"), err)
	}
	if s.original.target.format != packageFormatAPK || s.original.target.os != "linux" || s.original.target.architecture != "amd64" || s.original.target.packageName != s.selected.PackageName || s.original.cliSHA256 != s.sourceIdentity.SHA256 || apkTransitionDigest(s.original.manifest) != s.state.manifestSHA256 || apkTransitionDigest(s.original.signature) != s.state.signatureSHA256 {
		return errors.New("APK guarded signed code source differs from its original provenance")
	}
	if err := s.sealedArchive.check(ctx); err != nil {
		return apkRemovalPreparationCheckFailure("source-sealed-archive", err)
	}
	foundCLI := 0
	for _, member := range s.sealedArchive.inventory {
		if member.Stream == "apk-data" && member.Path == "opt/syswarden/bin/syswarden-cli" && !member.Directory {
			if member.SHA256 != s.sourceIdentity.SHA256 || member.Size != s.sourceIdentity.Identity.Size {
				return errors.New("APK executing launch source differs from the signed archive member")
			}
			foundCLI++
		}
	}
	if foundCLI != 1 {
		return errors.New("APK signed archive lacks exactly one original CLI source member")
	}
	if err := attestAPKRemovalChildExecutable(s.source, s.sourceIdentity); err != nil {
		return apkRemovalPreparationCheckFailure("source-executable", err)
	}
	if err := attestAPKRemovalChildExecutable(s.native, s.nativeIdentity); err != nil {
		return apkRemovalPreparationCheckFailure("source-native-executable", err)
	}
	// This only excludes the installed executable inode as a launch source.
	// It does not certify the installed package or claim its mutable contents.
	root, err := os.OpenRoot("/")
	if err != nil {
		return apkRemovalPreparationCheckFailure("source-installed-root", err)
	}
	installed, statErr := root.Lstat("opt/syswarden/bin/syswarden-cli")
	closeErr := root.Close()
	if statErr != nil || closeErr != nil || !installed.Mode().IsRegular() {
		return errors.Join(errors.New("APK guarded source cannot exclude the fixed installed CLI inode"), statErr, closeErr)
	}
	identity := apkTransitionStat(installed.Sys().(*syscall.Stat_t))
	if identity.Device == s.sourceIdentity.Identity.Device && identity.Inode == s.sourceIdentity.Identity.Inode {
		return errors.New("APK guarded roles must execute the retained external signed source")
	}
	profile, err := bindAPKRemovalRuntimeProfile(s.inputs)
	if err != nil || s.startup.proof.Profile != profile || s.startup.loader == nil || s.startup.loader.root != "/" || s.startup.loader.expected["/sbin/apk"] != s.nativeIdentity {
		return errors.Join(errors.New("APK guarded launch runtime source changed"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != s.boot {
		return errors.Join(errors.New("APK guarded launch original boot changed"), err)
	}
	return apkRemovalPreparationCheckFailure("source-startup", s.startup.Revalidate(ctx))
}

func (s *apkRemovalLaunchSource) claim(ctx context.Context) (result error) {
	if s == nil || s.state == nil {
		return errors.New("APK guarded launch source is absent")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.owner != s || s.state.claimed {
		return errors.New("APK guarded source launch is one-shot")
	}
	s.state.claimed = true
	defer func() {
		if result != nil {
			s.state.failed = true
		}
	}()
	return s.check(ctx)
}

func (s *apkRemovalLaunchSource) closeReferences() error {
	var result error
	if s.source != nil {
		result = errors.Join(result, s.source.Close())
	}
	if s.native != nil {
		result = errors.Join(result, s.native.Close())
	}
	if s.sealedArchive != nil {
		result = errors.Join(result, s.sealedArchive.close())
	}
	if s.startup != nil {
		result = errors.Join(result, s.startup.Close())
	}
	return result
}

func (s *apkRemovalLaunchSource) CloseAfterReaping(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if s.state == nil || ctx == nil {
		return errors.New("APK signed-source closure lacks original ownership")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.owner != s {
		return errors.New("APK signed-source copy cannot close original custody")
	}
	if s.state.closed {
		return s.state.closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.launch != nil {
		if s.launch.state == nil {
			return errors.New("APK signed-source custody lacks its original launch state")
		}
		s.launch.state.mu.Lock()
		closed := s.launch.state.owner == s.launch && s.launch.state.releaseReady && s.launch.state.childrenReaped
		s.launch.state.mu.Unlock()
		if !closed {
			return errors.New("APK signed-source custody remains owned by its original launched family")
		}
	}
	if s.keeperLaunch != nil && !s.keeperLaunch.originalSourceCanClose(s) {
		return errors.New("APK signed-source custody remains owned by its original keeper family")
	}
	s.state.closed = true
	s.state.closeErr = s.closeReferences()
	return s.state.closeErr
}

// The actual inventory parser supplies the native identity to the unchanged
// header attestor in one pass. Mutable archives require signed digest checks
// before and after this read. A launch archive is authenticated only after full
// sealing, and its exact descriptor and seals remain checked at each boundary.
func readAPKRemovalAttestedInventory(ctx context.Context, target packageTarget, version string, file *os.File) ([]apkTransitionMember, error) {
	if target.format != packageFormatAPK {
		return nil, errors.New("APK launch inventory requires the exact native APK format")
	}
	var inventory []apkTransitionMember
	err := attestNativePackageHeaderWith(ctx, target, version, file, func(readCtx context.Context, original *os.File) (nativePackageHeaderIdentity, error) {
		members, identity, readErr := readAPKTransitionInventory(readCtx, original)
		if readErr != nil {
			return nativePackageHeaderIdentity{}, apkRemovalPreparationCheckFailure("source-inventory", readErr)
		}
		inventory = members
		return identity, nil
	})
	if err != nil {
		return nil, err
	}
	return inventory, nil
}
