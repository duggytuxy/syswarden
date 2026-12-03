//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalLaunchArchiveSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC

// The authenticated packet supplies only the identity to compare with the
// inherited descriptor. Independent compiled-trust authentication is required.
type apkRemovalLaunchArchiveBinding struct {
	Identity apkTransitionIdentity `json:"identity"`
	Seals    int                   `json:"seals"`
}

// Only signed immutable archive facts are retained. Installed state, runtime
// images, live owners and lock custody must still be observed by every caller.
type apkRemovalLaunchArchive struct {
	owner           *apkRemovalLaunchArchive
	file, retained  *os.File
	original        *authenticatedAPKCandidate
	candidate       *authenticatedAPKCandidate
	creator         apkNativeProcess
	binding         apkRemovalLaunchArchiveBinding
	target          packageTarget
	version         string
	artifact        updateArtifact
	manifestSHA256  string
	signatureSHA256 string
	cliSHA256       string
	inventory       []apkTransitionMember
	inventorySHA256 string
	source          *apkRemovalLaunchSource
	closed          bool
	closeErr        error
}

func attestAPKRemovalLaunchArchiveFile(file *os.File) (apkRemovalLaunchArchiveBinding, error) {
	var empty apkRemovalLaunchArchiveBinding
	if file == nil {
		return empty, errors.New("APK sealed launch archive descriptor is absent")
	}
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	status, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return empty, errors.New("APK sealed launch archive identity is unavailable")
	}
	identity := apkTransitionStat(status)
	flags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	descriptorFlags, descriptorErr := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	seals, sealErr := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	if identity.Mode != unix.S_IFREG|0400 || identity.Links != 0 || int64(identity.UID) != int64(os.Geteuid()) || int64(identity.GID) != int64(os.Getegid()) || identity.Size <= 0 || identity.Size > maxPackageBytes || flags&^(unix.O_LARGEFILE|0100000) != unix.O_RDONLY || descriptorFlags != unix.FD_CLOEXEC || seals != apkRemovalLaunchArchiveSeals || flagErr != nil || descriptorErr != nil || sealErr != nil {
		return empty, errors.Join(errors.New("APK launch archive is not exact read-only sealed custody"), flagErr, descriptorErr, sealErr)
	}
	return apkRemovalLaunchArchiveBinding{Identity: identity, Seals: seals}, nil
}

func hashAPKRemovalLaunchArchive(ctx context.Context, file *os.File, size int64) (string, error) {
	hash := sha256.New()
	reader := io.NewSectionReader(file, 0, size+1)
	buffer := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := reader.Read(buffer)
		total += int64(n)
		if n != 0 {
			_, _ = hash.Write(buffer[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	if total != size {
		return "", errors.New("APK sealed archive size differs from the signed artifact")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Only the original outside continuation calls this constructor. The keeper
// requires its inherited sealed object and never converts an unsealed input.
func createAPKRemovalLaunchArchive(ctx context.Context, p apkRemovalKeeperEntryPacket, original *authenticatedAPKCandidate, creator apkNativeProcess) (owned *apkRemovalLaunchArchive, result error) {
	defer func() {
		if result != nil && owned != nil {
			result = errors.Join(result, owned.close())
			owned = nil
		}
	}()
	if ctx == nil || original == nil || original.file == nil || original.artifact.Size <= 0 || original.artifact.Size > maxPackageBytes || p.SealedArchive != nil {
		return nil, errors.New("APK archive sealing requires the original named source")
	}
	read, err := sealAPKRemovalLaunchArchiveCopy(ctx, original)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, read.Close()) }()
	binding, err := attestAPKRemovalLaunchArchiveFile(read)
	if err != nil {
		return nil, err
	}
	p.SealedArchive = &binding
	return retainAPKRemovalSealedLaunchArchive(ctx, p, read, creator)
}

// Sealing authenticates no package or live owner. Only the compiled-trust
// constructor above can admit the resulting bytes as a production launch source.
func sealAPKRemovalLaunchArchiveCopy(ctx context.Context, original *authenticatedAPKCandidate) (owned *os.File, result error) {
	defer func() {
		if result != nil && owned != nil {
			result = errors.Join(result, owned.Close())
			owned = nil
		}
	}()
	if ctx == nil || original == nil || original.file == nil || original.artifact.Size <= 0 || original.artifact.Size > maxPackageBytes {
		return nil, errors.New("APK archive copy requires bounded original named bytes")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK archive sealing requires a finite deadline")
	}
	before, err := verifyAPKRemovalReleaseDescriptor(ctx, original.file, original.artifact)
	if err != nil {
		return nil, err
	}
	fd, err := unix.MemfdCreate("syswarden-apk-launch-archive", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, err
	}
	writable := os.NewFile(uintptr(fd), "apk-launch-archive-construction")
	defer func() { result = errors.Join(result, writable.Close()) }()
	reader := io.NewSectionReader(original.file, 0, original.artifact.Size+1)
	buffer := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := reader.Read(buffer)
		total += int64(n)
		if total > original.artifact.Size {
			return nil, errors.New("APK named archive grew while sealing")
		}
		if n != 0 {
			written, writeErr := writable.Write(buffer[:n])
			if writeErr != nil || written != n {
				return nil, errors.Join(io.ErrShortWrite, writeErr)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	after, err := original.file.Stat()
	if err != nil || total != original.artifact.Size || before != apkTransitionStat(after.Sys().(*syscall.Stat_t)) {
		return nil, errors.Join(errors.New("APK named archive changed while sealing"), err)
	}
	if err := writable.Chmod(0400); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(writable.Fd(), unix.F_ADD_SEALS, apkRemovalLaunchArchiveSeals); err != nil {
		return nil, err
	}
	read, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", writable.Fd()))
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, read.Close())
		}
	}()
	binding, err := attestAPKRemovalLaunchArchiveFile(read)
	if err != nil {
		return nil, err
	}
	sealedInfo, err := writable.Stat()
	if err != nil || binding.Identity != apkTransitionStat(sealedInfo.Sys().(*syscall.Stat_t)) {
		return nil, errors.Join(errors.New("APK sealed archive read reference changed its original inode"), err)
	}
	return read, nil
}

func retainAPKRemovalSealedLaunchArchive(ctx context.Context, p apkRemovalKeeperEntryPacket, file *os.File, creator apkNativeProcess) (*apkRemovalLaunchArchive, error) {
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return nil, err
	}
	return authenticateAPKRemovalLaunchArchive(ctx, p, file, creator, keys)
}

// Production callers use the compiled-key wrapper above. Test signing keys can
// exercise this byte-authentication boundary without granting live source custody.
func authenticateAPKRemovalLaunchArchive(ctx context.Context, p apkRemovalKeeperEntryPacket, file *os.File, creator apkNativeProcess, keys map[string]ed25519.PublicKey) (owned *apkRemovalLaunchArchive, result error) {
	if ctx == nil || file == nil || p.SealedArchive == nil || !validAPKRemovalKeeperEntrySchema(p) || !validSHA256(p.Challenge) || len(p.Manifest) == 0 || len(p.Manifest) > maxManifestBytes || len(p.Signature) == 0 || len(p.Signature) > maxSignatureAssetBytes || len(p.Inputs) == 0 || len(p.Inputs) > 32 || creator.PID != os.Getpid() || creator.Start == 0 || creator.Executable != p.Source {
		return nil, errors.New("APK sealed archive lacks original process and signed input bindings")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK sealed archive authentication requires a finite deadline")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := apkRemovalStoppedNativeArguments(p.Selected.PackageName); err != nil {
		return nil, err
	}
	before, err := attestAPKRemovalLaunchArchiveFile(file)
	if err != nil || before != *p.SealedArchive {
		return nil, errors.Join(errors.New("APK inherited sealed archive differs from its original physical binding"), err)
	}
	manifest, err := verifySignedManifest(p.Manifest, p.Signature, p.Version, keys)
	if err != nil {
		return nil, err
	}
	target := packageTarget{packageName: p.Selected.PackageName, os: "linux", architecture: "amd64", format: packageFormatAPK, installer: "/sbin/apk"}
	target.filename, err = packageFilenameForName(p.Version, target.format, target.architecture, target.packageName)
	if err != nil {
		return nil, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil || artifact.Size != before.Identity.Size {
		return nil, errors.Join(errors.New("APK sealed archive differs from signed artifact selection"), err)
	}
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	a := &apkRemovalLaunchArchive{file: os.NewFile(uintptr(fd), "apk-original-sealed-launch-archive"), creator: creator, binding: before, target: target, version: p.Version, artifact: artifact, manifestSHA256: apkTransitionDigest(p.Manifest), signatureSHA256: apkTransitionDigest(p.Signature), cliSHA256: p.Source.SHA256}
	a.owner, a.retained = a, a.file
	defer func() {
		if result != nil {
			result = errors.Join(result, a.close())
			owned = nil
		}
	}()
	digest, err := hashAPKRemovalLaunchArchive(ctx, a.file, artifact.Size)
	if err != nil || digest != artifact.SHA256 {
		return nil, errors.Join(errors.New("APK sealed archive digest differs from signed release"), err)
	}
	a.inventory, err = readAPKRemovalAttestedInventory(ctx, target, p.Version, a.file)
	if err != nil {
		return nil, err
	}
	cliCount := 0
	for _, member := range a.inventory {
		if member.Stream == "apk-data" && member.Path == qualificationPackageCLIPath && !member.Directory {
			if member.SHA256 != p.Source.SHA256 || member.Size != p.Source.Identity.Size {
				return nil, errors.New("APK sealed archive CLI differs from its original executing source")
			}
			cliCount++
		}
	}
	if cliCount != 1 {
		return nil, errors.New("APK sealed archive lacks exactly one original CLI member")
	}
	raw, err := apkExecutionJSON(a.inventory)
	if err != nil {
		return nil, err
	}
	a.inventorySHA256 = apkTransitionDigest(raw)
	a.original = &authenticatedAPKCandidate{target: target, version: p.Version, artifact: artifact, file: a.file, manifest: bytes.Clone(p.Manifest), signature: bytes.Clone(p.Signature), cliSHA256: p.Source.SHA256, offline: true, uid: os.Geteuid(), keys: keys}
	a.candidate = a.original
	if err := a.check(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *apkRemovalLaunchArchive) check(ctx context.Context) error {
	if a == nil || a.owner != a || a.closed || a.file == nil || a.file != a.retained || a.original == nil || a.original != a.candidate || a.original.file != a.retained || ctx == nil || a.creator.PID != os.Getpid() {
		return errors.New("APK sealed archive lost its original local owner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.original.target != a.target || a.original.version != a.version || a.original.artifact != a.artifact || a.original.cliSHA256 != a.cliSHA256 || apkTransitionDigest(a.original.manifest) != a.manifestSHA256 || apkTransitionDigest(a.original.signature) != a.signatureSHA256 {
		return errors.New("APK sealed archive signed provenance changed")
	}
	actual, err := attestAPKRemovalLaunchArchiveFile(a.file)
	if err != nil || actual != a.binding {
		return errors.Join(errors.New("APK sealed archive descriptor identity changed"), err)
	}
	raw, err := apkExecutionJSON(a.inventory)
	if err != nil || apkTransitionDigest(raw) != a.inventorySHA256 {
		return errors.Join(errors.New("APK sealed archive retained inventory changed"), err)
	}
	return nil
}

func (a *apkRemovalLaunchArchive) inventoryCopy(ctx context.Context) ([]apkTransitionMember, error) {
	if err := a.check(ctx); err != nil {
		return nil, err
	}
	return append([]apkTransitionMember(nil), a.inventory...), nil
}

func (a *apkRemovalLaunchArchive) close() error {
	if a == nil {
		return nil
	}
	if a.owner != a {
		return errors.New("APK copied sealed archive cannot close original custody")
	}
	if a.closed {
		return a.closeErr
	}
	a.closed = true
	if a.retained != nil {
		a.closeErr = a.retained.Close()
	}
	return a.closeErr
}
