//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const debInstallLegacySchema = "syswarden-deb-fresh-install-origin/v2"
const debInstallOriginSchema = "syswarden-deb-fresh-install-origin/v3"
const debInstallSeals = unix.F_SEAL_SEAL | unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW

type debInstallIntent struct {
	Schema      string                      `json:"schema"`
	Package     string                      `json:"package"`
	Boot        string                      `json:"boot"`
	Archive     debInstallArchive           `json:"archive"`
	Coordinator apkNativeProcess            `json:"coordinator"`
	Descriptor  int                         `json:"archive_descriptor"`
	Backend     debFinishDatabaseOrigin     `json:"backend"`
	Shared      map[string]debInstallObject `json:"original_shared_directories"`
}
type debInstallPhase struct {
	Intent     string                      `json:"intent_sha256"`
	Manager    apkNativeProcess            `json:"manager"`
	Shell      apkNativeProcess            `json:"shell"`
	Script     debFinishFile               `json:"script"`
	Objects    map[string]debInstallObject `json:"objects,omitempty"`
	Preinstall string                      `json:"preinstall_sha256,omitempty"`
}
type debInstallClosed struct {
	Intent           string `json:"intent_sha256"`
	Postinstall      string `json:"postinstall_sha256"`
	ManagerPID       int    `json:"successful_manager_pid"`
	ExitSHA256       string `json:"native_exit_sha256,omitempty"`
	RecoveryBoot     string `json:"recovery_boot,omitempty"`
	RecoveryApproval string `json:"recovery_approval,omitempty"`
}

func debInstallArgs(i debInstallIntent) []string {
	return []string{"/usr/bin/dpkg", "--install", fmt.Sprintf("/proc/%d/fd/%d", i.Coordinator.PID, i.Descriptor)}
}
func debInstallCommand(ctx context.Context, i debInstallIntent) *exec.Cmd {
	command := exec.CommandContext(ctx, "/usr/bin/dpkg", debInstallArgs(i)[1:]...) // #nosec G204 -- fixed action and one sealed descriptor from this process.
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive", "SYSWARDEN_DEB_FRESH_ORIGIN=2"}
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	return command
}

func debInstallCheckRows(raw []byte, name, stage, version string) error {
	seen := false
	lines, err := nativeUpdateStableLines(raw)
	if err != nil {
		return err
	}
	for _, line := range lines {
		if fields := strings.Split(line, "\t"); len(fields) != 4 || !nativeHeaderValue(fields[0]) || !nativeHeaderValue(fields[2]) || !nativeHeaderValue(fields[3]) {
			return errors.New("invalid Debian native registration inventory")
		}
		field, _, _ := strings.Cut(line, "\t")
		base, _, _ := strings.Cut(field, ":")
		if !validNativeProductPackageName(base) {
			continue
		}
		if stage == "fresh" || field != name || seen {
			return errors.New("Debian origin has an existing or ambiguous product registration")
		}
		r, err := parseNativeDEBRegistration([]byte(line+"\n"), name)
		if err != nil || r.Version != version {
			return errors.Join(errors.New("Debian origin registration differs from the signed version or architecture"), err)
		}
		seen = true
		switch stage {
		case "preinst":
			if r.Selection != "install" || r.Flag != "reinstreq" || r.State != "half-installed" {
				return errors.New("Debian preinstall is not the original fresh half-install")
			}
		case "postinst":
			if r.Selection != "install" || r.Flag != "ok" || r.State != "half-configured" {
				return errors.New("Debian origin requires the first configure transaction")
			}
		case "installed", "revalidate":
			if r.State != "installed" || r.Flag != "ok" || r.Selection != "install" && (stage != "revalidate" || r.Selection != "deinstall" && r.Selection != "purge") {
				return errors.New("Debian original generation is not fully installed")
			}
		default:
			return errors.New("unsupported Debian registration stage")
		}
	}
	if stage != "fresh" && !seen {
		return errors.New("original Debian package registration absent")
	}
	return nil
}
func debInstallRegistration(ctx context.Context, name, stage, version string) error {
	raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat)
	if err != nil {
		return err
	}
	return debInstallCheckRows(raw, name, stage, version)
}
func debInstallSnapshot(ctx context.Context, dir string, spec debInstallArchive) (*os.File, error) {
	root, err := openQualificationBundle(dir, 0)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	original, id, err := openQualificationBundleFile(root, spec.Artifact.Filename, maxPackageBytes, 0)
	if err != nil {
		return nil, err
	}
	defer original.Close()
	snapshot, err := sealNativeDEBArchive(ctx, original, spec.Artifact)
	if err != nil {
		return nil, err
	}
	if err := revalidateQualificationBundleFile(root, original, spec.Artifact.Filename, id, 0); err != nil {
		return nil, errors.Join(err, snapshot.Close())
	}
	return snapshot, nil
}

// Read from the already authenticated file without advancing its offset.
func sealNativeDEBArchive(ctx context.Context, original *os.File, artifact updateArtifact) (*os.File, error) {
	f, err := copySealedNativeArchive(original, artifact.Size, "syswarden-deb-fresh-archive")
	if err != nil {
		return nil, err
	}
	err = verifyDEBInstallSnapshot(ctx, f, artifact)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func verifyDEBInstallSnapshot(ctx context.Context, f *os.File, a updateArtifact) error {
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals&debInstallSeals != debInstallSeals {
		return errors.Join(errors.New("Debian archive is not immutable"), err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != a.Size {
		return errors.Join(errors.New("sealed Debian archive size differs"), err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d, err := qualificationFileSHA256(f, a.Size)
	if err != nil || fmt.Sprintf("%x", d) != a.SHA256 {
		return errors.Join(errors.New("sealed Debian archive differs from signed authority"), err)
	}
	return ctx.Err()
}

// InstallNativeDEBFinishOrigin enrolls only an explicit fresh installation using
// an independently supplied trusted candidate CLI and its signed qualification bundle.
func InstallNativeDEBFinishOrigin(ctx context.Context, bundle, version, name string) (result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	spec, a, err := openDEBInstallBundle(ctx, bundle, name, version, nil)
	if err != nil {
		return err
	}
	return enrollNativeDEBOrigin(ctx, bundle, name, spec, a, nil)
}

// The caller owns submitted through both native callbacks and terminal closure.
// A nil submission selects the existing bundle-snapshot installation.
func enrollNativeDEBOrigin(ctx context.Context, bundle, name string, spec debInstallArchive, a nativeUpdateArchive, submitted *os.File) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	version := spec.Version
	cli, ok := nativeUpdateArchiveMember(a, qualificationPackageCLIPath)
	if !ok {
		return errors.New("no coordinator image in the signed Debian archive")
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || self.Executable.SHA256 != cli.SHA256 {
		return errors.Join(errors.New("external installer differs from the signed candidate CLI"), err)
	}
	boot, err := debFinishBootID()
	if err != nil {
		return err
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	var shared map[string]debInstallObject
	err = backend.withLease(ctx, backend.origin, func() error {
		if err := debInstallRegistration(ctx, name, "fresh", ""); err != nil {
			return err
		}
		var err error
		shared, err = captureDEBInstallObjects(ctx, a, name, true)
		return err
	})
	if err != nil {
		return err
	}
	base, err := debFinishRootAt(debInstallOrigins, true)
	if errors.Is(err, os.ErrExist) {
		base, err = debFinishRootAt(debInstallOrigins, false)
	}
	if err != nil {
		return err
	}
	defer base.close()
	path := filepath.Join(debInstallOrigins, name)
	dir, err := debFinishRootAt(path, true)
	if err != nil {
		return err
	}
	defer dir.close()
	storePath := filepath.Join(path, "bundle")
	store, err := debFinishRootAt(storePath, true)
	if err != nil {
		return err
	}
	defer store.close()
	second, _, err := openDEBInstallBundle(ctx, bundle, name, version, store)
	if err != nil || spec != second {
		return errors.Join(errors.New("signed installation bundle changed before dispatch"), err)
	}
	retained, _, err := openDEBInstallBundle(ctx, storePath, name, version, nil)
	if err != nil || retained != spec {
		return errors.Join(errors.New("retained Debian installation bundle differs"), err)
	}
	archive := submitted
	if archive == nil {
		archive, err = debInstallSnapshot(ctx, storePath, spec)
		if err != nil {
			return err
		}
		defer archive.Close()
	}
	i := debInstallIntent{debInstallOriginSchema, name, boot, spec, self, int(archive.Fd()), backend.origin, shared}
	command := debInstallCommand(ctx, i)
	if err := dispatchDEBInstallWithIntent(dir, i, func() error {
		if err := validateResolvedFirewallExecutable("/usr/bin/dpkg"); err != nil {
			return err
		}
		return runDEBInstallWitness(ctx, command, dir, backend, i, a)
	}); err != nil {
		return err
	}
	return finishSuccessfulDEBInstall(ctx, dir, backend, i, a, command.ProcessState)
}

// The child's wait status belongs to the coordinator, even if another package
// manager has acquired dpkg's lock since that child exited.
func finishSuccessfulDEBInstall(ctx context.Context, dir *pinnedServiceDirectory, backend *debFinishBackend, i debInstallIntent, a nativeUpdateArchive, child *os.ProcessState) error {
	if child == nil || !child.Success() {
		return errors.New("original Debian manager has no successful child exit")
	}
	pre, post, postHash, err := readDEBInstallPhases(dir, i)
	if err != nil {
		return err
	}
	if err := debInstallWitnessScripts(a, i.Package, pre, post); err != nil {
		return err
	}
	if pre.Manager.PID != child.Pid() {
		return errors.New("successful Debian manager differs from original")
	}
	exitResult, err := debInstallSuccessfulExit(i, pre, postHash)
	if err != nil {
		return err
	}
	checkIntent := func() error {
		if err := attestRetainedDirectoryParent(dir.file.Name(), dir, false); err != nil {
			return err
		}
		var observed debInstallIntent
		recorded, err := nativeUpdateRead(dir, "intent.json", &observed)
		if err != nil || apkTransitionDigest(recorded) != pre.Intent {
			return errors.Join(errors.New("original Debian installation intent changed"), err)
		}
		return nil
	}
	if err := checkIntent(); err != nil {
		return err
	}
	if _, err := dir.root.Lstat("closed.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("Debian installation closure already exists or is ambiguous"), err)
	}
	if err := publishBoundedHookDirectoryRecord(dir, debInstallExitName, exitResult, 16384, true); err != nil {
		return err
	}
	return backend.withLease(ctx, i.Backend, func() error {
		if err := verifyDEBInstalledObjects(ctx, i, a, post, "installed"); err != nil {
			return err
		}
		if err := checkIntent(); err != nil {
			return err
		}
		confirmed, _, latestPost, err := readDEBInstallPhases(dir, i)
		if err != nil || latestPost != postHash {
			return errors.Join(errors.New("original Debian installation phases changed before closure"), err)
		}
		exit, err := readDEBInstallExit(dir, i, confirmed, latestPost)
		if err != nil {
			return err
		}
		return publishDEBInstallClosure(dir, debInstallClosed{Intent: pre.Intent, Postinstall: postHash, ManagerPID: child.Pid(), ExitSHA256: exit})
	})
}

func dispatchDEBInstallWithIntent(dir *pinnedServiceDirectory, i debInstallIntent, dispatch func() error) error {
	raw, err := apkExecutionJSON(i)
	if err != nil {
		return err
	}
	if err := publishBoundedHookDirectoryRecord(dir, "intent.json", raw, maxNativeUpdateRecordBytes, true); err != nil {
		return fmt.Errorf("publish the original Debian install intent before native dispatch: %w", err)
	}
	if err := attestRetainedDirectoryParent(dir.file.Name(), dir, false); err != nil {
		return err
	}
	return dispatch()
}

func debInstallWitnessScripts(a nativeUpdateArchive, name string, pre, post debInstallPhase) error {
	for _, s := range a.Scripts {
		if s.Name == "prerm" {
			continue
		}
		initial := pre.Script
		if s.Name == "postinst" {
			initial = post.Script
		}
		saved, ok := post.Objects["var/lib/dpkg/info/"+name+"."+s.Name]
		if !ok || initial.SHA256 != s.SHA256 || initial.Bytes != s.Size || saved.SHA256 != s.SHA256 || saved.Bytes != s.Size {
			return errors.New("Debian maintainer script receipt differs from the signed archive")
		}
		if s.Name == "postinst" && initial.Generation != saved.Generation {
			return errors.New("Debian postinstall sender is not the enrolled installed script generation")
		}
	}
	return nil
}

func readDEBInstallPhases(dir *pinnedServiceDirectory, i debInstallIntent) (debInstallPhase, debInstallPhase, string, error) {
	var pre, post debInstallPhase
	raw, err := apkExecutionJSON(i)
	if err != nil {
		return pre, post, "", err
	}
	before, err := nativeUpdateRead(dir, "preinst.json", &pre)
	if err != nil {
		return pre, post, "", err
	}
	after, err := nativeUpdateRead(dir, "postinst.json", &post)
	if err != nil {
		return pre, post, "", err
	}
	if pre.Intent != apkTransitionDigest(raw) || post.Intent != pre.Intent || post.Preinstall != apkTransitionDigest(before) || pre.Manager != post.Manager || pre.Manager.ParentPID != i.Coordinator.PID || pre.Shell.ParentPID != pre.Manager.PID || post.Shell.ParentPID != post.Manager.PID || len(pre.Objects) != 0 || len(post.Objects) == 0 {
		return pre, post, "", errors.New("Debian install witnesses do not describe one original native transaction")
	}
	return pre, post, apkTransitionDigest(after), nil
}
func verifyDEBInstalledObjects(ctx context.Context, i debInstallIntent, a nativeUpdateArchive, post debInstallPhase, stage string) error {
	if err := debInstallRegistration(ctx, i.Package, stage, a.identity.version); err != nil {
		return err
	}
	raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--listfiles", i.Package)
	if err != nil {
		return err
	}
	if err = validateNativeRepairInstalledPaths(raw, a); err != nil {
		return err
	}
	found, err := captureDEBInstallObjects(ctx, a, i.Package, false)
	if err != nil || !maps.Equal(found, post.Objects) {
		return errors.Join(errors.New("Debian installed generation differs from original postinstall"), err)
	}
	if err := verifyDEBInstallSharedDirectories(i.Shared, found); err != nil {
		return err
	}
	return ctx.Err()
}

func verifyDEBInstallSharedDirectories(original, found map[string]debInstallObject) error {
	for name, orig := range original {
		if actual, ok := found[name]; !ok || actual != orig {
			return errors.New("shared directory generation changed")
		}
	}
	return nil
}

// Distinguish an unavailable enrollment from an unsafe directory or a broken
// journal. Only report absence observed while inspecting the origin name.
func debRemovalOriginOpenError(path string, err error) error {
	var missing *os.PathError
	if errors.As(err, &missing) && missing.Op == "lstat" && errors.Is(missing.Err, os.ErrNotExist) &&
		(missing.Path == debInstallOrigins || missing.Path == path) {
		return fmt.Errorf("cannot locate the original installation receipt for %s. "+
			"Preserve the dpkg database, signed archive and any update or repair journals. "+
			"If a verified backup from this installation exists, inspect it on an isolated copy: %w", filepath.Base(path), err)
	}
	return err
}

func readNativeDEBFinishInstallationOrigin(ctx context.Context, name string) (_ nativeDEBFinishOrigin, result error) {
	var empty nativeDEBFinishOrigin
	if !validNativeProductPackageName(name) {
		return empty, errors.New("invalid Debian package identity")
	}
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return empty, err
	}
	defer cancel()
	index, err := readDEBRepairIndex(name)
	if err != nil {
		return empty, err
	}
	if index != nil {
		return readDEBRepairedInstallation(ctx, *index)
	}
	path := filepath.Join(debInstallOrigins, name)
	dir, err := debFinishRootAt(path, false)
	if err != nil {
		return empty, debRemovalOriginOpenError(path, err)
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	var i debInstallIntent
	intent, err := nativeUpdateRead(dir, "intent.json", &i)
	if err != nil {
		return empty, err
	}
	if (i.Schema != debInstallOriginSchema && i.Schema != debInstallLegacySchema) || i.Package != name {
		return empty, errors.New("unexpected Debian installation schema or identity")
	}
	spec, a, err := openDEBInstallBundle(ctx, filepath.Join(path, "bundle"), name, i.Archive.Version, nil)
	if err != nil || spec != i.Archive {
		return empty, errors.Join(errors.New("original signed Debian authority differs"), err)
	}
	cliMember, present := nativeUpdateArchiveMember(a, qualificationPackageCLIPath)
	if !present || i.Coordinator.PID <= 1 || i.Coordinator.Start == 0 || i.Coordinator.Executable.SHA256 != cliMember.SHA256 || i.Descriptor < 0 || !debFinishBootPattern.MatchString(i.Boot+"\n") {
		return empty, errors.New("Debian origin lacks its original authenticated coordinator")
	}
	pre, post, postHash, err := readDEBInstallPhases(dir, i)
	if err != nil {
		return empty, err
	}
	if err := debInstallWitnessScripts(a, name, pre, post); err != nil {
		return empty, err
	}
	var closed debInstallClosed
	end, err := nativeUpdateRead(dir, "closed.json", &closed)
	if err != nil {
		return empty, err
	}
	if closed.Intent != apkTransitionDigest(intent) || closed.Postinstall != postHash || closed.ManagerPID != pre.Manager.PID {
		return empty, errors.New("Debian installation closure differs from original")
	}
	if err := validateDEBInstallClosure(dir, i, pre, postHash, closed); err != nil {
		return empty, err
	}
	if err = verifyDEBInstalledObjects(ctx, i, a, post, "revalidate"); err != nil {
		return empty, err
	}
	return debFinishOriginFor(spec, a, post.Objects, apkTransitionDigest(end)), nil
}

func debFinishOriginFor(spec debInstallArchive, a nativeUpdateArchive, objects map[string]debInstallObject, receipt string) nativeDEBFinishOrigin {
	name := a.identity.name
	cli := objects[qualificationPackageCLIPath]
	prerm := objects["var/lib/dpkg/info/"+name+".prerm"]
	return nativeDEBFinishOrigin{
		ManifestSHA256: spec.Manifest, SignatureSHA256: spec.Signature, TrustedKeyID: spec.Key,
		Artifact: spec.Artifact, Package: name, Version: a.identity.version, Architecture: a.identity.architecture,
		PolicySHA256: spec.Policy, ArchiveInventorySHA256: spec.Inventory, InstallationReceiptSHA256: receipt,
		InstalledCLI:   debFinishFile{Generation: cli.Generation, Bytes: cli.Bytes, SHA256: cli.SHA256},
		InstalledPrerm: debFinishFile{Generation: prerm.Generation, Bytes: prerm.Bytes, SHA256: prerm.SHA256}, PrermSHA256: prerm.SHA256,
	}
}
