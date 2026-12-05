//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalPreparationSourceExecSchema = "syswarden-apk-removal-preparation-source-exec/v1"

const apkRemovalSourceExecSchema = "syswarden-apk-removal-source-exec/v1"
const apkRemovalSourceExecFirstFD = 64

type apkRemovalSourceExecPacket struct {
	Schema     string                                 `json:"schema"`
	Entry      apkRemovalKeeperEntryPacket            `json:"entry"`
	BackupLeaf string                                 `json:"backup_leaf"`
	Directory  apkTransitionIdentity                  `json:"directory"`
	Files      map[string]nativeActivationRuntimeFile `json:"files"`
}

// Reserve vacant fixed descriptor slots rather than replacing any caller FD.
// A partial reservation closes only the duplicates created by this attempt.
func reserveAPKRemovalSourceExecFDs(files []*os.File) (reserved []*os.File, result error) {
	if len(files) != 9 {
		return nil, errors.New("APK source exec requires its exact original descriptor inventory")
	}
	defer func() {
		if result != nil {
			for _, file := range reserved {
				result = errors.Join(result, file.Close())
			}
			reserved = nil
		}
	}()
	for i, file := range files {
		if file == nil {
			return reserved, errors.New("APK source exec lost an original descriptor")
		}
		want := apkRemovalSourceExecFirstFD + i
		fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, want)
		if err != nil {
			return reserved, err
		}
		duplicate := os.NewFile(uintptr(fd), "apk-original-source-exec-reference")
		reserved = append(reserved, duplicate)
		if fd != want {
			return reserved, errors.New("APK source exec fixed descriptor slot is already occupied")
		}
	}
	return reserved, nil
}

// Exec replaces the installed process image itself. It creates no companion
// installed-image consumer and carries no installed executable descriptor.
// All namespace creation occurred through the original backup owner; the new
// image receives read-only references and cannot reconstruct that owner.
func (s *apkRemovalSourceBackup) ExecGuardedOutside(ctx context.Context) error {
	return s.execGuardedOutside(ctx, nil)
}

func (s *apkRemovalSourceBackup) execGuardedOutside(ctx context.Context, invocation *apkRemovalPreparationInvocation) (result error) {
	if s == nil {
		return errors.New("APK source exec requires its unused original creation owner")
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	if s.owner != s || s.closed || s.attempted {
		return errors.New("APK source exec requires its unused original creation owner")
	}
	s.attempted = true
	if err := s.check(ctx); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, left.Close(), right.Close()) }()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return err
	}
	self := os.NewFile(uintptr(fd), "apk-original-pre-exec-self")
	defer func() { result = errors.Join(result, self.Close()) }()
	if err := validateAPKRemovalProcessHandle(ctx, self, s.creator); err != nil {
		return err
	}
	p := apkRemovalSourceExecPacket{Schema: apkRemovalSourceExecSchema, Entry: s.entry, BackupLeaf: s.leaf, Directory: s.directoryIdentity, Files: s.identities}
	role := "outside-lock-stop"
	if invocation != nil {
		if invocation.owner != invocation || invocation.backup != s || invocation.claimed {
			return errors.New("APK preparation exec requires its unused original invocation owner")
		}
		invocation.claimed = true
		preparation := &invocation.record
		if err := validateAPKRemovalPreparationRecord(*preparation); err != nil || preparation.Creator != s.creator || preparation.BootID != s.entry.BootID || preparation.Selected != s.entry.Selected || preparation.Version != s.original.version || preparation.ArchiveSHA256 != s.original.artifact.SHA256 || preparation.ManifestSHA256 != apkTransitionDigest(s.original.manifest) || preparation.SignatureSHA256 != apkTransitionDigest(s.original.signature) {
			return errors.Join(errors.New("APK preparation exec differs from its original invocation"), err)
		}
		copy := *preparation
		p.Schema = apkRemovalPreparationSourceExecSchema
		p.Entry.Schema = apkRemovalKeeperPreparationEntrySchema
		p.Entry.Preparation = &copy
		role = "outside-preparation"
	}
	raw, err := apkExecutionJSON(p)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		return err
	}
	// Both socket endpoints survive exec solely to consume this one queued
	// self-credentialed packet without turning peer closure into a false loss.
	files := []*os.File{s.files["launch-source"], s.files["source.apk"], s.directory.file, right, left, s.files["manifest.json"], s.files["manifest.sig"], self, s.files["source-intent.json"]}
	reserved, err := reserveAPKRemovalSourceExecFDs(files)
	if err != nil {
		return err
	}
	defer func() {
		for _, file := range reserved {
			result = errors.Join(result, file.Close())
		}
	}()
	if err := s.check(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	images, err := observeAPKRemovalSourceExecImages()
	if err != nil {
		return err
	}
	if _, err := observeAPKRemovalSourceExecStandard(images); err != nil {
		return err
	}
	// Announce this before the irreversible boundary, when an output failure
	// still has normal error semantics. No successful uninstall is claimed.
	if _, err := fmt.Fprintf(os.Stderr, "APK source handoff retains private backup %s. A failure after descriptor isolation terminates this CLI with status 125.\n", s.BackupPath()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The named executable remains an identified private backup after exec.
	// Exact descriptor execution avoids re-resolving its namespace at launch.
	return execAPKRemovalSourceReserved(reserved, images, []string{"syswarden-cli", "internal-apk-removal-role", role}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"})
}

type apkRemovalSourceExecReadOnly struct {
	owner     *apkRemovalSourceExecReadOnly
	files     []*os.File
	directory *os.Root
	packet    apkRemovalSourceExecPacket
	source    *apkRemovalLaunchSource
	closed    bool
	closeErr  error
}

func validateAPKRemovalSourceExecPacket(p apkRemovalSourceExecPacket, current apkNativeProcess) error {
	if p.Entry.SealedArchive != nil {
		return errors.New("APK source exec requires its original named backup phase")
	}
	old := p.Entry.Outside
	if !validAPKRemovalSourceExecSchema(p) || !validAPKRemovalKeeperEntrySchema(p.Entry) || !validSHA256(p.Entry.Challenge) || old.PID <= 1 || old.Start == 0 || old.PID != current.PID || old.Start != current.Start || old.ParentPID != current.ParentPID || old.Executable.SHA256 != current.Executable.SHA256 || current.Executable != p.Entry.Source || old.Executable.Identity.Device == current.Executable.Identity.Device && old.Executable.Identity.Inode == current.Executable.Identity.Inode {
		return errors.New("APK source exec does not describe an exact same-process external-image replacement")
	}
	if !strings.HasPrefix(p.BackupLeaf, apkRemovalSourceBackupPrefix) || !validSHA256(strings.TrimPrefix(p.BackupLeaf, apkRemovalSourceBackupPrefix)) {
		return errors.New("APK source exec backup leaf is invalid")
	}
	if len(p.Files) != len(apkRemovalSourceBackupNames) || p.Directory.Mode != unix.S_IFDIR|0700 || p.Directory.UID != 0 || p.Directory.GID != 0 {
		return errors.New("APK source exec backup inventory is incomplete")
	}
	for _, name := range apkRemovalSourceBackupNames {
		file, present := p.Files[name]
		mode := uint32(0400)
		if name == "launch-source" {
			mode = 0500
		}
		if !present || !validSHA256(file.SHA256) || file.Identity.Mode != unix.S_IFREG|mode || file.Identity.UID != 0 || file.Identity.GID != 0 || file.Identity.Links != 1 || file.Identity.Size <= 0 || file.Identity.Size > maxPackageBytes {
			return errors.New("APK source exec backup file identity is unsafe")
		}
	}
	if p.Files["launch-source"] != current.Executable || p.Files["manifest.json"].SHA256 != apkTransitionDigest(p.Entry.Manifest) || p.Files["manifest.sig"].SHA256 != apkTransitionDigest(p.Entry.Signature) {
		return errors.New("APK source exec signed source descriptors differ")
	}
	return nil
}

func receiveAPKRemovalSourceExec(ctx context.Context) (owned *apkRemovalSourceExecReadOnly, result error) {
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK source exec requires its fixed root continuation")
	}
	b := &apkRemovalSourceExecReadOnly{}
	b.owner = b
	for i := 0; i < 9; i++ {
		fd := apkRemovalSourceExecFirstFD + i
		b.files = append(b.files, os.NewFile(uintptr(fd), "apk-inherited-read-only-source-reference"))
		unix.CloseOnExec(fd)
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, b.Close())
			owned = nil
		}
	}()
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.files[3], current, b.files[7], 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, received.Close()) }()
	if err := decodeAPKTransitionJSON(received.raw, &b.packet); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(b.packet)
	if err != nil || !bytes.Equal(raw, received.raw) {
		return nil, errors.Join(errors.New("APK source exec packet is not canonical"), err)
	}
	if !strings.HasPrefix(b.packet.BackupLeaf, apkRemovalSourceBackupPrefix) {
		return nil, errors.New("APK source exec backup leaf is outside its fixed profile")
	}
	if err := validateAPKRemovalSourceExecPacket(b.packet, current); err != nil {
		return nil, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != b.packet.Entry.BootID {
		return nil, errors.Join(errors.New("APK source exec original boot changed"), err)
	}
	parent, _, _, err := openAPKRemovalSourceBackupParent(ctx, false)
	if err != nil {
		return nil, err
	}
	defer parent.close()
	held, err := b.files[2].Stat()
	named, namedErr := parent.root.Lstat(b.packet.BackupLeaf)
	if err != nil || namedErr != nil || apkTransitionStat(held.Sys().(*syscall.Stat_t)) != b.packet.Directory || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != b.packet.Directory {
		return nil, errors.Join(errors.New("APK source exec retained directory changed"), err, namedErr)
	}
	b.directory, err = os.OpenRoot("/proc/self/fd/66")
	if err != nil {
		return nil, err
	}
	listing, err := b.directory.Open(".")
	if err != nil {
		return nil, err
	}
	names, listErr := listing.Readdirnames(6)
	closeErr := listing.Close()
	sort.Strings(names)
	if listErr != nil && listErr != io.EOF || closeErr != nil || !reflect.DeepEqual(names, apkRemovalSourceBackupNames) {
		return nil, errors.Join(errors.New("APK source exec backup namespace changed"), listErr, closeErr)
	}
	bindings := map[string]int{"launch-source": 0, "source.apk": 1, "manifest.json": 5, "manifest.sig": 6, "source-intent.json": 8}
	for name, index := range bindings {
		file, expected := b.files[index], b.packet.Files[name]
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&(unix.O_PATH|unix.O_APPEND|unix.O_NONBLOCK) != 0 {
			return nil, errors.Join(errors.New("APK source exec inherited file is not read-only regular custody"), err)
		}
		info, err := file.Stat()
		named, namedErr := b.directory.Lstat(name)
		if err != nil || namedErr != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != expected.Identity || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != expected.Identity {
			return nil, errors.Join(errors.New("APK source exec file descriptor or backup name changed"), err, namedErr)
		}
		if name != "source.apk" {
			actual, err := historicalNativeFile(file)
			if err != nil || actual != expected {
				return nil, errors.Join(errors.New("APK source exec retained backup bytes changed"), err)
			}
		}
	}
	var intent apkRemovalSourceBackupIntent
	intentRaw, err := io.ReadAll(io.NewSectionReader(b.files[8], 0, min(b.packet.Files["source-intent.json"].Identity.Size+1, int64(apkRemovalDispatchPacketLimit))))
	if err != nil || decodeAPKTransitionJSON(intentRaw, &intent) != nil {
		return nil, errors.Join(errors.New("APK source exec backup intent is unavailable"), err)
	}
	canonical, err := apkExecutionJSON(intent)
	if err != nil || !bytes.Equal(canonical, intentRaw) || intent.Schema != apkRemovalSourceBackupSchema || intent.Purpose != "retained-signed-launch-source-only" || intent.BootID != boot || intent.Creator != b.packet.Entry.Outside || intent.Version != b.packet.Entry.Version || intent.ManifestSHA256 != apkTransitionDigest(b.packet.Entry.Manifest) || intent.SignatureSHA256 != apkTransitionDigest(b.packet.Entry.Signature) || intent.CLISHA256 != current.Executable.SHA256 || !intent.RetainedPrivateBackup || intent.InstalledOriginAdmitted || intent.MutationAuthorized {
		return nil, errors.Join(errors.New("APK source exec backup intent claims a different source or authority"), err)
	}
	original, err := apkRemovalKeeperEntryCandidate(ctx, b.packet.Entry, b.files[1])
	if err != nil || original.artifact != intent.Artifact || original.artifact.SHA256 != b.packet.Files["source.apk"].SHA256 {
		return nil, errors.Join(errors.New("APK source exec original archive differs from retained intent"), err)
	}
	archive, err := createAPKRemovalLaunchArchive(ctx, b.packet.Entry, original, current)
	if err != nil {
		return nil, err
	}
	b.source, err = retainAPKRemovalLaunchSource(ctx, b.files[0], archive, b.packet.Entry.Selected, b.packet.Entry.Inputs)
	if err != nil {
		return nil, errors.Join(err, archive.close())
	}
	if b.source.boot != boot || b.source.nativeIdentity != b.packet.Entry.Native {
		return nil, errors.New("APK source exec original native runtime changed")
	}
	if b.packet.Entry.Preparation != nil {
		if _, err := retainAPKRemovalPreparationIntent(ctx, b.source, *b.packet.Entry.Preparation); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// Close releases only read-only references. It never unlinks, adopts or
// changes any retained private backup, including after a failed continuation.
func (b *apkRemovalSourceExecReadOnly) Close() error {
	if b == nil {
		return nil
	}
	if b.owner != b {
		return errors.New("APK copied exec observation cannot release original references")
	}
	if b.closed {
		return b.closeErr
	}
	var result error
	if b.source != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := b.source.CloseAfterReaping(ctx)
		cancel()
		if err != nil {
			b.source.state.mu.Lock()
			closed := b.source.state.closed
			b.source.state.mu.Unlock()
			if !closed {
				return err
			}
			result = errors.Join(result, err)
		}
	}
	b.closed = true
	if b.directory != nil {
		result = errors.Join(result, b.directory.Close())
	}
	for _, file := range b.files {
		result = errors.Join(result, file.Close())
	}
	b.closeErr = result
	return result
}

// The prospective entry is deliberately abort-only. Its actual signed source
// and role topology are reusable by the future under-lock coordinator, but no
// public uninstall caller issues this exec until all admission owners exist.
func runAPKRemovalSourceExecRole(ctx context.Context) (result error) {
	b, err := receiveAPKRemovalSourceExec(ctx)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, b.Close()) }()
	if b.source.preparation != nil {
		return errors.New("APK preparation requires its separately selected fixed outside role")
	}
	backup := filepath.Join(apkRemovalSourceBackupParent, b.packet.BackupLeaf)
	launch, launchErr := startAPKRemovalOutsideKeeper(ctx, b.source)
	if launch != nil {
		for {
			cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			err := launch.AbortAndClose(cleanup)
			cancel()
			launch.state.mu.Lock()
			closed := launch.state.owner == launch && launch.state.closed
			launch.state.mu.Unlock()
			if closed {
				result = errors.Join(result, err)
				break
			}
			// Retain the actual outside owner through unresolved keeper cleanup.
			time.Sleep(100 * time.Millisecond)
		}
	}
	return errors.Join(result, launchErr, fmt.Errorf("APK guarded source handoff closed without package mutation; retained private backup %s; complete uninstall admission is unavailable", backup))
}
