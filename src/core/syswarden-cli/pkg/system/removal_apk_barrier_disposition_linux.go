//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const apkErasedBarrierSchema = "syswarden-erased-apk-barrier/v1"

// ErasedAPKBarrierPlan preserves the directory names and changes only the
// location of the original removal barrier. Its encoding is the approval input.
type ErasedAPKBarrierPlan struct {
	Schema           string                      `json:"schema"`
	Action           string                      `json:"action"`
	Execution        string                      `json:"execution_sha256"`
	Retirement       string                      `json:"launcher_retirement_sha256"`
	ConfigDecisions  []string                    `json:"config_decisions_sha256"`
	CurrentConfig    string                      `json:"current_config_sha256"`
	Barrier          apkLauncherEvidence         `json:"original_barrier"`
	FilesystemHandle string                      `json:"original_file_handle_sha256"`
	ArchiveDirectory apkBarrierParent            `json:"private_archive_directory"`
	Preserve         []apkErasedBarrierDirectory `json:"preserve_directories"`
}

type apkBarrierParent struct {
	Device       uint64 `json:"device"`
	Inode        uint64 `json:"inode"`
	Mode         uint32 `json:"mode"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	HandleSHA256 string `json:"filesystem_handle_sha256"`
}

type apkErasedBarrierDirectory struct {
	Path     string           `json:"path"`
	Original apkBarrierParent `json:"original"`
}

// ErasedAPKBarrierResult identifies the one passive disposition on inspection,
// apply and restart. A terminal readback repeats the live and archived proofs.
type ErasedAPKBarrierResult struct {
	Stage      string               `json:"stage"`
	Plan       ErasedAPKBarrierPlan `json:"plan"`
	PlanSHA256 string               `json:"plan_sha256"`
}

type erasedAPKBarrierDisposition struct {
	state, private *pinnedServiceDirectory
	successor      *apkSourceDirectoryDisposition
	verifyRuntime  func(func() error) error
	plan           ErasedAPKBarrierPlan
	stage          string
}

func barrierDirectoryID(dir *os.Root, id apkTransitionIdentity) (apkBarrierParent, error) {
	f, err := dir.Open(".")
	if err != nil {
		return apkBarrierParent{}, err
	}
	handle, err := apkLauncherHandleDigest(int(f.Fd()), "", unix.AT_EMPTY_PATH)
	return apkBarrierParent{id.Device, id.Inode, id.Mode, id.UID, id.GID, handle}, errors.Join(err, f.Close())
}

func barrierRecordName(execution, suffix string) string {
	return "apk-retired-barrier-" + execution + "." + suffix
}

func (m *erasedAPKBarrierDisposition) original(h *apkLauncherLifecycleRemoval) (apkLauncherEvidence, error) {
	var r apkLauncherRetirement
	if h == nil || h.execution == nil || h.execution.transfer != nil || h.reference != h.currentReference ||
		decodeAPKTransitionJSON(h.execution.retirement, &r) != nil || r.Schema != apkLauncherCustodySchema ||
		r.Purpose != "owned-launcher-retirement" || r.ReceiptSHA256 != h.reference.ReceiptSHA256 ||
		r.Barrier.Identity.Mode != syscall.S_IFREG|0600 || r.Barrier.Identity.UID != 0 || r.Barrier.Identity.GID != 0 ||
		r.Barrier.Identity.Links != 1 || r.Barrier.Absent || r.Barrier.ContentSHA256 != apkTransitionDigest([]byte(RemovalTombstoneRecord)) {
		return apkLauncherEvidence{}, errors.New("APK barrier disposition lacks its direct original retirement")
	}
	return r.Barrier, nil
}

// openBarrier rejects aliases, reuse of an inode generation, added hard links,
// and any metadata change other than ctime from the authorized rename.
func openErasedAPKBarrier(dir *pinnedServiceDirectory, name string, original apkLauncherEvidence, handle string, moved bool) (_ *os.File, actual apkTransitionIdentity, actualHandle string, result error) {
	file, err := dir.root.OpenFile(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, actual, "", err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	info, err := file.Stat()
	id, statErr := apkLauncherIdentity(info)
	if err != nil || statErr != nil || id.Mode != syscall.S_IFREG|0600 || id.Links != 1 || id.Size != int64(len(RemovalTombstoneRecord)) {
		return nil, actual, "", errors.New("APK barrier has invalid held metadata")
	}
	want := original.Identity
	if moved {
		want.ChangedSec, want.ChangedNS = id.ChangedSec, id.ChangedNS
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(len(RemovalTombstoneRecord)+1)))
	actualHandle, handleErr := apkLauncherHandleDigest(int(file.Fd()), "", unix.AT_EMPTY_PATH)
	named, namedErr := dir.root.Lstat(name)
	namedID, identityErr := apkLauncherIdentity(named)
	if err != nil || handleErr != nil || namedErr != nil || identityErr != nil || namedID != id || id != want ||
		string(raw) != RemovalTombstoneRecord || apkTransitionDigest(raw) != original.ContentSHA256 || handle != "" && handle != actualHandle {
		return nil, actual, "", errors.New("APK barrier differs from its original bytes, inode or filesystem generation")
	}
	return file, id, actualHandle, nil
}

// Only the dedicated archived-CLI route may consume this successor proof.
// The ordinary launcher reader still requires the live original barrier.
func (m *erasedAPKBarrierDisposition) archivedOriginal(h *apkLauncherLifecycleRemoval) (apkLauncherEvidence, error) {
	var none apkLauncherEvidence
	if m.private == nil || m.state == nil {
		return none, errors.New("APK barrier disposition lacks its held parents")
	}
	if _, err := m.state.root.Lstat(removalTombstoneName); !errors.Is(err, os.ErrNotExist) {
		return none, errors.New("APK original barrier name is occupied or inaccessible")
	}
	if err := attestRetainedDirectoryParent(apkRecoveryParent, m.private, false); err != nil {
		return none, err
	}
	if err := m.attestStateDirectory(); err != nil {
		return none, err
	}
	original, err := m.original(h)
	if err != nil {
		return none, err
	}
	execution := h.currentReference.PlanSHA256
	raw, err := readAPKTransitionBytes(m.private, barrierRecordName(execution, "approved.json"), 32768)
	var p ErasedAPKBarrierPlan
	if err != nil || decodeAPKTransitionJSON(raw, &p) != nil || p.Schema != apkErasedBarrierSchema || p.Execution != execution ||
		p.Retirement != apkTransitionDigest(h.execution.retirement) || p.Barrier != original || !validSHA256(p.FilesystemHandle) {
		return none, errors.New("APK archived barrier has no authorized disposition for its exact closed execution")
	}
	f, _, _, err := openErasedAPKBarrier(m.private, barrierRecordName(execution, "original"), original, p.FilesystemHandle, true)
	if err != nil {
		return none, err
	}
	return original, f.Close()
}

func requireBarrierNames(root *os.Root, names ...string) error {
	entries, err := readBoundedSharedRemovalEntries(root)
	if err != nil {
		return err
	}
	actual := make([]string, 0, len(entries))
	for _, e := range entries {
		actual = append(actual, e.Name())
	}
	slices.Sort(actual)
	slices.Sort(names)
	if !slices.Equal(actual, names) {
		return errors.New("APK barrier disposition found changed directory membership")
	}
	return nil
}

// The archived CLI still scans the same original and relocated processes. Only
// its lifecycle witness changes location after the approved marker rename.
func reattestErasedAPKBarrierServices(host firewallRemovalPreparationHost, verifyBarrier func() error, retained func(func() error) (firewallRemovalProcessScanner, error)) error {
	if err := verifyBarrier(); err != nil {
		return err
	}
	host.postStopProcessScan = func() error {
		scanner, err := retained(verifyBarrier)
		if err != nil {
			return err
		}
		scanner.rejectCore = true
		return scanner.scan()
	}
	if err := host.reattest(); err != nil {
		return err
	}
	return verifyBarrier()
}

func (m *erasedAPKBarrierDisposition) guard(h *apkLauncherLifecycleRemoval, snapshot *config.APKOperatorRetentionSnapshot, private *pinnedServiceDirectory) error {
	if err := preflightHostRemovalMountBoundaries(); err != nil {
		return err
	}
	if err := AttestHistoricalHostRemovalComplete(); err != nil {
		return err
	}
	if err := attestSSHPolicyRemovalComplete(); err != nil {
		return err
	}
	if err := AttestRuntimeSocketAbsentForPackageRemoval(); err != nil {
		return err
	}
	original, err := m.original(h)
	if err != nil {
		return err
	}
	// Revalidate the durable exclusion and stopped mutators at both sides of
	// the empty scheduling-store observation, including on terminal readback.
	verifyBarrier := func() error {
		barrier, err := h.finalizationBarrier()
		if err != nil || barrier != original {
			return errors.Join(errors.New("APK scheduling verification requires the original removal barrier"), err)
		}
		return nil
	}
	lifecycle := func() error {
		return reattestErasedAPKBarrierServices(productionFirewallRemovalPreparationHost(), verifyBarrier, retainedProcessScannerWithBarrier)
	}
	if err := m.verifyRuntime(lifecycle); err != nil {
		return err
	}
	if err := m.attestStateDirectory(); err != nil {
		return err
	}
	for path, mode := range apkLauncherPayloadModes {
		if mode&syscall.S_IFMT == syscall.S_IFREG {
			if _, err := h.store.anchor.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("APK package file remains present or inaccessible: %s", path)
			}
		}
	}
	for _, p := range []string{"opt/syswarden", "usr/lib/syswarden", "usr/share/doc/syswarden", "var/log/syswarden", "var/lib/.syswarden-removal-finalizing-v1", "run/syswarden", "run/syswarden-core.pid", "run/syswarden-firewall.pid", "etc/init.d/syswarden-core", "etc/init.d/syswarden-firewall", "etc/conf.d/syswarden-core", "etc/conf.d/syswarden-firewall", "etc/cron.d/syswarden", "usr/share/bash-completion/completions/syswarden"} {
		if _, err := h.store.anchor.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("APK barrier disposition requires absence of %s", p)
		}
	}
	decision, digest, approvals, err := apkBarrierOperatorDecisions()
	if err != nil {
		return err
	}
	execution := h.currentReference.PlanSHA256
	p := ErasedAPKBarrierPlan{Schema: apkErasedBarrierSchema, Action: "preserve-original-directories-and-archive-only-the-removal-barrier", Execution: execution,
		Retirement: apkTransitionDigest(h.execution.retirement), ConfigDecisions: approvals, CurrentConfig: digest, Barrier: original}
	var saved []apkTransitionHostEntry
	if err := decodeAPKTransitionJSON(snapshot.HostSnapshot, &saved); err != nil {
		return err
	}
	layout, err := apkBarrierResidualLayout(saved, decision)
	if err != nil {
		return err
	}
	for _, d := range layout {
		path, err := m.directoryLocation("/" + d.path)
		if err != nil {
			return err
		}
		relative := strings.TrimPrefix(path, "/")
		if err := h.store.pin(relative); err != nil {
			return err
		}
		if m.successor != nil && d.path == "etc/syswarden" {
			d.entries = slices.Clone(d.entries)
			for _, target := range apkHistoryDirectoryNames[:2] {
				location, err := m.directoryLocation(target)
				if err != nil {
					return err
				}
				if location != target {
					d.entries = slices.DeleteFunc(d.entries, func(name string) bool { return name == filepath.Base(target) })
				}
			}
		}
		dir, err := h.store.anchor.OpenRoot(relative)
		if err != nil {
			return err
		}
		info, e := dir.Stat(".")
		id, idErr := apkLauncherIdentity(info)
		binding, bindErr := barrierDirectoryID(dir, id)
		err = errors.Join(e, idErr, bindErr, requireBarrierNames(dir, d.entries...), dir.Close())
		if err != nil {
			return err
		}
		found := false
		for _, entry := range saved {
			if entry.Path == d.path {
				if found || entry.Absent || entry.LinkTarget != "" || entry.Identity.Inode == 0 || !apkLauncherSameParent(id, entry.Identity) {
					return errors.New("APK residual directory has no original closed identity")
				}
				found = true
			}
		}
		if !found {
			return errors.New("APK residual directory was absent from the closed upgrade")
		}
		p.Preserve = append(p.Preserve, apkErasedBarrierDirectory{"/" + d.path, binding})
	}
	st, err := m.state.file.Stat()
	stateID, idErr := apkLauncherIdentity(st)
	pi, privateErr := private.file.Stat()
	privateID, privateIDErr := apkLauncherIdentity(pi)
	if err != nil || idErr != nil || privateErr != nil || privateIDErr != nil || stateID.Device != privateID.Device ||
		stateID.Device != original.Identity.Device || stateID.Mode&syscall.S_IFMT != syscall.S_IFDIR || stateID.Mode&0022 != 0 || stateID.UID != 0 || stateID.GID != 0 ||
		privateID.Mode != syscall.S_IFDIR|0700 || privateID.UID != 0 || privateID.GID != 0 {
		return errors.New("APK barrier disposition requires the original protected parents on one filesystem")
	}
	stateBinding, err := barrierDirectoryID(m.state.root, stateID)
	if err != nil {
		return err
	}
	p.Preserve = append(p.Preserve, apkErasedBarrierDirectory{filepath.Dir(RemovalTombstonePath), stateBinding})
	p.ArchiveDirectory, err = barrierDirectoryID(private.root, privateID)
	if err != nil {
		return err
	}
	archived := false
	if _, err := m.state.root.Lstat(removalTombstoneName); errors.Is(err, os.ErrNotExist) {
		archived = true
	} else if err != nil {
		return err
	}
	parent, name := m.state, removalTombstoneName
	if archived {
		if err := requireBarrierNames(m.state.root); err != nil {
			return err
		}
		parent, name = private, barrierRecordName(execution, "original")
	} else {
		if err := requireBarrierNames(m.state.root, removalTombstoneName); err != nil {
			return err
		}
		if _, err := private.root.Lstat(barrierRecordName(execution, "original")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("APK barrier has conflicting live and archived names")
		}
	}
	f, id, handle, err := openErasedAPKBarrier(parent, name, original, "", archived)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	p.FilesystemHandle = handle
	wire, err := apkExecutionJSON(p)
	if err != nil {
		return err
	}
	if m.plan.Execution != "" {
		prior, _ := apkExecutionJSON(m.plan)
		if !bytes.Equal(prior, wire) {
			return errors.New("APK barrier disposition changed after inspection")
		}
	}
	if err := m.readStage(p, wire, id, archived); err != nil {
		return err
	}
	m.plan = p
	return h.store.check()
}

func (m *erasedAPKBarrierDisposition) readStage(p ErasedAPKBarrierPlan, wire []byte, id apkTransitionIdentity, archived bool) error {
	approved, err := readAPKTransitionBytes(m.private, barrierRecordName(p.Execution, "approved.json"), 32768)
	stage := "review"
	if err == nil {
		if !bytes.Equal(approved, wire) {
			return errors.New("APK barrier approval differs from the complete current plan")
		}
		stage = "approved"
	} else if !errors.Is(err, os.ErrNotExist) || archived {
		return errors.New("APK barrier disposition has no matching original approval")
	}
	closed, err := readAPKTransitionBytes(m.private, barrierRecordName(p.Execution, "closed.json"), 4096)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil || !archived {
			return errors.New("APK terminal barrier record conflicts with the original")
		}
		want, err := barrierClosure(wire, id)
		if err != nil || !bytes.Equal(want, closed) {
			return errors.New("APK terminal barrier record differs from its archived inode")
		}
		stage = "closed"
	} else if archived {
		stage = "archived"
	}
	m.stage = stage
	return nil
}

func barrierClosure(plan []byte, id apkTransitionIdentity) ([]byte, error) {
	return apkExecutionJSON(struct {
		Schema   string                `json:"schema"`
		Approval string                `json:"approved_plan_sha256"`
		Archived apkTransitionIdentity `json:"archived_barrier"`
	}{"syswarden-erased-apk-barrier-closure/v1", apkTransitionDigest(plan), id})
}

// FinalizeErasedAPKBarrier inspects and, only when the exact digest is supplied,
// archives the original marker. It never removes or creates a host directory.
func FinalizeErasedAPKBarrier(ctx context.Context, approval string, verifyRuntime func(context.Context, func() error) error) (out ErasedAPKBarrierResult, result error) {
	if verifyRuntime == nil || approval != "" && !validSHA256(approval) {
		return out, errors.New("APK barrier disposition requires an exact inspection or reviewed approval")
	}
	m := &erasedAPKBarrierDisposition{verifyRuntime: func(guard func() error) error { return verifyRuntime(ctx, guard) }}
	err := withErasedAPKRecovery(ctx, m, func(_ *apkLauncherLifecycleRemoval, guard func() error) error {
		wire, err := apkExecutionJSON(m.plan)
		if err != nil {
			return err
		}
		digest := apkTransitionDigest(wire)
		if approval != "" && approval != digest {
			return errors.New("APK barrier disposition approval differs from the current inventory")
		}
		if approval != "" && m.stage != "closed" {
			if err := m.finish(wire, guard, unix.Renameat2); err != nil {
				return err
			}
		}
		if err := guard(); err != nil {
			return err
		}
		out = ErasedAPKBarrierResult{m.stage, m.plan, digest}
		return nil
	})
	return out, err
}

func (m *erasedAPKBarrierDisposition) finish(wire []byte, guard func() error, rename serviceArtifactRename) error {
	p := m.plan
	publish := func(suffix string, raw []byte) error {
		if err := guard(); err != nil {
			return err
		}
		return publishAPKBarrierRecord(m.private, barrierRecordName(p.Execution, suffix), raw, guard)
	}
	if err := publish("approved.json", wire); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if m.stage == "approved" {
		if err := m.move(guard, rename); err != nil {
			return err
		}
	}
	if err := guard(); err != nil {
		return err
	}
	if m.stage == "closed" {
		return nil
	}
	if m.stage != "archived" {
		return errors.New("APK barrier does not have a single archived original")
	}
	// Repeating both directory syncs also completes a crash after the rename.
	if err := errors.Join(m.state.sync(), m.private.sync()); err != nil {
		return err
	}
	f, id, _, err := openErasedAPKBarrier(m.private, barrierRecordName(p.Execution, "original"), p.Barrier, p.FilesystemHandle, true)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	closed, err := barrierClosure(wire, id)
	if err != nil {
		return err
	}
	return publish("closed.json", closed)
}

func (m *erasedAPKBarrierDisposition) move(guard func() error, rename serviceArtifactRename) (result error) {
	p := m.plan
	original, _, _, err := openErasedAPKBarrier(m.state, removalTombstoneName, p.Barrier, p.FilesystemHandle, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, original.Close()) }()
	if err := guard(); err != nil {
		return err
	}
	if m.stage != "approved" {
		return errors.New("APK barrier move requires its durable current approval")
	}
	heldBefore, heldErr := original.Stat()
	namedBefore, namedErr := m.state.root.Lstat(removalTombstoneName)
	heldID, idErr := apkLauncherIdentity(heldBefore)
	if heldErr != nil || namedErr != nil || idErr != nil || heldID != p.Barrier.Identity || !os.SameFile(heldBefore, namedBefore) {
		return errors.New("APK barrier was replaced before its approved move")
	}
	name := barrierRecordName(p.Execution, "original")
	if err := rename(m.state.fd, removalTombstoneName, m.private.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	held, heldErr := original.Stat()
	moved, movedErr := m.private.root.Lstat(name)
	if heldErr != nil || movedErr != nil {
		return errors.Join(errors.New("APK barrier move requires protected readback"), heldErr, movedErr)
	}
	if !os.SameFile(held, moved) {
		// Put a different object back only at the unoccupied source name. If
		// another name exists, preserve both and leave the approval unresolved.
		fd, err := unix.Openat(m.private.fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return errors.Join(errors.New("APK barrier replacement requires protected recovery"), err)
		}
		foreign := os.NewFile(uintptr(fd), "displaced APK barrier replacement")
		defer func() { result = errors.Join(result, foreign.Close()) }()
		foreignInfo, inspectErr := foreign.Stat()
		named, namedErr := m.private.root.Lstat(name)
		if inspectErr != nil || namedErr != nil || !os.SameFile(moved, foreignInfo) || !os.SameFile(foreignInfo, named) {
			return errors.New("APK barrier replacement changed before protected restoration")
		}
		rollback := rename(m.private.fd, name, m.state.fd, removalTombstoneName, unix.RENAME_NOREPLACE)
		return errors.Join(errors.New("APK barrier was replaced at the move boundary"), rollback, m.state.sync(), m.private.sync())
	}
	archived, _, _, err := openErasedAPKBarrier(m.private, name, p.Barrier, p.FilesystemHandle, true)
	if err != nil {
		return err
	}
	return errors.Join(archived.Sync(), archived.Close(), m.state.sync(), m.private.sync())
}

// An unnamed inode leaves no partial named record on interruption. A competing
// publication must already contain these exact authenticated bytes.
func publishAPKBarrierRecord(private *pinnedServiceDirectory, name string, wire []byte, guard func() error) error {
	return publishPrivateTerminalRecord(private, name, wire, 32768, "APK barrier disposition record", guard)
}

// Publish a closed record from a fully synchronized unnamed inode. The public
// name is never replaced, and a racing writer must have published identical bytes.
func publishPrivateTerminalRecord(private *pinnedServiceDirectory, name string, wire []byte, limit int64, description string, guard func() error) (result error) {
	if len(wire) == 0 || int64(len(wire)) > limit {
		return fmt.Errorf("%s exceeds its size bound", description)
	}
	verify := func() error {
		actual, err := readAPKTransitionBytes(private, name, limit)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, wire) {
			return fmt.Errorf("different %s already exists", description)
		}
		return private.sync()
	}
	if err := verify(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fd, err := unix.Openat(private.fd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "private "+description)
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	if _, err := file.Write(wire); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", file.Fd()), private.fd, name, unix.AT_SYMLINK_FOLLOW); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return verify()
}
