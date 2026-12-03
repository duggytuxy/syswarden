//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalKeeperJournalSchema = "syswarden-apk-removal-keeper/v1"
const apkRemovalKeeperPayloadJournalSchema = "syswarden-apk-removal-keeper/v2"
const apkRemovalKeeperHostJournalSchema = "syswarden-apk-removal-keeper/v3"
const apkRemovalKeeperReleaseJournalSchema = "syswarden-apk-removal-keeper/v4"
const apkRemovalKeeperDormantJournalSchema = "syswarden-apk-removal-keeper/v5"

type apkRemovalKeeperJournalRecord struct {
	OriginalRelease               *apkRemovalOriginalRelease  `json:"original_release,omitempty"`
	Schema                        string                      `json:"schema"`
	Plan                          apkRemovalBarrierPlan       `json:"plan"`
	Keeper                        apkNativeProcess            `json:"keeper"`
	Helper                        apkNativeProcess            `json:"helper"`
	OriginalPayload               *apkOriginalPayloadProposal `json:"original_payload,omitempty"`
	OriginalPayloadSHA256         string                      `json:"original_payload_sha256,omitempty"`
	OriginalHostSHA256            string                      `json:"original_host_sha256,omitempty"`
	OriginalDormantServicesSHA256 string                      `json:"original_dormant_services_sha256,omitempty"`
}

type apkRemovalKeeperJournalLeaf struct {
	file     *os.File
	identity apkTransitionIdentity
	sha256   string
	limit    int64
}

// This private, locked journal retains original evidence, never an erase permit.
// Reopening it does not reconstruct pidfds, grant recovery authority or clear
// debt. The original handle custody and fresh native exclusion remain separate.
// Even an unchanged-state observation leaves recovery required until payload,
// services, rules and the complete traced family have been accounted for.
type apkRemovalKeeperJournal struct {
	path              string
	parent, directory *pinnedServiceDirectory
	record            apkRemovalKeeperJournalRecord
	digest            string
	leaves            map[string]apkRemovalKeeperJournalLeaf
	payload           *apkOriginalPayloadCustody
	closed, failed    bool
}

func (j *apkRemovalKeeperJournal) Close() error {
	if j == nil || j.closed {
		return nil
	}
	j.closed = true
	var result error
	if j.payload != nil {
		result = errors.Join(result, j.payload.Close())
	}
	for _, leaf := range j.leaves {
		result = errors.Join(result, leaf.file.Close())
	}
	if j.directory != nil {
		result = errors.Join(result, j.directory.file.Close(), j.directory.root.Close())
	}
	if j.parent != nil {
		result = errors.Join(result, j.parent.file.Close(), j.parent.root.Close())
	}
	return result
}

func openAPKRemovalKeeperJournalDirectory(ctx context.Context, path string, create bool) (j *apkRemovalKeeperJournal, result error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." || path == "/" {
		return nil, errors.New("APK keeper journal requires a live context and exact private path")
	}
	j = &apkRemovalKeeperJournal{path: path, leaves: map[string]apkRemovalKeeperJournalLeaf{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
			j = nil
		}
	}()
	var err error
	j.parent, err = openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return j, err
	}
	if create {
		// Never overwrite a prior attempt, including an incomplete publication.
		if err = j.parent.root.Mkdir(filepath.Base(path), 0700); err != nil {
			return j, err
		}
		if err = j.parent.sync(); err != nil {
			return j, err
		}
	}
	j.directory, err = openExistingPinnedServiceDirectory(path)
	if err != nil {
		return j, err
	}
	info, err := j.directory.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return j, errors.Join(errors.New("APK keeper journal is not private"), err)
	}
	if err = unix.Flock(j.directory.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return j, err
	}
	return j, j.checkDirectories(ctx)
}

func (j *apkRemovalKeeperJournal) checkDirectories(ctx context.Context) error {
	if j == nil || j.closed || j.failed || ctx == nil {
		return errors.New("APK keeper journal custody is unavailable")
	}
	info, err := j.directory.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.Join(errors.New("APK keeper journal privacy changed"), err)
	}
	return errors.Join(ctx.Err(), attestRetainedDirectoryParent(filepath.Dir(j.path), j.parent, false), attestRetainedDirectoryParent(j.path, j.directory, false))
}

func (j *apkRemovalKeeperJournal) capture(name, expected string, limit int64) (result error) {
	f, err := j.directory.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, f.Close())
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Mode != syscall.S_IFREG|0400 || st.Nlink != 1 || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || st.Size <= 0 || st.Size > limit {
		return errors.New("APK keeper journal leaf metadata is unsafe")
	}
	// Retain the original descriptor so same-byte name replacement is rejected.
	j.leaves[name] = apkRemovalKeeperJournalLeaf{f, apkTransitionStat(st), expected, limit}
	if err = j.checkLeaf(context.Background(), name); err != nil {
		delete(j.leaves, name)
		return err
	}
	return nil
}

func (j *apkRemovalKeeperJournal) checkLeaf(ctx context.Context, name string) error {
	leaf := j.leaves[name]
	before, err := leaf.file.Stat()
	if err != nil {
		return err
	}
	if apkTransitionStat(before.Sys().(*syscall.Stat_t)) != leaf.identity {
		return errors.New("APK keeper journal held evidence changed")
	}
	digest, err := hashAPKProcessExecutable(ctx, io.NewSectionReader(leaf.file, 0, leaf.identity.Size), leaf.identity.Size)
	if err != nil || digest != leaf.sha256 {
		return errors.Join(errors.New("APK keeper journal evidence digest differs"), err)
	}
	after, err := leaf.file.Stat()
	if err != nil {
		return err
	}
	named, err := j.directory.root.Lstat(name)
	if err != nil {
		return err
	}
	if apkTransitionStat(after.Sys().(*syscall.Stat_t)) != leaf.identity || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != leaf.identity {
		return errors.New("APK keeper journal evidence identity changed")
	}
	return nil
}

func (j *apkRemovalKeeperJournal) Revalidate(ctx context.Context) error {
	if err := j.checkDirectories(ctx); err != nil {
		return err
	}
	f, err := j.directory.root.Open(".")
	if err != nil {
		return err
	}
	names, e := f.Readdirnames(11)
	closed := f.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return errors.Join(e, closed)
	}
	expectedCount := len(j.leaves)
	_, originalPublished := j.leaves["original.json"]
	withPayload := j.record.OriginalPayload != nil && originalPublished
	if originalPublished && j.record.OriginalHostSHA256 != "" {
		if _, ok := j.leaves[apkRemovalHostLeaf]; !ok {
			return errors.New("APK host custody is incomplete")
		}
	}
	if originalPublished && j.record.OriginalDormantServicesSHA256 != "" {
		leaf, ok := j.leaves[apkRemovalDormantServicesLeaf]
		if !ok || leaf.sha256 != j.record.OriginalDormantServicesSHA256 {
			return errors.New("APK dormant service custody is incomplete")
		}
	}
	if originalPublished && j.record.OriginalRelease != nil {
		for name, binding := range j.releaseLeaves() {
			leaf, ok := j.leaves[name]
			if !ok || leaf.sha256 != binding.digest {
				return errors.New("APK original release custody is incomplete")
			}
		}
	}
	if withPayload {
		expectedCount++
		if err = j.revalidatePayload(ctx); err != nil {
			return err
		}
	}
	if closed != nil || len(names) != expectedCount {
		return errors.Join(errors.New("APK keeper journal inventory is incomplete or unexpected"), closed)
	}
	for _, name := range names {
		if withPayload && name == apkRemovalKeeperPayloadDirectory {
			continue
		}
		if _, ok := j.leaves[name]; !ok {
			return errors.New("APK keeper journal contains unrecognized evidence")
		}
	}
	for name := range j.leaves {
		if err = j.checkLeaf(ctx, name); err != nil {
			return err
		}
	}
	// Hashing another file must not hide a replacement of an earlier name.
	for name, leaf := range j.leaves {
		named, e := j.directory.root.Lstat(name)
		if e != nil {
			return e
		}
		if apkTransitionStat(named.Sys().(*syscall.Stat_t)) != leaf.identity {
			return errors.New("APK keeper journal changed during complete custody sweep")
		}
	}
	return j.checkDirectories(ctx)
}

// Pending files intentionally remain on any failed write, sync or publication.
// They invalidate the journal inventory rather than becoming an inferred pass.
func (j *apkRemovalKeeperJournal) publish(ctx context.Context, name string, reader io.Reader, size int64) (result error) {
	if err := j.Revalidate(ctx); err != nil {
		return err
	}
	pending := "." + name + ".pending"
	f, err := j.directory.root.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(reader, size+1))
	modeErr := f.Chmod(0400)
	result = errors.Join(copyErr, modeErr, f.Sync(), f.Close())
	if result != nil || n != size {
		return errors.Join(errors.New("APK keeper journal publication is incomplete"), result)
	}
	if err = j.checkDirectories(ctx); err != nil {
		return err
	}
	if err = unix.Renameat2(j.directory.fd, pending, j.directory.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return errors.Join(j.directory.sync(), j.checkDirectories(ctx))
}

func validateAPKRemovalKeeperJournalRecord(r apkRemovalKeeperJournalRecord) error {
	if err := validateAPKRemovalKeeperPayloadRecord(r); err != nil {
		return err
	}
	if r.Keeper.PID <= 1 || r.Keeper.Start == 0 || !validSHA256(r.Keeper.Executable.SHA256) || r.Plan.Supervisor.ParentPID != r.Keeper.PID || r.Helper.ParentPID != r.Plan.Native.PID || r.Helper.Start == 0 || r.Helper.Executable != r.Plan.Helper {
		return errors.New("APK keeper journal original role binding differs")
	}
	seen := map[int]bool{}
	for _, p := range []apkNativeProcess{r.Keeper, r.Plan.Supervisor, r.Plan.Native, r.Helper} {
		if p.PID <= 1 || seen[p.PID] {
			return errors.New("APK keeper journal roles overlap")
		}
		seen[p.PID] = true
	}
	_, err := apkRemovalBarrierPlanDigest(r.Plan)
	return err
}

// A successful open proves only intact private evidence under an independent
// original-record digest. It cannot resume a lost in-memory coordinator.
func reopenAPKRemovalKeeperJournal(ctx context.Context, path, digest string) (j *apkRemovalKeeperJournal, result error) {
	// The reserved archival namespace never becomes an ordinary recovery
	// journal, including when its marker has been removed in place. This is
	// API separation, not authority over evidence relocated by an administrator.
	parent := filepath.Base(filepath.Dir(path))
	if filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Base(path) == "original" && strings.HasPrefix(parent, apkRemovalArchivalProducerPrefix) && validSHA256(strings.TrimPrefix(parent, apkRemovalArchivalProducerPrefix)) {
		return nil, errors.New("APK archival producer bytes cannot be reopened as a recovery journal")
	}
	if !validSHA256(digest) {
		return nil, errors.New("APK keeper journal original digest is absent")
	}
	j, result = openAPKRemovalKeeperJournalDirectory(ctx, path, false)
	if result != nil {
		return nil, result
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
			j = nil
		}
	}()
	j.digest = digest
	if result = j.capture("original.json", digest, 2<<20); result != nil {
		return j, result
	}
	raw, err := io.ReadAll(io.NewSectionReader(j.leaves["original.json"].file, 0, j.leaves["original.json"].identity.Size))
	if err != nil {
		return j, err
	}
	if result = decodeAPKTransitionJSON(raw, &j.record); result != nil {
		return j, result
	}
	if result = validateAPKRemovalKeeperJournalRecord(j.record); result != nil {
		return j, result
	}
	if result = j.capture("original.snapshot", j.record.Plan.SnapshotSHA256, apkRemovalSnapshotLimit); result != nil {
		return j, result
	}
	snapshot, err := j.originalSnapshot()
	if err != nil {
		return j, err
	}
	if result = snapshot.Close(); result != nil {
		return j, result
	}
	for name, binding := range j.releaseLeaves() {
		if err = j.capture(name, binding.digest, binding.limit); err != nil {
			return j, err
		}
	}
	if j.record.OriginalHostSHA256 != "" {
		if err = j.capture(apkRemovalHostLeaf, j.record.OriginalHostSHA256, apkRemovalHostLimit); err != nil {
			return j, err
		}
		if _, err = j.readHostEvidence(); err != nil {
			return j, err
		}
	}
	if j.record.OriginalDormantServicesSHA256 != "" {
		if err = j.capture(apkRemovalDormantServicesLeaf, j.record.OriginalDormantServicesSHA256, apkRemovalDormantServicesLimit); err != nil {
			return j, err
		}
		if _, err = j.readDormantServices(); err != nil {
			return j, err
		}
	}
	if j.record.OriginalPayload != nil {
		j.payload, err = reopenAPKOriginalPayloadAt(ctx, "/", filepath.Join(path, apkRemovalKeeperPayloadDirectory), j.record.OriginalPayload, j.record.OriginalPayloadSHA256)
		if err != nil {
			return j, err
		}
	}
	if _, err = j.directory.root.Lstat("keeper-loss-observed.json"); err == nil {
		// This record is informational. Validate its exact bounded shape and link;
		// it never suppresses the outstanding recovery obligation on reopen.
		raw, readErr := readAPKRemovalKeeperObservation(j.directory)
		if readErr != nil || len(raw) > 4096 {
			return j, errors.Join(errors.New("APK keeper observation is unreadable or oversized"), readErr)
		}
		var observation apkRemovalKeeperJournalObservation
		if err = decodeAPKTransitionJSON(raw, &observation); err != nil {
			return j, err
		}
		if err = j.validateObservation(observation); err != nil {
			return j, err
		}
		if err = j.capture("keeper-loss-observed.json", apkTransitionDigest(raw), 4096); err != nil {
			return j, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return j, err
	}
	if err = j.captureOriginalRoles(); err != nil {
		return j, err
	}
	return j, j.Revalidate(ctx)
}

func (j *apkRemovalKeeperJournal) originalSnapshot() (_ *os.File, result error) {
	leaf, ok := j.leaves["original.snapshot"]
	if !ok {
		return nil, errors.New("APK keeper original snapshot is absent")
	}
	fd, err := unix.MemfdCreate("syswarden-apk-removal-recovered", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "syswarden-apk-removal-recovered")
	defer func() {
		if result != nil {
			result = errors.Join(result, f.Close())
		}
	}()
	n, err := io.Copy(f, io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil || n != leaf.identity.Size {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	if err = f.Chmod(0400); err != nil {
		return nil, err
	}
	if _, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, apkRemovalSnapshotSeals); err != nil {
		return nil, err
	}
	if _, err = readAPKRemovalOriginalSnapshot(f, j.record.Plan.SnapshotSHA256, j.record.Plan.Original); err != nil {
		return nil, err
	}
	return f, nil
}

type apkRemovalKeeperJournalObservation struct {
	Schema           string                              `json:"schema"`
	OriginalSHA256   string                              `json:"original_sha256"`
	RecoveryRequired bool                                `json:"recovery_required"`
	Observation      apkRemovalKeeperRecoveryObservation `json:"observation"`
}

func (j *apkRemovalKeeperJournal) validateObservation(r apkRemovalKeeperJournalObservation) error {
	digest, err := apkRemovalBarrierPlanDigest(j.record.Plan)
	if err != nil {
		return err
	}
	snapshot, err := j.originalSnapshot()
	if err != nil {
		return err
	}
	original, readErr := readAPKRemovalOriginalSnapshot(snapshot, j.record.Plan.SnapshotSHA256, j.record.Plan.Original)
	if err = errors.Join(readErr, snapshot.Close()); err != nil {
		return err
	}
	want := apkRemovalKeeperRecoveryObservation{digest, 4, j.record.Plan.Original.BootID, apkTransitionDigest(original.World), apkTransitionDigest(original.Database)}
	if r.Schema != "syswarden-apk-removal-keeper-observation/v1" || r.OriginalSHA256 != j.digest || !r.RecoveryRequired || !reflect.DeepEqual(r.Observation, want) {
		return errors.New("APK keeper observation cannot close or change original recovery debt")
	}
	return nil
}

func readAPKRemovalKeeperObservation(directory *pinnedServiceDirectory) ([]byte, error) {
	return readAPKRemovalKeeperReceipt(directory, "keeper-loss-observed.json")
}

func readAPKRemovalKeeperReceipt(directory *pinnedServiceDirectory, name string) (_ []byte, result error) {
	if name != "keeper-loss-observed.json" && name != apkRemovalReapedLeaf {
		return nil, errors.New("APK recovery receipt name is unsupported")
	}
	f, err := directory.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Mode != syscall.S_IFREG|0400 || st.Nlink != 1 || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || st.Size <= 0 || st.Size > 4096 {
		return nil, errors.New("APK keeper observation metadata is unsafe")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	after, err := f.Stat()
	if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != apkTransitionStat(st) {
		return nil, errors.Join(errors.New("APK keeper observation changed while reading"), err)
	}
	return raw, nil
}
