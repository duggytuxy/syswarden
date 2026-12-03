//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

const debHistoryAttribute = "user.syswarden.deb.historical-config.v1"
const debHistoryArchivePrefix = "/var/backups/syswarden-historical-config-"

type debHistorySelection struct {
	PublicationSHA256 string              `json:"publication_sha256,omitempty"`
	Plan              string              `json:"plan_sha256"`
	Nonce             string              `json:"archive_nonce"`
	Directory         debFinishGeneration `json:"archive_directory"`
}

func debHistoryReadPlan(custody *pinnedServiceDirectory, origin nativeDEBFinishOrigin, marker *debPreparedBarrier) (_ *pinnedServiceDirectory, plan debHistoryPlan, digest string, result error) {
	selected, err := readDebPreparedXattr[debHistorySelection](custody.file, debHistoryAttribute)
	if err != nil || selected == nil {
		return nil, plan, "", err
	}
	if marker == nil || !validSHA256(selected.Plan) || !validSHA256(selected.Nonce) || origin.Package != "syswarden" || !validSHA256(origin.RepairExecutionSHA256) {
		return nil, plan, "", errors.New("historical archival selection lacks its original repair and barrier")
	}
	if selected.PublicationSHA256 != "" {
		attempt, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
		if err != nil || attempt == nil {
			return nil, plan, "", errors.Join(errors.New("historical archival selection lost its original publication"), err)
		}
		actual, err := debFinishDigest(*attempt)
		directory, dirErr := debFinishDigest(selected.Directory)
		if err != nil || dirErr != nil || !attempt.valid(selected.Plan, attempt.Parent) || actual != selected.PublicationSHA256 || attempt.nonce(attempt.Slot) != selected.Nonce || attempt.Directory != directory {
			return nil, plan, "", errors.Join(errors.New("historical selection differs from the original directory reservation"), err, dirErr)
		}
	}
	archive, err := debFinishRootAt(debHistoryArchivePrefix+selected.Nonce, false)
	if err != nil {
		return nil, plan, "", err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, closeAPKExecutionDirectory(archive))
		}
	}()
	gen, err := debFinishFileGeneration(archive.file)
	if err != nil || gen != selected.Directory {
		return nil, plan, "", errors.Join(errors.New("historical archive directory generation differs"), err)
	}
	raw, err := nativeUpdateRead(archive, "plan.json", &plan)
	if err != nil || apkTransitionDigest(raw) != selected.Plan || plan.Schema != debHistorySchema || plan.Barrier != *marker || plan.Repair != origin.RepairExecutionSHA256 || plan.RepairClosure != origin.InstallationReceiptSHA256 || !validSHA256(plan.BeforeSHA256) || !validSHA256(plan.AfterSHA256) || plan.BeforeSHA256 == plan.AfterSHA256 || !validSHA256(plan.UpgradeClosure) || !validSHA256(plan.TranscriptSHA256) {
		return nil, plan, "", errors.Join(errors.New("historical archival selection differs from the original approved plan"), err)
	}
	for _, original := range plan.Files {
		if original.AttributesSHA256 != apkTransitionDigest(nil) {
			return nil, plan, "", errors.New("historical plan has unsupported extended attributes")
		}
	}
	allowed := map[string]bool{"plan.json": true}
	for _, i := range debHistoricalArchive {
		allowed[debHistoricalNames[i]] = true
	}
	if err := debFinishValidateEntries(archive, allowed); err != nil {
		return nil, plan, "", err
	}
	return archive, plan, selected.Plan, nil
}

func debHistoryFileAt(dir *pinnedServiceDirectory, name string, want debHistoryOriginal) (*os.File, error) {
	f, err := dir.root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	proof, err := inspectDEBFinishFile(f, 0600, 1<<20)
	attrs, xerr := apkRemovalDescriptorAttributes(f)
	info, sterr := f.Stat()
	named, nerr := dir.root.Lstat(name)
	if err != nil || xerr != nil || attrs != want.AttributesSHA256 || sterr != nil || nerr != nil || !os.SameFile(info, named) || proof != want.debFinishFile {
		return nil, errors.Join(fmt.Errorf("preserve changed original historical file %s", name), err, xerr, sterr, nerr, f.Close())
	}
	return f, nil
}

func debHistoryAtLocation(dir *pinnedServiceDirectory, name string, want debHistoryOriginal) (bool, error) {
	if _, err := dir.root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	f, err := debHistoryFileAt(dir, name, want)
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

func (p debHistoryPlan) retained() error { return p.retainedAt("/") }
func (p debHistoryPlan) retainedAt(root string) error {
	for _, i := range debHistoricalKeep {
		path := filepath.Join(root, debHistoricalPath(i))
		held, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
		if err != nil {
			return err
		}
		f, err := debHistoryFileAt(held, filepath.Base(path), p.Files[i])
		if f != nil {
			err = errors.Join(err, f.Close())
		}
		err = errors.Join(err, attestRetainedDirectoryParent(held.root.Name(), held, false), closeAPKExecutionDirectory(held))
		if err != nil {
			return err
		}
	}
	return nil
}

// Exactly one of the public and selected private names must contain the
// approved generation. An interruption after rename resumes by verifying both
// names, syncing both parents and leaving the archived original untouched.
func (p debHistoryPlan) files(archive *pinnedServiceDirectory, apply, complete bool) (result error) {
	return p.filesAt("/", archive, apply, complete)
}
func (p debHistoryPlan) filesAt(root string, archive *pinnedServiceDirectory, apply, complete bool) (result error) {
	if err := p.retainedAt(root); err != nil {
		return err
	}
	src, err := openExistingPinnedServiceDirectory(filepath.Join(root, debHistoricalModules))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(src)) }()
	gen, err := debFinishFileGeneration(src.file)
	if err != nil || gen != p.ModulesDirectory {
		return errors.Join(errors.New("original modules directory differs from the historical backup"), err)
	}
	for _, i := range debHistoricalArchive {
		name := debHistoricalNames[i]
		expected := p.Files[i]
		if err := attestRetainedDirectoryParent(src.root.Name(), src, false); err != nil {
			return err
		}
		live, err := debHistoryAtLocation(src, name, expected)
		if err != nil {
			return err
		}
		saved := false
		if archive != nil {
			if err := attestRetainedDirectoryParent(archive.root.Name(), archive, false); err != nil {
				return err
			}
			saved, err = debHistoryAtLocation(archive, name, expected)
			if err != nil {
				return err
			}
		}
		if live == saved || complete && !saved {
			return fmt.Errorf("historical archival is incomplete or ambiguous for %s", name)
		}
		if apply && live {
			if archive == nil {
				return errors.New("historical archive lacks approved custody")
			}
			if err := debHistoryMove(src, archive, name, expected); err != nil {
				return err
			}
		}
	}
	if apply {
		if err := errors.Join(src.sync(), archive.sync()); err != nil {
			return err
		}
	}
	return errors.Join(p.retainedAt(root), attestRetainedDirectoryParent(src.root.Name(), src, false))
}

func debHistoryMove(src, dst *pinnedServiceDirectory, name string, want debHistoryOriginal) (result error) {
	held, err := debHistoryFileAt(src, name, want)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	if err := held.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat2(src.fd, name, dst.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	info, err := held.Stat()
	named, nerr := dst.root.Lstat(name)
	if err != nil || nerr != nil || !os.SameFile(info, named) {
		restore := unix.Renameat2(dst.fd, name, src.fd, name, unix.RENAME_NOREPLACE)
		return errors.Join(errors.New("preserve substituted historical file and its original names"), err, nerr, restore, src.sync(), dst.sync())
	}
	return errors.Join(src.sync(), dst.sync())
}

func debHistoryConfigInventory(p debHistoryPlan) error {
	decisions, err := readOperatorConfigurationDecisions(operatorRetentionRecordsPath)
	if err != nil {
		return err
	}
	for _, i := range debHistoricalArchive {
		if decisions.paths[debHistoricalPath(i)] {
			return errors.New("an administrator retention decision already protects a proposed archive member")
		}
	}
	cfg, err := openDEBFinishOriginal(debHistoricalConfig)
	if err != nil {
		return err
	}
	names, err := cfg.Readdirnames(3)
	err = errors.Join(err, cfg.Close())
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"config.toml", "modules"}) {
		return errors.New("unreviewed historical configuration directory entry")
	}
	if err := p.retained(); err != nil {
		return err
	}
	f, err := debFinishNamedFile(debHistoricalPath(0), 0600, 1<<20)
	if err != nil || f != p.Files[0].debFinishFile {
		return errors.Join(errors.New("original historical migration master differs"), err)
	}
	dir, err := openDEBFinishOriginal(debHistoricalModules)
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err = dir.Readdirnames(7)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, name := range names {
		found := false
		for _, p := range debHistoricalNames[1:7] {
			if name == p {
				found = true
			}
		}
		if !found {
			return errors.New("unreviewed historical configuration entry")
		}
	}
	return nil
}

func HistoricalDEBRemovalConfiguration(ctx context.Context, r DEBHistoryRequest, approval string) (report DEBHistoryReview, result error) {
	if ctx == nil || os.Geteuid() != 0 || os.Getegid() != 0 || approval != "" && !validSHA256(approval) {
		return report, errors.New("historical Debian configuration requires root and one reviewed approval digest")
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return report, err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	result = backend.withLease(ctx, backend.origin, func() (failure error) {
		if _, err := os.Lstat(debFinishRoot); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("preserve outstanding native removal custody"), err)
		}
		if err := operatorConfigurationRetentionGuard(); err != nil {
			return err
		}
		origin, err := readNativeDEBFinishInstallationOrigin(ctx, "syswarden")
		if err != nil {
			return err
		}
		if err := debPreparedRunningCLI(origin.InstalledCLI); err != nil {
			return err
		}
		if err := debHistoryTerminalSupports(origin); err != nil {
			return err
		}
		custody, source, err := openDebPreparedOrigin(origin)
		if err != nil {
			return err
		}
		defer func() { failure = errors.Join(failure, closeAPKExecutionDirectory(custody)) }()
		marker, err := debPreparedMarker(custody, filepath.Dir(RemovalTombstonePath), source, false)
		if err != nil || marker == nil {
			return errors.Join(errors.New("prepare the original Debian removal barrier first"), err)
		}
		p, err := debHistoryPlanFor(ctx, r, origin, custody, *marker)
		if err != nil {
			return err
		}
		report, err = p.review()
		if err != nil {
			return err
		}
		report.Unselected, err = debHistoryUnselected(custody, report.PlanSHA256)
		if err != nil {
			return err
		}
		archive, prior, digest, err := debHistoryReadPlan(custody, origin, marker)
		if err != nil {
			return err
		}
		defer func() {
			if archive != nil {
				failure = errors.Join(failure, closeAPKExecutionDirectory(archive))
			}
		}()
		if archive != nil && (prior != p || digest != report.PlanSHA256) {
			return errors.New("historical archival already has a different approved review")
		}
		if err := debHistoryConfigInventory(p); err != nil {
			return err
		}
		if err := p.files(archive, false, false); err != nil {
			return err
		}
		if approval == "" {
			return nil
		}
		if approval != report.PlanSHA256 {
			return errors.New("historical backup review or owner approval differs")
		}
		if err := operatorConfigurationRetentionGuard(); err != nil {
			return err
		}
		check, err := debPreparedMarker(custody, filepath.Dir(RemovalTombstonePath), source, false)
		if err != nil || check == nil || *check != *marker {
			return errors.Join(errors.New("historical removal barrier changed before archival"), err)
		}
		if archive == nil {
			if err := debHistoryPublishPlan(ctx, custody, p, approval); err != nil {
				return err
			}
			archive, prior, digest, err = debHistoryReadPlan(custody, origin, marker)
			if err != nil || archive == nil || prior != p || digest != approval {
				return errors.Join(errors.New("historical custody was not published exactly"), err)
			}
		}
		report.ArchiveDirectory = archive.root.Name()
		if err := p.files(archive, true, false); err != nil {
			return err
		}
		if err := p.files(archive, false, true); err != nil {
			return err
		}
		// This command already holds the original dpkg lease.
		plan, err := inspectGuardedOperatorRetention()
		if err != nil {
			return err
		}
		if len(plan.Files) != 2 || plan.Files[0].Path != debHistoricalPath(2) || plan.Files[1].Path != debHistoricalPath(3) || plan.Files[0].SHA256 != p.Files[2].SHA256 || plan.Files[1].SHA256 != p.Files[3].SHA256 {
			return errors.New("preserve administrator configuration outside the two historically translated modules")
		}
		rd, err := OperatorConfigurationRetentionPlanSHA256(plan)
		if err != nil {
			return err
		}
		if _, _, err := applyOperatorConfigurationRetention("/etc/syswarden/config", "/var/backups", rd, operatorConfigurationRetentionGuard); err != nil {
			return err
		}
		return errors.Join(p.files(archive, false, true), backend.named())
	})
	return report, result
}
