//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

type apkSourceDirectoryDisposition struct {
	execution string
	history   apkDirectoryHistory
}

type apkSourceDirectoryPlan struct {
	Schema             string                       `json:"schema"`
	Action             string                       `json:"action"`
	Execution          string                       `json:"execution_sha256"`
	Predecessor        string                       `json:"barrier_approval_sha256"`
	PredecessorClosure string                       `json:"barrier_closure_sha256"`
	History            apkDirectoryHistory          `json:"original_installation"`
	Archive            [3]string                    `json:"private_archives"`
	Preserve           [3]apkErasedBarrierDirectory `json:"preserve_toml_parents"`
	Config             string                       `json:"retained_configuration_sha256"`
	Approval           []string                     `json:"configuration_decisions_sha256"`
}

type APKSourceDirectoryResult struct {
	Stage      string                 `json:"stage"`
	Archived   int                    `json:"archived_count"`
	Plan       apkSourceDirectoryPlan `json:"plan"`
	PlanSHA256 string                 `json:"plan_sha256"`
}

func (d *apkSourceDirectoryDisposition) name(suffix string) string {
	return "apk-source-directories-" + d.execution + "." + suffix
}

func (d *apkSourceDirectoryDisposition) archive(i int) string {
	return filepath.Join(apkRecoveryParent, d.name(fmt.Sprintf("%d.original", i)))
}

func (m *erasedAPKBarrierDisposition) directoryLocation(path string) (string, error) {
	if m.successor == nil {
		return path, nil
	}
	i := slices.Index(apkHistoryDirectoryNames[:], path)
	if i < 0 {
		return path, nil
	}
	archive := m.successor.archive(i)
	_, localErr := os.Lstat(path)
	_, archiveErr := os.Lstat(archive)
	switch {
	case localErr == nil && errors.Is(archiveErr, os.ErrNotExist):
		return path, nil
	case archiveErr == nil && errors.Is(localErr, os.ErrNotExist):
		return archive, nil
	default:
		return "", errors.New("historical APK directory has conflicting, missing or unreadable names")
	}
}

func (m *erasedAPKBarrierDisposition) attestStateDirectory() error {
	path, err := m.directoryLocation(filepath.Dir(RemovalTombstonePath))
	if err != nil {
		return err
	}
	return attestRetainedDirectoryParent(path, m.state, false)
}

func (d *apkSourceDirectoryDisposition) inspect(m *erasedAPKBarrierDisposition, h *apkLauncherLifecycleRemoval) (out APKSourceDirectoryResult, result error) {
	if m.stage != "closed" || m.plan.Execution != d.execution || len(m.plan.Preserve) != 6 {
		return out, errors.New("historical directory recovery requires the closed original six-directory barrier disposition")
	}
	oldPlan, err := apkExecutionJSON(m.plan)
	if err != nil {
		return out, err
	}
	terminal, err := readAPKTransitionBytes(m.private, barrierRecordName(d.execution, "closed.json"), 4096)
	if err != nil {
		return out, err
	}
	raw, err := h.execution.readRecord("execution-plan.json")
	var execution apkExecutionPlan
	if err != nil || apkTransitionDigest(raw) != d.execution || decodeAPKTransitionJSON(raw, &execution) != nil || execution.LauncherTargets == nil || execution.LauncherTargets.HistoricalOwnership == nil {
		return out, errors.New("directory recovery lacks the authenticated historical APK source")
	}
	source := execution.LauncherTargets.HistoricalOwnership
	if source.SourceArchiveSHA256 != apkDirectoryPublicArchive || source.SourceRegistrationSHA256 != d.history.SourceRecord || source.SourceAPKChecksum != d.history.SourceChecksum {
		return out, errors.New("historical directory backups do not identify the signed source of the closed upgrade")
	}
	records, err := readHistoricalLauncherRegistrations(h.store.ctx, h.store.anchor)
	if err != nil {
		return out, err
	}
	if err := apkHistoryUnclaimedDirectories(records); err != nil {
		return out, err
	}
	p := apkSourceDirectoryPlan{Schema: "syswarden-archived-apk-source-directories/v1", Action: "archive-three-original-empty-source-directories", Execution: d.execution, Predecessor: apkTransitionDigest(oldPlan), PredecessorClosure: apkTransitionDigest(terminal), History: d.history, Config: m.plan.CurrentConfig, Approval: m.plan.ConfigDecisions}
	for i, path := range apkHistoryParentNames {
		entry := m.plan.Preserve[i]
		if entry.Path != path {
			return out, errors.New("approved APK configuration parents differ from the original directory layout")
		}
		p.Preserve[i] = entry
	}
	for i, path := range apkHistoryDirectoryNames {
		original := m.plan.Preserve[i+3]
		created := d.history.Directories[i]
		if original.Path != path || created.Path != path || created.Inode != original.Original.Inode || created.Generation.HandleSHA256 != original.Original.HandleSHA256 {
			return out, errors.New("source backup and original barrier disagree about the historical directory generation")
		}
		p.Archive[i] = d.archive(i)
		location, err := m.directoryLocation(path)
		if err != nil {
			return out, err
		}
		if location != path {
			if i != out.Archived {
				return out, errors.New("historical directory archive has an out-of-order disposition")
			}
			out.Archived++
		}
		dir, err := openExistingPinnedServiceDirectory(location)
		if err != nil {
			return out, err
		}
		current, genErr := apkHistoryDirectory(dir.file, path)
		err = errors.Join(genErr, requireBarrierNames(dir.root), attestRetainedDirectoryParent(location, dir, false))
		dir.close()
		if err != nil || current != created {
			return out, errors.Join(errors.New("historical directory changed or acquired entries"), err)
		}
	}
	out.Plan = p
	wire, err := apkExecutionJSON(p)
	if err != nil {
		return out, err
	}
	out.PlanSHA256 = apkTransitionDigest(wire)
	out.Stage = "review"
	approved, err := readAPKTransitionBytes(m.private, d.name("approved.json"), 32768)
	switch {
	case err == nil && bytes.Equal(approved, wire):
		out.Stage = "approved"
	case errors.Is(err, os.ErrNotExist) && out.Archived == 0:
	default:
		return out, errors.New("historical directory archive lacks its exact independent approval")
	}
	closed, err := readAPKTransitionBytes(m.private, d.name("closed.json"), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	expected, encodeErr := d.closure(out.PlanSHA256)
	if err != nil || encodeErr != nil || out.Stage != "approved" || out.Archived != 3 || !bytes.Equal(closed, expected) {
		return out, errors.New("historical APK directory closure differs from the original recovered objects")
	}
	out.Stage = "closed"
	return out, nil
}

type apkSourceDirectoryClosure struct {
	Schema    string `json:"schema"`
	Execution string `json:"execution_sha256"`
	Approval  string `json:"approved_plan_sha256"`
}

func (d *apkSourceDirectoryDisposition) closure(plan string) ([]byte, error) {
	return apkExecutionJSON(apkSourceDirectoryClosure{"syswarden-archived-apk-source-directories-closure/v1", d.execution, plan})
}

// After a non-overwriting move, verify the held generation at its new name.
// Recover a concurrent replacement only when the original name remains free.
func (d *apkSourceDirectoryDisposition) move(private *pinnedServiceDirectory, i int, guard func() error) (result error) {
	path := apkHistoryDirectoryNames[i]
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.close()
	original, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return err
	}
	defer original.close()
	verify := func(name string) error {
		current, err := apkHistoryDirectory(original.file, path)
		if err != nil || current != d.history.Directories[i] {
			return errors.Join(errors.New("source directory changed at the disposition boundary"), err)
		}
		return errors.Join(requireBarrierNames(original.root), attestRetainedDirectoryParent(name, original, false))
	}
	if err := guard(); err != nil {
		return err
	}
	if err := verify(path); err != nil {
		return err
	}
	base, dest := filepath.Base(path), filepath.Base(d.archive(i))
	if err := unix.Renameat2(parent.fd, base, private.fd, dest, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := verify(d.archive(i)); err != nil {
		restore := unix.Renameat2(private.fd, dest, parent.fd, base, unix.RENAME_NOREPLACE)
		return errors.Join(err, restore, parent.sync(), private.sync())
	}
	if _, err := parent.root.Lstat(base); !errors.Is(err, os.ErrNotExist) {
		return errors.New("competing historical source name appeared after its original moved")
	}
	return errors.Join(parent.sync(), private.sync())
}

func RecoverAPKSourceDirectories(ctx context.Context, r APKDirectoryHistoryRequest, approval string, verifyRuntime func(context.Context, func() error) error) (out APKSourceDirectoryResult, result error) {
	if ctx == nil || verifyRuntime == nil || os.Geteuid() != 0 || !IsAlpine() || approval != "" && !validSHA256(approval) {
		return out, errors.New("historical directory recovery requires an exact Alpine inspection or approval")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	history, err := readAPKDirectoryHistory(ctx, r)
	if err != nil {
		return out, err
	}
	d := &apkSourceDirectoryDisposition{r.Execution, history}
	for attempt := 0; attempt < 6; attempt++ {
		m := &erasedAPKBarrierDisposition{successor: d, verifyRuntime: func(guard func() error) error { return verifyRuntime(ctx, guard) }}
		err := withErasedAPKRecovery(ctx, m, func(h *apkLauncherLifecycleRemoval, guard func() error) error {
			var err error
			out, err = d.inspect(m, h)
			if err != nil {
				return err
			}
			if approval != "" && approval != out.PlanSHA256 {
				return errors.New("historical directory approval differs from the verified plan")
			}
			if approval == "" || out.Stage == "closed" {
				return nil
			}
			check := func() error {
				if err := guard(); err != nil {
					return err
				}
				again, err := d.inspect(m, h)
				if err != nil || again.Stage != out.Stage || again.Archived != out.Archived || again.PlanSHA256 != out.PlanSHA256 {
					return errors.Join(errors.New("historical directory disposition changed after inspection"), err)
				}
				return nil
			}
			if out.Stage == "review" {
				wire, err := apkExecutionJSON(out.Plan)
				if err != nil {
					return err
				}
				return publishAPKBarrierRecord(m.private, d.name("approved.json"), wire, check)
			}
			if out.Archived < 3 {
				return d.move(m.private, out.Archived, check)
			}
			// A crash can occur after rename and before either directory sync.
			for _, path := range []string{"/etc/syswarden", "/var/lib"} {
				parent, err := openExistingPinnedServiceDirectory(path)
				if err != nil {
					return err
				}
				err = parent.sync()
				parent.close()
				if err != nil {
					return err
				}
			}
			if err := m.private.sync(); err != nil {
				return err
			}
			wire, err := d.closure(out.PlanSHA256)
			if err != nil {
				return err
			}
			return publishAPKBarrierRecord(m.private, d.name("closed.json"), wire, check)
		})
		if err != nil || approval == "" || out.Stage == "closed" {
			return out, err
		}
	}
	return out, errors.New("historical directory disposition exceeded its bounded stages")
}
