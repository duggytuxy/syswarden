//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const debHistorySchema = "syswarden-deb-historical-config/v1"

type debHistoryOriginal struct {
	debFinishFile
	AttributesSHA256 string `json:"attributes_sha256"`
}

type debHistoryPlan struct {
	Schema           string                `json:"schema"`
	BeforeSHA256     string                `json:"before_image_sha256"`
	AfterSHA256      string                `json:"after_image_sha256"`
	Volume           string                `json:"ext4_uuid"`
	Transcript       string                `json:"publication_log"`
	TranscriptSHA256 string                `json:"publication_sha256"`
	UpgradeClosure   string                `json:"update_closure_sha256"`
	Repair           string                `json:"repair_execution_sha256"`
	RepairClosure    string                `json:"repair_closure_sha256"`
	Barrier          debPreparedBarrier    `json:"original_barrier"`
	ModulesDirectory debFinishGeneration   `json:"original_modules_directory"`
	Files            [8]debHistoryOriginal `json:"original_files"`
}

type DEBHistoryReview struct {
	Unselected                    []string
	PlanSHA256                    string
	Before, After, Update, Repair string
	ArchiveDirectory              string
	Archive                       []string
	Preserve                      []string
}

func (p debHistoryPlan) review() (DEBHistoryReview, error) {
	digest, err := debFinishDigest(p)
	r := DEBHistoryReview{PlanSHA256: digest, Before: p.BeforeSHA256, After: p.AfterSHA256, Update: p.UpgradeClosure, Repair: p.RepairClosure}
	for _, i := range debHistoricalArchive {
		r.Archive = append(r.Archive, debHistoricalPath(i))
	}
	for _, i := range debHistoricalKeep {
		r.Preserve = append(r.Preserve, debHistoricalPath(i))
	}
	return r, err
}

func debHistorySignedSource(ctx context.Context, custody *pinnedServiceDirectory, origin nativeDEBFinishOrigin) (_ nativeUpdateArtifactRecord, closure string, result error) {
	var empty nativeUpdateArtifactRecord
	if origin.Package != "syswarden" || !validSHA256(origin.RepairExecutionSHA256) {
		return empty, "", errors.New("historical comparison requires the selected closed full Debian repair")
	}
	var repair nativeRepairExecution
	raw, err := nativeUpdateRead(custody, "execution-plan.json", &repair)
	if err != nil || apkTransitionDigest(raw) != origin.RepairExecutionSHA256 || repair.Schema != nativeRepairReceiptExecutionSchema {
		return empty, "", errors.Join(errors.New("historical recovery lacks the authenticated repair execution"), err)
	}
	update := repair.Source.Origin
	d, prep, p, execution, err := loadNativeUpdateExecution(ctx, update.UpdateExecutionSHA256)
	if err != nil {
		return empty, "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d), closeAPKExecutionDirectory(prep)) }()
	if p.Schema != nativeUpdatePreparationV2 || !nativeUpdateHistoricalDEBRelations(p) || p.Candidate.Artifact != origin.Artifact || execution.PreparationSHA256 != update.UpdatePreparationSHA256 {
		return empty, "", errors.New("historical source and original Debian repair disagree")
	}
	actual, err := inspectNativeRepairClosedOrigin(ctx, d, update.UpdateExecutionSHA256, execution)
	if err != nil || actual != update.TerminalClosureSHA256 {
		return empty, "", errors.Join(errors.New("historical source does not belong to this closed update"), err)
	}
	return p.Source, actual, nil
}

func debHistoryPlanFor(ctx context.Context, r DEBHistoryRequest, origin nativeDEBFinishOrigin, custody *pinnedServiceDirectory, barrier debPreparedBarrier) (debHistoryPlan, error) {
	var p debHistoryPlan
	if r.BeforeRoot == r.AfterRoot || r.BeforeSHA256 == r.AfterSHA256 || !validSHA256(r.BeforeSHA256) || !validSHA256(r.AfterSHA256) || !filepath.IsAbs(r.PublicationLog) || filepath.Clean(r.PublicationLog) != r.PublicationLog || r.PublicationLog == "/" || len(r.PublicationLog) > 4096 {
		return p, errors.New("two distinct exact backups and the original transcript path within the after backup are required")
	}
	source, closure, err := debHistorySignedSource(ctx, custody, origin)
	if err != nil {
		return p, err
	}
	before, err := debHistoryOpenVolume(ctx, r.BeforeRoot, r.BeforeSHA256)
	if err != nil {
		return p, err
	}
	defer before.root.Close()
	after, err := debHistoryOpenVolume(ctx, r.AfterRoot, r.AfterSHA256)
	if err != nil {
		return p, err
	}
	defer after.root.Close()
	live, err := debHistoryOpenVolume(ctx, "/", "")
	if err != nil {
		return p, err
	}
	defer live.root.Close()
	if before.uuid != after.uuid || before.uuid != live.uuid || before.device == after.device || before.device == live.device || after.device == live.device {
		return p, errors.New("backup and live ext4 identities do not identify distinct views of the same volume")
	}
	for i := range debHistoricalNames {
		path := debHistoricalPath(i)
		if err := before.absent(path); err != nil {
			return p, err
		}
		if _, ok := nativeUpdateArchiveMember(source.Archive, strings.TrimPrefix(path, "/")); ok {
			return p, errors.New("signed source payload overlaps historical migration outputs")
		}
	}
	if err := before.absent("/" + qualificationPackageCLIPath); err != nil {
		return p, err
	}
	if err := after.absent(debHistoricalFlat); err != nil {
		return p, err
	}
	if err := after.moduleInventory(); err != nil {
		return p, err
	}
	if err := debHistoryAuthenticatePublication(after, source, r.PublicationLog, &p); err != nil {
		return p, err
	}
	original, flat, err := before.file(debHistoricalFlat, 0600, 4096)
	if err != nil {
		return p, err
	}
	models, err := debHistoricalModels(flat)
	if err != nil {
		return p, err
	}
	for i, expected := range models {
		proof, _, err := after.file(debHistoricalPath(i), 0600, 1<<20)
		if err != nil || expected != proof.SHA256 {
			return p, errors.Join(fmt.Errorf("v4.10.4 generated content differs for %s", debHistoricalNames[i]), err)
		}
		if i == 7 && !debHistorySameOriginal(original, proof) {
			return p, errors.New("flat input did not become the same backup inode")
		}
		proof.Generation.Device = live.device
		p.Files[i] = debHistoryOriginal{proof, apkTransitionDigest(nil)}
	}
	dir, err := after.open(debHistoricalModules)
	if err != nil {
		return p, err
	}
	gen, err := debFinishFileGeneration(dir)
	if err = errors.Join(err, dir.Close()); err != nil {
		return p, err
	}
	if gen.Device != after.device {
		return p, errors.New("unexpected historical modules filesystem")
	}
	gen.Device = live.device
	p.Schema, p.BeforeSHA256, p.AfterSHA256, p.Volume = debHistorySchema, r.BeforeSHA256, r.AfterSHA256, live.uuid
	p.Transcript, p.UpgradeClosure, p.Repair, p.RepairClosure, p.Barrier, p.ModulesDirectory = r.PublicationLog, closure, origin.RepairExecutionSHA256, origin.InstallationReceiptSHA256, barrier, gen
	return p, nil
}

func debHistoryAuthenticatePublication(after debHistoryVolume, source nativeUpdateArtifactRecord, log string, plan *debHistoryPlan) error {
	cli, ok := nativeUpdateArchiveMember(source.Archive, qualificationPackageCLIPath)
	if !ok || cli.Kind != "file" || cli.Mode != 0750 {
		return errors.New("authenticated predecessor lacks its original mode-0750 CLI")
	}
	post := ""
	for _, s := range source.Archive.Scripts {
		if s.Name == "postinst" {
			post = s.SHA256
		}
	}
	for _, x := range []struct {
		path, digest string
		mode         os.FileMode
		max          int64
	}{{"/" + qualificationPackageCLIPath, cli.SHA256, 0750, maximumAPKExecutionHelperBytes}, {"/var/lib/dpkg/info/syswarden.postinst", post, 0755, 1 << 20}} {
		proof, _, err := after.file(x.path, x.mode, x.max)
		if err != nil || !validSHA256(x.digest) || proof.SHA256 != x.digest {
			return errors.Join(errors.New("post-installation backup differs from signed historical package"), err)
		}
	}
	logFile, err := after.open(log)
	if err != nil {
		return err
	}
	defer logFile.Close()
	info, err := logFile.Stat()
	if err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if mode != 0600 && mode != 0640 && mode != 0644 {
		return errors.New("original publication transcript has unsafe permissions")
	}
	proof, raw, err := after.file(log, mode, 16<<20)
	if err != nil {
		return err
	}
	if err := debHistoricalPublication(raw); err != nil {
		return err
	}
	plan.TranscriptSHA256 = proof.SHA256
	return nil
}
