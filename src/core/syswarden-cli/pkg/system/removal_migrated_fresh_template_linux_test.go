//go:build linux

package system

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const migratedFreshUserRole = "modules/99-user.toml"

const freshRemovalLegacyPolicy = "SYSWARDEN_LIST_SELECTOR_VERSION=2\nSYSWARDEN_LIST_CHOICE=3\nSYSWARDEN_LAN_MODE=y\n"

func migrateFreshTemplateForRemoval(t *testing.T, directory, legacy string) {
	t.Helper()
	source := filepath.Join(t.TempDir(), "original.conf")
	if err := os.WriteFile(source, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&config.Migrator{SourcePath: source, OutputDir: directory}).Run(); err != nil {
		t.Fatal(err)
	}
}

func migratedFreshTemplateFixture(t *testing.T, legacy string) (string, os.FileInfo, OperatorConfigurationRetentionPlan) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "config")
	if err := config.EnsureDefaults(directory); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(filepath.Join(directory, migratedFreshUserRole))
	if err != nil {
		t.Fatal(err)
	}
	migrateFreshTemplateForRemoval(t, directory, legacy)
	plan, err := inspectOperatorConfigurationRetention(directory)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Schema != "SYSWARDEN_OPERATOR_CONFIGURATION_RETENTION_V2" || plan.RetainedFreshTemplate == nil {
		t.Fatalf("the preserved fresh template was missing its separate decision: %+v", plan)
	}
	return directory, before, plan
}

func migratedFreshOriginMark(t *testing.T, path string) []byte {
	t.Helper()
	var raw [1024]byte
	n, err := unix.Getxattr(path, "user.syswarden.migration-origin-v1", raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return raw[:n]
}

func replaceMigratedFreshTemplateInode(t *testing.T, directory string, content []byte) {
	t.Helper()
	user := filepath.Join(directory, migratedFreshUserRole)
	replacement := filepath.Join(filepath.Dir(directory), "replacement.toml")
	if err := os.WriteFile(replacement, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(replacement, "user.syswarden.migration-origin-v1", migratedFreshOriginMark(t, user), unix.XATTR_CREATE); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, user); err != nil {
		t.Fatal(err)
	}
}

func TestMigratedFreshTemplateUsesExactSeparateRetention(t *testing.T) {
	directory, before, plan := migratedFreshTemplateFixture(t, freshRemovalLegacyPolicy)
	user := filepath.Join(directory, migratedFreshUserRole)
	master := filepath.Join(directory, "config.toml")
	raw, err := readSystemTestFileAt(directory, migratedFreshUserRole)
	if err != nil {
		t.Fatal(err)
	}
	origin := plan.RetainedFreshTemplate
	userMark, masterMark := migratedFreshOriginMark(t, user), migratedFreshOriginMark(t, master)
	if bytes.Contains(userMark, []byte("transaction=")) || !bytes.Contains(masterMark, []byte("transaction=retained-user:"+origin.UserFingerprint+"\n")) ||
		origin.UserFingerprint != fmt.Sprintf("%x", sha256.Sum256(userMark)) || origin.MasterFingerprint != fmt.Sprintf("%x", sha256.Sum256(masterMark)) ||
		!origin.File.CreationProvenance || origin.File.Path != retainedMigrationUserPath || origin.File.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal("decision did not bind the original fresh file and the master's preservation witness")
	}
	if len(plan.Files) != 2 || !strings.HasSuffix(plan.Files[0].Path, "/10-network.toml") || !strings.HasSuffix(plan.Files[1].Path, "/20-security.toml") {
		t.Fatalf("unexpected operator configuration inventory: %+v", plan.Files)
	}
	guard := func() error { return nil }
	if err := retirePristineDefaultConfiguration(directory, guard); err == nil {
		t.Fatal("retirement accepted a read-only review as consent")
	}
	if _, err := os.Lstat(master); err != nil {
		t.Fatal("unapproved retirement removed the creation witness", err)
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	backups := t.TempDir()
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, strings.Repeat("0", 64), guard); err == nil {
		t.Fatal("accepted a different approval")
	}
	applied, saved, err := applyOperatorConfigurationRetention(directory, backups, digest, guard)
	if err != nil || applied.RetainedFreshTemplate == nil || *applied.RetainedFreshTemplate != *origin {
		t.Fatal("failed to publish the separately identified template decision", err)
	}
	records := filepath.Join(backups, "syswarden-retired-v1", "operator-configuration")
	approved, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, records); err != nil {
		t.Fatal("approved removal was refused before retiring the master", err)
	}
	if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, approved); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(master); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("master was not retired", err)
	}
	after, err := os.Lstat(user)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("retirement changed the original template inode", err)
	}
	content, err := readSystemTestFileAt(directory, migratedFreshUserRole)
	if err != nil || !bytes.Equal(raw, content) || !bytes.Equal(userMark, migratedFreshOriginMark(t, user)) {
		t.Fatal("retirement changed the preserved template or its creation mark", err)
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, records); err != nil {
		t.Fatal("cold inspection lost the preserved template after its master retired", err)
	}
	retried, path, err := applyOperatorConfigurationRetention(directory, backups, digest, guard)
	if err != nil || path != saved || retried.RetainedFreshTemplate == nil || *retried.RetainedFreshTemplate != *origin {
		t.Fatal("retry lost the decision or its original master witness", err)
	}
	replaceMigratedFreshTemplateInode(t, directory, raw)
	if err := nativeRemovalOperatorAdmissionAt(directory, records); err == nil {
		t.Fatal("the saved master witness authenticated a different inode after master retirement")
	}

}

func TestMigratedFreshTemplateKeepsEarlierV1Decision(t *testing.T) {
	directory, before, prospective := migratedFreshTemplateFixture(t, freshRemovalLegacyPolicy)
	// Model the persistent record produced by the earlier CLI. That review
	// included this file in its ordinary path retention inventory.
	original := prospective.RetainedFreshTemplate.File
	var historical strings.Builder
	historical.WriteString("SYSWARDEN_OPERATOR_CONFIGURATION_RETENTION_V1\nexplicit-operator-retention-at-original-paths\n")
	for _, file := range append(prospective.Files, original) {
		id := file.Identity
		fmt.Fprintf(&historical, "file\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n", file.Path,
			id.Device, id.Inode, id.Mode, id.UID, id.GID, file.Size, file.Modified.Sec, file.Modified.Nsec, file.Changed.Sec, file.Changed.Nsec, file.SHA256)
	}
	wire := []byte(historical.String())
	backups := t.TempDir()
	if err := ensureOperatorRetentionRecords(backups); err != nil {
		t.Fatal(err)
	}
	records := filepath.Join(backups, "syswarden-retired-v1", "operator-configuration")
	digest := fmt.Sprintf("%x", sha256.Sum256(wire))
	path := filepath.Join(records, digest+".retention")
	if err := publishExactRemovalRecordAt(path, string(wire), original.Identity.UID, original.Identity.GID); err != nil {
		t.Fatal(err)
	}
	guard := func() error { return nil }
	retried, actual, err := applyOperatorConfigurationRetention(directory, backups, digest, guard)
	if err != nil || actual != path || retried.Schema != operatorRetentionSchema || retried.RetainedFreshTemplate != nil {
		t.Fatal("reinterpreted a previously approved path-only record", err)
	}
	approved, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, approved); err != nil {
		t.Fatal(err)
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, records); err != nil {
		t.Fatal("a confirmed earlier preservation decision could not resume", err)
	}
	if _, err := os.Lstat(filepath.Join(directory, "config.toml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the earlier decision failed to release the master", err)
	}
	after, err := os.Lstat(filepath.Join(directory, migratedFreshUserRole))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("the earlier decision lost its original file", err)
	}
	unchanged, err := readSystemTestFileAt(records, filepath.Base(path))
	if err != nil || !bytes.Equal(unchanged, wire) {
		t.Fatal("the earlier decision changed on disk", err)
	}
}

func TestMigratedFreshTemplateRejectsDriftBeforeMasterRetirement(t *testing.T) {
	for _, change := range []string{"copied-user-mark", "regenerated-master", "edited-user"} {
		t.Run(change, func(t *testing.T) {
			directory, _, plan := migratedFreshTemplateFixture(t, freshRemovalLegacyPolicy)
			digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
			if err != nil {
				t.Fatal(err)
			}
			guard := func() error { return nil }
			backups := t.TempDir()
			if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, guard); err != nil {
				t.Fatal(err)
			}
			approved, err := readOperatorConfigurationDecisions(filepath.Join(backups, "syswarden-retired-v1", "operator-configuration"))
			if err != nil {
				t.Fatal(err)
			}
			user := filepath.Join(directory, migratedFreshUserRole)
			master := filepath.Join(directory, "config.toml")
			want, err := readSystemTestFileAt(directory, migratedFreshUserRole)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "copied-user-mark":
				replaceMigratedFreshTemplateInode(t, directory, want)
			case "regenerated-master":
				if err := os.Rename(master, filepath.Join(filepath.Dir(directory), "previous-master.toml")); err != nil {
					t.Fatal(err)
				}
				migrateFreshTemplateForRemoval(t, directory, freshRemovalLegacyPolicy)
				newPlan, err := inspectOperatorConfigurationRetention(directory)
				if err != nil || newPlan.RetainedFreshTemplate == nil ||
					newPlan.RetainedFreshTemplate.UserFingerprint != plan.RetainedFreshTemplate.UserFingerprint ||
					newPlan.RetainedFreshTemplate.MasterFingerprint == plan.RetainedFreshTemplate.MasterFingerprint {
					t.Fatal("second migration did not produce an independent master for the same template", err)
				}
			case "edited-user":
				want = append(want, []byte("\n[core]\nlog_level = 'debug'\n")...)
				if err := os.WriteFile(user, want, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, approved); err == nil {
				t.Fatal("the earlier approval accepted a changed user or master")
			}
			if _, err := os.Lstat(master); err != nil {
				t.Fatal("a failed check removed the migration master", err)
			}
			actual, err := readSystemTestFileAt(directory, migratedFreshUserRole)
			if err != nil || !bytes.Equal(actual, want) {
				t.Fatal("a failed check altered the current user file", err)
			}
		})
	}
}

func TestMigratedFreshTemplateWithoutOperatorModules(t *testing.T) {
	directory, original, plan := migratedFreshTemplateFixture(t, "# No administrator assignments.\n")
	wire, err := json.Marshal(plan)
	if err != nil || !bytes.Contains(wire, []byte(`"files":[]`)) {
		t.Fatalf("template-only review must show an empty administrator file list: %s (%v)", wire, err)
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	guard := func() error { return nil }
	backups := t.TempDir()
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, guard); err != nil {
		t.Fatal(err)
	}
	records := filepath.Join(backups, "syswarden-retired-v1", "operator-configuration")
	entries, err := os.ReadDir(records)
	if (err != nil && !errors.Is(err, fs.ErrNotExist)) || len(entries) != 0 {
		t.Fatal("a template-only decision created an administrator retention projection", err)
	}
	approved, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, approved); err != nil {
		t.Fatal(err)
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, records); err != nil {
		t.Fatal("template-only retention could not resume after master retirement", err)
	}
	if _, err := os.Lstat(filepath.Join(directory, "config.toml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("template-only decision failed to release the master", err)
	}
	after, err := os.Lstat(filepath.Join(directory, migratedFreshUserRole))
	if err != nil || !os.SameFile(original, after) {
		t.Fatal("template-only retention lost the original file", err)
	}
}

func TestMigratedFreshTemplateInterruptedAfterAdministratorProjection(t *testing.T) {
	directory, original, plan := migratedFreshTemplateFixture(t, freshRemovalLegacyPolicy)
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	backups := t.TempDir()
	records := filepath.Join(backups, "syswarden-retired-v1", "operator-configuration")
	companion := filepath.Join(filepath.Dir(records), freshTemplateRetentionDirectory)
	interrupted := errors.New("stop after publishing the administrator projection")
	stopAfterProjection := func() error {
		entries, err := os.ReadDir(records)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(entries) != 0 {
			return interrupted
		}
		return nil
	}
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, stopAfterProjection); !errors.Is(err, interrupted) {
		t.Fatal("test did not interrupt publication at the intended boundary", err)
	}
	projected, err := os.ReadDir(records)
	if err != nil || len(projected) != 1 {
		t.Fatal("missing durable administrator-only projection", err)
	}
	prior, err := readOperatorRetentionDecision(records, projected[0].Name())
	if err != nil || prior.Schema != operatorRetentionSchema || len(prior.Files) != len(plan.Files) {
		t.Fatal("unexpected administrator projection", err)
	}
	for i, entry := range prior.Files {
		if entry != plan.Files[i] || entry.Path == retainedMigrationUserPath {
			t.Fatal("a partial decision classified the generated file as administrator configuration")
		}
	}
	guard := func() error { return nil }
	partial, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, partial); err == nil {
		t.Fatal("the projection alone released the migration master")
	}
	if _, err := os.Lstat(filepath.Join(directory, "config.toml")); err != nil {
		t.Fatal("the interrupted decision lost the master", err)
	}
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, guard); err != nil {
		t.Fatal(err)
	}
	beforeRetry, err := os.Lstat(filepath.Join(companion, digest+".retention"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, guard); err != nil {
		t.Fatal(err)
	}
	afterRetry, err := os.Lstat(filepath.Join(companion, digest+".retention"))
	if err != nil || !os.SameFile(beforeRetry, afterRetry) {
		t.Fatal("the retry replaced the completed decision", err)
	}
	published, err := os.ReadDir(companion)
	if err != nil || len(published) != 1 || published[0].Name() != digest+".retention" {
		t.Fatal("the resumed decision produced an extra companion", err)
	}
	approved, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := retirePristineDefaultConfigurationWithDecisions(directory, guard, approved); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(filepath.Join(directory, migratedFreshUserRole))
	if err != nil || !os.SameFile(original, after) {
		t.Fatal("the resumed decision lost the original template", err)
	}
}

func TestMigratedFreshTemplateRechecksMasterScopeAfterPreflight(t *testing.T) {
	directory, userBefore, plan := migratedFreshTemplateFixture(t, freshRemovalLegacyPolicy)
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	backups := t.TempDir()
	if _, _, err := applyOperatorConfigurationRetention(directory, backups, digest, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	approved, err := readOperatorConfigurationDecisions(filepath.Join(backups, "syswarden-retired-v1", "operator-configuration"))
	if err != nil {
		t.Fatal(err)
	}
	master := filepath.Join(directory, "config.toml")
	before, err := os.Lstat(master)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readSystemTestFileAt(directory, "config.toml")
	if err != nil {
		t.Fatal(err)
	}
	originalMark := migratedFreshOriginMark(t, master)
	scope := []byte("transaction=retained-user:" + plan.RetainedFreshTemplate.UserFingerprint + "\n")
	if !bytes.HasSuffix(originalMark, scope) {
		t.Fatal("master lacks the expected retained template witness")
	}
	// The alternate scope is a recognized preservation state. The original
	// master still has its own file handle, contents and creation metadata.
	alternate := append(bytes.Clone(bytes.TrimSuffix(originalMark, scope)), []byte("transaction=unresolved-user\n")...)
	changed := false
	guard := func() error {
		// 40-integrations is this fixture's last generated module to retire.
		// Its removal separates the preflight from the final master quarantine.
		_, err := os.Lstat(filepath.Join(directory, "modules", "40-integrations.toml"))
		if err == nil || changed {
			return nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := unix.Setxattr(master, "user.syswarden.migration-origin-v1", alternate, unix.XATTR_REPLACE); err != nil {
			return err
		}
		changed = true
		return nil
	}
	err = retirePristineDefaultConfigurationWithDecisions(directory, guard, approved)
	if !changed || err == nil || !strings.Contains(err.Error(), "migration master origin changed during retirement") {
		t.Fatal("retirement did not reject a different master scope after preflight", err)
	}
	after, err := os.Lstat(master)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("late scope change lost the original master", err)
	}
	recovered, err := readSystemTestFileAt(directory, "config.toml")
	if err != nil || !bytes.Equal(recovered, raw) || !bytes.Equal(migratedFreshOriginMark(t, master), alternate) {
		t.Fatal("refusal changed the master or rewrote its current scope", err)
	}
	userAfter, err := os.Lstat(filepath.Join(directory, migratedFreshUserRole))
	if err != nil || !os.SameFile(userBefore, userAfter) {
		t.Fatal("late scope change lost the retained template", err)
	}
	template, err := readSystemTestFileAt(directory, migratedFreshUserRole)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(template)) != plan.RetainedFreshTemplate.File.SHA256 {
		t.Fatal("late scope change altered the retained template", err)
	}
}
