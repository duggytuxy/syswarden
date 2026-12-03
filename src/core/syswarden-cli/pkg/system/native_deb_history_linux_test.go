//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const debHistorySyntheticFlat = "SYSWARDEN_LIST_CHOICE=\"4\"\nSYSWARDEN_INTERFACES=\"fixture0\"\nSYSWARDEN_WHITELIST_INFRA=\"y\"\nSYSWARDEN_ENABLE_GEO=\"y\"\nSYSWARDEN_ENABLE_ASN=\"y\"\nSYSWARDEN_USE_SPAMHAUS=\"y\"\nSYSWARDEN_LAN_MODE=\"y\"\n"

func TestDEBHistoryProjectionAndPublication(t *testing.T) {
	m, err := debHistoricalModels([]byte(debHistorySyntheticFlat))
	if err != nil {
		t.Fatal(err)
	}
	// Independently rendered by the signed v4.10.4 source on synthetic input.
	if m[2] != "d29259d31171bfc7b27f32af7e9ca75cb9da5d1e961658907d4779c2b296b247" || m[3] != "3da0e2ef8d9bd5ad00077af8941bbafbaf6b307ea5b03ae3a2a914fdd950405e" {
		t.Fatal("historical projection differs")
	}
	for _, key := range []string{"WHITELIST_INFRA", "ENABLE_GEO", "ENABLE_ASN", "USE_SPAMHAUS", "LAN_MODE"} {
		data := strings.Replace(debHistorySyntheticFlat, key+"=\"y\"", key+"=\"n\"", 1)
		changed, err := debHistoricalModels([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		expected := 2
		if key == "LAN_MODE" {
			expected = 3
		}
		for i := range m {
			if (changed[i] != m[i]) != (i == expected || i == 7) {
				t.Fatal("unexpected effect of operator selection", key, i)
			}
		}
	}
	for _, raw := range []string{debHistorySyntheticFlat + "SYSWARDEN_HARDENING=\"y\"\n", debHistorySyntheticFlat + "SYSWARDEN_LAN_MODE=\"n\"\n", strings.Replace(debHistorySyntheticFlat, "\"4\"", "\"1\"", 1), strings.Replace(debHistorySyntheticFlat, "fixture0", "fixture0'\n", 1)} {
		if _, err := debHistoricalModels([]byte(raw)); err == nil {
			t.Fatal("accepted unsupported historical input")
		}
	}
	var log strings.Builder
	for i := range 7 {
		fmt.Fprintln(&log, "Created:", debHistoricalPath(i))
	}
	good := log.String()
	if err := debHistoricalPublication([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(good, "Created: "+debHistoricalPath(6), "Preserved: "+debHistoricalPath(6), 1), good + "Created: " + debHistoricalPath(2) + "\n", good + "Created: " + debHistoricalModules + "/local.toml\n"} {
		if debHistoricalPublication([]byte(bad)) == nil {
			t.Fatal("accepted invalid historical publication")
		}
	}
}

func TestDEBHistoryMountRequiresIndependentReadOnlyView(t *testing.T) {
	line := "10 9 252:2 / /run/before ro,nosuid,nodev,noexec - ext4 /dev/vdc ro,norecovery"
	check := func(s string) bool { return debHistoryMount(strings.Fields(s), "/run/before", "252:2", true) }
	if !check(line) {
		t.Fatal("original read-only mount refused")
	}
	for _, bad := range []string{strings.Replace(line, "ro,nosuid", "rw,nosuid", 1), strings.Replace(line, "ro,norecovery", "ro", 1), strings.Replace(line, " / /run", " /subdir /run", 1), strings.Replace(line, "252:2", "252:3", 1), strings.Replace(line, "ext4", "ext2", 1)} {
		if check(bad) {
			t.Fatal("unrelated or writable mount accepted")
		}
	}
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	view := debHistoryVolume{root: root, mount: "/"}
	if err := view.absent("/proc/syswarden-absent-fixture"); !errors.Is(err, unix.EXDEV) {
		t.Fatalf("negative lookup traversed a nested mount: %v", err)
	}
}

func TestDEBHistoryResumeAndOriginalGenerations(t *testing.T) {
	root := t.TempDir()
	files, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	var p debHistoryPlan
	for i := range p.Files {
		path := filepath.Join(root, debHistoricalPath(i))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("synthetic original "+debHistoricalNames[i]), 0600); err != nil {
			t.Fatal(err)
		}
		proof, err := debFinishNamedFile(path, 0600, 1<<20)
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("filesystem must support persistent file handles")
		}
		if err != nil {
			t.Fatal(err)
		}
		f, err := files.Open(strings.TrimPrefix(debHistoricalPath(i), "/"))
		if err != nil {
			t.Fatal(err)
		}
		attrs, err := apkRemovalDescriptorAttributes(f)
		if err = errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
		p.Files[i] = debHistoryOriginal{proof, attrs}
	}
	modules := filepath.Join(root, debHistoricalModules)
	src, err := openExistingPinnedServiceDirectory(modules)
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	p.ModulesDirectory, err = debFinishFileGeneration(src.file)
	if err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(root, "archive")
	if err := os.Mkdir(disk, 0700); err != nil {
		t.Fatal(err)
	}
	archive, err := openExistingPinnedServiceDirectory(disk)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.close()
	if err := p.filesAt(root, archive, false, false); err != nil {
		t.Fatal(err)
	}
	backup := t.TempDir()
	records := filepath.Join(backup, "syswarden-retired-v1", "operator-configuration")
	if err := ensureOperatorRetentionRecords(backup); err != nil {
		t.Fatal(err)
	}
	writeDecision := func(records string, change bool) {
		t.Helper()
		d := OperatorConfigurationRetentionPlan{Schema: operatorRetentionSchema, Authority: operatorRetentionAuthority}
		for _, i := range []int{2, 3} {
			info, err := os.Stat(filepath.Join(root, debHistoricalPath(i)))
			if err != nil {
				t.Fatal(err)
			}
			id, err := exactRemovalArtifactIdentity(info)
			if err != nil {
				t.Fatal(err)
			}
			f := LegacyLogRetentionFile{Path: debHistoricalPath(i), Size: id.size, Modified: id.mtime, Changed: id.ctime, Identity: legacyLogPlanIdentity(id), SHA256: p.Files[i].SHA256}
			d.Files = append(d.Files, f)
		}
		if change {
			d.Files[1].Identity.Inode++
		}
		raw, err := encodeOperatorConfigurationRetention(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(records, apkTransitionDigest(raw)+".retention"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeDecision(records, true)
	early := t.TempDir()
	if err := ensureOperatorRetentionRecords(early); err != nil {
		t.Fatal(err)
	}
	earlyRecords := filepath.Join(early, "syswarden-retired-v1", "operator-configuration")
	writeDecision(earlyRecords, false)
	// A cut after the first two no-replace operations has no separately trusted
	// progress counter. Resume reopens the two originals in the archive.
	for _, i := range debHistoricalArchive[:2] {
		if err := debHistoryMove(src, archive, debHistoricalNames[i], p.Files[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.filesAt(root, archive, false, true); err == nil {
		t.Fatal("partial archive authorized native removal")
	}
	if err := p.completedRetention(archive, earlyRecords); !errors.Is(err, errDebHistoryRetentionPending) {
		t.Fatal("an existing original two-file decision permitted generic retention during partial archival", err)
	}
	for range 2 {
		if err := p.filesAt(root, archive, true, false); err != nil {
			t.Fatal(err)
		}
		if err := p.filesAt(root, archive, false, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.completedRetention(archive, records); !errors.Is(err, errDebHistoryRetentionPending) {
		t.Fatal("generic retention accepted a receipt from another inode", err)
	}
	writeDecision(records, false)
	if err := p.completedRetention(archive, records); err != nil {
		t.Fatal("original durable two-file decision did not unlock generic retention", err)
	}
	for _, i := range debHistoricalArchive {
		if _, err := os.Lstat(filepath.Join(modules, debHistoricalNames[i])); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("archived source still exists")
		}
	}
	for _, i := range debHistoricalKeep {
		path := strings.TrimPrefix(debHistoricalPath(i), "/")
		saved := path + ".original"
		if err := files.Rename(path, saved); err != nil {
			t.Fatal(err)
		}
		raw, err := files.ReadFile(saved)
		if err != nil {
			t.Fatal(err)
		}
		if err := files.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.filesAt(root, archive, false, true); err == nil {
			t.Fatal("replacement inherited historical retention", i)
		}
		if err := files.Rename(saved, path); err != nil {
			t.Fatal(err)
		}
	}
	other := p.Files[7]
	other.Generation.Generation.BirthNanoseconds++
	if debHistorySameOriginal(other.debFinishFile, p.Files[7].debFinishFile) {
		t.Fatal("replacement generation accepted")
	}
	if debHistoryUnapproved(filepath.Join(root, debHistoricalBackup)) == nil {
		t.Fatal("unapproved flat backup admitted")
	}
	if err := debHistoryUnapproved(filepath.Join(root, "absent")); err != nil {
		t.Fatal(err)
	}
}

func TestDEBHistoryArchiveSelectionSurvivesPublicationCuts(t *testing.T) {
	root := t.TempDir()
	open := func(name string) *pinnedServiceDirectory {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		d, err := openExistingPinnedServiceDirectory(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.close)
		return d
	}
	parent, custody := open("backups"), open("repair")
	g, err := debFinishFileGeneration(parent.file)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("filesystem must support persistent file handles")
	}
	if err != nil {
		t.Fatal(err)
	}
	plan := debHistoryPlan{Schema: debHistorySchema, ModulesDirectory: g}
	digest, err := debFinishDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	a, err := debHistoryStartAttempt(custody, parent, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := debHistoryStartAttempt(custody, parent, strings.Repeat("c", 64)); err == nil {
		t.Fatal("unrelated approval took over existing publication")
	}
	// An outstanding intent before mkdir has no directory to adopt.
	if paths, err := a.unselected(parent); err != nil || len(paths) != 0 {
		t.Fatal("unexpected candidate before mkdir", paths, err)
	}
	// A cut after mkdir but before the recorded generation cannot prove who
	// created that name. Keep a foreign sentinel and move on without adopting it.
	unknown := a.name(0)
	if err := parent.root.Mkdir(unknown, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(unknown, "administrator")
	if err := parent.root.WriteFile(sentinel, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	paths, err := a.unselected(parent)
	if err != nil || len(paths) != 1 || paths[0] != filepath.Join(parent.root.Name(), unknown) {
		t.Fatal("unselected name was not identified", paths, err)
	}
	reserved, s, err := a.reserve(context.Background(), parent, custody, g.Device)
	if err != nil {
		t.Fatal(err)
	}
	reserved.close()
	if s.Nonce != a.nonce(1) {
		t.Fatal("adopted original unselected directory")
	}
	// The final selection is absent until the complete private plan is durable.
	if v, err := readDebPreparedXattr[debHistorySelection](custody.file, debHistoryAttribute); err != nil || v != nil {
		t.Fatal(v, err)
	}
	resumed, err := debHistoryStartAttempt(custody, parent, digest)
	if err != nil || resumed.Directory == "" {
		t.Fatal("lost original directory reservation", err)
	}
	held, again, err := resumed.reserve(context.Background(), parent, custody, g.Device)
	if err != nil || again != s {
		t.Fatal("creation-to-plan cut allocated a second directory", again, err)
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAPKHookDirectoryRecord(held, "plan.json", raw); err != nil {
		t.Fatal(err)
	}
	held.close()
	// This checks the cut after writing the plan, immediately before selection.
	if err := debHistoryPublishReserved(context.Background(), parent, custody, plan, digest, resumed); err != nil {
		t.Fatal(err)
	}
	selected, err := readDebPreparedXattr[debHistorySelection](custody.file, debHistoryAttribute)
	if err != nil || selected == nil || *selected != s {
		t.Fatal("lost committed archive selection", err)
	}
	if got, err := parent.root.ReadFile(sentinel); err != nil || string(got) != "preserve" {
		t.Fatal("unselected candidate was modified")
	}
	if err := parent.root.Rename(resumed.name(resumed.Slot), "saved-original"); err != nil {
		t.Fatal(err)
	}
	if err := parent.root.Mkdir(resumed.name(resumed.Slot), 0700); err != nil {
		t.Fatal(err)
	}
	if d, _, err := resumed.reserve(context.Background(), parent, custody, g.Device); err == nil {
		d.close()
		t.Fatal("substituted reserved generation accepted")
	}
}

func TestDEBHistoryKernelBlockNameIsConfined(t *testing.T) {
	tree, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	for _, name := range []string{"dev/block", "devices/testnode"} {
		if err := tree.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const event = "devices/testnode/uevent"
	if err := tree.WriteFile(event, []byte("MAJOR=8\nMINOR=1\nDEVNAME=testnode\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Symlink("../../devices/testnode", "dev/block/8:1"); err != nil {
		t.Fatal(err)
	}
	dir, err := tree.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	dev := unix.Mkdev(8, 1)
	if got, err := debHistoryDeviceName(dir, dev); err != nil || got != "testnode" {
		t.Fatal(got, err)
	}
	for _, raw := range []string{"DEVNAME=../other\n", "DEVNAME=/dev/testnode\n", "DEVNAME=/\n", "DEVNAME=..\n", "DEVNAME=testnode\nDEVNAME=other\n", strings.Repeat("x", 4097)} {
		if err := tree.WriteFile(event, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := debHistoryDeviceName(dir, dev); err == nil {
			t.Fatal("accepted an invalid kernel device name")
		}
	}
	if err := tree.Symlink("../../../foreign", "dev/block/8:2"); err != nil {
		t.Fatal(err)
	}
	if _, err := debHistoryDeviceName(dir, unix.Mkdev(8, 2)); !errors.Is(err, unix.EXDEV) {
		t.Fatal("kernel device lookup escaped its original mount", err)
	}
}

func TestDEBHistorySignedCLIRejectsOtherModes(t *testing.T) {
	var source nativeUpdateArtifactRecord
	source.Archive.Members = []nativeUpdateMember{{Kind: "file", Path: qualificationPackageCLIPath}}
	for _, mode := range []int64{-1, 0755, 04750, 1<<32 | 0750, 0750} {
		source.Archive.Members[0].Mode = mode
		err := debHistoryAuthenticatePublication(debHistoryVolume{}, source, "/publication", &debHistoryPlan{})
		if err == nil || strings.Contains(err.Error(), "mode-0750 CLI") != (mode != 0750) {
			t.Fatal("unexpected signed historical CLI mode selection", mode, err)
		}
	}
}
