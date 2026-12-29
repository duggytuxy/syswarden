//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKHistoricalManagedHookPreparation(t *testing.T) {
	const record = "P:syswarden\nV:4.10.4\nA:x86_64\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
	source := &apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract, APKChecksum: "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", RegistrationSHA256: apkTransitionDigest([]byte(record))}
	hook := apkTransitionMember{Stream: "apk-data", Path: apkRecoveryHookSourcePath, Mode: 0755, SHA256: APKRecoveryHookSHA256()}
	inventory := []apkTransitionMember{hook}
	for _, item := range []struct {
		name, extra, trigger string
		want                 bool
	}{
		{name: "unclaimed", want: true},
		{name: "shared-owner", extra: "F:etc/apk/commit_hooks.d\n"},
		{name: "source-owner", extra: "F:usr/lib/syswarden\nR:apk-recovery-hook\n"},
		{name: "public-trigger", trigger: "/etc/apk/commit_hooks.d"},
		{name: "private-trigger", trigger: "/usr/lib/syswarden"},
		{name: "unrelated-trigger", trigger: "/lib/modules/*", want: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			database := record + "\n\nP:other\nV:1-r0\nA:x86_64\nC:Q1AQEBAQEBAQEBAQEBAQEBAQEBAQE=\n" + item.extra + "\n"
			registry := ""
			if item.trigger != "" {
				registry = "Q1AQEBAQEBAQEBAQEBAQEBAQEBAQE= " + item.trigger + "\n"
			}
			snapshot := []apkTransitionHostEntry{{Path: "lib/apk/db/installed", Content: []byte(database)}, {Path: apkTransitionTriggersPath, Content: []byte(registry)}}
			if err := admitAPKTransitionTriggersForSource(snapshot, "syswarden", inventory, source); (err == nil) != item.want {
				t.Fatal("historical hook admission", err)
			}
			changed := *source
			changed.RegistrationSHA256 = strings.Repeat("a", 64)
			if err := admitAPKTransitionTriggersForSource(snapshot, "syswarden", inventory, &changed); err == nil {
				t.Fatal("substituted source registration accepted")
			}
		})
	}
}

func TestAPKHistoricalManagedHookPinsTheOriginalEmptyDirectory(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"etc/apk/commit_hooks.d", "lib/apk", "usr/lib/syswarden", "journal"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	journal, err := openExistingPinnedServiceDirectory(filepath.Join(root, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	capture := func() (*apkManagedHookParent, error) {
		return observeAPKHistoricalManagedParent(t.Context(), root, journal, nil)
	}
	original, err := capture()
	if err != nil || original.Absent || original.Inode == 0 {
		t.Fatal(original, err)
	}
	for _, name := range []string{apkRecoveryHookInstalledPath, apkTransitionGateDirectory + "/admin", apkRecoveryHookSourcePath, "lib/apk/commit_hooks.d"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("operator"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := capture(); err == nil {
			t.Fatal("occupied origin accepted", name)
		}
		if string(mustReadTestFile(t, path)) != "operator" {
			t.Fatal("existing entry changed", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, apkTransitionGateDirectory)
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	replaced, err := capture()
	if err != nil || replaced == nil || *original == *replaced {
		t.Fatal("replacement not distinguished", err)
	}
}

func TestAPKHistoricalManagedHookPublishesAndWithdrawsOnlyTheOriginalLeaf(t *testing.T) {
	root := t.TempDir()
	open := func(name string) *pinnedServiceDirectory {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		dir, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dir.close)
		return dir
	}
	dir, journal := open(apkTransitionGateDirectory), open("journal")
	parent, err := inspectManagedDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	plan := apkExecutionPlan{ManagedHookParent: &parent, SourceExecutableFence: nativeHistoricalExecutionFence, LauncherLineage: apkLauncherLineageProposal{Absent: true}}
	planRaw, err := apkExecutionJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAPKTransitionBytes(journal, "execution-plan.json", planRaw); err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(planRaw)
	native := apkLauncherNativeRecord{"syswarden", "v5.00.1", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", strings.Repeat("a", 64)}
	result := strings.Repeat("b", 64)
	store := apkLauncherLifecycleStore{ctx: t.Context(), host: root, journal: journal}
	guard := func() error {
		got, err := inspectManagedDirectory(dir)
		if err != nil || got != parent {
			return errors.New("shared hook directory changed")
		}
		return inspectAPKTerminalInventory(journal)
	}
	stopped := errors.New("controlled interruption")
	store.fault = func(at string) error {
		if at == "after-managed-hook-link" {
			return stopped
		}
		return nil
	}
	if _, err := store.linkManagedRecoveryHook(dir, parent, "", digest, result, native, guard); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	store.fault = nil
	hook, err := store.linkManagedRecoveryHook(dir, parent, "", digest, result, native, guard)
	if err != nil {
		t.Fatal(err)
	}
	pub := historicalAPKManagedHookPublication{historicalAPKManagedPublicationSchema, digest, result, strings.Repeat("c", 64), parent, native, *hook}
	raw, err := apkExecutionJSON(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAPKTerminalExact(journal, historicalAPKManagedPublicationName, raw); err != nil {
		t.Fatal(err)
	}
	if err := guard(); err != nil {
		t.Fatal(err)
	}
	if err := writeAPKTransitionBytes(journal, apkManagedHookAttemptName(hook.Attempts+1), []byte("unbound")); err != nil {
		t.Fatal(err)
	}
	if err := guard(); err == nil {
		t.Fatal("unwitnessed attempt accepted")
	}
	if err := journal.root.Remove(apkManagedHookAttemptName(hook.Attempts + 1)); err != nil {
		t.Fatal(err)
	}
	proof := func() (apkGatePublication, error) {
		return readManagedHookPublication(journal, parent, digest, native, hook)
	}
	stage, err := proof()
	if err != nil {
		t.Fatal(err)
	}
	want, err := apkLauncherCanonical(apkManagedHookWithdrawal{apkManagedHookSchema, apkTransitionDigest(raw), strings.Repeat("d", 64)})
	if err != nil {
		t.Fatal(err)
	}
	withdrawal := func() ([]byte, error) { return want, nil }
	check := func(done bool) error {
		current, err := inspectManagedDirectory(dir)
		if err != nil || current != parent {
			return errors.New("shared directory changed")
		}
		return checkAPKManagedWithdrawalState(dir, journal, stage, hook.Linked, withdrawal, done)
	}
	if err := check(false); err != nil {
		t.Fatal(err)
	}
	if err := dir.root.WriteFile("administrator", []byte("independent protection\n"), 0700); err != nil { // #nosec G306 -- [0700] The independent administrator hook must still be executable by its owner.
		t.Fatal(err)
	}
	fault := func(at string) error {
		if at == "after-managed-hook-quarantine" {
			return stopped
		}
		return nil
	}
	guardWithdrawal := func() error { return check(false) }
	if err := withdrawAPKManagedHookLeaf(dir, journal, want, guardWithdrawal, proof, fault); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if err := withdrawAPKManagedHookLeaf(dir, journal, want, guardWithdrawal, proof, nil); err != nil {
		t.Fatal(err)
	}
	if err := check(true); err != nil {
		t.Fatal(err)
	}
	data, err := dir.root.ReadFile("administrator")
	if err != nil || string(data) != "independent protection\n" {
		t.Fatal("independent hook changed", err)
	}
}
