//go:build linux

package config

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestAPKHistoricalManagedHookClosureBindsTheOriginalNativeObject(t *testing.T) {
	host := t.TempDir()
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	owner := info.Sys().(*syscall.Stat_t)
	makeReader := func() *apkDebtReader {
		return &apkDebtReader{root: root, uid: owner.Uid, gid: owner.Gid, records: map[string][]byte{}, identities: map[string]os.FileInfo{}}
	}
	record := func(name string, v any) string {
		raw := apkDebtTestJSON(t, v)
		apkDebtTestWrite(t, host, name, raw)
		return nativeDebtDigest(raw)
	}
	nativeResult := []byte("original successful native result\n")
	apkDebtTestWrite(t, host, "native-result.json", nativeResult)
	result := nativeDebtDigest(nativeResult)
	digest := strings.Repeat("a", 64)
	launchers := strings.Repeat("b", 64)
	original := "P:syswarden\nV:5.00.1-r0\nA:x86_64\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
	apkDebtTestWrite(t, host, "native-post-commit-database.txt", []byte(original+"\n\n"))
	n := apkDebtLauncherNativeRecord{"syswarden", "v5.00.1", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", nativeDebtDigest([]byte(original))}
	parent := apkDebtManagedHookParent{Device: 2, Inode: 5, Mode: syscall.S_IFDIR | 0755, Birth: apkDebtGateBirth{1, 1}}
	file := apkDebtTransitionHostEntry{Path: "syswarden-recovery", Content: []byte(apkDebtTestRecoveryHook), Identity: nativeDebtFileIdentity{Device: 2, Inode: 9, Mode: syscall.S_IFREG | 0755, UID: owner.Uid, GID: owner.Gid, Size: int64(len(apkDebtTestRecoveryHook))}}
	stage := apkDebtGatePublication{"syswarden-recovery", nativeDebtFileIdentity{Device: 2, Inode: 5, Mode: parent.Mode, UID: owner.Uid, GID: owner.Gid}, file, apkDebtGateBirth{2, 3}}
	attempt := apkDebtHistoricalHookAttempt{result, "syswarden-apk-managed-recovery-hook/v1", digest, n, "", stage}
	armed := record("managed-hook-attempt-1.json", attempt)
	apkDebtTestWrite(t, host, "managed-hook-armed", []byte(armed+"\n"))
	receipt := apkDebtHistoricalHookPublication{Schema: "syswarden-historical-apk-managed-hook-publication/v1", ExecutionSHA256: digest, ResultSHA256: result, LauncherReceiptSHA256: launchers, Parent: parent, Native: n}
	receipt.Hook.SubmittedSHA256, receipt.Hook.Attempts, receipt.Hook.AttemptSHA256, receipt.Hook.Linked = result, 1, armed, file
	receipt.Hook.Linked.Identity.Links = 1
	plan := apkDebtExecutionPlan{ManagedHookParent: &parent, CandidateAPKChecksum: n.Checksum, Arguments: []string{"", "", "", "", "", "", "/package/syswarden_5.00.1_x86_64.apk"}}
	check := func(candidate apkDebtHistoricalHookPublication) error {
		record(apkDebtHistoricalHookPublicationName, candidate)
		r := makeReader()
		if _, err := r.read("native-result.json"); err != nil {
			t.Fatal(err)
		}
		return verifyAPKHistoricalManagedHookClosure(r, digest, plan, launchers)
	}
	if err := check(receipt); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*apkDebtHistoricalHookPublication){
		func(p *apkDebtHistoricalHookPublication) { p.Native.Version = "v5.00.2" },
		func(p *apkDebtHistoricalHookPublication) { p.Parent.Birth.Nanoseconds++ },
		func(p *apkDebtHistoricalHookPublication) { p.Hook.Linked.Identity.Inode++ },
		func(p *apkDebtHistoricalHookPublication) { p.Hook.AttemptSHA256 = strings.Repeat("9", 64) },
	} {
		replacement := receipt
		change(&replacement)
		if err := check(replacement); err == nil {
			t.Fatal("altered original native receipt admitted")
		}
	}
	apkDebtTestWrite(t, host, "native-post-commit-database.txt", []byte(original+"\n\n"+original+"\n\n"))
	if err := check(receipt); err == nil {
		t.Fatal("duplicate product registration admitted")
	}
}
