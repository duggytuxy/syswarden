//go:build linux

package sshpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/pkg/sshselection"
)

type sshBootVMWitness struct {
	Handoff      sshV3VMHandoff
	Inventory    sshStoredInventory
	WarmApproval string
	Warm, Cold   RecoveryBootSummary
	Records      map[string]string
}

const sshBootVMFileLimit = 1 << 20

// Each selector names one fixed file in the disposable guest.
func sshBootVMChild(t *testing.T, role string) (*os.File, string) {
	t.Helper()
	var directory, leaf string
	switch role {
	case "handoff":
		directory, leaf = "run/syswarden-ssh-native-oracle", "v3-handoff.json"
	case "warm":
		directory, leaf = "root", "syswarden-v3-test-boot-review.json"
	case "cold":
		directory, leaf = "root", "syswarden-v3-test-new-target.json"
	case "custody":
		directory, leaf = "root", "syswarden-v3-test-custody.json"
	case "saved-original":
		directory, leaf = "root", "syswarden-v3-test-saved-original"
	case "replace":
		directory, leaf = "etc/syswarden/config/modules", "05-ssh.toml"
	case "phase-swap":
		directory, leaf = strings.TrimPrefix(sshJournalDirectory, "/"), sshRuntimeRecoveryPhase(1, false)
	case "witness-swap":
		directory, leaf = strings.TrimPrefix(sshJournalDirectory, "/"), sshBootWitnessName
	default:
		t.Fatal("unknown SSH boot fixture file")
	}
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fd, err := unix.Openat2(int(root.Fd()), directory, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fd), "SSH boot fixture directory")
	t.Cleanup(func() {
		if err := parent.Close(); err != nil {
			t.Error(err)
		}
	})
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		t.Fatal("unsafe SSH boot fixture directory", err)
	}
	return parent, leaf
}

func sshBootVMRead(t *testing.T, role string, value any) {
	t.Helper()
	parent, leaf := sshBootVMChild(t, role)
	image, err := readSSHPrivateChild(parent, leaf, 0, sshBootVMFileLimit)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(image.data, value); err != nil {
		t.Fatal(err)
	}
}

func sshBootVMCreate(t *testing.T, parent *os.File, leaf string, wire []byte) {
	t.Helper()
	if len(wire) == 0 || len(wire) > sshBootVMFileLimit {
		t.Fatal("unexpected SSH fixture file size")
	}
	fd, err := unix.Openat(int(parent.Fd()), leaf, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "new SSH boot fixture file")
	_, writeErr := f.Write(wire)
	if err := errors.Join(writeErr, f.Sync(), f.Close(), parent.Sync()); err != nil {
		t.Fatal(err)
	}
}

func sshBootVMWrite(t *testing.T, role string, value any) {
	t.Helper()
	parent, leaf := sshBootVMChild(t, role)
	wire, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sshBootVMCreate(t, parent, leaf, wire)
}

func sshBootVMRun(t *testing.T, result any, allowed bool, args ...string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "/opt/syswarden/bin/syswarden-cli", append([]string{"ssh-policy"}, args...)...) // #nosec G204 G702 -- Fixed installed binary and local flags in the guarded isolated guest.
	var output, stderr bytes.Buffer
	command.Stdout, command.Stderr = &output, &stderr
	err := command.Run()
	if allowed {
		if err != nil {
			t.Fatal("public SSH recovery command", err, stderr.String())
		}
		if err := json.Unmarshal(output.Bytes(), result); err != nil {
			t.Fatal("public SSH recovery response", err)
		}
		return
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || output.Len() != 0 || stderr.Len() == 0 {
		t.Fatal("expected a refusal without a published result", err, stderr.String(), output.String())
	}
}

func sshBootVMAuthorize(t *testing.T, plan, witness, approval string, allowed bool) (s RecoveryBootSummary) {
	t.Helper()
	args := []string{"recover-boot-target", "--plan-sha256", plan}
	if witness != "" {
		args = append(args, "--witness-sha256", witness)
	}
	if approval != "" {
		args = append(args, "--approve-plan", approval)
	}
	sshBootVMRun(t, &s, allowed, args...)
	return s
}

func sshBootVMRestore(t *testing.T, plan, approval string, allowed bool) (s RuntimeRecoverySummary) {
	t.Helper()
	args := []string{"restore-original", "--plan-sha256", plan}
	if approval != "" {
		args = append(args, "--apply", "--recovery-sha256", approval)
	}
	sshBootVMRun(t, &s, allowed, args...)
	return s
}

func sshBootVMInventory(t *testing.T) sshStoredInventory {
	t.Helper()
	s, err := openSSHRecoverySession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}()
	p, err := s.journal.read()
	if err != nil || p.Schema != 1 || p.SelectionGeneration != "" {
		t.Fatal("historical preparation", err)
	}
	g, err := stableSSHRollback(s.journal, p.Transaction)
	if err != nil || !lowerDigest.MatchString(g.SelectionGeneration) {
		t.Fatal("live inventory", err)
	}
	return g
}

func sshBootVMEqual(t *testing.T, w sshBootVMWitness) {
	t.Helper()
	if !maps.Equal(isolatedSSHRecoveryHistory(t, t.Context()), w.Records) || !reflect.DeepEqual(sshBootVMInventory(t), w.Inventory) {
		t.Fatal("review, refusal or reboot changed the recorded files or journal")
	}
}

// Keep the original open and park it without replacement. A racing name
// remains recoverable even if another writer occupies the vacated name.
func sshBootVMReplace(t *testing.T, role string) func() {
	t.Helper()
	parent, leaf := sshBootVMChild(t, role)
	saved, backup := sshBootVMChild(t, "saved-original")
	fd, err := unix.Openat(int(parent.Fd()), leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	held := os.NewFile(uintptr(fd), "held original SSH boot fixture file")
	t.Cleanup(func() {
		if err := held.Close(); err != nil {
			t.Error(err)
		}
	})
	before, err := readSSHPrivateChild(parent, leaf, 0, sshBootVMFileLimit)
	if err != nil {
		t.Fatal(err)
	}
	var original unix.Stat_t
	if err := unix.Fstat(fd, &original); err != nil || stamp(original) != before.state {
		t.Fatal("original SSH fixture changed", err)
	}
	if err := unix.Renameat2(int(parent.Fd()), leaf, int(saved.Fd()), backup, unix.RENAME_NOREPLACE); err != nil {
		t.Fatal(err)
	}
	var parked unix.Stat_t
	if err := unix.Fstatat(int(saved.Fd()), backup, &parked, unix.AT_SYMLINK_NOFOLLOW); err != nil || parked.Dev != original.Dev || parked.Ino != original.Ino {
		restoreErr := unix.Renameat2(int(saved.Fd()), backup, int(parent.Fd()), leaf, unix.RENAME_NOREPLACE)
		t.Fatal("unexpected fixture inode preserved", err, restoreErr)
	}
	stored, err := readSSHPrivateChild(saved, backup, 0, sshBootVMFileLimit)
	if err != nil || !bytes.Equal(stored.data, before.data) {
		t.Fatal("parked SSH fixture changed", err)
	}
	sshBootVMCreate(t, parent, leaf, before.data)
	replacement, err := readSSHPrivateChild(parent, leaf, 0, sshBootVMFileLimit)
	if err != nil || !bytes.Equal(replacement.data, before.data) || replacement.state.ino == before.state.ino {
		t.Fatal("test substitution did not create an independent inode", err)
	}
	return func() {
		t.Helper()
		current, err := readSSHPrivateChild(parent, leaf, 0, sshBootVMFileLimit)
		if err != nil || !reflect.DeepEqual(current, replacement) {
			t.Fatal("SSH refusal changed the replacement", err)
		}
	}
}

func sshBootVMOriginal(t *testing.T, w *sshBootVMWitness, scenario string) {
	t.Helper()
	sshBootVMRead(t, "handoff", &w.Handoff)
	w.Inventory = sshBootVMInventory(t)
	w.Records = maps.Clone(w.Handoff.History)
	if w.Records[sshRuntimeRecoveryPhase(1, false)] == "" || w.Records[sshRuntimeRecoveryPhase(1, true)] != "" || w.Records[sshRuntimeRecoveryReloadName] != "" {
		t.Fatal("original V3 writer must stop between its first inverse rename and observation")
	}
	sshBootVMEqual(t, *w)
	w.WarmApproval = sshBootVMRestore(t, w.Handoff.Plan, "", true).RecoverySHA256
	proposal := sshBootVMAuthorize(t, w.Handoff.Plan, "", "", true)
	if proposal.Durable || !lowerDigest.MatchString(proposal.TargetSHA256) || proposal.SelectionGenerationSHA256 != w.Inventory.SelectionGeneration {
		t.Fatal("original target review", proposal)
	}
	sshBootVMAuthorize(t, w.Handoff.Plan, "", w.Handoff.OldRecovery, false)
	sshBootVMEqual(t, *w)
	if scenario == "no-witness" {
		w.Warm = proposal
	} else {
		w.Warm = sshBootVMAuthorize(t, w.Handoff.Plan, "", proposal.ApprovalSHA256, true)
		if !w.Warm.Durable || w.Warm.WitnessSHA256 == proposal.ApprovalSHA256 || !lowerDigest.MatchString(w.Warm.WitnessSHA256) {
			t.Fatal("original witness publication", w.Warm)
		}
		w.Records[sshBootWitnessName] = w.Warm.WitnessSHA256
		sshBootVMEqual(t, *w)
		sshBootVMAuthorize(t, w.Handoff.Plan, w.Warm.WitnessSHA256, "", false)
	}
	if scenario == "same-boot" {
		if out, err := exec.CommandContext(t.Context(), "/usr/bin/systemctl", "restart", "ssh.service").CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		sshBootVMAuthorize(t, w.Handoff.Plan, w.Warm.WitnessSHA256, "", false)
		sshBootVMAuthorize(t, w.Handoff.Plan, "", w.Warm.ApprovalSHA256, false)
		sshBootVMRestore(t, w.Handoff.Plan, w.WarmApproval, false)
		sshBootVMEqual(t, *w)
	}
	sshBootVMWrite(t, "warm", w)
	t.Log("historical first inverse rename, original effective policy, protected inode and journal checked on the original boot")
}

func sshBootVMCold(t *testing.T, w *sshBootVMWitness, scenario, backend string) {
	t.Helper()
	sshBootVMEqual(t, *w)
	boot, err := sshRecoveryBootID()
	if err != nil || boot == w.Warm.BootSHA256 {
		t.Fatal("expected a distinct kernel boot", err)
	}
	plan := w.Handoff.Plan
	for _, prior := range []string{"", w.Handoff.OldRecovery, w.WarmApproval} {
		sshBootVMRestore(t, plan, prior, false)
	}
	sshBootVMAuthorize(t, plan, "", w.Warm.ApprovalSHA256, false)
	sshBootVMAuthorize(t, plan, w.Warm.ApprovalSHA256, "", false)
	sshBootVMEqual(t, *w)
	if scenario == "no-witness" {
		return
	}
	witness := w.Warm.WitnessSHA256
	proposal := sshBootVMAuthorize(t, plan, witness, "", true)
	if proposal.BootSHA256 != boot || proposal.TargetSHA256 == w.Warm.TargetSHA256 || proposal.SelectionGenerationSHA256 != w.Inventory.SelectionGeneration || proposal.Durable || proposal.ApprovalSHA256 == w.Warm.ApprovalSHA256 {
		t.Fatal("independent cold target review", proposal)
	}
	sshBootVMAuthorize(t, plan, witness, w.Warm.ApprovalSHA256, false)
	sshBootVMEqual(t, *w)
	switch scenario {
	case "replace", "phase-swap", "witness-swap":
		verifyReplacement := sshBootVMReplace(t, scenario)
		modified := isolatedSSHRecoveryHistory(t, t.Context())
		sshBootVMAuthorize(t, plan, witness, "", false)
		sshBootVMAuthorize(t, plan, witness, proposal.ApprovalSHA256, false)
		sshBootVMRestore(t, plan, w.WarmApproval, false)
		verifyReplacement()
		if !maps.Equal(modified, isolatedSSHRecoveryHistory(t, t.Context())) || modified[sshBootTargetName] != "" {
			t.Fatal("refusal changed the private journal")
		}
		return
	}
	w.Cold = sshBootVMAuthorize(t, plan, witness, proposal.ApprovalSHA256, true)
	if !w.Cold.Durable || w.Cold.RecoverySHA256 == proposal.ApprovalSHA256 || !lowerDigest.MatchString(w.Cold.RecoverySHA256) {
		t.Fatal("cold target publication", w.Cold)
	}
	w.Records[sshBootTargetName] = w.Cold.RecoverySHA256
	sshBootVMEqual(t, *w)
	for _, prior := range []string{w.Handoff.OldRecovery, w.WarmApproval, w.Warm.ApprovalSHA256, proposal.ApprovalSHA256} {
		sshBootVMRestore(t, plan, prior, false)
	}
	sshBootVMEqual(t, *w)
	if scenario == "second-reboot" {
		sshBootVMWrite(t, "cold", w)
		return
	}
	confirmed := sshBootVMRestore(t, plan, "", true)
	if confirmed.RecoverySHA256 != w.Cold.RecoverySHA256 {
		t.Fatal("restoration preview did not identify sealed target", confirmed)
	}
	if scenario == "accept" {
		controller := isolatedSSHEnrollRestoredAccess(t, plan, confirmed.RecoverySHA256)
		completed := isolatedSSHVMCompleteCLI(t, t.Context(), plan, confirmed.RecoverySHA256, controller)
		if !completed.Accepted || completed.RecoveryRequired || !completed.ReloadObservationDurable || !completed.IssuanceDurable || !completed.ReceiptDurable || !completed.AcceptanceDurable || !completed.EvidenceRetired || len(completed.RetainedBackups) != 6 {
			t.Fatal("terminal SSH recovery", completed)
		}
		custody := sshV3VMCustody{w.Handoff.Original, w.Handoff.Selection, w.Records, completed.RetainedBackups[0]}
		checkSSHV3VMCustody(t, custody)
		sshBootVMWrite(t, "custody", custody)
	} else {
		result := sshBootVMRestore(t, plan, w.Cold.RecoverySHA256, true)
		if !result.ConfigurationRestored || !result.RequestReturned || !result.ReloadObservationDurable || !result.RecoveryRequired {
			t.Fatal("restoring systemd reload", result)
		}
		assessment, err := AssessSystemdRecovery(t.Context(), plan, w.Cold.RecoverySHA256)
		if err != nil || !assessment.ConfigurationRestored || !assessment.ReloadObservationObserved || assessment.AccessVerified {
			t.Fatal("post-reload assessment", err, assessment)
		}
		final := isolatedSSHRecoveryHistory(t, t.Context())
		for name, digest := range w.Records {
			if final[name] != digest {
				t.Fatal("historical image changed", name)
			}
		}
		sshBootVMRestore(t, plan, w.Cold.RecoverySHA256, false)
		if !maps.Equal(final, isolatedSSHRecoveryHistory(t, t.Context())) {
			t.Fatal("restoring request replayed")
		}
	}
	restored := recoveryImage(isolatedSSHMainImage(t))
	restored.Changed = w.Handoff.Original.Changed
	if !reflect.DeepEqual(restored, w.Handoff.Original) {
		t.Fatal("original main file identity or content changed")
	}
	if _, err := os.Lstat(DropInPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published SSH drop-in remains active", err)
	}
	isolatedSSHForwardProbe(t, backend, true)
	t.Log("fresh public target authorization, authenticated forwarding, original file and observed restoring reload verified")
}

// The separate historical writer and a hypervisor-controlled poweroff preserve
// the same ext4 filesystem between these independently started test processes.
func TestSSHHistoricalV3VMBootTarget(t *testing.T) {
	phase := os.Getenv("SYSWARDEN_SSH_V3_TARGET_PHASE")
	if phase == "" {
		t.Skip("requires a historical interrupted inverse and distinct VM boots")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	var fs unix.Statfs_t
	if err := unix.Statfs(sshselection.Path, &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatal("expected ext4", err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	isolatedSSHForwardProbe(t, l.Addr().String(), false)
	scenario := os.Getenv("SYSWARDEN_SSH_V3_TARGET_CASE")
	var w sshBootVMWitness
	if phase == "before" {
		sshBootVMOriginal(t, &w, scenario)
		return
	}
	if phase == "after" {
		sshBootVMRead(t, "warm", &w)
		sshBootVMCold(t, &w, scenario, l.Addr().String())
		return
	}
	if phase != "again" || scenario != "second-reboot" {
		t.Fatal("invalid boot target fixture")
	}
	sshBootVMRead(t, "cold", &w)
	boot, err := sshRecoveryBootID()
	if err != nil || boot == w.Warm.BootSHA256 || boot == w.Cold.BootSHA256 {
		t.Fatal("expected third distinct kernel boot", err)
	}
	sshBootVMRestore(t, w.Handoff.Plan, w.Cold.RecoverySHA256, false)
	sshBootVMAuthorize(t, w.Handoff.Plan, w.Warm.WitnessSHA256, "", false)
	sshBootVMAuthorize(t, w.Handoff.Plan, w.Warm.WitnessSHA256, w.Cold.ApprovalSHA256, false)
	sshBootVMEqual(t, w)
}
