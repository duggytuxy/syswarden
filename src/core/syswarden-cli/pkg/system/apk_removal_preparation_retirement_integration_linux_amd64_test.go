//go:build linux && amd64 && syswarden_retirement_integration

package system

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/pkg/preparationdebt"
)

// These fixtures are filesystem inspection data, not live retirement owners.
// They cannot call a preparation effect, construct a supervisor or grant ACK.
func apkRetirementIntegratedChain(t *testing.T) (preparationdebt.Intent, []byte, [][]byte) {
	t.Helper()
	tx := "attempt-" + strings.Repeat("a", 64)
	scope := apkRemovalPreparationScope{Schema: "syswarden-apk-removal-preparation-scope/v1", Purpose: apkRemovalAbsentImagePurpose, BootID: "00000001-0001-0001-0001-000000000001", Selected: apkRemovalNativeIdentity{"syswarden-base", "v5.00.1", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, SourceVersion: "v5.00.1", ManifestSHA256: strings.Repeat("b", 64), SignatureSHA256: strings.Repeat("c", 64), ArchiveSHA256: strings.Repeat("d", 64), ActivationAbsence: strings.Repeat("e", 64)}
	for i, path := range []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"} {
		scope.Images = append(scope.Images, apkRemovalPreparationImage{Path: path, Original: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 2, Inode: uint64(100 + i), Mode: 0100750, Links: 1, Size: 128, ModifiedSec: 1, ChangedSec: 1}, SHA256: strings.Repeat(fmt.Sprint(i+1), 64)}, FencedMode: 0100640})
	}

	scope.Runtime = apkRemovalProfileFixture()
	for i := range scope.Runtime {
		scope.Runtime[i].File.Identity = apkTransitionIdentity{Device: 2, Inode: uint64(200 + i), Mode: 0100755, Links: 1, Size: scope.Runtime[i].File.Identity.Size}
	}

	scope.World = apkLauncherPayloadFile{Path: "etc/apk/world", Identity: apkTransitionIdentity{Device: 2, Inode: 300, Mode: 0100644, Links: 1, Size: 64}, SHA256: strings.Repeat("4", 64)}
	scope.Database = apkLauncherPayloadFile{Path: "lib/apk/db/installed", Identity: apkTransitionIdentity{Device: 2, Inode: 301, Mode: 0100644, Links: 1, Size: 512}, SHA256: strings.Repeat("5", 64)}
	for _, row := range []*apkLauncherPayloadFile{&scope.World, &scope.Database} {
		raw, err := hex.DecodeString(row.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		row.NativeSHA1 = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
		row.NativeSHA256160 = "Q1" + base64.StdEncoding.EncodeToString(raw[:20])
	}
	scope.Services.EngineSHA256 = strings.Repeat("6", 64)
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			scope.Services.Inputs = append(scope.Services.Inputs, apkRemovalDormantInput{Path: prefix + service, Kind: "absent", ContentSHA256: preparationdebt.Digest(nil)})
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		scope.Services.Inputs = append(scope.Services.Inputs, apkRemovalDormantInput{Path: name, Kind: "absent", ContentSHA256: preparationdebt.Digest(nil)})
	}
	scope.Services.Inputs = append(scope.Services.Inputs, apkRemovalDormantInput{Path: "run/openrc/exclusive/membership", Kind: "membership", ContentSHA256: preparationdebt.Digest(nil)})
	sort.Slice(scope.Services.Inputs, func(i, j int) bool { return scope.Services.Inputs[i].Path < scope.Services.Inputs[j].Path })
	scopeRaw := apkRetirementIntegratedJSON(t, scope)
	scopeSHA := preparationdebt.Digest(scopeRaw)
	creator := apkNativeProcess{PID: 10, ParentPID: 9, Start: 100, Executable: scope.Images[0].Original}
	external := scope.Images[0].Original
	external.Identity.Inode = 400
	external.Identity.Mode = 0100500
	keeper := apkNativeProcess{PID: 11, ParentPID: 10, Start: 101, Executable: external}
	supervisor := apkNativeProcess{PID: 12, ParentPID: 11, Start: 102, Executable: external}
	native := apkNativeProcess{PID: 13, ParentPID: 12, Start: 103, Executable: scope.Runtime[1].File}
	invocation := apkRemovalPreparationRecord{Schema: "syswarden-apk-removal-preparation-invocation/v1", Operation: "apply", Approval: scopeSHA, Challenge: strings.Repeat("7", 64), BootID: scope.BootID, Creator: creator, Selected: scope.Selected, Version: scope.SourceVersion, ManifestSHA256: scope.ManifestSHA256, SignatureSHA256: scope.SignatureSHA256, ArchiveSHA256: scope.ArchiveSHA256, CLISHA256: scope.Images[0].Original.SHA256, DeadlineBootNano: 1}
	original := apkRemovalStoppedOriginalOffer{Schema: "syswarden-apk-removal-stopped-original-offer/v1", Challenge: strings.Repeat("8", 64), BootstrapChallenge: strings.Repeat("9", 64), StopChallenge: strings.Repeat("a", 64), Keeper: keeper, Supervisor: supervisor, Native: native, StopSequence: 1, Binding: apkRemovalSnapshotBinding{Selected: scope.Selected, BootID: scope.BootID, PID: supervisor.PID, StartTicks: supervisor.Start, CLISHA256: invocation.CLISHA256}, SnapshotSHA256: strings.Repeat("b", 64), SnapshotIdentity: apkTransitionIdentity{Device: 1, Inode: 500, Mode: 0100400, Size: 1024}}

	operations := []string{"intent", "fence-intent", "fenced", "fence-intent", "fenced", "fence-intent", "fenced", "restore-intent", "restored", "restore-intent", "restored", "restore-intent", "restored", "terminal"}
	indices := []int{-1, 0, 0, 1, 1, 2, 2, 2, 2, 1, 1, 0, 0, -1}
	var current [3]nativeActivationRuntimeFile
	for i := range current {
		current[i] = scope.Images[i].Original
	}
	var receipts [][]byte
	for i, operation := range operations {
		request := apkRemovalPreparationJournalRequest{Schema: "syswarden-apk-removal-preparation-request/v1", Operation: operation, Challenge: fmt.Sprintf("%064x", i+1), Index: indices[i]}
		if i == 0 {
			request.Scope = &scope
			request.Invocation = &invocation
		} else if i < 13 {
			n := indices[i]
			if operation == "fenced" {
				current[n].Identity.Mode = 0100640
				current[n].Identity.ChangedSec++
			}
			if operation == "restored" {
				current[n].Identity.Mode = 0100750
				current[n].Identity.ChangedSec++
			}
			copy := current[n]
			request.Image = &copy
		}
		receipt := apkRemovalPreparationReceipt{Schema: "syswarden-apk-removal-preparation-receipt/v1", Transaction: tx, ScopeSHA256: scopeSHA, Original: original, Request: request, TerminalRestoration: i == 13}
		receipts = append(receipts, apkRetirementIntegratedJSON(t, receipt))
	}
	intent := preparationdebt.Intent{Transaction: tx, ScopeSHA256: scopeSHA}
	head := apkRetirementIntegratedRechain(t, &intent, receipts)
	return intent, head, receipts
}

func apkRetirementIntegratedJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := preparationdebt.CanonicalBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func apkRetirementIntegratedRechain(t *testing.T, intent *preparationdebt.Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	var head []byte
	for i, raw := range receipts {
		var receipt apkRemovalPreparationReceipt
		if err := json.Unmarshal(raw, &receipt); err != nil {
			t.Fatal(err)
		}
		receipt.Sequence = uint64(i + 1)
		receipt.PreviousSHA256 = previous
		receipt.Request.Sequence = receipt.Sequence
		receipt.Request.PreviousSHA256 = previous
		receipts[i] = apkRetirementIntegratedJSON(t, receipt)
		sum := preparationdebt.Digest(receipts[i])
		head = append(head, apkRetirementIntegratedJSON(t, apkRemovalPreparationHead{Schema: "syswarden-apk-removal-preparation-head/v1", Transaction: intent.Transaction, Sequence: uint64(i + 1), PreviousSHA256: previous, ReceiptSHA256: sum})...)
		previous = sum
	}
	intent.HeadSHA256 = preparationdebt.Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}

// The original descriptors and filesystem effects below are real. The phase
// chain is synthetic inspection data, not a live supervisor or retirement ACK.
func apkRetirementIntegratedFixture(t *testing.T) (string, *apkRetirementDisk) {
	t.Helper()
	host := t.TempDir()
	parent := filepath.Join(host, "var/backups")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	d := apkRetirementDiskFixtureCountAt(t, parent, 14)
	intent, head, receipts := apkRetirementIntegratedChain(t)
	if intent.Transaction != d.transaction {
		t.Fatal("synthetic transaction differs")
	}
	for name, row := range d.sourceFiles {
		raw := head
		if name != "head.log" {
			var index int
			if _, err := fmt.Sscanf(filepath.Base(name), "receipt-%06d.json", &index); err != nil || index < 1 || index > len(receipts) {
				t.Fatal("receipt index differs", err)
			}
			raw = receipts[index-1]
		}
		if err := row.file.Truncate(0); err != nil {
			t.Fatal(err)
		}
		if _, err := row.file.WriteAt(raw, 0); err != nil {
			t.Fatal(err)
		}
		if err := row.file.Sync(); err != nil {
			t.Fatal(err)
		}
		info, err := row.file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		row.identity, row.sha = apkRemovalHostIdentity(info), preparationdebt.Digest(raw)
		d.sourceFiles[name] = row
	}
	d.intent = intent
	return host, d
}

func apkRetirementIntegratedCommit(t *testing.T, d *apkRetirementDisk) {
	t.Helper()
	ctx := t.Context()
	if err := d.initialize(ctx); err != nil {
		t.Fatal("writer initialize:", err)
	}
	if err := d.archive(ctx); err != nil {
		t.Fatal("writer archive:", err)
	}
	if err := d.commit(ctx); err != nil {
		t.Fatal("writer commit:", err)
	}
	if !d.committed || d.failed {
		t.Fatal("writer did not commit its actual catalog")
	}
	if _, err := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("active source remains", err)
	}
}

func TestAPKRetirementWriterToStrictHeldReader(t *testing.T) {
	host, d := apkRetirementIntegratedFixture(t)
	apkRetirementIntegratedCommit(t, d)
	observed, err := preparationdebt.InspectHeldCatalogForIntegrationTest(t.Context(), host, d.parent.root, d.catalog.root, d.catalog.file)
	if err != nil {
		t.Fatal("strict reader after durable writer commit:", err)
	}
	if observed.Entries != 1 || observed.LastCommitSHA256 != d.commitSHA || preparationdebt.Digest(observed.HeadRaw) != preparationdebt.Digest(d.headRaw) {
		t.Fatal("strict reader differs from original committed writer")
	}
	competitor, err := d.catalog.root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer competitor.Close()
	if err := unix.Flock(int(competitor.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("inspection dropped original catalog flock", err)
	}
	if err := d.check(t.Context()); err != nil {
		t.Fatal("inspection changed writer custody", err)
	}
	if err := d.close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(competitor.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("original catalog did not close", err)
	}
	if err := d.source.file.Sync(); err != nil {
		t.Fatal("reader or writer closed borrowed source", err)
	}
}

func TestAPKRetirementWriterAndReaderRejectDirectoryMetadataDrift(t *testing.T) {
	for _, name := range []string{"archive-before-initialize", "transaction-before-initialize", "archive-after-commit", "transaction-after-commit"} {
		t.Run(name, func(t *testing.T) {
			host, d := apkRetirementIntegratedFixture(t)
			after := strings.HasSuffix(name, "after-commit")
			if after {
				apkRetirementIntegratedCommit(t, d)
			}
			dir := d.source
			want := "APK retirement original archive metadata changed"
			if strings.HasPrefix(name, "transaction") {
				dir = d.transactionDirectory
				want = "APK retirement original transaction directory changed"
			}
			info, err := dir.file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			times := []unix.Timespec{{Sec: st.Atim.Sec, Nsec: st.Atim.Nsec}, {Sec: st.Mtim.Sec + 1, Nsec: st.Mtim.Nsec}}
			if err := unix.UtimesNanoAt(dir.fd, ".", times, 0); err != nil {
				t.Fatal(err)
			}
			if err := d.checkSource(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatal("writer did not reject exact metadata drift", err)
			}
			if !after {
				if err := d.initialize(t.Context()); err == nil || !d.failed {
					t.Fatal("changed directory acquired writer admission", err)
				}
				return
			}
			want = "APK retired archive root was replaced or changed"
			if strings.HasPrefix(name, "transaction") {
				want = "APK archive transaction directory differs from original identity"
			}
			observed, err := preparationdebt.InspectHeldCatalogForIntegrationTest(context.Background(), host, d.parent.root, d.catalog.root, d.catalog.file)
			if err == nil || !strings.Contains(err.Error(), want) || observed.Entries != 0 {
				t.Fatal("strict reader did not reject exact metadata drift", err)
			}
		})
	}
}
