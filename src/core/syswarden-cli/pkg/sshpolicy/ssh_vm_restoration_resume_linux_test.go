//go:build linux

package sshpolicy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This worker has no controller credentials. It intentionally stops after the
// real qualified restoring observation, at the independent approval boundary.
func TestSSHIsolatedVMRestorationInterruptionWorker(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_INTERRUPTION_WORKER") != "1" {
		t.Skip("requires the isolated native continuation coordinator")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	plan, recovery, enrollment := os.Getenv("SYSWARDEN_SSH_VM_PLAN"), os.Getenv("SYSWARDEN_SSH_VM_RECOVERY"), os.Getenv("SYSWARDEN_SSH_VM_ENROLLMENT")
	reached := false
	result, err := RestoreSystemdPolicy(t.Context(), plan, recovery, enrollment, ActivationExchange{
		Approve: func(ctx context.Context, preview AccessRequestPreview) (string, error) {
			request, err := parseSSHRestoredAccessRequest(preview.Request, preview.RequestSHA256)
			if err != nil || request.Schema != 2 || request.Plan != plan || request.Recovery != recovery {
				t.Fatal("interruption did not reach the qualified restoring observation", err)
			}
			if mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST"); mode == "issuance" || mode == "expired" || isolatedSSHVMOccupiedRestorationMode(mode) {
				return preview.RequestSHA256, ctx.Err()
			}
			reached = true
			if _, err := fmt.Fprintln(os.Stdout, "SYSWARDEN_SSH_RESTORING_OBSERVATION_DURABLE"); err != nil {
				return "", err
			}
			<-ctx.Done() // The isolated controller kills this worker at this boundary.
			return "", ctx.Err()
		},
		Authenticate: func(ctx context.Context, issued AccessChallengePublication) ([]byte, error) {
			if isolatedSSHVMOccupiedRestorationMode(os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST")) {
				reached = true
				return isolatedSSHVMOccupiedRestorationWorker(t, ctx, plan, recovery, enrollment, issued)
			}
			if mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST"); (mode == "issuance" || mode == "expired") && issued.IssuanceDurable && len(issued.Challenge) != 0 {
				reached = true
				if _, err := fmt.Fprintln(os.Stdout, "SYSWARDEN_SSH_RESTORING_ISSUANCE_DURABLE"); err != nil {
					return nil, err
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			t.Fatal("interrupted target reached authentication")
			return nil, ErrInventoryUnsafe
		},
	})
	if err == nil || !reached || !isolatedSSHVMInterruptedRestorationResult(result) {
		t.Fatal("target did not stop after durable observation", result, err)
	}
}

func isolatedSSHVMInterruptedRestorationResult(r ActivationCompletion) bool {
	return r.Operation == "restore-original" && r.Transaction != "" && r.PublicationDurable && r.ReloadIntentDurable && r.ReloadObservationDurable &&
		r.RecoveryRequired && !r.Accepted && !r.IssuanceDurable && !r.ReceiptDurable && !r.AcceptanceDurable && !r.EvidenceRetired
}

type sshVMInterruptedRestoration struct {
	Observation      sshFileImage
	Issuance         *sshFileImage
	Evidence         *sshFileImage
	Acceptance       *sshFileImage
	RetirementSHA256 string
	Retirement       *sshRestoredRetirement
}

func isolatedSSHVMInterruptRestoration(t *testing.T, ctx context.Context, plan, recovery string, controller *isolatedAccessEnrollment) sshVMInterruptedRestoration {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, executable, "-test.run=^TestSSHIsolatedVMRestorationInterruptionWorker$", "-test.v", "-test.timeout=5m") // #nosec G204 -- Execute only this test binary and its fixed credential-free interruption worker inside the DMI/kernel/namespace-guarded disposable VM.
	command.Env = append(os.Environ(), "SYSWARDEN_SSH_VM_RESTORATION_INTERRUPTION_WORKER=1", "SYSWARDEN_SSH_VM_PLAN="+plan, "SYSWARDEN_SSH_VM_RECOVERY="+recovery, "SYSWARDEN_SSH_VM_ENROLLMENT="+controller.approval)
	responses, responseWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer responses.Close()
	defer responseWriter.Close()
	command.ExtraFiles = []*os.File{responses}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 1024), 1<<20)
	reached := false
	boundary := "SYSWARDEN_SSH_RESTORING_OBSERVATION_DURABLE"
	if mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST"); mode == "issuance" || mode == "expired" {
		boundary = "SYSWARDEN_SSH_RESTORING_ISSUANCE_DURABLE"
	}
	mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST")
	if mode == "receipt" {
		boundary = "SYSWARDEN_SSH_RESTORING_RECEIPT_DURABLE"
	}
	if mode == "terminal" {
		boundary = "SYSWARDEN_SSH_RESTORING_TERMINAL_DURABLE"
	}
	if isolatedSSHVMArchiveRestorationMode(mode) {
		boundary = "SYSWARDEN_SSH_RESTORING_ARCHIVE_INTERRUPTED"
	}
	authenticated := false
	for lines := 0; lines < 16 && scanner.Scan(); lines++ {
		if strings.HasPrefix(scanner.Text(), "SYSWARDEN_SSH_RESTORING_AUTHENTICATE ") {
			if authenticated || !isolatedSSHVMOccupiedRestorationMode(mode) {
				t.Fatal("unexpected interrupted authentication")
			}
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(scanner.Text(), "SYSWARDEN_SSH_RESTORING_AUTHENTICATE "))
			if err != nil {
				t.Fatal(err)
			}
			var delivery AccessChallengePublication
			if err := json.Unmarshal(raw, &delivery); err != nil {
				t.Fatal(err)
			}
			request, err := parseSSHRestoredAccessRequest(delivery.Request, digestBytes(delivery.Request))
			if err != nil || request.Schema != 2 || request.Plan != plan || request.Recovery != recovery {
				t.Fatal("interrupted worker requested unrelated authority", err)
			}
			secret, err := json.Marshal(ControllerAccessCredentials{Schema: 1, SigningSeed: controller.key.Seed(), Routes: []ControllerAccessCredential{{ContextID: "administrator", Target: controller.credentials[0].Target}}})
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := ProbeRestoredAccessChallenge(ctx, delivery.Request, delivery.Challenge, digestBytes(delivery.Request), digestBytes(delivery.Challenge), secret, func() error { return ctx.Err() })
			clear(secret)
			if err != nil {
				t.Fatal("independent occupied-exchange authentication", err)
			}
			if err := json.NewEncoder(responseWriter).Encode(receipt); err != nil {
				t.Fatal(err)
			}
			authenticated = true
			continue
		}
		if scanner.Text() == boundary {
			reached = true
			break
		}
	}
	if !reached || scanner.Err() != nil {
		t.Fatal("interruption worker did not reach its durable boundary", scanner.Err(), stderr.String())
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatal("interrupted worker did not terminate by signal", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("interrupted worker was not killed at the restoring boundary", err)
	}
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	result := sshVMInterruptedRestoration{}
	var directory *os.File
	if isolatedSSHVMArchiveRestorationMode(mode) {
		selected, record := isolatedSSHVMReviewInterruptedRetirement(t, root, plan)
		custody, err := openSSHRetirementRecovery(root, 0, selected)
		if err != nil || custody == nil {
			t.Fatal("interrupted archive custody", err)
		}
		defer custody.close()
		directory = custody.directory
		result.RetirementSHA256, result.Retirement = selected, &record
	} else {
		journal, err := openSSHJournal(root, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer journal.Close()
		directory = journal.directory
	}
	image, err := readSSHPrivateChild(directory, sshRuntimeRecoveryObservationName, 0, maxSSHJournalBytes)
	if err != nil {
		t.Fatal(err)
	}
	result.Observation = image
	if mode == "issuance" || mode == "expired" || isolatedSSHVMOccupiedRestorationMode(mode) {
		issued, err := readSSHPrivateChild(directory, sshRestoredAccessIssuanceName, 0, maxSSHAccessIssuanceBytes)
		if err != nil {
			t.Fatal(err)
		}
		result.Issuance = &issued
		if mode == "expired" {
			var record sshRestoredAccessIssuance
			if err := json.Unmarshal(issued.data, &record); err != nil {
				t.Fatal(err)
			}
			challenge, err := parseSSHAccessChallenge(record.Challenge, digestBytes(record.Challenge), time.Now())
			if err != nil {
				t.Fatal("fixture issuance was not fresh before the deliberate wait", err)
			}
			wait := time.Until(time.Unix(challenge.ExpiresAt+1, 0))
			if wait <= 0 || wait > 4*time.Minute {
				t.Fatal("fixture challenge expiry is outside the production bound")
			}
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				t.Fatal("expiry wait interrupted", ctx.Err())
			case <-timer.C:
			}
			if _, err := parseSSHAccessChallenge(record.Challenge, digestBytes(record.Challenge), time.Now()); err == nil {
				t.Fatal("original challenge did not expire naturally")
			}
		}
	} else if err := sshChildAbsent(directory, sshRestoredAccessIssuanceName); err != nil {
		t.Fatal("pre-issuance interruption occupied the challenge slot", err)
	}
	for _, name := range []string{sshRestoredAccessEvidenceName, sshRestorationAcceptedName} {
		expected := isolatedSSHVMOccupiedRestorationMode(mode) && (name == sshRestoredAccessEvidenceName || mode != "receipt")
		if expected {
			image, err := readSSHPrivateChild(directory, name, 0, maxSSHJournalBytes)
			if err != nil {
				t.Fatal("worker did not preserve expected occupied slot", name, err)
			}
			if name == sshRestoredAccessEvidenceName {
				result.Evidence = &image
			} else {
				result.Acceptance = &image
			}
		} else if err := sshChildAbsent(directory, name); err != nil {
			t.Fatal("interrupted operation occupied a later completion slot", name, err)
		}
	}
	if isolatedSSHVMOccupiedRestorationMode(mode) && !authenticated {
		t.Fatal("occupied exchange lacked independent controller authentication")
	}
	t.Log("real qualified restoration preserved after target-worker SIGKILL at boundary", boundary)
	return result
}

func isolatedSSHVMReviewRestorationGeneration(t *testing.T, ctx context.Context, plan, recovery, enrollment string) {
	t.Helper()
	wire, err := isolatedSSHVMNativeCommand(t, ctx, "restoration-exchange-recovery-preview", "/oracle/syswarden-cli", "ssh-policy", "inspect-restoration-exchange",
		"--plan-sha256", plan, "--recovery-sha256", recovery, "--enrollment-sha256", enrollment)
	if err != nil {
		t.Fatal("actual CLI generation inspection failed", err, string(wire))
	}
	var preview RestorationExchangeRecoveryPreview
	if err := json.Unmarshal(wire, &preview); err != nil || preview.Schema != 1 || preview.Generation != 1 || preview.PlanSHA256 != plan || preview.RecoverySHA256 != recovery ||
		!preview.RecoveryRequired || !lowerDigest.MatchString(preview.GenerationSHA256) || len(preview.PreviousRecords) == 0 {
		t.Fatal("actual CLI generation inspection did not bind prior evidence", err)
	}
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	journal, err := openSSHJournal(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	previous, latest, err := readSSHRestorationGenerationHistory(journal)
	if err != nil || latest != nil || !reflect.DeepEqual(previous, preview.PreviousRecords) {
		t.Fatal("read-only generation review changed or omitted original records", err)
	}
	t.Setenv("SYSWARDEN_SSH_VM_EXCHANGE_GENERATION", preview.GenerationSHA256)
	t.Log("actual CLI preview independently checked against preserved exchange images before explicit new-generation approval")
}

func isolatedSSHVMVerifyResumedObservation(t *testing.T, restored ActivationCompletion, expected sshVMInterruptedRestoration) {
	t.Helper()
	if len(restored.RetainedBackups) != 6 {
		t.Fatal("resumed completion lacks retained evidence")
	}
	name := filepath.Base(restored.RetainedBackups[0])
	if filepath.Dir(restored.RetainedBackups[0]) != sshStateParent || !strings.HasPrefix(name, sshRestoredPrefix) || !lowerDigest.MatchString(strings.TrimPrefix(name, sshRestoredPrefix)) {
		t.Fatal("resumed history path is outside the fixed protected state")
	}
	root, err := os.OpenRoot(sshStateParent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	directory, err := root.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			t.Error(err)
		}
	}()
	actual, err := readSSHPrivateChild(directory, sshRuntimeRecoveryObservationName, 0, maxSSHJournalBytes)
	if err != nil || !reflect.DeepEqual(actual, expected.Observation) {
		t.Fatal("continuation replaced or rewrote the original restoring observation", err)
	}
	if expected.Issuance != nil {
		actual, err := readSSHPrivateChild(directory, sshRestoredAccessIssuanceName, 0, maxSSHAccessIssuanceBytes)
		if err != nil || !reflect.DeepEqual(actual, *expected.Issuance) {
			t.Fatal("continuation replaced or rewrote the original restoring challenge", err)
		}
	}
	for name, expected := range map[string]*sshFileImage{sshRestoredAccessEvidenceName: expected.Evidence, sshRestorationAcceptedName: expected.Acceptance} {
		if expected == nil {
			continue
		}
		actual, err := readSSHPrivateChild(directory, name, 0, maxSSHJournalBytes)
		if err != nil || !reflect.DeepEqual(actual, *expected) {
			t.Fatal("continuation changed occupied historical evidence", name, err)
		}
	}
	t.Log("actual completion resumed without replacing the original restoring observation or replaying its signal")
}
