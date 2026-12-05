//go:build linux

package sshpolicy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syswarden-cli/pkg/sshselection"
	"testing"
	"time"
)

type sshVMCompletionMessage struct {
	Kind     string                      `json:"kind"`
	Preview  *AccessRequestPreview       `json:"preview,omitempty"`
	Delivery *AccessChallengePublication `json:"delivery,omitempty"`
	Approved string                      `json:"approved,omitempty"`
	Receipt  []byte                      `json:"receipt,omitempty"`
	Result   *ActivationCompletion       `json:"result,omitempty"`
	Failure  string                      `json:"failure,omitempty"`
}

// Only the target worker calls the public coordinator. Controller signing and
// authentication credentials stay in the parent fixture and never cross its
// two inherited exchange pipes. This validates process separation, not an
// independent controller host or production administrative enrollment.
func TestSSHIsolatedVMCompletionWorker(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_VM_COMPLETION_WORKER") != "1" {
		t.Skip("requires the isolated completion coordinator")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	request := os.NewFile(3, "controller-request")
	response := os.NewFile(4, "controller-response")
	defer request.Close()
	defer response.Close()
	encode, decode := json.NewEncoder(request), json.NewDecoder(io.LimitReader(response, 4<<20))
	exchange := ActivationExchange{
		Approve: func(ctx context.Context, preview AccessRequestPreview) (string, error) {
			if err := encode.Encode(sshVMCompletionMessage{Kind: "review", Preview: &preview}); err != nil {
				return "", err
			}
			var reply sshVMCompletionMessage
			if err := decode.Decode(&reply); err != nil {
				return "", err
			}
			if reply.Kind != "approved" {
				return "", ErrInventoryUnsafe
			}
			return reply.Approved, ctx.Err()
		},
		Authenticate: func(ctx context.Context, delivery AccessChallengePublication) ([]byte, error) {
			if err := encode.Encode(sshVMCompletionMessage{Kind: "authenticate", Delivery: &delivery}); err != nil {
				return nil, err
			}
			var reply sshVMCompletionMessage
			if err := decode.Decode(&reply); err != nil {
				return nil, err
			}
			if reply.Kind != "receipt" {
				return nil, ErrInventoryUnsafe
			}
			return reply.Receipt, ctx.Err()
		},
	}
	plan, enrollment, recovery := os.Getenv("SYSWARDEN_SSH_VM_PLAN"), os.Getenv("SYSWARDEN_SSH_VM_ENROLLMENT"), os.Getenv("SYSWARDEN_SSH_VM_RECOVERY")
	var result ActivationCompletion
	var err error
	if recovery == "" {
		result, err = ActivateSystemdPolicy(t.Context(), plan, enrollment, exchange)
	} else {
		result, err = RestoreSystemdPolicy(t.Context(), plan, recovery, enrollment, exchange)
	}
	message := sshVMCompletionMessage{Kind: "complete", Result: &result}
	if err != nil {
		message.Failure = err.Error()
	}
	if err := encode.Encode(message); err != nil {
		t.Fatal(err)
	}
}

func isolatedSSHVMComplete(t *testing.T, ctx context.Context, plan, recovery string, x *isolatedAccessEnrollment) ActivationCompletion {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	requests, requestWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer requests.Close()
	defer requestWriter.Close()
	responses, responseWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer responses.Close()
	defer responseWriter.Close()
	purpose := "activate"
	if recovery != "" {
		purpose = "restore"
	}
	profile := "/run/syswarden-ssh-native-oracle/target-cpu-" + purpose + ".pprof"
	profileFile, err := os.OpenFile(profile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := profileFile.Close(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		data, err := os.ReadFile(profile)
		if err == nil && len(data) > 0 && len(data) <= 2<<20 {
			fmt.Printf("SYSWARDEN_PRIVATE_VM_CPU_PROFILE %s %s\n", purpose, base64.StdEncoding.EncodeToString(data))
		}
	}()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestSSHIsolatedVMCompletionWorker$", "-test.timeout=5m", "-test.cpuprofile="+profile) // #nosec G204 -- Execute only this test binary and its fixed worker in the DMI/kernel/namespace-guarded disposable VM; profile path is fixed fixture storage.
	command.ExtraFiles = []*os.File{requestWriter, responses}
	command.Env = append(os.Environ(), "SYSWARDEN_SSH_VM_COMPLETION_WORKER=1", "SYSWARDEN_SSH_VM_PLAN="+plan, "SYSWARDEN_SSH_VM_RECOVERY="+recovery, "SYSWARDEN_SSH_VM_ENROLLMENT="+x.approval)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	_ = requestWriter.Close()
	_ = responses.Close()
	started := time.Now()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		timer := time.NewTicker(500 * time.Millisecond)
		defer timer.Stop()
		seen := map[string]bool{}
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				entries, err := os.ReadDir(sshJournalDirectory)
				if err != nil {
					continue
				}
				for _, entry := range entries {
					name := entry.Name()
					if (name == sshMarkerName || sshRecordName(name)) && !seen[name] {
						seen[name] = true
						t.Log("private native observed phase", purpose, name, time.Since(started).Round(time.Millisecond))
					}
				}
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	decoder, encoder := json.NewDecoder(io.LimitReader(requests, 4<<20)), json.NewEncoder(responseWriter)
	secret, err := json.Marshal(ControllerAccessCredentials{Schema: 1, SigningSeed: x.key.Seed(), Routes: []ControllerAccessCredential{{ContextID: "administrator", Target: x.credentials[0].Target}}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	reviewed, authenticated := false, false
	for count := 0; count < 3; count++ {
		var message sshVMCompletionMessage
		if err := decoder.Decode(&message); err != nil {
			t.Fatal("target exchange ended without completion", err)
		}
		switch message.Kind {
		case "review":
			if reviewed || authenticated || message.Preview == nil || digestBytes(message.Preview.Request) != message.Preview.RequestSHA256 {
				t.Fatal("unexpected native request review")
			}
			if recovery == "" {
				r, err := parseSSHAccessRequest(message.Preview.Request, message.Preview.RequestSHA256)
				if err != nil || r.Schema != 2 || r.Plan != plan {
					t.Fatal("native activation approval differs", err)
				}
			} else {
				r, err := parseSSHRestoredAccessRequest(message.Preview.Request, message.Preview.RequestSHA256)
				if err != nil || r.Schema != 2 || r.Plan != plan || r.Recovery != recovery {
					t.Fatal("native restoration approval differs", err)
				}
			}
			reviewed = true
			t.Log("private native independent request review", purpose, time.Since(started).Round(time.Millisecond))
			if err := encoder.Encode(sshVMCompletionMessage{Kind: "approved", Approved: message.Preview.RequestSHA256}); err != nil {
				t.Fatal(err)
			}
		case "authenticate":
			if !reviewed || authenticated || message.Delivery == nil {
				t.Fatal("unexpected native authentication")
			}
			delivery := message.Delivery
			probe := ProbeAccessChallenge
			if recovery != "" {
				probe = ProbeRestoredAccessChallenge
			}
			receipt, err := probe(ctx, delivery.Request, delivery.Challenge, digestBytes(delivery.Request), digestBytes(delivery.Challenge), secret, func() error { return ctx.Err() })
			if err != nil {
				t.Fatal("independent process controller authentication", err)
			}
			authenticated = true
			t.Log("private native independently authenticated receipt", purpose, time.Since(started).Round(time.Millisecond))
			if err := encoder.Encode(sshVMCompletionMessage{Kind: "receipt", Receipt: receipt}); err != nil {
				t.Fatal(err)
			}
		case "complete":
			if err := command.Wait(); err != nil {
				t.Fatal("target process completion", err)
			}
			if message.Result == nil || message.Failure != "" {
				t.Fatal("public completion refused", message.Result, message.Failure)
			}
			result := *message.Result
			if !reviewed || !authenticated || !result.Accepted || result.RecoveryRequired || !result.PublicationDurable || !result.ReloadIntentDurable || !result.ReloadObservationDurable || !result.IssuanceDurable || !result.ReceiptDurable || !result.AcceptanceDurable || !lowerDigest.MatchString(result.AcceptanceSHA256) || result.BuildSHA256 != digestBytes(sshQualifiedDebian13Manifest) {
				t.Fatal("public completion missing independent durable facts", result)
			}
			return result
		default:
			t.Fatal("unexpected target exchange message")
		}
	}
	t.Fatal("target completion exceeded bounded exchange")
	return ActivationCompletion{}
}

func TestSSHIsolatedVMQualifiedCompletionOracle(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_ISOLATED_VM_ORACLE_TEST") != "1" {
		t.Skip("requires isolated production Debian AMD64 VM")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 11*time.Minute)
	defer cancel()
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	packageName, _ := isolatedSSHVMNativePackage(t)
	if os.Getenv("SYSWARDEN_SSH_VM_NATIVE_UPDATE") == "1" {
		t.Setenv("SYSWARDEN_SSH_VM_NATIVE_EXPECTED_VERSION", "5.00.0")
	}
	if packageName != "" {
		isolatedSSHVMVerifyInstalledCandidate(t, ctx, packageName)
	}
	for _, name := range []string{DropInPath, IntentPath, sshselection.Path, sshStateParent} {
		if packageName != "" && (name == sshselection.Path || name == sshStateParent) {
			continue
		}
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("completion fixture must start pristine", name, err)
		}
	}
	for _, name := range []string{filepath.Dir(sshselection.Path), sshStateParent} {
		if err := os.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	declaration, err := parseIntent([]byte(validIntentJSON))
	if err != nil {
		t.Fatal(err)
	}
	declaration.Profile = "forwarding"
	declaration.Contexts = []accessContext{{"administrator", "direct", "root", "localhost", "127.0.0.1", "127.0.0.1", 22222}}
	wire, err := json.Marshal(declaration)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(IntentPath, wire, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sshselection.Path, []byte("[ssh]\nhardening = \"forwarding\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sshAccessAuthorityPath, sshRestoredAccessAuthorityPath} {
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := isolatedSSHMainImage(t)
	plan, err := InspectPlan()
	if err != nil {
		t.Fatal(err)
	}
	controller := isolatedSSHEnrollAccess(t, plan.PlanSHA256)
	complete := isolatedSSHVMComplete
	if os.Getenv("SYSWARDEN_SSH_VM_CLI_ORACLE_TEST") == "1" {
		complete = isolatedSSHVMCompleteCLI
	}
	activated := complete(t, ctx, plan.PlanSHA256, "", controller)
	if activated.Operation != "activate" || activated.EvidenceRetired {
		t.Fatal("activation result differs", activated)
	}
	if os.Getenv("SYSWARDEN_SSH_VM_CLI_ORACLE_TEST") == "1" {
		isolatedSSHVMRefuseActiveCLIRemoval(t, ctx)
	}
	if packageName != "" {
		isolatedSSHVMRefuseActiveNativeRemoval(t, ctx)
	}
	if _, err := InspectRemovalEvidence(ctx); err == nil {
		t.Fatal("native removal preflight accepted active managed SSH")
	}
	isolatedSSHForwardProbe(t, backend.Addr().String(), false)
	if os.Getenv("SYSWARDEN_SSH_VM_NATIVE_UPDATE") == "1" {
		isolatedSSHVMUpdateAcceptedManagedPolicy(t, ctx, backend, packageName)
	}
	if os.Getenv("SYSWARDEN_SSH_VM_MANAGED_REBOOT_TEST") == "1" {
		isolatedSSHVMStageManagedReboot(t, ctx, plan.PlanSHA256, recoveryImage(before), packageName)
		return
	}
	isolatedSSHVMRestoreAndErase(t, ctx, backend, plan.PlanSHA256, recoveryImage(before), packageName, complete)
}

func isolatedSSHVMRestoreAndErase(t *testing.T, ctx context.Context, backend net.Listener, plan string, before sshRecoveryImage, packageName string,
	complete func(*testing.T, context.Context, string, string, *isolatedAccessEnrollment) ActivationCompletion) {
	t.Helper()
	recovery, err := InspectSystemdRecovery(ctx, plan)
	if err != nil {
		t.Fatal("independent recovery inspection", err)
	}
	restorationController := isolatedSSHEnrollRestoredAccess(t, plan, recovery.RecoverySHA256)
	var interruptedObservation *sshVMInterruptedRestoration
	if mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST"); mode == "1" || mode == "issuance" || mode == "expired" || isolatedSSHVMOccupiedRestorationMode(mode) {
		image := isolatedSSHVMInterruptRestoration(t, ctx, plan, recovery.RecoverySHA256, restorationController)
		interruptedObservation = &image
		if mode == "expired" || mode == "receipt" || mode == "terminal" {
			isolatedSSHVMReviewRestorationGeneration(t, ctx, plan, recovery.RecoverySHA256, restorationController.approval)
		}
	}
	var restored ActivationCompletion
	if interruptedObservation != nil && interruptedObservation.Retirement != nil {
		restored = isolatedSSHVMRecoverRetirementCLI(t, ctx, *interruptedObservation)
	} else {
		restored = complete(t, ctx, plan, recovery.RecoverySHA256, restorationController)
	}
	if interruptedObservation != nil {
		isolatedSSHVMVerifyResumedObservation(t, restored, *interruptedObservation)
	}
	if restored.Operation != "restore-original" || !restored.EvidenceRetired || len(restored.RetainedBackups) != 6 {
		t.Fatal("restoration did not retire private evidence", restored)
	}
	restoredImage := recoveryImage(isolatedSSHMainImage(t))
	restoredImage.Changed = before.Changed
	if !reflect.DeepEqual(before, restoredImage) {
		t.Fatal("original administrator inode and image changed")
	}
	for _, name := range []string{DropInPath, sshJournalDirectory, sshStateParent + "/" + sshOwnerName} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("active SSH transaction remnant", name, err)
		}
	}
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	parent, err := openSSHStateParent(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := checkSSHRestoredRetirements(root, parent, 0); err != nil {
		t.Fatal("retired evidence or candidate custody", err)
	}
	after := isolatedSSHMainImage(t)
	if _, err := RestoreSystemdPolicy(ctx, plan, recovery.RecoverySHA256, restorationController.approval, ActivationExchange{Approve: func(context.Context, AccessRequestPreview) (string, error) {
		t.Fatal("replay reached controller")
		return "", nil
	}, Authenticate: func(context.Context, AccessChallengePublication) ([]byte, error) {
		t.Fatal("replay reached authentication")
		return nil, nil
	}}); err == nil {
		t.Fatal("accepted restoration replayed")
	}
	if !reflect.DeepEqual(after, isolatedSSHMainImage(t)) {
		t.Fatal("refused replay modified original image")
	}
	if packageName == "" {
		isolatedSSHVMVerifyRemovalRetirement(t, ctx, restored)
	} else {
		isolatedSSHVMNativeErase(t, ctx, backend, restored)
	}
	if !reflect.DeepEqual(after, isolatedSSHMainImage(t)) {
		t.Fatal("backup relocation changed original administrator SSH configuration")
	}
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	t.Log("qualified stock activation, independent process authentication, original restoration and verified private evidence retirement passed; any custody-only continuation retains historical acceptance without claiming a new one")
}
