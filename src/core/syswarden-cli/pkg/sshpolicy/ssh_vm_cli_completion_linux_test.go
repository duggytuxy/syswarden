//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// This optional native scenario runs the unmodified CLI file exchange. The
// independent fixture process keeps all controller secrets in its own memory.
func isolatedSSHVMCompleteCLI(t *testing.T, ctx context.Context, plan, recovery string, x *isolatedAccessEnrollment) ActivationCompletion {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	operation := "activate"
	if recovery != "" {
		operation = "restore-accepted"
	}
	directory := "/run/syswarden-ssh-native-oracle/cli-" + operation
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"ssh-policy", operation, "--plan-sha256", plan, "--enrollment-sha256", x.approval, "--exchange-dir", directory}
	if recovery != "" {
		args = append(args, "--recovery-sha256", recovery)
	}
	generation := ""
	if recovery != "" {
		generation = os.Getenv("SYSWARDEN_SSH_VM_EXCHANGE_GENERATION")
		if generation != "" {
			if !lowerDigest.MatchString(generation) {
				t.Fatal("private fixture generation review is invalid")
			}
			args = append(args, "--exchange-recovery-sha256", generation)
		}
	}
	command := exec.CommandContext(ctx, "/opt/syswarden/bin/syswarden-cli", args...) // #nosec G204 G702 -- Exact installed captured CLI in the guarded network-free VM; fixed operation flags carry reviewed SHA-256 values and one fixed private exchange directory, without a shell.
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
	secret, err := json.Marshal(ControllerAccessCredentials{Schema: 1, SigningSeed: x.key.Seed(), Routes: []ControllerAccessCredential{{ContextID: "administrator", Target: x.credentials[0].Target}}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	decoder := json.NewDecoder(io.LimitReader(output, 1<<20))
	reviewed, authenticated := false, false
	for range 3 {
		var wire json.RawMessage
		if err := decoder.Decode(&wire); err != nil {
			t.Fatal("native CLI exchange ended", err, stderr.String())
		}
		var stage struct {
			Stage     string `json:"stage"`
			Request   string `json:"request_sha256"`
			Challenge string `json:"challenge_sha256"`
		}
		if err := json.Unmarshal(wire, &stage); err != nil {
			t.Fatal(err)
		}
		switch stage.Stage {
		case "awaiting_request_approval":
			if reviewed || authenticated {
				t.Fatal("CLI repeated request")
			}
			request, err := os.ReadFile(filepath.Join(directory, "request.json"))
			if err != nil || digestBytes(request) != stage.Request {
				t.Fatal("CLI request changed", err)
			}
			if recovery == "" {
				r, err := parseSSHAccessRequest(request, stage.Request)
				if err != nil || r.Schema != 2 || r.Plan != plan {
					t.Fatal("CLI activation request differs", err)
				}
			} else {
				r, err := parseSSHRestoredAccessRequest(request, stage.Request)
				version := 2
				if generation != "" {
					version = 3
				}
				if err != nil || r.Schema != version || r.Plan != plan || r.Recovery != recovery {
					t.Fatal("CLI restoration request differs", err)
				}
				if generation != "" {
					var bound sshGenerationRestoredAccessRequest
					if err := json.Unmarshal(request, &bound); err != nil || bound.GenerationSHA256 != generation || bound.Generation != 1 {
						t.Fatal("CLI restoration request lost the reviewed generation", err)
					}
				}
			}
			isolatedSSHVMAtomicControllerFile(t, directory, "approved-request.sha256", []byte(stage.Request+"\n"))
			reviewed = true
		case "awaiting_independent_receipt":
			if !reviewed || authenticated {
				t.Fatal("CLI repeated authentication")
			}
			raw, err := os.ReadFile(filepath.Join(directory, "delivery.json"))
			if err != nil {
				t.Fatal(err)
			}
			var delivery struct {
				Schema    int    `json:"schema"`
				Request   []byte `json:"request"`
				Challenge []byte `json:"challenge"`
				Issuance  string `json:"issuance_sha256"`
				Image     string `json:"issuance_image_sha256"`
			}
			if err := json.Unmarshal(raw, &delivery); err != nil || delivery.Schema != 1 || digestBytes(delivery.Request) != stage.Request || digestBytes(delivery.Challenge) != stage.Challenge || !lowerDigest.MatchString(delivery.Issuance) || !lowerDigest.MatchString(delivery.Image) {
				t.Fatal("CLI delivery differs", err)
			}
			probe := ProbeAccessChallenge
			if recovery != "" {
				probe = ProbeRestoredAccessChallenge
			}
			receipt, err := probe(ctx, delivery.Request, delivery.Challenge, stage.Request, stage.Challenge, secret, func() error { return ctx.Err() })
			if err != nil {
				t.Fatal("independent controller rejected CLI delivery", err)
			}
			isolatedSSHVMAtomicControllerFile(t, directory, "receipt.json", receipt)
			authenticated = true
		case "":
			var result ActivationCompletion
			if err := json.Unmarshal(wire, &result); err != nil {
				t.Fatal(err)
			}
			if err := command.Wait(); err != nil {
				t.Fatal("native CLI completion", err, stderr.String())
			}
			if !reviewed || !authenticated || !result.Accepted || result.RecoveryRequired || !result.PublicationDurable || !result.ReloadIntentDurable || !result.ReloadObservationDurable || !result.IssuanceDurable || !result.ReceiptDurable || !result.AcceptanceDurable || !lowerDigest.MatchString(result.AcceptanceSHA256) || result.BuildSHA256 != digestBytes(sshQualifiedDebian13Manifest) {
				t.Fatal("native CLI lacks durable independent acceptance", result)
			}
			t.Log("full native CLI file exchange accepted", operation)
			return result
		default:
			t.Fatal("unexpected CLI stage", stage.Stage)
		}
	}
	t.Fatal("CLI exchange exceeded three messages")
	return ActivationCompletion{}
}

func isolatedSSHVMAtomicControllerFile(t *testing.T, directory, name string, data []byte) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	validExchange := (directory == "/run/syswarden-ssh-native-oracle/cli-activate" || directory == "/run/syswarden-ssh-native-oracle/cli-restore-accepted") && (name == "approved-request.sha256" || name == "receipt.json")
	validBarrier := directory == "/var/lib/syswarden" && name == "removal-in-progress-v1"
	if !validExchange && !validBarrier {
		t.Fatal("controller fixture path is outside its closed allowlist")
	}
	temporary := filepath.Join(directory, name+".controller-new")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- Closed fixed directory/name pairs validated above in the uniquely guarded disposable VM; exclusive private creation only.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, temporary, unix.AT_FDCWD, filepath.Join(directory, name), unix.RENAME_NOREPLACE); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(directory) // #nosec G304 -- Closed fixed directory allowlist checked above; this descriptor only syncs the fixture publication.
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Sync(); err != nil {
		_ = parent.Close()
		t.Fatal(err)
	}
	if err := parent.Close(); err != nil {
		t.Fatal(err)
	}
}

func isolatedSSHVMVerifyRemovalRetirement(t *testing.T, ctx context.Context, restored ActivationCompletion) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	summary, err := InspectRemovalEvidence(ctx)
	if err != nil || summary.EvidenceRetired || len(summary.BackupPaths) != 1 || len(summary.OperatorPaths) != 3 {
		t.Fatal("restored removal preflight", summary, err)
	}
	retained := map[string]os.FileInfo{}
	for _, name := range restored.RetainedBackups {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		retained[name] = info
	}
	lease, err := AcquireRemovalLifecycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	// The complete removal coordinator owns canonical tombstone publication.
	// This isolated API fixture reproduces that exact fixed durable boundary;
	// it does not claim package-manager uninstall/remove/purge coverage.
	marker := "/var/lib/syswarden/removal-in-progress-v1"
	isolatedSSHVMAtomicControllerFile(t, filepath.Dir(marker), filepath.Base(marker), []byte("SYSWARDEN_REMOVAL_V1\nstate=in-progress\n"))
	guard := func() error {
		if err := lease.Revalidate(); err != nil {
			return err
		}
		content, err := os.ReadFile(marker)
		if err != nil || string(content) != "SYSWARDEN_REMOVAL_V1\nstate=in-progress\n" {
			return fmt.Errorf("private removal barrier changed: %w", err)
		}
		return nil
	}
	result, err := RetireRemovalEvidence(ctx, lease, guard)
	if err != nil || !result.EvidenceRetired || len(result.BackupPaths) != 1 || len(result.OperatorPaths) != 3 {
		t.Fatal("native verified backup relocation", result, err)
	}
	for name, before := range retained {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("source recovery artifact remains", name, err)
		}
		after, err := os.Stat(filepath.Join(result.BackupPaths[0], filepath.Base(name)))
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("native recovery inode changed", name, err)
		}
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	checked, err := InspectRemovalEvidence(ctx)
	if err != nil || !checked.EvidenceRetired {
		t.Fatal("native relocated backup validation", checked, err)
	}
	t.Log("native accepted SSH evidence relocated with all six original inodes and operator declarations preserved")
}

func isolatedSSHVMRefuseActiveCLIRemoval(t *testing.T, ctx context.Context) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	before := isolatedSSHMainImage(t)
	acceptance, err := os.ReadFile(sshJournalDirectory + "/" + sshActivationAcceptedName)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"uninstall", "prepare-package-removal"} {
		command := exec.CommandContext(ctx, "/oracle/syswarden-cli", entry) // #nosec G204 -- Fixed captured CLI and closed uninstall/package-preparation operation list in the guarded disposable VM, without a shell.
		output, err := command.CombinedOutput()
		if err == nil || !bytes.Contains(output, []byte("SSH removal readiness requires completed independent restoration")) {
			t.Fatal("full CLI removal missed its early SSH refusal", entry, err, string(output))
		}
		if !reflect.DeepEqual(before, isolatedSSHMainImage(t)) {
			t.Fatal("refused removal changed SSH configuration", entry)
		}
		current, err := os.ReadFile(sshJournalDirectory + "/" + sshActivationAcceptedName)
		if err != nil || !bytes.Equal(current, acceptance) {
			t.Fatal("refused removal changed accepted evidence", entry, err)
		}
		if _, err := os.Lstat("/var/lib/syswarden/removal-in-progress-v1"); !os.IsNotExist(err) {
			t.Fatal("active SSH refusal published removal barrier", entry, err)
		}
	}
	t.Log("full native uninstall and package-preparation commands refuse active SSH before removal barrier and effects")
}
