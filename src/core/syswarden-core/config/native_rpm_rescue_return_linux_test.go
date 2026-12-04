//go:build linux

package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rpmDebtTestApproval(t *testing.T, plan nativeDebtExecution) (rpmDebtPreparation, rpmDebtPending, rpmDebtReturnClosure, ed25519.PrivateKey) {
	t.Helper()
	h := func(s string) string { return nativeDebtDigest([]byte(s)) }
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := func(v, digest string) rpmDebtArtifact {
		return rpmDebtArtifact{v, nativeRepairDebtReleaseArtifact{"syswarden-base", "linux", "amd64", "rpm", "syswarden-base-" + strings.TrimPrefix(v, "v") + "-1.x86_64.rpm", 100, digest}, h("manifest " + v), h("signature " + v)}
	}
	o := rpmDebtPreparation{Schema: "syswarden-rpm-rescue-preparation/v4", Machine: rpmDebtMachine{h("machine"), h("filesystem"), h("ordinary boot")}, Mode: "inactive", BootSequence: []string{"ordinary", "stopped-target-rescue", "cold-return"}, RuntimeActivationPending: true,
		ControllerSHA256: nativeDebtDigest(key), ColdProtectionSHA256: h("cold protection"), BackupParent: &rpmDebtBackupReview{"create-unclaimed-shared-directory-0755", h("shared backup root"), "", "system_u:object_r:var_lib_t:s0"},
		NativeStateSHA256: h("native state"), HostSHA256: h("host"), DiskAdministratorSHA256: h("administrator"), AdministratorSHA256: h("administrator"),
		Native: rpmDebtNative{Source: artifact("v5.00.0", plan.SourceArtifactSHA256), Candidate: artifact("v5.00.1", plan.CandidateArtifactSHA256), InstalledHeadersSHA256: h("headers"), ReasonsSHA256: h("reasons"), RuntimeFilesSHA256: h("runtime"), CandidateCLISHA256: plan.CandidateCLISHA256, TriggerInventorySHA256: h("triggers")}}
	raw := apkDebtTestJSON(t, o)
	p := rpmDebtPending{Schema: "syswarden-rpm-rescue-pending/v1", Ordinary: nativeDebtDigest(raw), Scope: h("scope"), Candidate: plan.CandidateArtifactSHA256, RescueBoot: h("rescue boot"), Files: map[string]string{}}
	p.Execution = h("execution")
	c := rpmDebtReturnClosure{Schema: "syswarden-rpm-rescue-return-closed/v1", Execution: p.Execution, Mode: "stopped-target", PendingActivation: true, Pending: h("pending"), Ordinary: raw, ColdProtection: o.ColdProtectionSHA256}
	signRPMDebtTestReturn(&c, o, p, private)
	return o, p, c, private
}

func signRPMDebtTestReturn(c *rpmDebtReturnClosure, o rpmDebtPreparation, p rpmDebtPending, private ed25519.PrivateKey) {
	c.Request = strings.Join([]string{"syswarden-local-rpm-rescue-return/v1", "return", o.Machine.MachineSHA256, o.Machine.RootFilesystemSHA256, nativeDebtDigest([]byte("cold boot")), o.Native.Source.Artifact.SHA256, o.Native.Candidate.Artifact.SHA256, p.Scope, c.Execution, c.Pending, c.ColdProtection, nativeDebtDigest([]byte("nonce"))}, ":") + "\n"
	c.Response = hex.EncodeToString(private.Public().(ed25519.PublicKey)) + " " + hex.EncodeToString(ed25519.Sign(private, []byte(c.Request))) + "\n"
}

func TestRPMRescueReturnRequiresSignedDistinctBoots(t *testing.T) {
	h := func(s string) string { return nativeDebtDigest([]byte(s)) }
	plan := nativeDebtExecution{PackageName: "syswarden-base", SourceArtifactSHA256: h("source"), CandidateArtifactSHA256: h("candidate"), CandidateCLISHA256: h("binary")}
	o, p, c, private := rpmDebtTestApproval(t, plan)
	if err := o.validate(plan); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyController(o, p); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSuffix(c.Request, "\n"), ":")
	for _, change := range []struct {
		name  string
		field int
		wrong string
	}{
		{"stage", 1, "ordinary"}, {"machine", 2, h("other")}, {"volume", 3, h("other")}, {"ordinary-boot", 4, o.Machine.BootSHA256}, {"rescue-boot", 4, p.RescueBoot}, {"source", 5, h("other")}, {"candidate", 6, h("other")}, {"scope", 7, h("other")}, {"execution", 8, h("other")}, {"pending", 9, h("other")}, {"cold-protection", 10, h("other")}, {"nonce", 11, "invalid"},
	} {
		t.Run(change.name, func(t *testing.T) {
			wrong := c
			values := append([]string(nil), parts...)
			values[change.field] = change.wrong
			wrong.Request = strings.Join(values, ":") + "\n"
			wrong.Response = c.Response[:65] + hex.EncodeToString(ed25519.Sign(private, []byte(wrong.Request))) + "\n"
			if wrong.verifyController(o, p) == nil {
				t.Fatal("signed foreign return accepted")
			}
		})
	}
	legacy := c
	legacy.Request = strings.Join(append([]string{"syswarden-local-rpm-rescue-session/v1"}, append(append([]string{}, parts[1:8]...), parts[11])...), ":") + "\n"
	legacy.Response = c.Response[:65] + hex.EncodeToString(ed25519.Sign(private, []byte(legacy.Request))) + "\n"
	if legacy.verifyController(o, p) == nil {
		t.Fatal("read-only return response authorized closure publication")
	}
	wrong := o
	wrong.ControllerSHA256 = h("other")
	if c.verifyController(wrong, p) == nil {
		t.Fatal("different controller accepted")
	}
	wrong = o
	wrong.Native.Candidate.Artifact.SHA256 = h("foreign")
	if wrong.validate(plan) == nil {
		t.Fatal("different candidate accepted")
	}
	modified := c
	modified.Request = strings.Replace(c.Request, parts[11], h("other nonce"), 1)
	if modified.verifyController(o, p) == nil {
		t.Fatal("stale signature accepted")
	}
}

func TestFullRPMColdReturnMatchesBothSignedNames(t *testing.T) {
	h := func(s string) string { return nativeDebtDigest([]byte(s)) }
	plan := nativeDebtExecution{PackageName: "syswarden", SourceArtifactSHA256: h("source"), CandidateArtifactSHA256: h("candidate"), CandidateCLISHA256: h("binary")}
	review, _, _, _ := rpmDebtTestApproval(t, plan)
	review.Schema = "syswarden-rpm-rescue-preparation/v5"
	for _, role := range []*rpmDebtArtifact{&review.Native.Source, &review.Native.Candidate} {
		role.Artifact.PackageName = plan.PackageName
		role.Artifact.Filename = strings.Replace(role.Artifact.Filename, "syswarden-base-", "syswarden-", 1)
	}
	if err := review.validate(plan); err != nil {
		t.Fatal(err)
	}
	review.Schema = "syswarden-rpm-rescue-preparation/v4"
	if review.validate(plan) == nil {
		t.Fatal("base authority accepted a full package")
	}
	review.Schema = "syswarden-rpm-rescue-preparation/v5"
	review.Native.Source.Artifact.PackageName = "syswarden-base"
	if review.validate(plan) == nil {
		t.Fatal("cold return accepted a substituted source")
	}
}

func TestRPMRescueReturnRechecksOriginalJournal(t *testing.T) {
	h := func(s string) string { return nativeDebtDigest([]byte(s)) }
	observation := nativeRepairDebtObservation{HostSHA256: h("scope"), AdministratorSHA256: h("administrator"), SourcePayloadSHA256: h("source payload"), PayloadMetadataSHA256: h("metadata"), BuildIDUnrelatedSHA256: h("build IDs")}
	original, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	plan := nativeDebtExecution{Schema: "syswarden-native-update-execution/v1", Mode: "stopped-target", Format: "rpm", PackageName: "syswarden-base", SourceContract: "source-and-candidate-bound-native-preservation-v1", RuntimeActivationPending: true, Original: original,
		PreparationSHA256: h("preparation"), SourceArtifactSHA256: h("source"), CandidateArtifactSHA256: h("candidate"), CandidateCLISHA256: nativeDebtDigest([]byte(nativeDebtTestHelperBytes))}
	base := filepath.Join(t.TempDir(), "native")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	parent, dir := nativeDebtExecutionFixture(t, base, plan, true, false)
	uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	execution := strings.TrimPrefix(filepath.Base(dir), "execution-")
	o, p, c, private := rpmDebtTestApproval(t, plan)
	p.Execution, c.Execution = execution, execution
	if err := verifyNativeUpdateDebtAt(t.Context(), parent, uid, gid); err == nil {
		t.Fatal("unclosed stopped-target execution was accepted")
	}
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, "", execution); err != nil {
		t.Fatalf("the locked producer could not inspect its selected stopped RPM transaction: %v", err)
	}
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, "", h("missing")); err == nil {
		t.Fatal("wrong selected transaction was accepted")
	}
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, execution, execution); err == nil {
		t.Fatal("overlapping exclusions were accepted")
	}
	apkDebtTestWrite(t, parent, "active-hook", []byte("unresolved dispatcher"))
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, "", execution); err == nil {
		t.Fatal("selected return skipped an active dispatcher")
	}
	if err := os.Remove(filepath.Join(parent, "active-hook")); err != nil {
		t.Fatal(err)
	}
	foreign := plan
	foreign.Mode = "active"
	_, other := nativeDebtExecutionFixture(t, parent, foreign, true, false)
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, "", execution); err == nil {
		t.Fatal("selected return skipped a separate unresolved native transaction")
	}
	if err := verifyNativeUpdateDebtExceptAt(t.Context(), parent, uid, gid, "", strings.TrimPrefix(filepath.Base(other), "execution-")); err == nil {
		t.Fatal("ordinary active execution used the stopped return exclusion")
	}
	if err := root.Remove("observed.json"); err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) { t.Helper(); apkDebtTestWrite(t, dir, name, apkDebtTestJSON(t, v)) }
	armedRaw, err := nativeDebtRead(root, "armed.json", uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	var armed nativeRepairDebtArmed
	if err := nativeDebtJSON(armedRaw, &armed); err != nil {
		t.Fatal(err)
	}
	volume := rpmDebtHelperVolume{"syswarden-rpm-rescue-helper-volume/v1", execution, o.Machine.RootFilesystemSHA256, 17, armed.Helper}
	write("stopped-helper-volume.json", volume)
	write("stopped-target-approval.json", map[string]string{"ordinary_sha256": p.Ordinary, "scope_sha256": p.Scope, "controller_session_sha256": o.ControllerSHA256, "native_proof": h("native"), "unrelated_packages": h("foreign"), "reasons": h("reasons")})
	src := "syswarden-base\t0\t5.00.0\t1\tx86_64"
	dst := "syswarden-base\t0\t5.00.1\t1\tx86_64"
	packet := rpmDebtDNFPacket{Execution: execution, Nonce: h("first"), Schema: "syswarden-dnf4-native-request/v1", Selection: rpmDebtDNFSelection{Candidate: plan.CandidateArtifactSHA256, Source: plan.SourceArtifactSHA256, Reason: "user", Rows: []rpmDebtDNFRow{{"upgrade", dst}, {"upgraded", src}}}, Stage: "resolved"}
	dnf := map[string][]byte{}
	writePacket := func() {
		name := "stopped-dnf4-" + packet.Stage + ".json"
		dnf[name] = bytes.TrimSuffix(apkDebtTestJSON(t, packet), []byte("\n"))
		apkDebtTestWrite(t, dir, name, dnf[name])
	}
	writePacket()
	packet.Stage = "pre-transaction"
	packet.Predecessor = packet.Nonce
	packet.Nonce = h("second")
	packet.Selection.RPMRows = []rpmDebtDNFRow{{"add", dst}, {"remove", src}}
	writePacket()
	if err := verifyRPMDebtSelection(dnf, execution, o.Native); err != nil {
		t.Fatal(err)
	}
	for _, name := range rpmDebtReturnFiles {
		b, err := nativeDebtRead(root, name, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		p.Files[name] = nativeDebtDigest(b)
	}
	write("stopped-target-pending.json", p)
	c.Pending = nativeDebtDigest(apkDebtTestJSON(t, p))
	signRPMDebtTestReturn(&c, o, p, private)
	raw := apkDebtTestJSON(t, c)
	// Every recorded proof is consistent. This fixture intentionally did not
	// run on the inspected ext4 filesystem and must reach its kernel refusal.
	if err := ValidateRPMRescueReturnClosure(root, execution, raw, uid, gid); err == nil || !strings.Contains(err.Error(), "retained RPM helper") {
		t.Fatalf("expected live ext4 custody refusal, got %v", err)
	}
	different := c
	different.ColdProtection = h("other")
	if err := ValidateRPMRescueReturnClosure(root, execution, apkDebtTestJSON(t, different), uid, gid); err == nil || !strings.Contains(err.Error(), "cold protection") {
		t.Fatalf("foreign cold protection: %v", err)
	}
	apkDebtTestWrite(t, dir, "unexpected.json", []byte("{}\n"))
	if err := ValidateRPMRescueReturnClosure(root, execution, raw, uid, gid); err == nil || !strings.Contains(err.Error(), "foreign custody") {
		t.Fatalf("unexpected stage: %v", err)
	}
	if err := root.Remove("unexpected.json"); err != nil {
		t.Fatal(err)
	}
	write("terminal-closed.json", different)
	if err := ValidateRPMRescueReturnClosure(root, execution, raw, uid, gid); err == nil || !strings.Contains(err.Error(), "published stopped") {
		t.Fatalf("conflicting publication: %v", err)
	}
	if err := root.Remove("terminal-closed.json"); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("stopped-dnf4-resolved.json"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRPMRescueReturnClosure(root, execution, raw, uid, gid); err == nil || !strings.Contains(err.Error(), "original witness") {
		t.Fatalf("missing original stage: %v", err)
	}
}

func TestStoppedRPMRescueReadsOriginalSortedPending(t *testing.T) {
	source := map[string]any{
		"schema": "syswarden-rpm-rescue-pending/v1", "execution": "execution",
		"ordinary_sha256": "ordinary", "scope_sha256": "scope", "candidate_sha256": "candidate",
		"rescue_boot_sha256": "boot", "files": map[string]string{"original": "digest"},
	}
	wire, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	var pending rpmDebtPending
	if err := nativeDebtJSON(append(wire, '\n'), &pending); err != nil || pending.Execution != "execution" {
		t.Fatal("original stopped receipt rejected", err)
	}
}
