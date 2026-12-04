//go:build linux

package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type rpmDebtMachine struct {
	MachineSHA256        string `json:"machine_sha256"`
	RootFilesystemSHA256 string `json:"root_filesystem_sha256"`
	BootSHA256           string `json:"boot_sha256"`
}

type rpmDebtArtifact struct {
	Version         string                          `json:"version"`
	Artifact        nativeRepairDebtReleaseArtifact `json:"artifact"`
	ManifestSHA256  string                          `json:"manifest_sha256"`
	SignatureSHA256 string                          `json:"signature_sha256"`
}

type rpmDebtNative struct {
	RepairAuthoritySHA256  string          `json:"repair_authority_sha256,omitempty"`
	Source                 rpmDebtArtifact `json:"source"`
	Candidate              rpmDebtArtifact `json:"candidate"`
	InstalledHeadersSHA256 string          `json:"installed_headers_sha256"`
	ReasonsSHA256          string          `json:"reasons_sha256"`
	RuntimeFilesSHA256     string          `json:"runtime_files_sha256"`
	CandidateCLISHA256     string          `json:"candidate_cli_sha256"`
	TriggerInventorySHA256 string          `json:"trigger_inventory_sha256"`
	TriggerGroupsForReview int             `json:"trigger_groups_for_review"`
}

type rpmDebtBackupReview struct {
	Action       string `json:"action"`
	ParentSHA256 string `json:"parent_and_siblings_sha256"`
	ChildSHA256  string `json:"existing_child_sha256,omitempty"`
	DefaultLabel string `json:"default_selinux_label"`
}

type rpmDebtRepairAuthority struct {
	OriginExecution   string          `json:"origin_execution"`
	OriginClosure     string          `json:"origin_closure"`
	OriginPreparation string          `json:"origin_preparation"`
	Original          rpmDebtArtifact `json:"original_package"`
	Coordinator       rpmDebtArtifact `json:"coordinator_package"`
	CoordinatorCLI    string          `json:"coordinator_cli_sha256"`
}

type rpmDebtPreparation struct {
	Repair                   *rpmDebtRepairAuthority `json:"repair,omitempty"`
	BackupParent             *rpmDebtBackupReview    `json:"shared_backup_parent,omitempty"`
	ColdProtectionSHA256     string                  `json:"cold_protection_sha256,omitempty"`
	ControllerSHA256         string                  `json:"controller_session_sha256,omitempty"`
	Schema                   string                  `json:"schema"`
	Machine                  rpmDebtMachine          `json:"machine"`
	Native                   rpmDebtNative           `json:"native"`
	Mode                     string                  `json:"source_runtime_mode"`
	BootSequence             []string                `json:"required_boot_sequence"`
	NativeStateSHA256        string                  `json:"ordinary_native_state_sha256"`
	HostSHA256               string                  `json:"ordinary_host_sha256"`
	DiskAdministratorSHA256  string                  `json:"disk_administrator_sha256"`
	AdministratorSHA256      string                  `json:"administrator_sha256"`
	ExecutionAuthorized      bool                    `json:"execution_authorized"`
	RuntimeActivationPending bool                    `json:"runtime_activation_pending"`
}

// The stopped writer publishes a sorted JSON object. Preserve its exact wire order.
type rpmDebtPending struct {
	Candidate  string            `json:"candidate_sha256"`
	Execution  string            `json:"execution"`
	Files      map[string]string `json:"files"`
	Ordinary   string            `json:"ordinary_sha256"`
	RescueBoot string            `json:"rescue_boot_sha256"`
	Schema     string            `json:"schema"`
	Scope      string            `json:"scope_sha256"`
}

type rpmDebtHelperVolume struct {
	Schema               string                `json:"schema"`
	Execution            string                `json:"execution"`
	RootFilesystemSHA256 string                `json:"root_filesystem_sha256"`
	Ext4InodeGeneration  uint32                `json:"ext4_inode_generation"`
	Helper               nativeDebtRuntimeFile `json:"helper"`
}

type rpmDebtReturnClosure struct {
	Schema            string `json:"schema"`
	Execution         string `json:"execution_sha256"`
	Mode              string `json:"mode"`
	PendingActivation bool   `json:"runtime_activation_pending"`
	Pending           string `json:"pending_sha256"`
	Ordinary          []byte `json:"ordinary_review"`
	ColdProtection    string `json:"cold_protection_sha256"`
	Request           string `json:"controller_request"`
	Response          string `json:"controller_response"`
}

var rpmDebtReturnFiles = []string{"execution-plan.json", "execution-approval.json", "stopped-target-approval.json", "stopped-helper-volume.json", "armed.json", "native-started.json", "native-hook-pre-install.json", "native-hook-post-install.json", "native-hook-pre-remove.json", "native-hook-post-remove.json", "native-result.json", "resources-closed.json", "native-output.log", "stopped-dnf4-resolved.json", "stopped-dnf4-pre-transaction.json"}

func (v *rpmDebtHelperVolume) verifyFile(dir *os.Root, file *os.File, device uint64) error {
	parent, err := dir.Stat(".")
	if err != nil {
		return err
	}
	stat, ok := parent.Sys().(*syscall.Stat_t)
	var system unix.Stat_t
	if err := unix.Stat("/", &system); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return err
	}
	if !ok || stat.Dev != device || system.Dev != device || device == 0 || fs.Type != unix.EXT4_SUPER_MAGIC {
		return errors.New("retained RPM helper is outside the original ext4 root and journal")
	}
	// The Linux AMD64 fsuuid2 ioctl returns a one-byte length and 16 UUID bytes.
	var uuid [17]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), 0x80111500, uintptr(unsafe.Pointer(&uuid[0]))) // #nosec G103 -- The fixed Linux UAPI structure is exactly 17 bytes.
	runtime.KeepAlive(file)
	id := hex.EncodeToString(uuid[1:])
	if errno != 0 || uuid[0] != 16 || id == strings.Repeat("0", 32) || id == strings.Repeat("f", 32) || nativeDebtDigest([]byte("syswarden-rpm-rescue-filesystem/v1\n"+id)) != v.RootFilesystemSHA256 {
		return errors.New("retained RPM helper filesystem UUID differs")
	}
	generation, err := unix.IoctlGetInt(int(file.Fd()), 0x80087601)
	if err != nil || v.Ext4InodeGeneration == 0 || uint32(generation) != v.Ext4InodeGeneration { // #nosec G115 -- The ext4 generation read from the kernel is an unsigned 32-bit value.
		return errors.Join(errors.New("retained RPM helper inode generation differs"), err)
	}
	return nil
}
func (r *rpmDebtPreparation) validate(plan nativeDebtExecution) error {
	full := plan.PackageName == "syswarden" && r.Schema == "syswarden-rpm-rescue-preparation/v5"
	base := plan.PackageName == "syswarden-base" && r.Schema == "syswarden-rpm-rescue-preparation/v4"
	repair := plan.PackageName == "syswarden-base" && r.Schema == "syswarden-rpm-rescue-preparation/v6" && r.Repair != nil
	if repair {
		a := r.Repair
		wire, err := json.Marshal(a)
		if err != nil || nativeDebtDigest(wire) != r.Native.RepairAuthoritySHA256 || !nativeDebtHex(a.OriginExecution) || !nativeDebtHex(a.OriginClosure) || !nativeDebtHex(a.OriginPreparation) || !nativeDebtHex(a.CoordinatorCLI) || a.Coordinator.Artifact.PackageName != "syswarden-base" || !nativeDebtHex(a.Coordinator.Artifact.SHA256) || !nativeDebtHex(a.Coordinator.ManifestSHA256) || !nativeDebtHex(a.Coordinator.SignatureSHA256) || a.Original != r.Native.Source || a.Original != r.Native.Candidate {
			return errors.New("invalid exact RPM repair origin or coordinator")
		}
	} else if r.Repair != nil || r.Native.RepairAuthoritySHA256 != "" {
		return errors.New("upgrade cannot carry exact repair authority")
	}
	if !(full || base || repair) || r.Mode != "inactive" || r.ExecutionAuthorized || !r.RuntimeActivationPending ||
		!slices.Equal(r.BootSequence, []string{"ordinary", "stopped-target-rescue", "cold-return"}) || r.Native.TriggerGroupsForReview < 0 ||
		r.Native.CandidateCLISHA256 != plan.CandidateCLISHA256 || r.Native.Source.Artifact.SHA256 != plan.SourceArtifactSHA256 || r.Native.Candidate.Artifact.SHA256 != plan.CandidateArtifactSHA256 {
		return errors.New("stopped RPM return differs from the original ordinary review and signed pair")
	}
	for _, digest := range []string{r.ControllerSHA256, r.ColdProtectionSHA256, r.Machine.MachineSHA256, r.Machine.RootFilesystemSHA256, r.Machine.BootSHA256,
		r.NativeStateSHA256, r.HostSHA256, r.AdministratorSHA256, r.DiskAdministratorSHA256, r.Native.InstalledHeadersSHA256, r.Native.ReasonsSHA256, r.Native.RuntimeFilesSHA256, r.Native.TriggerInventorySHA256} {
		if !nativeDebtHex(digest) {
			return errors.New("invalid digest in ordinary RPM review")
		}
	}
	b := r.BackupParent
	if b == nil || !nativeDebtHex(b.ParentSHA256) || !strings.HasPrefix(b.DefaultLabel, "system_u:object_r:") || !strings.HasSuffix(b.DefaultLabel, ":s0") ||
		!(b.Action == "create-unclaimed-shared-directory-0755" && b.ChildSHA256 == "" || b.Action == "retain-existing-shared-directory" && nativeDebtHex(b.ChildSHA256)) {
		return errors.New("ordinary RPM review lacks its shared backup directory decision")
	}
	source, sOK := nativeRepairDebtVersionNumbers(r.Native.Source.Version)
	target, tOK := nativeRepairDebtVersionNumbers(r.Native.Candidate.Version)
	if !sOK || !tOK || (repair && source != target) || (!repair && slices.Compare(source[:], target[:]) >= 0) || (plan.SourceArtifactSHA256 == plan.CandidateArtifactSHA256) != repair {
		return errors.New("stopped RPM package versions or archives are ambiguous")
	}
	for _, role := range []rpmDebtArtifact{r.Native.Source, r.Native.Candidate} {
		a := role.Artifact
		if a.PackageName != plan.PackageName || a.Format != "rpm" || a.OS != "linux" || a.Architecture != "amd64" || a.Filename != plan.PackageName+"-"+strings.TrimPrefix(role.Version, "v")+"-1.x86_64.rpm" ||
			a.Size <= 0 || a.Size > 64<<20 || !nativeDebtHex(a.SHA256) || !nativeDebtHex(role.ManifestSHA256) || !nativeDebtHex(role.SignatureSHA256) {
			return errors.New("ordinary RPM review has an invalid signed archive identity")
		}
	}
	return nil
}

func (r rpmDebtReturnClosure) verifyController(o rpmDebtPreparation, p rpmDebtPending) error {
	bits := strings.Split(strings.TrimSuffix(r.Request, "\n"), ":")
	protocol := "syswarden-local-rpm-rescue-return/v1"
	if o.Repair != nil {
		protocol = "syswarden-local-rpm-repair-return/v1"
		if len(bits) != 13 || bits[11] != o.Native.RepairAuthoritySHA256 {
			return errors.New("cold RPM repair lacks its original authority")
		}
		bits = append(bits[:11:11], bits[12])
	}
	if len(bits) != 12 || len(r.Request) > 1024 || !strings.HasSuffix(r.Request, "\n") || bits[0] != protocol || bits[1] != "return" ||
		bits[2] != o.Machine.MachineSHA256 || bits[3] != o.Machine.RootFilesystemSHA256 || bits[5] != o.Native.Source.Artifact.SHA256 ||
		bits[6] != o.Native.Candidate.Artifact.SHA256 || bits[7] != p.Scope || bits[8] != r.Execution || bits[8] != p.Execution ||
		bits[9] != r.Pending || bits[10] != r.ColdProtection || bits[10] != o.ColdProtectionSHA256 ||
		!nativeDebtHex(bits[4]) || !nativeDebtHex(bits[11]) || p.RescueBoot == o.Machine.BootSHA256 || bits[4] == o.Machine.BootSHA256 || bits[4] == p.RescueBoot {
		return errors.New("stopped RPM return challenge differs from its original execution, pending result, cold protection or three-boot scope")
	}
	s := r.Response
	if len(s) != 194 || s[64] != ' ' || s[193] != '\n' || strings.ToLower(s) != s {
		return errors.New("invalid stopped RPM controller response")
	}
	key, e1 := hex.DecodeString(s[:64])
	signature, e2 := hex.DecodeString(s[65:193])
	if e1 != nil || e2 != nil || nativeDebtDigest(key) != o.ControllerSHA256 || !ed25519.Verify(key, []byte(r.Request), signature) {
		return errors.New("stopped RPM return lacks the ordinary controller signature")
	}
	return nil
}

type rpmDebtDNFRow struct {
	Action   string `json:"action"`
	Identity string `json:"identity"`
}
type rpmDebtDNFSelection struct {
	Candidate string          `json:"candidate_archive"`
	Reason    string          `json:"reason"`
	Rows      []rpmDebtDNFRow `json:"rows"`
	RPMRows   []rpmDebtDNFRow `json:"rpm_rows"`
	Source    string          `json:"source_archive"`
}
type rpmDebtDNFPacket struct {
	Execution   string              `json:"execution"`
	Nonce       string              `json:"nonce"`
	Predecessor string              `json:"predecessor"`
	Schema      string              `json:"schema"`
	Selection   rpmDebtDNFSelection `json:"selection"`
	Stage       string              `json:"stage"`
}

func verifyRPMDebtSelection(records map[string][]byte, execution string, pair rpmDebtNative) error {
	nevra := func(role rpmDebtArtifact) string {
		return strings.Join([]string{role.Artifact.PackageName, "0", strings.TrimPrefix(role.Version, "v"), "1", "x86_64"}, "\t")
	}
	candidate, source := nevra(pair.Candidate), nevra(pair.Source)
	incoming, outgoing := "upgrade", "upgraded"
	if pair.RepairAuthoritySHA256 != "" {
		if pair.Source != pair.Candidate || !nativeDebtHex(pair.RepairAuthoritySHA256) {
			return errors.New("DNF4 reinstall lacks an exact repair approval")
		}
		incoming, outgoing = "reinstall", "reinstalled"
	}
	var nonce, reason string
	for _, stage := range []string{"resolved", "pre-transaction"} {
		b := records["stopped-dnf4-"+stage+".json"]
		var p rpmDebtDNFPacket
		if len(b) > 8192 || nativeDebtJSON(append(bytes.Clone(b), '\n'), &p) != nil ||
			p.Schema != "syswarden-dnf4-native-request/v1" || p.Stage != stage || p.Execution != execution || !nativeDebtHex(p.Nonce) || p.Nonce == nonce || p.Predecessor != nonce {
			return errors.New("stopped RPM DNF4 exchange does not bind both original stages")
		}
		s := p.Selection
		if s.Source != pair.Source.Artifact.SHA256 || s.Candidate != pair.Candidate.Artifact.SHA256 || (s.Reason != "user" && s.Reason != "dependency") || reason != "" && s.Reason != reason ||
			!slices.Equal(s.Rows, []rpmDebtDNFRow{{incoming, candidate}, {outgoing, source}}) ||
			stage == "resolved" && s.RPMRows != nil || stage == "pre-transaction" && !slices.Equal(s.RPMRows, []rpmDebtDNFRow{{"add", candidate}, {"remove", source}}) {
			return errors.New("stopped RPM DNF4 selection differs from the original pair or reason")
		}
		nonce, reason = p.Nonce, s.Reason
	}
	return nil
}

// ValidateRPMRescueReturnClosure verifies a proposed or already published
// cold return against the protected original execution and its retained helper.
func ValidateRPMRescueReturnClosure(root *os.Root, execution string, raw []byte, uid, gid uint32) error {
	if root == nil || !nativeDebtHex(execution) || filepath.Base(root.Name()) != "execution-"+execution || len(raw) > 65536 {
		return errors.New("invalid stopped RPM return boundary")
	}
	var c rpmDebtReturnClosure
	if err := nativeDebtJSON(raw, &c); err != nil {
		return err
	}
	if c.Schema != "syswarden-rpm-rescue-return-closed/v1" || c.Execution != execution || c.Mode != "stopped-target" || !c.PendingActivation || !nativeDebtHex(c.Pending) ||
		len(c.Ordinary) == 0 || len(c.Ordinary) > 32768 || !nativeDebtHex(c.ColdProtection) {
		return errors.New("invalid stopped RPM return closure")
	}
	before, err := root.Stat(".")
	if err != nil {
		return err
	}
	meta, ok := before.Sys().(*syscall.Stat_t)
	if !ok || before.Mode() != os.ModeDir|0700 || meta.Uid != uid || meta.Gid != gid {
		return errors.New("stopped RPM execution directory custody differs")
	}
	var p rpmDebtPending
	pending, err := nativeDebtRead(root, "stopped-target-pending.json", uid, gid)
	if err != nil || nativeDebtDigest(pending) != c.Pending || nativeDebtJSON(pending, &p) != nil || p.Schema != "syswarden-rpm-rescue-pending/v1" || p.Execution != execution || p.Ordinary != nativeDebtDigest(c.Ordinary) ||
		!nativeDebtHex(p.Scope) || !nativeDebtHex(p.RescueBoot) || len(p.Files) != len(rpmDebtReturnFiles) || p.Files["execution-plan.json"] != execution {
		return errors.Join(errors.New("stopped RPM pending receipt differs from the cold return"), err)
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	names, scanErr := directory.Readdirnames(len(rpmDebtReturnFiles) + 4)
	if err := directory.Close(); err != nil {
		return err
	}
	if scanErr != nil && !errors.Is(scanErr, io.EOF) {
		return scanErr
	}
	allowed := map[string]bool{"candidate-helper": true, "stopped-target-pending.json": true}
	records := map[string][]byte{}
	for _, name := range rpmDebtReturnFiles {
		allowed[name] = true
		b, err := nativeDebtRead(root, name, uid, gid)
		if err != nil || nativeDebtDigest(b) != p.Files[name] {
			return fmt.Errorf("stopped RPM original witness changed: %s", name)
		}
		// Native diagnostics and original process records are consumed under
		// their individual bounds by the shared handoff reader below.
		switch name {
		case "execution-plan.json", "stopped-target-approval.json", "stopped-helper-volume.json", "stopped-dnf4-resolved.json", "stopped-dnf4-pre-transaction.json":
			records[name] = b
		}
	}
	for _, name := range names {
		if name == "terminal-closed.json" {
			existing, e := nativeDebtRead(root, name, uid, gid)
			if e != nil || !bytes.Equal(existing, raw) {
				return errors.New("published stopped RPM closure differs")
			}
		} else if !allowed[name] {
			return errors.New("stopped RPM journal contains incomplete or foreign custody")
		}
	}
	var plan nativeDebtExecution
	if err := nativeDebtJSON(records["execution-plan.json"], &plan); err != nil {
		return err
	}
	if !rpmDebtStoppedPlan(plan) || plan.CandidateArtifactSHA256 != p.Candidate {
		return errors.New("stopped RPM execution is outside the cooperative base profile")
	}

	var o rpmDebtPreparation
	if err := nativeDebtJSON(c.Ordinary, &o); err != nil {
		return err
	}
	if err := o.validate(plan); err != nil {
		return err
	}
	if c.ColdProtection != o.ColdProtectionSHA256 {
		return errors.New("stopped RPM cold protection differs from the ordinary review")
	}
	var original nativeRepairDebtObservation
	if err := nativeDebtJSON(append(bytes.Clone(plan.Original), '\n'), &original); err != nil {
		return err
	}
	if original.HostSHA256 != p.Scope || original.AdministratorSHA256 != o.DiskAdministratorSHA256 || !nativeDebtHex(original.PayloadMetadataSHA256) || !nativeDebtHex(original.BuildIDUnrelatedSHA256) || !nativeDebtHex(original.SourcePayloadSHA256) {
		return errors.New("stopped RPM execution does not bind its approved scope and original observations")
	}
	var preservation map[string]string
	if err := nativeDebtJSON(records["stopped-target-approval.json"], &preservation); err != nil {
		return err
	}
	if len(preservation) != 6 || preservation["ordinary_sha256"] != p.Ordinary || preservation["scope_sha256"] != p.Scope || preservation["controller_session_sha256"] != o.ControllerSHA256 ||
		!nativeDebtHex(preservation["native_proof"]) || !nativeDebtHex(preservation["unrelated_packages"]) || !nativeDebtHex(preservation["reasons"]) {
		return errors.New("stopped RPM scope approval or preservation evidence differs")
	}
	if err := c.verifyController(o, p); err != nil {
		return err
	}
	if err := verifyRPMDebtSelection(records, execution, o.Native); err != nil {
		return err
	}
	var volume rpmDebtHelperVolume
	if err := nativeDebtJSON(records["stopped-helper-volume.json"], &volume); err != nil {
		return err
	}
	if volume.Schema != "syswarden-rpm-rescue-helper-volume/v1" || volume.Execution != execution || volume.RootFilesystemSHA256 != o.Machine.RootFilesystemSHA256 || volume.Ext4InodeGeneration == 0 {
		return errors.New("stopped RPM helper lacks its original volume and generation")
	}
	phases, err := nativeDebtUpdatePhases(plan)
	if err != nil {
		return err
	}
	coordinatorSHA256 := plan.CandidateCLISHA256
	if o.Repair != nil {
		coordinatorSHA256 = o.Repair.CoordinatorCLI
	}
	if err := verifyNativeDebtHandoffHelper(root, execution, plan, p.Files, phases, uid, gid, &volume, coordinatorSHA256); err != nil {
		return err
	}
	if err := verifyRPMDebtMachine(o.Machine.MachineSHA256); err != nil {
		return err
	}
	if err := verifyNativeDebtReleasedResources(root, execution, uid, gid); err != nil {
		return err
	}
	after, err := root.Stat(".")
	if err != nil || !nativeDebtSameStat(before, after) {
		return errors.Join(errors.New("stopped RPM journal changed during inspection"), err)
	}
	return nil
}

// Relate the controller's recorded machine to this running host. The return
// boot is a historical observation and is expected to change on later starts.
func verifyRPMDebtMachine(want string) error {
	readID := func(path string, hardware bool) (_ string, result error) {
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if err != nil {
			return "", err
		}
		f := os.NewFile(uintptr(fd), path)
		defer func() { result = errors.Join(result, f.Close()) }()
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Uid != 0 || st.Gid != 0 {
			return "", errors.Join(errors.New("RPM return machine identity file is unprotected"), err)
		}
		if hardware {
			var fs unix.Statfs_t
			if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.SYSFS_MAGIC {
				return "", errors.Join(errors.New("RPM return hardware identity requires kernel sysfs"), err)
			}
		}
		b, err := io.ReadAll(io.LimitReader(f, 65))
		if err != nil || len(b) > 64 {
			return "", errors.Join(errors.New("invalid RPM return host identifier length"), err)
		}
		id := strings.ToLower(strings.TrimSuffix(string(b), "\n"))
		if hardware {
			if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
				return "", errors.New("invalid RPM return hardware identifier")
			}
			id = strings.ReplaceAll(id, "-", "")
		}
		if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || id == strings.Repeat("0", 32) || id == strings.Repeat("f", 32) {
			return "", errors.New("invalid RPM return machine identifier")
		}
		return id, nil
	}
	osID, err := readID("/etc/machine-id", false)
	if err != nil {
		return err
	}
	hardwareID, err := readID("/sys/devices/virtual/dmi/id/product_uuid", true)
	if err != nil {
		return err
	}
	if nativeDebtDigest([]byte("syswarden-rpm-rescue-machine/v1\n"+osID+"\n"+hardwareID)) != want {
		return errors.New("stopped RPM return belongs to a different machine")
	}
	return nil
}

func rpmDebtStoppedPlan(plan nativeDebtExecution) bool {
	return plan.Schema == "syswarden-native-update-execution/v1" && plan.Mode == "stopped-target" && (plan.PackageName == "syswarden-base" || plan.PackageName == "syswarden") &&
		plan.Format == "rpm" && plan.SourceContract == "source-and-candidate-bound-native-preservation-v1" &&
		plan.SourceExecutableFence == "" && len(plan.RPMContract) == 0 && plan.RuntimeActivationPending &&
		nativeDebtHex(plan.PreparationSHA256) && nativeDebtHex(plan.CandidateCLISHA256) && nativeDebtHex(plan.SourceArtifactSHA256) &&
		nativeDebtHex(plan.CandidateArtifactSHA256) && (plan.SourceArtifactSHA256 != plan.CandidateArtifactSHA256 || plan.PackageName == "syswarden-base")
}
