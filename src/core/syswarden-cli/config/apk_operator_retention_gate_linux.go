//go:build linux

package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"
)

const operatorRetentionGateDirectory = "etc/apk/commit_hooks.d"

// ErrAPKUnknownTerminalEvidence remains a refusal from every ordinary startup or mutation.
var ErrAPKUnknownTerminalEvidence = errAPKUnknownTerminalEvidence

// APKOperatorRetentionSnapshot holds the closed update observations consumed by
// the separately authenticated post-erase configuration preservation check.
type APKOperatorRetentionSnapshot struct {
	HostSnapshot, Installed []byte
	CandidateVersion        string
}

// VerifyAPKOperatorRetentionJournal reads the same complete journal as normal admission.
// Only its caller's original, independently authenticated post-erase retirement record
// may extend this one closed execution. This reader grants no package or policy authority.
func VerifyAPKOperatorRetentionJournal(ctx context.Context, execution, retirement, cli string) (*APKOperatorRetentionSnapshot, error) {
	if !nativeDebtHex(execution) || !nativeDebtHex(retirement) || !nativeDebtHex(cli) {
		return nil, errors.New("APK operator retention requires the original execution, retirement and executable")
	}
	request := &apkOperatorRetentionJournal{execution: execution, retirement: retirement, cli: cli}
	if err := verifyAPKUpdateDebtForRetention(ctx, "/", 0, 0, request); err != nil {
		return nil, err
	}
	if request.observed == nil {
		return nil, errors.New("APK operator retention failed to read its original terminal")
	}
	return request.observed, nil
}

// VerifyAPKHookReleaseJournal validates this closed historical upgrade and all
// other APK journals. Only the selected marker's live state is checked by the
// release controller itself, under the original native database lock.
func VerifyAPKHookReleaseJournal(ctx context.Context, execution, cli, retirement string) (*APKOperatorRetentionSnapshot, error) {
	if !nativeDebtHex(execution) || !nativeDebtHex(cli) || retirement != "" && !nativeDebtHex(retirement) {
		return nil, errors.New("APK hook release journal selection is invalid")
	}
	r := &apkOperatorRetentionJournal{execution: execution, cli: cli, retirement: retirement, markerRelease: true}
	if err := verifyAPKUpdateDebtForRetention(ctx, "/", 0, 0, r); err != nil {
		return nil, err
	}
	if r.observed == nil {
		return nil, errors.New("APK hook release found no original completed upgrade")
	}
	return r.observed, nil
}

type apkOperatorRetentionJournal struct {
	markerRelease              bool
	execution, retirement, cli string
	observed                   *APKOperatorRetentionSnapshot
	executionRaw               []byte
}

func (retention *apkOperatorRetentionJournal) executionDigest() string {
	if retention == nil {
		return ""
	}
	return retention.execution
}

func (retention *apkOperatorRetentionJournal) checksMarkerSeparately() bool {
	return retention.markerRelease
}

func (retention *apkOperatorRetentionJournal) validateSource(digest string, plan apkDebtExecutionPlan, r *apkDebtReader) error {
	if retention == nil {
		return errors.New("APK operator review has no original execution")
	}
	if retention.markerRelease && plan.HookDirectoryOrigin == nil {
		return errors.New("APK marker release requires an original enrolled directory")
	}
	if digest != retention.execution || plan.CandidateCLISHA256 != retention.cli ||
		r.absent("terminal-closed.json") || r.absent("execution-approval.json") || !r.absent("source-restoration-closed.json") || !r.absent("pre-exclusion-closed.json") {
		return errors.New("APK operator retention requires the original approved completed package transition")
	}
	return nil
}

func (retention *apkOperatorRetentionJournal) readRetirement(r *apkDebtReader) (bool, error) {
	retired := !retention.markerRelease || retention.retirement != ""
	if retired {
		raw, err := r.read("launcher-retirement.json")
		if err != nil || nativeDebtDigest(raw) != retention.retirement {
			return false, errors.New("APK operator retention journal differs from the authenticated retirement")
		}
	}
	var post apkDebtExecutionObservation
	if err := r.decode("post-attestation.json", &post); err != nil {
		return false, err
	}
	retention.executionRaw = r.records["execution-plan.json"]
	retention.observed = &APKOperatorRetentionSnapshot{r.records["observed-host-snapshot.json"], r.records["native-post-commit-database.txt"], post.CandidateVersion}
	return retired, nil
}

func (retention *apkOperatorRetentionJournal) absentParent(host, path string, raw []byte, uid, gid uint32) (bool, error) {
	if retention.markerRelease || path != operatorRetentionGateDirectory || retention.executionRaw == nil {
		return false, nil
	}
	return absentAPKOperatorRetentionGate(host, retention.executionRaw, raw, uid, gid)
}

// AbsentAPKOperatorRetentionGate verifies the physical ancestors of a retired
// gate whose empty directory disappeared after erasure. Callers authenticate
// both records against the same closed execution and verify native erasure
// before publishing an operator configuration preservation decision.
func AbsentAPKOperatorRetentionGate(host string, executionRaw, retirementRaw []byte) (bool, error) {
	return absentAPKOperatorRetentionGate(host, executionRaw, retirementRaw, 0, 0)
}

func absentAPKOperatorRetentionGate(host string, executionRaw, retirementRaw []byte, uid, gid uint32) (absent bool, result error) {
	root, err := os.OpenRoot(host)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	if _, err := root.Lstat(operatorRetentionGateDirectory); !errors.Is(err, os.ErrNotExist) {
		// An existing name always takes the ordinary original-inode check.
		return false, err
	}
	var plan apkDebtExecutionPlan
	var retired apkDebtTerminalGateRetirement
	if nativeDebtJSON(executionRaw, &plan) != nil || plan.Schema != apkDebtSchema || plan.SourceExecutableFence != nativeDebtHistoricalFence ||
		plan.HookDirectoryOrigin != nil || plan.RuntimeActivationPending || plan.LauncherTransfer != nil || plan.LauncherTransferSHA256 != "" ||
		nativeDebtJSON(retirementRaw, &retired) != nil || retired.Schema != apkDebtSchema || retired.Name != "syswarden-transition-v1" {
		return false, errors.New("absent APK hook directory has no directly retired historical execution")
	}
	var hooks apkDebtNativeHookProposal
	paths := []string{".", "etc", "etc/apk", operatorRetentionGateDirectory, "lib", "lib/apk", "lib/apk/commit_hooks.d"}
	if nativeDebtJSON(append(bytes.Clone(plan.NativeHooks), '\n'), &hooks) != nil ||
		apkDebtJSONDigest(hooks) != plan.NativeHooksSHA256 || len(hooks.Entries) != len(paths) {
		return false, errors.New("erased APK hook directory lacks the exact original hook inventory")
	}
	// Keep the surviving parents open across both absence checks and the final
	// named sweep. Directory contents and timestamps can change across erasure.
	pins := make(map[string]*os.Root)
	for i, entry := range hooks.Entries {
		if entry.Path != paths[i] || entry.LinkTarget != "" || entry.Content != nil {
			return false, errors.New("historical APK hook inventory contains an unrecognized entry")
		}
		if entry.Path == "lib/apk/commit_hooks.d" {
			if !entry.Absent || entry.Identity != (nativeDebtFileIdentity{}) {
				return false, errors.New("historical APK alternate hook directory was present")
			}
			continue
		}
		identity := entry.Identity
		if entry.Absent || identity.Device == 0 || identity.Inode == 0 || identity.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			identity.Mode&0022 != 0 || identity.UID != uid || identity.GID != gid {
			return false, errors.New("historical APK hook ancestry is not a protected original")
		}
		if entry.Path == operatorRetentionGateDirectory {
			if identity.Mode != syscall.S_IFDIR|0755 || !apkDebtSameParent(identity, retired.Parent) {
				return false, errors.New("erased APK hook directory differs from the original retired gate parent")
			}
			continue
		}
		pin, err := root.OpenRoot(entry.Path)
		if err != nil {
			return false, err
		}
		defer func() { result = errors.Join(result, pin.Close()) }()
		pins[entry.Path] = pin
		info, err := pin.Stat(".")
		actual, statErr := apkDebtIdentity(info)
		if err != nil || statErr != nil || !apkDebtSameParent(identity, actual) {
			return false, errors.New("surviving APK hook ancestor changed")
		}
	}
	for _, parent := range []string{"etc/apk", "lib/apk"} {
		if _, err := pins[parent].Lstat("commit_hooks.d"); !errors.Is(err, os.ErrNotExist) {
			return false, errors.Join(errors.New("erased APK hook name is present or inaccessible"), err)
		}
	}
	for _, entry := range hooks.Entries {
		if pins[entry.Path] == nil {
			continue
		}
		info, err := root.Lstat(entry.Path)
		actual, statErr := apkDebtIdentity(info)
		if err != nil || statErr != nil || !apkDebtSameParent(entry.Identity, actual) {
			return false, errors.New("surviving APK hook ancestor was replaced")
		}
	}
	info, err := os.Lstat(host)
	current, statErr := apkDebtIdentity(info)
	if err != nil || statErr != nil || !apkDebtSameParent(hooks.Entries[0].Identity, current) {
		return false, errors.New("original APK host root changed")
	}
	return true, nil
}
