//go:build linux

package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const nativeUpdateDebtRoot = "/var/backups/syswarden-native-updates-v1"

// VerifyNativeUpdateDebt is read-only. Completed package replacement is not
// runtime activation authority. Partial native custody blocks a new startup or
// publication while leaving an already running daemon untouched.
func VerifyNativeUpdateDebt(ctx context.Context) error {
	if ctx == nil {
		return errors.New("native update exclusion requires a context")
	}
	if err := VerifyAPKUpdateDebt(ctx); err != nil {
		return err
	}
	return VerifyAPKRecoveryOtherNativeDebt(ctx)
}

// VerifyAPKRecoveryOtherNativeDebt preserves the independent native update and
// repair exclusions before an exact APK recovery command validates its own debt.
// It does not authorize APK recovery or replace its retained mode/approval checks.
func VerifyAPKRecoveryOtherNativeDebt(ctx context.Context) error {
	if err := VerifyAPKRemovalDebt(ctx); err != nil {
		return err
	}
	return verifyOtherNativeDebt(ctx)
}

// VerifyRPMRescueReturnOtherDebt checks all other native transactions before
// the locked producer validates and publishes the selected cold return.
func VerifyRPMRescueReturnOtherDebt(ctx context.Context, execution string) error {
	if ctx == nil || !nativeDebtHex(execution) {
		return errors.New("stopped RPM return requires an exact execution and context")
	}
	if err := VerifyAPKUpdateDebt(ctx); err != nil {
		return err
	}
	return verifyOtherNativeDebtExceptRPM(ctx, execution)
}

func verifyOtherNativeDebt(ctx context.Context) error {
	return verifyOtherNativeDebtExceptRPM(ctx, "")
}

func verifyOtherNativeDebtExceptRPM(ctx context.Context, execution string) error {
	return verifyOtherNativeDebtCatalog(ctx, execution, nil)
}

func verifyOtherNativeDebtCatalog(ctx context.Context, execution string, lookup *rpmRepairArchiveLookup) error {
	if ctx == nil {
		return errors.New("native update exclusion requires a context")
	}
	for _, name := range []string{"/var", "/var/backups"} {
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && execution == "" {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		status, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || status.Uid != 0 || status.Gid != 0 {
			return errors.New("native update exclusion ancestry is unsafe")
		}
	}
	if err := verifyNativeRepairDebtAt(ctx, nativeRepairDebtRoot, 0, 0); err != nil {
		return err
	}
	return verifyNativeUpdateDebtCatalog(ctx, nativeUpdateDebtRoot, 0, 0, "", execution, lookup)
}

type nativeDebtExecution struct {
	RPMContract           json.RawMessage `json:"rpm_contract,omitempty"`
	SourceExecutableFence string          `json:"source_executable_fence,omitempty"`

	Schema                   string          `json:"schema"`
	PreparationSHA256        string          `json:"preparation_sha256"`
	Mode                     string          `json:"mode"`
	PackageName              string          `json:"package_name"`
	Format                   string          `json:"format"`
	SourceContract           string          `json:"source_contract"`
	Original                 json.RawMessage `json:"original"`
	SourceArtifactSHA256     string          `json:"source_artifact_sha256"`
	CandidateArtifactSHA256  string          `json:"candidate_artifact_sha256"`
	CandidateCLISHA256       string          `json:"candidate_cli_sha256"`
	RuntimeActivationPending bool            `json:"runtime_activation_pending"`
}
type nativeDebtClosure struct {
	Schema                   string            `json:"schema"`
	ExecutionSHA256          string            `json:"execution_sha256"`
	Mode                     string            `json:"mode"`
	RuntimeActivationPending bool              `json:"runtime_activation_pending"`
	Records                  map[string]string `json:"records"`
}

type nativeDebtRecovery struct {
	Schema                   string            `json:"schema"`
	ExecutionSHA256          string            `json:"execution_sha256"`
	Mode                     string            `json:"mode"`
	Action                   string            `json:"action"`
	Observation              json.RawMessage   `json:"observation"`
	Evidence                 map[string]string `json:"evidence"`
	RuntimeActivationPending bool              `json:"runtime_activation_pending"`
}

func nativeDebtHex(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}
func nativeDebtDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func nativeDebtJSON(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("native update evidence contains trailing JSON")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return errors.New("native update evidence is not exact canonical JSON")
	}
	return nil
}

func nativeDebtDirectory(path string, uid, gid uint32) (*os.Root, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	status, ok := before.Sys().(*syscall.Stat_t)
	if !ok || before.Mode() != os.ModeDir|0700 || status.Uid != uid || status.Gid != gid {
		return nil, nil, errors.New("native update debt directory is not protected")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		return nil, nil, errors.Join(errors.New("native update debt directory changed while opening"), err, root.Close())
	}
	return root, before, nil
}
func nativeDebtRead(root *os.Root, name string, uid, gid uint32) ([]byte, error) {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "\x00\r\n") {
		return nil, errors.New("native update debt filename is invalid")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return nil, err
	}
	status, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || status.Uid != uid || status.Gid != gid || status.Nlink != 1 || status.Size < 0 || (status.Size == 0 && name != "native-output.log") || status.Size > 16<<20 {
		return nil, errors.New("native update debt record metadata is unsafe")
	}
	raw, err := io.ReadAll(io.LimitReader(file, status.Size+1))
	if err != nil || int64(len(raw)) != status.Size {
		return nil, errors.New("native update debt record read was incomplete")
	}
	after, err := file.Stat()
	named, namedErr := root.Lstat(name)
	if err != nil || namedErr != nil || !os.SameFile(before, named) || !nativeDebtSameStat(before, after) || !nativeDebtSameStat(before, named) {
		return nil, errors.New("native update debt record changed during read")
	}
	return raw, nil
}

func nativeDebtSameStat(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, valid := b.Sys().(*syscall.Stat_t)
	return ok && valid && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}

func verifyNativeUpdateDebtAt(ctx context.Context, path string, uid, gid uint32) (result error) {
	return verifyNativeUpdateDebtForRepairRecoveryAt(ctx, path, uid, gid, "")
}

// Only the dedicated repair recovery reader supplies a nonempty digest. This
// excludes its exact dispatcher while every ordinary update child is checked.
func verifyNativeUpdateDebtForRepairRecoveryAt(ctx context.Context, path string, uid, gid uint32, repairDigest string) error {
	return verifyNativeUpdateDebtExceptAt(ctx, path, uid, gid, repairDigest, "")
}

func verifyNativeUpdateDebtExceptAt(ctx context.Context, path string, uid, gid uint32, repairDigest, rpmReturn string) error {
	return verifyNativeUpdateDebtCatalog(ctx, path, uid, gid, repairDigest, rpmReturn, nil)
}

func verifyNativeUpdateDebtCatalog(ctx context.Context, path string, uid, gid uint32, repairDigest, rpmReturn string, lookup *rpmRepairArchiveLookup) (result error) {
	if rpmReturn != "" && (!nativeDebtHex(rpmReturn) || repairDigest != "") {
		return errors.New("invalid or overlapping native debt selection")
	}
	if ctx == nil {
		return errors.New("native update debt context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, before, err := nativeDebtDirectory(path, uid, gid)
	if errors.Is(err, os.ErrNotExist) && rpmReturn == "" {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := directory.Readdirnames(4097)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 4096 {
		return errors.New("native update debt inventory exceeds its bound")
	}
	foundSelected := false
	liveRepair := ""
	selectedRepairPreparation := ""
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "active-hook" && nativeDebtHex(repairDigest) {
			if err := nativeRepairDebtRecoveryGate(root, repairDigest, uid, gid); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(name, "preparation-") && nativeDebtHex(strings.TrimPrefix(name, "preparation-")) {
			child, originalChild, err := nativeDebtDirectory(filepath.Join(path, name), uid, gid)
			if err != nil {
				return err
			}
			raw, readErr := nativeDebtRead(child, "plan.json", uid, gid)
			var location rpmRepairLocation
			preparation := strings.TrimPrefix(name, "preparation-")
			if readErr == nil && nativeDebtDigest(raw) == preparation {
				location, readErr = inspectRPMRepairPreparation(ctx, root, child, preparation, raw, rpmReturn, uid, gid)
			}
			namedChild, childErr := os.Lstat(filepath.Join(path, name))
			closeErr := child.Close()
			if childErr != nil || !nativeDebtSameStat(originalChild, namedChild) {
				return errors.New("native update preparation directory changed")
			}
			if readErr != nil || closeErr != nil || nativeDebtDigest(raw) != strings.TrimPrefix(name, "preparation-") {
				return errors.Join(errors.New("native update preparation custody is incomplete"), readErr, closeErr)
			}
			if location.live {
				liveRepair = preparation
			} else if location.execution != "" {
				if rpmReturn == location.execution {
					foundSelected = true
				}
				if lookup != nil && lookup.execution == location.execution {
					if lookup.origin != location.origin || lookup.preparation != "" {
						return errors.New("archived RPM repair differs from the selected origin or is ambiguous")
					}
					lookup.preparation = preparation
				}
			}
			continue
		}
		if !strings.HasPrefix(name, "execution-") || !nativeDebtHex(strings.TrimPrefix(name, "execution-")) {
			return errors.New("native update has unresolved pending, dispatcher or foreign custody; preserve it for explicit recovery")
		}
		child, originalChild, err := nativeDebtDirectory(filepath.Join(path, name), uid, gid)
		if err != nil {
			return err
		}
		if rpmReturn != "" && name == "execution-"+rpmReturn {
			var plan nativeDebtExecution
			raw, readErr := nativeDebtRead(child, "execution-plan.json", uid, gid)
			if readErr != nil || nativeDebtDigest(raw) != rpmReturn || nativeDebtJSON(raw, &plan) != nil || !rpmDebtStoppedPlan(plan) {
				err = errors.Join(errors.New("selected stopped RPM original differs"), readErr)
			} else if plan.SourceArtifactSHA256 == plan.CandidateArtifactSHA256 {
				selectedRepairPreparation = plan.PreparationSHA256
			}
			foundSelected = true
		} else {
			err = verifyNativeDebtExecution(child, strings.TrimPrefix(name, "execution-"), uid, gid)
		}
		namedChild, childErr := os.Lstat(filepath.Join(path, name))
		if childErr != nil || !nativeDebtSameStat(originalChild, namedChild) {
			err = errors.Join(err, errors.New("native update execution directory changed"))
		}
		err = errors.Join(err, child.Close())
		if err != nil {
			return err
		}
	}
	if liveRepair != selectedRepairPreparation {
		return errors.New("selected stopped RPM repair lacks its exact live preparation")
	}
	if rpmReturn != "" && !foundSelected {
		return errors.New("selected stopped RPM execution is absent")
	}
	check, err := root.Open(".")
	if err != nil {
		return err
	}
	confirmed, inventoryErr := check.Readdirnames(4097)
	inventoryCloseErr := check.Close()
	slices.Sort(names)
	slices.Sort(confirmed)
	if inventoryErr != nil && !errors.Is(inventoryErr, io.EOF) || inventoryCloseErr != nil || !slices.Equal(names, confirmed) {
		return errors.New("native update debt inventory changed")
	}
	after, err := os.Lstat(path)
	if err != nil || !nativeDebtSameStat(before, after) {
		return errors.New("native update debt root was replaced during inspection")
	}
	return ctx.Err()
}

func verifyNativeDebtExecution(root *os.Root, digest string, uid, gid uint32) error {
	raw, err := nativeDebtRead(root, "execution-plan.json", uid, gid)
	if err != nil || nativeDebtDigest(raw) != digest {
		return errors.New("native update execution proposal is incomplete")
	}
	var plan nativeDebtExecution
	if err := nativeDebtJSON(raw, &plan); err != nil {
		return err
	}
	if plan.Mode == "stopped-target" {
		if plan.SourceArtifactSHA256 == plan.CandidateArtifactSHA256 {
			return errors.New("exact RPM repair awaits explicit cold closure and verified archival")
		}
		closed, err := nativeDebtRead(root, "terminal-closed.json", uid, gid)
		if err != nil {
			return errors.Join(errors.New("stopped RPM execution lacks a complete cold return"), err)
		}
		if err := ValidateRPMRescueReturnClosure(root, digest, closed, uid, gid); err != nil {
			return err
		}
		confirmed, err := nativeDebtRead(root, "terminal-closed.json", uid, gid)
		if err != nil || !bytes.Equal(confirmed, closed) {
			return errors.Join(errors.New("published stopped RPM return changed"), err)
		}
		return nil
	}
	if plan.Schema != "syswarden-native-update-execution/v1" || (plan.Mode != "active" && plan.Mode != "inactive") || (plan.PackageName != "syswarden" && plan.PackageName != "syswarden-base") || (plan.Format != "deb" && plan.Format != "rpm") || !plan.RuntimeActivationPending || !nativeDebtHex(plan.PreparationSHA256) || !nativeDebtHex(plan.SourceArtifactSHA256) || !nativeDebtHex(plan.CandidateArtifactSHA256) || !nativeDebtHex(plan.CandidateCLISHA256) {
		return errors.New("native update execution contract is invalid")
	}
	phases, err := nativeDebtUpdatePhases(plan)
	if err != nil {
		return err
	}
	if len(plan.RPMContract) != 0 {
		return verifyNativeDebtRPMReview(root, digest, plan, uid, gid)
	}
	if plan.SourceExecutableFence != "" {
		if _, err := root.Lstat("source-restoration-closed.json"); err == nil {
			return verifyNativeDebtSourceRestored(root, digest, plan, uid, gid)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_, armedErr := root.Lstat("armed.json")
	if errors.Is(armedErr, os.ErrNotExist) {
		// An unarmed review has no mutation authority. Unknown evidence still blocks
		// startup instead of interpreting a partial execution as a harmless review.
		file, err := root.Open(".")
		if err != nil {
			return err
		}
		names, err := file.Readdirnames(3)
		closeErr := file.Close()
		if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(names) != 1 || names[0] != "execution-plan.json" {
			return errors.New("native update has incomplete execution custody")
		}
		return nil
	}
	if armedErr != nil {
		return armedErr
	}
	raw, err = nativeDebtRead(root, "terminal-closed.json", uid, gid)
	if err != nil {
		return errors.New("native update execution is unresolved; new runtime activation and publication are refused")
	}
	var closed nativeDebtClosure
	if err := nativeDebtJSON(raw, &closed); err != nil {
		return err
	}
	if closed.Schema != "syswarden-native-update-closed/v1" || closed.ExecutionSHA256 != digest || closed.Mode != plan.Mode || !closed.RuntimeActivationPending {
		return errors.New("native update terminal closure has the wrong execution or mode")
	}
	required := map[string]bool{}
	for _, name := range []string{"execution-plan.json", "execution-approval.json", "armed.json", "native-started.json", "native-result.json", "observed.json", "resources-closed.json"} {
		required[name] = true
	}
	if plan.SourceExecutableFence != "" {
		required["source-fence-intent.json"] = true
		required["source-fenced.json"] = true
		required["native-dispatch-intent.json"] = true
	}
	for _, phase := range phases {
		required["native-hook-"+phase+".json"] = true
	}
	var recovery *nativeDebtRecovery
	if _, err := root.Lstat("recovery-approval.json"); err == nil {
		raw, err := nativeDebtRead(root, "recovery-approval.json", uid, gid)
		if err != nil {
			return err
		}
		recovery = &nativeDebtRecovery{}
		if err := nativeDebtJSON(raw, recovery); err != nil {
			return err
		}
		if recovery.Schema != "syswarden-native-update-recovery/v1" || recovery.ExecutionSHA256 != digest || recovery.Mode != plan.Mode || recovery.Action != "finalize-witnessed-native-payload-result-with-runtime-activation-pending" || !recovery.RuntimeActivationPending {
			return errors.New("native recovery approval differs from terminal execution or mode")
		}
		required["recovery-approval.json"] = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(closed.Records) != len(required) {
		return errors.New("native update terminal closure has incomplete or foreign witnesses")
	}
	for name := range required {
		want, ok := closed.Records[name]
		if !ok || !nativeDebtHex(want) {
			return errors.New("native update terminal witness digest is invalid")
		}
		actual, err := nativeDebtRead(root, name, uid, gid)
		if err != nil || nativeDebtDigest(actual) != want {
			return fmt.Errorf("native update terminal witness %s changed", name)
		}
	}
	if plan.SourceExecutableFence != "" {
		if err := verifyNativeDebtCompletedFence(root, digest, plan, closed.Records, uid, gid); err != nil {
			return err
		}
	}
	if recovery != nil {
		count := 0
		for name := range required {
			if name == "execution-plan.json" || name == "observed.json" || name == "resources-closed.json" || name == "recovery-approval.json" {
				continue
			}
			count++
			if recovery.Evidence[name] != closed.Records[name] {
				return errors.New("native recovery approval is not bound to original terminal witnesses")
			}
		}
		if len(recovery.Evidence) != count {
			return errors.New("native recovery approval has incomplete or foreign witnesses")
		}
		if nativeDebtDigest(append(append([]byte(nil), recovery.Observation...), '\n')) != closed.Records["observed.json"] {
			return errors.New("native recovery observation differs from terminal observation")
		}
	}
	if closed.Records["execution-plan.json"] != digest {
		return errors.New("native update terminal proposal differs")
	}
	if err := verifyNativeDebtHandoff(root, digest, plan, closed.Records, phases, uid, gid); err != nil {
		return err
	}
	return verifyNativeDebtReleasedResources(root, digest, uid, gid)
}

func verifyNativeDebtReleasedResources(root *os.Root, digest string, uid, gid uint32) error {
	resources, err := nativeDebtRead(root, "resources-closed.json", uid, gid)
	if err != nil {
		return err
	}
	var released struct {
		Schema           string `json:"schema"`
		ExecutionSHA256  string `json:"execution_sha256"`
		NativeExited     bool   `json:"native_exited"`
		SocketAbsent     bool   `json:"socket_absent"`
		DispatcherAbsent bool   `json:"dispatcher_absent"`
	}
	if err := nativeDebtJSON(resources, &released); err != nil {
		return err
	}
	if released.Schema != "syswarden-native-update-resources-closed/v1" || released.ExecutionSHA256 != digest || !released.NativeExited || !released.SocketAbsent || !released.DispatcherAbsent {
		return errors.New("native update resources remain unresolved")
	}
	return nil
}
