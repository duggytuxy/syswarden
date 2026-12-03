//go:build linux

package config

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const APKHookDirectoryMarkerSchema = "syswarden-apk-hook-directory-marker/v1"
const APKHookDirectoryMarkerPrefix = ".syswarden-apk-hook-directory-"
const APKHookDirectoryMarkerRecord = "terminal-hook-directory.json"

type APKHookDirectoryMarker struct {
	Schema            string                `json:"schema"`
	ExecutionSHA256   string                `json:"execution_sha256"`
	ApprovalSHA256    string                `json:"approval_sha256"`
	PublicationSHA256 string                `json:"publication_sha256"`
	RetirementSHA256  string                `json:"retirement_sha256"`
	Generation        APKHookFileGeneration `json:"generation"`
}

// APKHookMarkerObject opens only an original single-link regular gate. The
// caller supplies the gate identity from the approved publication. A terminal
// marker is empty and mode 0600. Only terminal recovery may inspect the two
// intermediate forms which still contain the exact original script.
func APKHookMarkerObject(root *os.Root, name string, gateDevice, gateInode uint64, uid, gid uint32, generation APKHookFileGeneration, original []byte, pending bool) (returned *os.File, result error) {
	if root == nil {
		return nil, errors.New("APK marker parent is unavailable")
	}
	pinned, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, pinned.Close())
		if result != nil && returned != nil {
			result = errors.Join(result, returned.Close())
			returned = nil
		}
	}()
	info, err := pinned.Stat()
	if err != nil {
		return nil, err
	}
	id, err := apkDebtIdentity(info)
	if err != nil || !info.Mode().IsRegular() || id.Device != gateDevice || id.Inode != gateInode || id.UID != uid || id.GID != gid || id.Links != 1 ||
		!((id.Mode == syscall.S_IFREG|0600 && id.Size == 0) || (pending && (id.Mode == syscall.S_IFREG|0755 || id.Mode == syscall.S_IFREG|0600) && len(original) > 0 && len(original) <= 8192 && id.Size == int64(len(original)))) {
		return nil, errors.New("APK hook directory marker metadata differs from the original gate")
	}
	observed, err := ObserveAPKHookFileGeneration(pinned)
	if err != nil || observed != generation {
		return nil, errors.Join(errors.New("APK hook directory marker generation differs"), err)
	}
	handle, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(pinned.Fd()), 10)) // #nosec G304 -- procfs reopens only the held, type-checked gate descriptor.
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, handle.Close())
		}
	}()
	data, err := io.ReadAll(io.LimitReader(handle, 8193))
	actual, statErr := handle.Stat()
	named, nameErr := root.Lstat(name)
	if err != nil || statErr != nil || nameErr != nil || !nativeDebtSameStat(info, actual) || !nativeDebtSameStat(info, named) || int64(len(data)) != id.Size || id.Size != 0 && !bytes.Equal(data, original) {
		return nil, errors.Join(errors.New("APK hook directory marker changed during observation"), err, statErr, nameErr)
	}
	return handle, nil
}

// APKHookMarkerBinding carries only observations from the original approval and
// native gate publication. Loading it alone grants no package effect.
type APKHookMarkerBinding struct {
	Record                        APKHookDirectoryMarker
	Parent                        APKHookDirectoryOrigin
	OriginalDevice, OriginalInode uint64
	UID, GID                      uint32
	Quarantine                    string
	Original                      []byte
}

func (b *APKHookMarkerBinding) Name() string {
	return APKHookDirectoryMarkerPrefix + b.Record.ExecutionSHA256
}

func (b *APKHookMarkerBinding) Observe(parent *os.Root, name string, pending bool) (*os.File, error) {
	if name != b.Name() && name != b.Quarantine && name != "syswarden-transition-v1" || !pending && name != b.Name() {
		return nil, errors.New("APK marker name is outside the original retirement")
	}
	if err := b.VerifyParent(parent); err != nil {
		return nil, err
	}
	file, err := APKHookMarkerObject(parent, name, b.OriginalDevice, b.OriginalInode, b.UID, b.GID, b.Record.Generation, b.Original, pending && name != b.Name())
	if err != nil || name != "syswarden-transition-v1" {
		return file, err
	}
	info, err := file.Stat()
	if err != nil || info.Mode().Perm() != 0755 || info.Size() != int64(len(b.Original)) {
		return nil, errors.Join(errors.New("the public APK gate is not the original executable"), err, file.Close())
	}
	return file, nil
}

func (b *APKHookMarkerBinding) VerifyParent(parent *os.Root) error {
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	info, statErr := directory.Stat()
	id, idErr := apkDebtIdentity(info)
	generation, genErr := ObserveAPKHookFileGeneration(directory)
	closeErr := directory.Close()
	if statErr != nil || idErr != nil || genErr != nil || closeErr != nil || id.Device != b.Parent.Device || id.Inode != b.Parent.Inode || id.Mode != syscall.S_IFDIR|0755 ||
		id.UID != b.UID || id.GID != b.GID || generation.HandleSHA256 != b.Parent.HandleSHA256 || generation.BirthSeconds != b.Parent.BirthSeconds || generation.BirthNanoseconds != b.Parent.BirthNanoseconds {
		return errors.Join(errors.New("APK marker parent differs from the original directory"), statErr, idErr, genErr, closeErr)
	}
	return nil
}

// ReadAPKHookMarkerBinding checks the immutable inputs before terminal replay
// and after erasure. The caller separately authenticates its transaction phase.
func ReadAPKHookMarkerBinding(journal *os.Root, digest string, uid, gid uint32) (*APKHookMarkerBinding, error) {
	if journal == nil || !nativeDebtHex(digest) {
		return nil, errors.New("APK marker journal is unavailable")
	}
	r := &apkDebtReader{root: journal, uid: uid, gid: gid, records: map[string][]byte{}, identities: map[string]os.FileInfo{}}
	var plan apkDebtExecutionPlan
	if err := r.decode("execution-plan.json", &plan); err != nil {
		return nil, err
	}
	var approval apkDebtExecutionApproval
	if err := r.decode("execution-approval.json", &approval); err != nil {
		return nil, err
	}
	if r.digest("execution-plan.json") != digest || plan.Schema != apkDebtSchema || plan.HookDirectoryOrigin == nil ||
		approval != (apkDebtExecutionApproval{apkDebtSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return nil, errors.New("APK marker lacks the exact approved original plan")
	}
	if err := apkDebtValidatePlan(plan); err != nil {
		return nil, err
	}
	binding, err := readAPKHookMarkerBinding(r, digest, plan)
	if err != nil {
		return nil, err
	}
	return binding, r.revalidate()
}

func readAPKHookMarkerBinding(r *apkDebtReader, digest string, plan apkDebtExecutionPlan) (*APKHookMarkerBinding, error) {
	var publication apkDebtGatePublicationIntent
	if err := r.decode("native-gate-publication.json", &publication); err != nil {
		return nil, err
	}
	var retired apkDebtTerminalGateRetirement
	if err := r.decode("terminal-retire-gate.json", &retired); err != nil {
		return nil, err
	}
	var record APKHookDirectoryMarker
	if err := r.decode(APKHookDirectoryMarkerRecord, &record); err != nil {
		return nil, err
	}
	gate := publication.Hook
	body := apkDebtGateBytes(digest)
	suffix := strings.TrimPrefix(retired.Quarantine, ".syswarden-apk-retired-")
	if plan.HookDirectoryOrigin == nil || plan.SourceExecutableFence != nativeDebtHistoricalFence || plan.RuntimeActivationPending ||
		record.Schema != APKHookDirectoryMarkerSchema || record.ExecutionSHA256 != digest || record.ApprovalSHA256 != r.digest("execution-approval.json") || record.PublicationSHA256 != r.digest("native-gate-publication.json") || record.RetirementSHA256 != r.digest("terminal-retire-gate.json") ||
		publication.Schema != apkDebtPublicationSchema || publication.PlanSHA256 != digest || publication.ApprovalSHA256 != record.ApprovalSHA256 || publication.Helper.SHA256 != plan.CandidateCLISHA256 ||
		retired.Schema != apkDebtSchema || retired.Name != "syswarden-transition-v1" || gate.Name != retired.Name || !apkDebtMatchesPublication(retired.Original, gate) || !bytes.Equal(retired.Original.Content, body) ||
		retired.Quarantine == suffix || len(suffix) != 32 || strings.Trim(suffix, "0123456789abcdef") != "" ||
		!apkDebtSameParent(retired.Parent, gate.Parent) || retired.Parent.Device != plan.HookDirectoryOrigin.Device || retired.Parent.Inode != plan.HookDirectoryOrigin.Inode ||
		!nativeDebtHex(record.Generation.HandleSHA256) || record.Generation.BirthSeconds != gate.Birth.Seconds || record.Generation.BirthNanoseconds != gate.Birth.Nanoseconds {
		return nil, errors.New("APK hook directory marker differs from its original publication and retirement")
	}
	id := retired.Original.Identity
	if id.Mode != syscall.S_IFREG|0755 || id.UID != r.uid || id.GID != r.gid || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size != int64(len(body)) {
		return nil, errors.New("APK marker origin is not the exact single-link approved executable")
	}
	return &APKHookMarkerBinding{record, *plan.HookDirectoryOrigin, id.Device, id.Inode, r.uid, r.gid, retired.Quarantine, body}, nil
}

// RequireReleasedAPKHookDirectory checks the selected enrollment before the
// separately approved removal barrier can be archived or reported as closed.
func RequireReleasedAPKHookDirectory(journal *os.Root, host, execution string, uid, gid uint32) error {
	if !nativeDebtHex(execution) {
		return errors.New("APK hook release requires the original execution")
	}
	return verifyClosedAPKHookMarkerParent(journal, host, uid, gid, execution)
}

func verifyClosedAPKHookMarkerParent(journal *os.Root, host string, uid, gid uint32, requiredExecution string) (result error) {
	var record APKHookDirectoryMarker
	raw, err := nativeDebtRead(journal, APKHookDirectoryMarkerRecord, uid, gid)
	if err != nil || nativeDebtJSON(raw, &record) != nil {
		return errors.Join(errors.New("APK hook marker record is unavailable"), err)
	}
	if requiredExecution != "" && requiredExecution != record.ExecutionSHA256 {
		return errors.New("APK hook marker belongs to a different execution")
	}
	binding, err := ReadAPKHookMarkerBinding(journal, record.ExecutionSHA256, uid, gid)
	if err != nil {
		return err
	}
	if err := apkDebtAncestry(host, "etc/apk/commit_hooks.d", uid, gid); err != nil {
		return err
	}
	d, err := os.OpenRoot(filepath.Join(host, "etc/apk/commit_hooks.d"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, d.Close()) }()
	return verifyAPKHookMarkerDisposition(host, journal, d, raw, binding, uid, gid, requiredExecution != "")
}

func verifyAPKHookMarkerDisposition(host string, journal, parent *os.Root, raw []byte, binding *APKHookMarkerBinding, uid, gid uint32, requireClosed bool) error {
	closed, err := verifyClosedAPKHookMarkerRelease(host, journal, raw, binding, uid, gid)
	if requireClosed && !closed {
		return errors.Join(errors.New("finish the original APK hook directory release before archiving the removal barrier"), err)
	}
	if err != nil {
		return err
	}
	if closed {
		if err := binding.VerifyParent(parent); err != nil {
			return err
		}
		for _, name := range []string{binding.Name(), binding.ReleaseName()} {
			if _, err := parent.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("released APK hook marker reappeared"), err)
			}
		}
		return nil
	}
	file, err := binding.Observe(parent, binding.Name(), false)
	if err != nil {
		return err
	}
	return file.Close()
}

// ObserveClosedAPKHookMarker verifies the complete selected execution before
// ordinary hook inventory can acknowledge this specific non-executable object.
func ObserveClosedAPKHookMarker(host, digest string, parent *os.Root, uid, gid uint32) (returned *os.File, result error) {
	if !nativeDebtHex(digest) {
		return nil, errors.New("APK hook marker has no exact execution")
	}
	relative := filepath.Join(apkDebtRoot, "execution-"+digest)
	if err := apkDebtAncestry(host, relative, uid, gid); err != nil {
		return nil, err
	}
	path := filepath.Join(host, relative)
	journal, original, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, journal.Close())
		if result != nil && returned != nil {
			result = errors.Join(result, returned.Close())
			returned = nil
		}
	}()
	const lifecycle = "var/backups/syswarden-apk-launchers-v1"
	if err := apkDebtAncestry(host, lifecycle, uid, gid); err != nil {
		return nil, err
	}
	lifePath := filepath.Join(host, lifecycle)
	life, originalLife, err := nativeDebtDirectory(lifePath, uid, gid)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, life.Close()) }()
	checkCurrent := func() error {
		receipt, err := nativeDebtRead(journal, "launcher-custody.json", uid, gid)
		if err != nil {
			return err
		}
		current, err := nativeDebtRead(life, "current.json", uid, gid)
		var ref apkDebtLauncherLifecycleReference
		if err != nil || nativeDebtJSON(current, &ref) != nil ||
			ref != (apkDebtLauncherLifecycleReference{"syswarden-apk-fresh-launchers/v1", "execution", digest, nativeDebtDigest(receipt)}) {
			return errors.New("APK hook marker lineage differs from its original execution")
		}
		info, err := os.Lstat(lifePath)
		if err != nil || !nativeDebtSameStat(originalLife, info) {
			return errors.Join(errors.New("APK hook marker lineage changed"), err)
		}
		return nil
	}
	if err := checkCurrent(); err != nil {
		return nil, err
	}
	if err := verifyAPKDebtExecution(journal, digest, uid, gid); err != nil {
		return nil, err
	}
	binding, err := ReadAPKHookMarkerBinding(journal, digest, uid, gid)
	if err != nil {
		return nil, err
	}
	raw, err := nativeDebtRead(journal, APKHookDirectoryMarkerRecord, uid, gid)
	if err != nil {
		return nil, err
	}
	closed, err := verifyClosedAPKHookMarkerRelease(host, journal, raw, binding, uid, gid)
	if err != nil || closed {
		return nil, errors.Join(errors.New("APK hook marker is no longer the unreleased original"), err)
	}
	if err := checkCurrent(); err != nil {
		return nil, err
	}
	file, err := binding.Observe(parent, binding.Name(), false)
	if err != nil {
		return nil, err
	}
	named, err := os.Lstat(path)
	if err != nil || !nativeDebtSameStat(original, named) {
		return nil, errors.Join(errors.New("APK marker execution directory changed"), err, file.Close())
	}
	return file, nil
}

const APKHookMarkerReleaseSchema = "syswarden-apk-hook-directory-release/v1"
const apkHookMarkerPrivateRoot = "var/backups/syswarden-retired-v1"

type APKHookMarkerReleasePlan struct {
	Schema                string `json:"schema"`
	ExecutionSHA256       string `json:"execution_sha256"`
	ClosureSHA256         string `json:"closure_sha256"`
	MarkerSHA256          string `json:"marker_sha256"`
	ArchivedPayloadSHA256 string `json:"archived_payload_sha256"`
	WorldSHA256           string `json:"erased_world_sha256"`
	DatabaseSHA256        string `json:"erased_database_sha256"`
}
type APKHookMarkerReleaseStep struct {
	Phase      string                   `json:"phase"`
	PlanSHA256 string                   `json:"plan_sha256"`
	Plan       APKHookMarkerReleasePlan `json:"plan"`
}

func (b *APKHookMarkerBinding) ReleaseName() string {
	return ".syswarden-apk-hook-release-" + b.Record.ExecutionSHA256
}
func (b *APKHookMarkerBinding) ObserveReleaseQuarantine(parent *os.Root) (*os.File, error) {
	if err := b.VerifyParent(parent); err != nil {
		return nil, err
	}
	return APKHookMarkerObject(parent, b.ReleaseName(), b.OriginalDevice, b.OriginalInode, b.UID, b.GID, b.Record.Generation, nil, false)
}
func APKHookMarkerReleaseRecordName(digest, phase string) (string, error) {
	if !nativeDebtHex(digest) || phase != "intent" && phase != "quarantined" && phase != "closed" {
		return "", errors.New("invalid APK hook directory release record selection")
	}
	return "apk-hook-directory-" + digest + "-" + phase + ".json", nil
}

func verifyClosedAPKHookMarkerRelease(host string, journal *os.Root, markerRaw []byte, binding *APKHookMarkerBinding, uid, gid uint32) (closed bool, result error) {
	path := filepath.Join(host, apkHookMarkerPrivateRoot)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := apkDebtAncestry(host, apkHookMarkerPrivateRoot, uid, gid); err != nil {
		return false, err
	}
	private, original, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, private.Close()) }()
	var plan APKHookMarkerReleasePlan
	count := 0
	for _, phase := range []string{"intent", "quarantined", "closed"} {
		name, err := APKHookMarkerReleaseRecordName(binding.Record.ExecutionSHA256, phase)
		if err != nil {
			return false, err
		}
		raw, err := nativeDebtRead(private, name, uid, gid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		var step APKHookMarkerReleaseStep
		if nativeDebtJSON(raw, &step) != nil || step.Phase != phase || step.Plan.Schema != APKHookMarkerReleaseSchema || step.Plan.ExecutionSHA256 != binding.Record.ExecutionSHA256 ||
			step.Plan.MarkerSHA256 != nativeDebtDigest(markerRaw) || step.PlanSHA256 != apkDebtJSONDigest(step.Plan) ||
			!nativeDebtHex(step.Plan.ArchivedPayloadSHA256) || !nativeDebtHex(step.Plan.WorldSHA256) || !nativeDebtHex(step.Plan.DatabaseSHA256) {
			return false, errors.New("invalid closed APK hook directory release")
		}
		if count != 0 && plan != step.Plan {
			return false, errors.New("APK marker release plans differ")
		}
		plan = step.Plan
		count++
	}
	if count == 0 {
		return false, nil
	}
	if count != 3 {
		return false, errors.New("APK hook directory release requires its original recovery CLI to finish")
	}
	raw, err := nativeDebtRead(journal, "terminal-closed.json", uid, gid)
	if err != nil || nativeDebtDigest(raw) != plan.ClosureSHA256 {
		return false, errors.Join(errors.New("APK hook release names a different closure"), err)
	}
	named, err := os.Lstat(path)
	if err != nil || !nativeDebtSameStat(original, named) {
		return false, errors.Join(errors.New("APK hook release parent changed"), err)
	}
	return true, nil
}
