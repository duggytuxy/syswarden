//go:build linux

package system

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The original installation custody retains this private witness even after
// the removal actor retires the public marker. It confers no retention consent.
const debPreparedAttribute = "user.syswarden.deb-prepared-barrier-v1"
const debPreparedAttemptAttribute = "user.syswarden.deb-prepared-attempt-v1"
const debPreparedStageAttribute = "user.syswarden.deb-prepared-stage-v1"
const debPreparedStage = ".syswarden-deb-prepared-barrier-v1"

type debPreparedSource struct {
	Package string `json:"package"`
	SHA256  string `json:"installation_origin_sha256"`
}

type debPreparedCoordinates struct {
	Origin  debPreparedSource   `json:"source"`
	Custody debFinishGeneration `json:"installation_directory"`
	State   debFinishGeneration `json:"state_directory"`
	Parent  debFinishGeneration `json:"state_parent"`
}

type debPreparedBarrier struct {
	debPreparedCoordinates
	Barrier debFinishFile `json:"barrier"`
}

type debPreparedAttempt struct {
	debPreparedCoordinates
	Nonce string `json:"nonce"`
}

type debPreparedStageWitness struct {
	AttemptSHA256 string              `json:"attempt_sha256"`
	Generation    debFinishGeneration `json:"original_generation"`
}

type debPreparedHandoff struct {
	HistorySHA256 string             `json:"historical_configuration_sha256,omitempty"`
	Original      debPreparedBarrier `json:"original"`
	Retention     string             `json:"approved_configuration_sha256,omitempty"`
}

func readDebPreparedXattr[T any](file *os.File, name string) (*T, error) {
	var data [4096]byte
	n, err := unix.Fgetxattr(int(file.Fd()), name, data[:])
	if errors.Is(err, unix.ENODATA) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var value T
	if err := decodeAPKTransitionJSON(data[:n], &value); err != nil {
		return nil, err
	}
	return &value, nil
}

func writeDebPreparedXattr(file *os.File, name string, value any) error {
	wire, err := apkExecutionJSON(value)
	if err != nil {
		return err
	}
	if err := unix.Fsetxattr(int(file.Fd()), name, wire, unix.XATTR_CREATE); err != nil {
		return err
	}
	return file.Sync()
}

func readDebPreparedBarrier(custody *pinnedServiceDirectory) (*debPreparedBarrier, error) {
	return readDebPreparedXattr[debPreparedBarrier](custody.file, debPreparedAttribute)
}

type debPreparedPublication struct {
	custody, state, parent *pinnedServiceDirectory
	source                 debPreparedSource
}

func (p debPreparedPublication) coordinates() (debPreparedCoordinates, error) {
	result := debPreparedCoordinates{Origin: p.source}
	for _, item := range []struct {
		dir        *pinnedServiceDirectory
		generation *debFinishGeneration
	}{
		{p.custody, &result.Custody}, {p.state, &result.State}, {p.parent, &result.Parent},
	} {
		if err := attestRetainedDirectoryParent(item.dir.root.Name(), item.dir, false); err != nil {
			return result, err
		}
		generation, err := debFinishFileGeneration(item.dir.file)
		if err != nil {
			return result, err
		}
		*item.generation = generation
	}
	return result, nil
}

func (p debPreparedPublication) bind(file *os.File) (debPreparedBarrier, error) {
	var b debPreparedBarrier
	var err error
	b.debPreparedCoordinates, err = p.coordinates()
	if err != nil {
		return b, err
	}
	b.Barrier, err = inspectDEBFinishFile(file, 0600, int64(len(RemovalTombstoneRecord)))
	if err != nil || b.Barrier.SHA256 != apkTransitionDigest([]byte(RemovalTombstoneRecord)) {
		return b, errors.Join(errors.New("original Debian preparation marker differs"), err)
	}
	return b, nil
}

// Open a published marker only to compare it to the independently committed
// generation. A legacy marker or an interrupted uncommitted publication cannot
// acquire a receipt by being found in the expected location.
func debPreparedMarker(custody *pinnedServiceDirectory, statePath string, source debPreparedSource, create bool) (_ *debPreparedBarrier, result error) {
	if !validNativeProductPackageName(source.Package) || !validSHA256(source.SHA256) {
		return nil, errors.New("missing signed Debian installation origin")
	}
	original, err := readDebPreparedBarrier(custody)
	if err != nil {
		return nil, err
	}
	attempt, err := readDebPreparedXattr[debPreparedAttempt](custody.file, debPreparedAttemptAttribute)
	if err != nil {
		return nil, err
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(statePath))
	if err != nil {
		return nil, err
	}
	defer parent.close()
	name := filepath.Base(statePath)
	for _, path := range []string{
		removalFinalizingName, removalFinalizingName + ".new",
		filepath.Join(name, "removed-awaiting-purge-v1"), filepath.Join(name, "removed-awaiting-purge-v1.new"),
		filepath.Join(name, removalTombstoneName+".new"),
	} {
		if _, err := parent.root.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(errors.New("preserve outstanding or ambiguous Debian removal markers"), err)
		}
	}
	if create && original == nil && attempt == nil {
		if err := parent.root.Mkdir(filepath.Base(statePath), 0750); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := parent.sync(); err != nil {
			return nil, err
		}
	}
	uid, gid, err := nativeRemovalEffectiveIDs()
	if err != nil {
		return nil, err
	}
	state, err := openExistingRemovalStateDirectory(statePath, uid, gid)
	if errors.Is(err, os.ErrNotExist) && original == nil && attempt == nil && !create {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer state.close()
	p := debPreparedPublication{custody, state, parent, source}
	return p.resume(original, attempt, create)
}

func openDebPreparedMarker(dir *pinnedServiceDirectory, name string) (*os.File, error) {
	file, err := dir.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return file, err
}

func (p debPreparedPublication) resume(original *debPreparedBarrier, attempt *debPreparedAttempt, create bool) (_ *debPreparedBarrier, result error) {
	active, err := openDebPreparedMarker(p.state, removalTombstoneName)
	if err != nil {
		return nil, err
	}
	if active != nil {
		defer func() { result = errors.Join(result, active.Close()) }()
	}
	stage, err := openDebPreparedMarker(p.state, debPreparedStage)
	if err != nil {
		return nil, err
	}
	if stage != nil {
		defer func() { result = errors.Join(result, stage.Close()) }()
	}
	if active != nil {
		if original == nil || attempt == nil || stage != nil {
			return nil, errors.New("preserve the existing Debian removal barrier for its original transaction")
		}
		observed, err := p.bind(active)
		if err != nil || observed != *original {
			return nil, errors.Join(errors.New("the Debian preparation belongs to a different installation, state directory or marker"), err)
		}
		if err := verifyDebPreparedStage(active, observed, *attempt); err != nil {
			return nil, err
		}
		if err := attestDebPreparedName(p.state, removalTombstoneName, active); err != nil {
			return nil, err
		}
		if create {
			return original, p.state.sync()
		}
		return original, nil
	}
	if stage != nil && attempt == nil || original != nil && (stage == nil || attempt == nil) {
		return nil, errors.New("preserve unproven or missing staged Debian preparation")
	}
	if !create {
		if attempt != nil {
			return nil, errors.New("resume the staged original with prepare-package-removal before native admission")
		}
		return nil, nil
	}
	basis, err := p.coordinates()
	if err != nil {
		return nil, err
	}
	if attempt == nil {
		attempt, err = p.begin(basis)
		if err != nil {
			return nil, err
		}
	}
	if attempt.debPreparedCoordinates != basis || !validSHA256(attempt.Nonce) {
		return nil, errors.New("Debian preparation attempt changed installation or target directory")
	}
	// Reestablish durability if an earlier syscall returned before its sync.
	if err := p.custody.sync(); err != nil {
		return nil, err
	}
	if stage == nil {
		stage, err = p.stage(*attempt)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, stage.Close()) }()
	}
	binding, err := p.commit(stage, *attempt, original)
	if err != nil {
		return nil, err
	}
	if err := p.promote(stage, binding, *attempt); err != nil {
		return nil, err
	}
	return &binding, nil
}

// Authority is durable before exposing even a private stage name. If the
// anonymous file has no name when power is lost, the same attempt can allocate
// another candidate without adopting any existing public or private file.
func (p debPreparedPublication) begin(basis debPreparedCoordinates) (*debPreparedAttempt, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	a := debPreparedAttempt{basis, hex.EncodeToString(nonce[:])}
	if err := writeDebPreparedXattr(p.custody.file, debPreparedAttemptAttribute, a); err != nil {
		return nil, err
	}
	return &a, nil
}

// Staging and final publication are both relative to the pinned state directory.
// Its filesystem supplies anonymous files, persistent handles and birth times,
// user xattrs, directory fsync and an atomic no-replace rename. Custody may
// reside on another filesystem with durable user xattrs and directory fsync.
func (p debPreparedPublication) stage(a debPreparedAttempt) (_ *os.File, result error) {
	fd, err := unix.Openat(p.state.fd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	marker := os.NewFile(uintptr(fd), "anonymous Debian preparation")
	defer func() {
		if result != nil {
			result = errors.Join(result, marker.Close())
		}
	}()
	if _, err := marker.WriteString(RemovalTombstoneRecord); err != nil {
		return nil, err
	}
	if err := marker.Chmod(0600); err != nil {
		return nil, err
	}
	generation, err := debFinishFileGeneration(marker)
	if err != nil {
		return nil, err
	}
	digest, err := debFinishDigest(a)
	if err != nil {
		return nil, err
	}
	if err := writeDebPreparedXattr(marker, debPreparedStageAttribute, debPreparedStageWitness{digest, generation}); err != nil {
		return nil, err
	}
	if err := unix.Linkat(fd, "", p.state.fd, debPreparedStage, unix.AT_EMPTY_PATH); err != nil {
		return nil, err
	}
	if err := p.state.sync(); err != nil {
		return nil, err
	}
	return marker, nil
}

func verifyDebPreparedStage(stage *os.File, b debPreparedBarrier, a debPreparedAttempt) error {
	if a.debPreparedCoordinates != b.debPreparedCoordinates || !validSHA256(a.Nonce) {
		return errors.New("staged Debian marker belongs to a different preparation")
	}
	digest, err := debFinishDigest(a)
	if err != nil {
		return err
	}
	witness, err := readDebPreparedXattr[debPreparedStageWitness](stage, debPreparedStageAttribute)
	if err != nil || witness == nil || *witness != (debPreparedStageWitness{digest, b.Barrier.Generation}) {
		return errors.Join(errors.New("preserve the staged file without its original Debian preparation witness"), err)
	}
	return nil
}

func (p debPreparedPublication) attestAttempt(a debPreparedAttempt) error {
	named, err := readDebPreparedXattr[debPreparedAttempt](p.custody.file, debPreparedAttemptAttribute)
	if err != nil || named == nil || *named != a {
		return errors.Join(errors.New("preserve the changed original Debian preparation attempt"), err)
	}
	return nil
}

func (p debPreparedPublication) commit(stage *os.File, a debPreparedAttempt, original *debPreparedBarrier) (debPreparedBarrier, error) {
	b, err := p.bind(stage)
	if err != nil {
		return b, err
	}
	if err := p.attestAttempt(a); err != nil {
		return b, err
	}
	if err := verifyDebPreparedStage(stage, b, a); err != nil {
		return b, err
	}
	if err := attestDebPreparedName(p.state, debPreparedStage, stage); err != nil {
		return b, err
	}
	if err := errors.Join(stage.Sync(), p.state.sync()); err != nil {
		return b, err
	}
	if original != nil {
		if *original != b {
			return b, errors.New("preserve the replacement of the committed original Debian stage")
		}
	} else if err := writeDebPreparedXattr(p.custody.file, debPreparedAttribute, b); err != nil {
		return b, err
	}
	stored, err := readDebPreparedBarrier(p.custody)
	if err != nil || stored == nil || *stored != b {
		return b, errors.Join(errors.New("Debian preparation commitment changed"), err)
	}
	return b, p.custody.sync()
}

func (p debPreparedPublication) promote(stage *os.File, b debPreparedBarrier, a debPreparedAttempt) error {
	if err := p.attestAttempt(a); err != nil {
		return err
	}
	receipt, err := readDebPreparedBarrier(p.custody)
	if err != nil || receipt == nil || *receipt != b {
		return errors.Join(errors.New("preserve the changed commitment to the original Debian stage"), err)
	}
	before, err := p.bind(stage)
	if err != nil || before != b {
		return errors.Join(errors.New("preserve changed staged Debian marker"), err)
	}
	if err := verifyDebPreparedStage(stage, b, a); err != nil {
		return err
	}
	if err := attestDebPreparedName(p.state, debPreparedStage, stage); err != nil {
		return err
	}
	if err := unix.Renameat2(p.state.fd, debPreparedStage, p.state.fd, removalTombstoneName, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := p.state.sync(); err != nil {
		return err
	}
	observed, err := p.bind(stage)
	if err != nil || observed != b {
		return errors.Join(errors.New("Debian marker changed during publication"), err)
	}
	return attestDebPreparedName(p.state, removalTombstoneName, stage)
}

func attestDebPreparedName(state *pinnedServiceDirectory, name string, marker *os.File) error {
	named, err := state.root.Lstat(name)
	if err != nil {
		return err
	}
	held, err := marker.Stat()
	if err != nil || !os.SameFile(named, held) {
		return errors.Join(errors.New("Debian barrier name lost its original generation"), err)
	}
	return attestRetainedDirectoryParent(state.root.Name(), state, false)
}

func debPreparedRetention(configuration, records string) (string, error) {
	decisions, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		return "", err
	}
	plan, err := inspectOperatorConfigurationRetentionInventory(configuration, false, decisions.userOverrides...)
	if err != nil || len(plan.Files) == 0 && plan.RetainedFreshTemplate == nil {
		return "", err
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		return "", err
	}
	if plan.RetainedFreshTemplate == nil {
		_, err = readOperatorRetentionDecision(records, digest+".retention")
	} else {
		_, err = persistedFreshTemplatePlan(records, digest)
	}
	if err != nil {
		return "", fmt.Errorf("managed firewall writers are quiescent. Owned cron, firewall rules, integration, service files, generated state and native package removal are pending. Review 'sudo syswarden recover-removal --retain-operator-config' and approve the exact inventory before retrying the native removal: %w", err)
	}
	// The reader checks canonical bytes against this content-addressed name.
	return digest, nil
}

// The issuer supplies the execution digest only after verifying a closed repair
// and its installed inventory. Fresh installations retain the original layout.
func (origin nativeDEBFinishOrigin) preparationLocation() (string, error) {
	if !validNativeProductPackageName(origin.Package) || !validSHA256(origin.InstallationReceiptSHA256) {
		return "", errors.New("invalid Debian removal origin")
	}
	if origin.RepairExecutionSHA256 == "" {
		return filepath.Join(debInstallOrigins, origin.Package), nil
	}
	if !validSHA256(origin.RepairExecutionSHA256) {
		return "", errors.New("invalid Debian repair execution digest")
	}
	return filepath.Join(nativeRepairRoot, "execution-"+origin.RepairExecutionSHA256), nil
}

func (origin nativeDEBFinishOrigin) attestPreparationClosure(custody *pinnedServiceDirectory) error {
	var raw []byte
	var err error
	if origin.RepairExecutionSHA256 == "" {
		var closed debInstallClosed
		raw, err = nativeUpdateRead(custody, "closed.json", &closed)
	} else {
		var closed nativeRepairTerminalClosed
		raw, err = nativeUpdateRead(custody, "terminal-closed.json", &closed)
		if err == nil && (closed.Schema != "syswarden-native-repair-closed/v1" || closed.ExecutionSHA256 != origin.RepairExecutionSHA256 || closed.Operation != nativeRepairOperation || !closed.ActivationAuthorityUnchanged) {
			return errors.New("Debian preparation custody belongs to another repair")
		}
	}
	if err != nil || apkTransitionDigest(raw) != origin.InstallationReceiptSHA256 {
		return errors.Join(errors.New("Debian preparation custody differs from its authenticated closure"), err)
	}
	return nil
}

func openDebPreparedOrigin(origin nativeDEBFinishOrigin) (*pinnedServiceDirectory, debPreparedSource, error) {
	var source debPreparedSource
	path, err := origin.preparationLocation()
	if err != nil {
		return nil, source, err
	}
	custody, err := debFinishRootAt(path, false)
	if err != nil {
		return nil, source, err
	}
	if err := origin.attestPreparationClosure(custody); err != nil {
		return nil, source, errors.Join(err, closeAPKExecutionDirectory(custody))
	}
	digest, err := debFinishDigest(origin)
	if err != nil {
		return nil, source, errors.Join(err, closeAPKExecutionDirectory(custody))
	}
	return custody, debPreparedSource{origin.Package, digest}, nil
}

func observeDebPreparedHandoff(origin nativeDEBFinishOrigin, create bool) (_ *debPreparedHandoff, result error) {
	custody, source, err := openDebPreparedOrigin(origin)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(custody)) }()
	marker, err := debPreparedMarker(custody, filepath.Dir(RemovalTombstonePath), source, create)
	if err != nil {
		return nil, err
	}
	var history string
	if !create {
		history, err = debHistoryAdmission(custody, origin, marker)
		if err != nil {
			return nil, err
		}
	}
	if marker == nil {
		return nil, nil
	}
	h := debPreparedHandoff{Original: *marker, HistorySHA256: history}
	if !create {
		if err := operatorConfigurationRetentionGuard(); err != nil {
			return nil, err
		}
		h.Retention, err = debPreparedRetention("/etc/syswarden/config", operatorRetentionRecordsPath)
		if err != nil {
			return nil, err
		}
	}
	return &h, nil
}
