//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"

	"golang.org/x/sys/unix"
)

const (
	sshBootWitnessName    = "runtime-recovery-boot-witness.json"
	sshBootTargetName     = "runtime-recovery-boot-target.json"
	sshBootWitnessPurpose = "syswarden-ssh-v3-inverse-boot-witness-v1"
	sshBootTargetPurpose  = "syswarden-ssh-v3-inverse-new-boot-target-v1"
	maxSSHBootRecordBytes = 32768
)

var sshKernelBootID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\n$`)

// Read the kernel's identifier through a private descriptor in the same proc
// mount. A symlink or additional bind mount cannot supply another boot ID.
func sshRecoveryBootID() (string, error) {
	proc, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(proc, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", errors.Join(ErrInventoryUnsafe, err)
	}
	fd, err := unix.Openat2(proc, "sys/kernel/random/boot_id", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), "SSH kernel boot identity")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0222 != 0 {
		return "", errors.Join(ErrInventoryUnsafe, err, f.Close())
	}
	raw, err := io.ReadAll(io.LimitReader(f, 38))
	if err := errors.Join(err, f.Close()); err != nil || !sshKernelBootID.Match(raw) {
		return "", errors.Join(ErrInventoryUnsafe, err)
	}
	return digestBytes(raw), nil
}

type sshRecoveryBootWitness struct {
	Purpose        string            `json:"purpose"`
	Recovery       string            `json:"original_recovery_sha256"`
	Boot           string            `json:"boot_sha256"`
	Target         string            `json:"target_sha256"`
	Selection      string            `json:"selection_generation_sha256"`
	Inventory      string            `json:"inventory_sha256"`
	Step           int               `json:"inverse_step"`
	State          string            `json:"inverse_state"`
	Records        map[string]string `json:"reviewed_records"`
	TargetMaterial []byte            `json:"original_target_material"`
}

type sshRecoveryBootTarget struct {
	Purpose      string `json:"purpose"`
	Witness      string `json:"witness_sha256"`
	WitnessImage string `json:"witness_image_sha256"`
	Boot         string `json:"boot_sha256"`
	Target       string `json:"target_sha256"`
}

type sshRecoveryBootHistory struct {
	witness       sshRecoveryBootWitness
	witnessDigest string
	target        sshRecoveryBootTarget
	targetDigest  string
}

func sshRecoveryBindingCount(records map[string]string) int {
	n := 0
	for _, name := range []string{sshLegacyResumeName, sshBootWitnessName, sshBootTargetName} {
		if records[name] != "" {
			n++
		}
	}
	return n
}

func readSSHBootRecord(journal *sshJournal, records map[string]string, name string, value any) (string, error) {
	image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHBootRecordBytes)
	if err != nil || sshImageDigest(image) != records[name] {
		return "", errors.Join(ErrInventoryChanged, err)
	}
	if err := decodeSSHRestorationHistoryImage(image, value); err != nil {
		return "", err
	}
	return digestBytes(image.data), nil
}

func sshRecoveryInverseRecord(name string) bool {
	for step := 1; step <= 2; step++ {
		if name == sshRuntimeRecoveryPhase(step, false) || name == sshRuntimeRecoveryPhase(step, true) {
			return true
		}
	}
	return false
}

// A bound target is valid only as an extension of a still-verifiable witness.
// The first record pins images of the entire original activation and the
// existing inverse prefix. Later phases and terminal records may be appended.
func readSSHRecoveryBootHistory(journal *sshJournal, prepared sshPreparation, intent sshRuntimeRecoveryIntent, records map[string]string, original string) (state sshRecoveryBootHistory, err error) {
	if records[sshBootWitnessName] == "" {
		if records[sshBootTargetName] != "" {
			return state, ErrInventoryUnsafe
		}
		return state, nil
	}
	if prepared.Schema != 1 || records[sshRuntimeRecoveryName] == "" {
		return state, ErrInventoryUnsafe
	}
	w := &state.witness
	state.witnessDigest, err = readSSHBootRecord(journal, records, sshBootWitnessName, w)
	if err != nil {
		return state, err
	}
	if w.Purpose != sshBootWitnessPurpose || w.Recovery != original || w.Target != intent.Target || digestBytes(w.TargetMaterial) != intent.Target ||
		!lowerDigest.MatchString(w.Boot) || !lowerDigest.MatchString(w.Inventory) || !lowerDigest.MatchString(w.Selection) ||
		(intent.Before.SelectionGeneration != "" && intent.Before.SelectionGeneration != w.Selection) ||
		(w.Step != 1 && w.Step != 2) || !slices.Contains([]string{"before", "after", "complete"}, w.State) ||
		w.Records[sshRuntimeRecoveryName] != records[sshRuntimeRecoveryName] {
		return state, ErrInventoryUnsafe
	}
	for name, img := range intent.Records {
		if w.Records[name] != img {
			return state, ErrInventoryChanged
		}
	}
	for name, img := range w.Records {
		if !lowerDigest.MatchString(img) || records[name] != img ||
			(intent.Records[name] == "" && name != sshRuntimeRecoveryName && name != sshLegacyResumeName && !sshRecoveryInverseRecord(name)) {
			return state, ErrInventoryChanged
		}
	}
	for step := 1; step <= 2; step++ {
		wantIntent := step <= w.Step
		wantDone := step < w.Step || step == w.Step && w.State == "complete"
		if (w.Records[sshRuntimeRecoveryPhase(step, false)] != "") != wantIntent || (w.Records[sshRuntimeRecoveryPhase(step, true)] != "") != wantDone {
			return state, ErrInventoryChanged
		}
	}
	if records[sshBootTargetName] == "" {
		return state, nil
	}
	t := &state.target
	state.targetDigest, err = readSSHBootRecord(journal, records, sshBootTargetName, t)
	if err != nil {
		return state, err
	}
	if w.Records[sshLegacyResumeName] != records[sshLegacyResumeName] {
		return state, ErrInventoryChanged
	}
	if t.Purpose != sshBootTargetPurpose || t.Witness != state.witnessDigest || t.WitnessImage != records[sshBootWitnessName] ||
		!lowerDigest.MatchString(t.Boot) || !lowerDigest.MatchString(t.Target) || t.Target == w.Target || t.Boot == w.Boot {
		return state, ErrInventoryUnsafe
	}
	return state, nil
}

// RecoveryBootSummary identifies one reviewed record. Sealing a witness or a
// new target cannot perform the inverse or dispatch a reload.
type RecoveryBootSummary struct {
	Operation                 string `json:"operation"`
	PlanSHA256                string `json:"plan_sha256"`
	ApprovalSHA256            string `json:"approval_sha256"`
	WitnessSHA256             string `json:"witness_sha256,omitempty"`
	BootSHA256                string `json:"boot_sha256"`
	TargetSHA256              string `json:"target_sha256"`
	SelectionGenerationSHA256 string `json:"selection_generation_sha256"`
	Durable                   bool   `json:"durable"`
	RecoverySHA256            string `json:"recovery_sha256,omitempty"`
}

type sshRecoveryBootRequest struct {
	witness  string
	approval string
	summary  RecoveryBootSummary
}

func (request *sshRecoveryBootRequest) inspect(ctx context.Context, journal *sshJournal, prepared sshPreparation, intent sshRuntimeRecoveryIntent, original string, records map[string]string, current sshStoredInventory, position sshPublicationPosition, lease sshActivationLease, guard func() error) error {
	if prepared.Schema != 1 || records[sshRuntimeRecoveryName] == "" || position.Step < 1 || position.Step > 2 || !lowerDigest.MatchString(current.SelectionGeneration) {
		return errors.New("boot authorization requires a sealed V3 inverse phase before its restoring reload")
	}
	state, err := readSSHRecoveryBootHistory(journal, prepared, intent, records, original)
	if err != nil {
		return err
	}
	if records[sshLegacyResumeName] != "" {
		if _, _, err := inspectSSHLegacyResume(journal, records, current.SelectionGeneration, original); err != nil {
			return err
		}
	}
	old := maps.Clone(records)
	delete(old, sshBootWitnessName)
	delete(old, sshBootTargetName)
	boot, err := sshRecoveryBootID()
	if err != nil {
		return err
	}
	target := lease.identity()
	if !lowerDigest.MatchString(target) || !lowerDigest.MatchString(intent.Target) {
		return ErrInventoryUnsafe
	}
	inventory, err := sshActivationDigest(current)
	if err != nil {
		return err
	}
	var value any
	var name string
	operation := "witness-existing-boot"
	if request.witness == "" {
		if target != intent.Target || state.targetDigest != "" {
			return errors.New("the original SSH target must still be live to witness this interrupted inverse")
		}
		held, ok := lease.(*sshActivationTarget)
		if !ok || digestBytes(held.targetMaterial) != intent.Target {
			return ErrInventoryUnsafe
		}
		value = sshRecoveryBootWitness{sshBootWitnessPurpose, original, boot, target, current.SelectionGeneration, inventory, position.Step, position.State, old, bytes.Clone(held.targetMaterial)}
		name = sshBootWitnessName
	} else {
		w := state.witness
		if request.witness != records[sshBootWitnessName] || !maps.Equal(old, w.Records) || inventory != w.Inventory || current.SelectionGeneration != w.Selection || position.Step != w.Step || position.State != w.State {
			return ErrInventoryChanged
		}
		if w.Boot == boot || w.Target == target {
			return errors.New("SSH target reauthorization requires a different boot and a different retained runtime target")
		}
		value = sshRecoveryBootTarget{sshBootTargetPurpose, state.witnessDigest, records[sshBootWitnessName], boot, target}
		name = sshBootTargetName
		operation = "authorize-new-boot-target"
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxSSHBootRecordBytes {
		return errors.Join(ErrInventoryBounds, err)
	}
	existing := records[name] != ""
	if existing {
		data, err := journal.readRecord(name)
		if err != nil || !bytes.Equal(raw, data) {
			return errors.Join(ErrInventoryChanged, err)
		}
	}
	check := func() error {
		now, err := sshRecoveryBootID()
		if err != nil || now != boot || lease.identity() != target {
			return errors.Join(ErrInventoryChanged, err)
		}
		return errors.Join(ctx.Err(), guard(), lease.check())
	}
	if err := check(); err != nil {
		return err
	}
	summary := RecoveryBootSummary{Operation: operation, PlanSHA256: intent.Plan, ApprovalSHA256: digestBytes(raw), WitnessSHA256: request.witness, BootSHA256: boot, TargetSHA256: target, SelectionGenerationSHA256: current.SelectionGeneration}
	if request.approval != "" {
		if request.approval != summary.ApprovalSHA256 {
			return errors.New("SSH boot authorization inputs differ from the independently reviewed digest")
		}
		if !existing {
			image, err := journal.writeRecordImage(name, raw)
			if err != nil {
				return err
			}
			records[name] = sshImageDigest(image)
		}
		// If a prior publication returned a directory sync error, require a
		// separate, guarded synchronization of the unchanged immutable record.
		if err := check(); err != nil {
			return err
		}
		if err := journal.syncDirectory(journal.directory); err != nil {
			return err
		}
		summary.Durable = true
		if name == sshBootWitnessName {
			summary.WitnessSHA256 = records[name]
		} else {
			summary.RecoverySHA256 = records[name]
		}
	}
	if err := check(); err != nil {
		return err
	}
	request.summary = summary
	return nil
}

// ReviewSystemdRecoveryBoot inspects without writes when approval is empty.
// The pre-boot witness and the later target each need their own exact approval.
func ReviewSystemdRecoveryBoot(ctx context.Context, plan, witness, approval string) (summary RecoveryBootSummary, err error) {
	if ctx == nil || !lowerDigest.MatchString(plan) || witness != "" && !lowerDigest.MatchString(witness) || approval != "" && !lowerDigest.MatchString(approval) {
		return summary, ErrInventoryUnsafe
	}
	if os.Geteuid() != 0 {
		return summary, fmt.Errorf("SSH boot authorization requires root")
	}
	open := openSSHRecoverySession
	if approval != "" {
		open = openSSHMutatingRecoverySession
	}
	s, err := open(ctx)
	if err != nil {
		return summary, err
	}
	defer func() {
		err = errors.Join(err, s.close())
		if err != nil {
			summary = RecoveryBootSummary{}
		}
	}()
	req := sshRecoveryBootRequest{witness: witness, approval: approval}
	_, err = recoverSSHWithBootReview(ctx, s.journal, plan, s.parser, "", s.run, s.check, s.bind, sshPublicationDefaults(), &req)
	return req.summary, err
}
