//go:build linux

package system

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const nativeRPMReviewReceiptName = "rpm-review-custody.json"

// Observation evidence only. The native lock handoff must add a separate live
// authorization after the pending guard is implemented and admitted.
type nativeRPMApplyObservation struct {
	Schema          string                     `json:"schema"`
	ExecutionSHA256 string                     `json:"execution_sha256"`
	State           *nativeRPMStateObservation `json:"state"`
	NativeGuardHeld bool                       `json:"native_guard_held"`
}

type nativeRPMExecutionContract struct {
	Guard               *nativeRPMGuardContract          `json:"guard,omitempty"`
	Schema              string                           `json:"schema"`
	PreparationSHA256   string                           `json:"preparation_sha256"`
	Review              *nativeRPMStateObservation       `json:"review"`
	CoordinatorMembers  map[string]apkTransitionIdentity `json:"coordinator_members"`
	Installer           string                           `json:"installer"`
	Arguments           []string                         `json:"arguments"`
	NativeGuardRequired bool                             `json:"native_guard_required"`
}

type nativeRPMReviewCustody struct {
	Schema            string                 `json:"schema"`
	ExecutionSHA256   string                 `json:"execution_sha256"`
	ReviewProofSHA256 string                 `json:"review_proof_sha256"`
	Root              nativeRPMQueryIdentity `json:"root"`
	Directory         nativeRPMQueryIdentity `json:"directory"`
}

func nativeRPMDirectoryIdentity(d *pinnedServiceDirectory) (nativeRPMQueryIdentity, error) {
	if d == nil {
		return nativeRPMQueryIdentity{}, errors.New("RPM coordinator directory is absent")
	}
	info, err := d.file.Stat()
	if err != nil {
		return nativeRPMQueryIdentity{}, err
	}
	id, err := nativeRPMQueryInfo(info, 0, 0, true)
	if err != nil || id.Mode != 0700 {
		return nativeRPMQueryIdentity{}, errors.Join(errors.New("RPM coordinator directory is unprotected"), err)
	}
	return id, nil
}

func nativeRPMCoordinatorMembers(root *pinnedServiceDirectory) (map[string]apkTransitionIdentity, error) {
	file, err := root.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := file.Readdirnames(4097)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 4096 {
		return nil, errors.New("RPM coordinator membership exceeds its bound")
	}
	out := map[string]apkTransitionIdentity{}
	for _, name := range names {
		info, err := root.root.Lstat(name)
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || st.Uid != 0 || st.Gid != 0 {
			return nil, errors.New("RPM coordinator has an unclassified member")
		}
		out[name] = apkTransitionStat(st)
	}
	return out, nil
}

func prepareNativeRPMExecutionContract(ctx context.Context, lease *nativeRPMConsumerCustody, plan *nativeUpdatePreparation, preparation string, root *pinnedServiceDirectory) (*nativeRPMExecutionContract, error) {
	if !validSHA256(preparation) || plan.retainedPath != filepath.Join(nativeUpdateRoot, "preparation-"+preparation) {
		return nil, errors.New("RPM review requires the final retained preparation path")
	}
	if err := lease.Revalidate(ctx); err != nil {
		return nil, err
	}
	members, err := nativeRPMCoordinatorMembers(root)
	if err != nil {
		return nil, err
	}
	id, err := nativeRPMDirectoryIdentity(root)
	if err != nil || id != lease.state.SourceParents[nativeUpdateRoot] {
		return nil, errors.Join(errors.New("RPM review root changed during membership capture"), err)
	}
	guard, err := prepareNativeRPMGuardContract(ctx, lease)
	if err != nil {
		return nil, err
	}
	contract := &nativeRPMExecutionContract{Guard: guard, Schema: "syswarden-rpm-execution-contract/v3", PreparationSHA256: preparation, Review: cloneNativeRPMState(lease.state), CoordinatorMembers: members, Installer: "/usr/bin/rpm", Arguments: []string{"--upgrade", filepath.Join(plan.retainedPath, "candidate", plan.Candidate.Artifact.Filename)}, NativeGuardRequired: true}
	return contract, errors.Join(validateNativeRPMExecutionContract(contract, plan, preparation), lease.Revalidate(ctx))
}

func validateNativeRPMExecutionContract(contract *nativeRPMExecutionContract, plan *nativeUpdatePreparation, preparation string) error {
	if plan == nil {
		return errors.New("RPM execution preparation is absent")
	}
	if plan.Format != packageFormatRPM {
		if contract != nil {
			return errors.New("non-RPM execution carries RPM authority")
		}
		return nil
	}
	if contract == nil || contract.Schema != "syswarden-rpm-execution-contract/v3" || contract.PreparationSHA256 != preparation || !validSHA256(preparation) || contract.Review == nil || !contract.NativeGuardRequired || contract.Installer != "/usr/bin/rpm" || !reflect.DeepEqual(contract.Arguments, []string{"--upgrade", filepath.Join(nativeUpdateRoot, "preparation-"+preparation, "candidate", plan.Candidate.Artifact.Filename)}) {
		return errors.New("RPM execution contract is incomplete")
	}
	if err := requireNativeRPMStateProof(contract.Review.ProofSHA256, contract.Review); err != nil {
		return err
	}
	if contract.Guard == nil || contract.Guard.Schema != "syswarden-rpm-native-guard-contract/v2" {
		return errors.New("RPM execution lacks the current loader-bound guard")
	}
	if err := validateNativeRPMGuardContract(contract.Guard, contract.Review); err != nil {
		return err
	}
	headers, err := nativeRPMPreparedHeaders(contract.Review, plan)
	if err != nil || !reflect.DeepEqual(headers, plan.RPMHeaders) {
		return errors.Join(errors.New("RPM execution package semantics differ from preparation"), err)
	}
	for i, item := range contract.Review.Packages {
		record := []nativeUpdateArtifactRecord{plan.Source, plan.Candidate}[i]
		base := filepath.Join(nativeUpdateRoot, "preparation-"+preparation, []string{"source", "candidate"}[i])
		if item.Input.Path != filepath.Join(base, record.Artifact.Filename) || item.Input.Version != record.Version || item.Input.Artifact != record.Artifact || item.Input.ManifestSHA256 != record.ManifestSHA256 || item.Input.SignatureSHA256 != record.SignatureSHA256 {
			return errors.New("RPM execution refers to a different retained package role")
		}
	}
	if len(contract.CoordinatorMembers) == 0 || len(contract.CoordinatorMembers) > 4096 {
		return errors.New("RPM execution coordinator membership is incomplete")
	}
	root, ok := contract.Review.SourceParents[nativeUpdateRoot]
	if !ok || root.Mode != 0700 || root.UID != 0 || root.GID != 0 {
		return errors.New("RPM execution root proof is incomplete")
	}
	prep, ok := contract.CoordinatorMembers["preparation-"+preparation]
	if !ok || prep.Device != contract.Review.SourceParents[filepath.Join(nativeUpdateRoot, "preparation-"+preparation)].Device || prep.Inode != contract.Review.SourceParents[filepath.Join(nativeUpdateRoot, "preparation-"+preparation)].Inode {
		return errors.New("RPM execution membership lost the exact preparation")
	}
	return nil
}

// Creating the receipt entry first makes the directory identity independent of
// the receipt bytes. Writing those bytes changes no directory membership.
func writeNativeRPMReviewCustody(root, d *pinnedServiceDirectory, digest string, contract *nativeRPMExecutionContract) (result error) {
	f, err := d.root.OpenFile(nativeRPMReviewReceiptName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	rootID, err := nativeRPMDirectoryIdentity(root)
	if err != nil {
		return err
	}
	directoryID, err := nativeRPMDirectoryIdentity(d)
	if err != nil {
		return err
	}
	receipt := nativeRPMReviewCustody{"syswarden-rpm-review-custody/v1", digest, contract.Review.ProofSHA256, rootID, directoryID}
	raw, err := apkExecutionJSON(receipt)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err != nil {
		return err
	}
	return errors.Join(f.Sync(), d.sync(), root.sync())
}

// The live journal permits only the coordinator's explicit pre-dispatch creates.
// Existing files, removals, moves, unknown names and watch overflow always fail.
type nativeRPMOwnedDelta struct {
	root, directory     *pinnedServiceDirectory
	digest              string
	contract            *nativeRPMExecutionContract
	watch               int
	rootWD, directoryWD int
	created             map[string]bool
	sealed              bool
}

func (j *nativeRPMOwnedDelta) Close() error {
	if j == nil || j.watch < 0 {
		return nil
	}
	fd := j.watch
	j.watch = -1
	return unix.Close(fd)
}

func holdNativeRPMOwnedDelta(root, d *pinnedServiceDirectory, digest string, contract *nativeRPMExecutionContract) (_ *nativeRPMOwnedDelta, result error) {
	if contract == nil {
		return nil, errors.New("RPM owned delta requires an approved contract")
	}
	var receipt nativeRPMReviewCustody
	if _, err := nativeUpdateRead(d, nativeRPMReviewReceiptName, &receipt); err != nil {
		return nil, err
	}
	if receipt.Schema != "syswarden-rpm-review-custody/v1" || receipt.ExecutionSHA256 != digest || receipt.ReviewProofSHA256 != contract.Review.ProofSHA256 {
		return nil, errors.New("RPM review custody receipt is unrelated")
	}
	j := &nativeRPMOwnedDelta{root: root, directory: d, digest: digest, contract: contract, watch: -1, created: map[string]bool{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
		}
	}()
	var err error
	j.watch, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
	j.rootWD, err = unix.InotifyAddWatch(j.watch, fmt.Sprintf("/proc/self/fd/%d", root.fd), mask)
	if err != nil {
		return nil, err
	}
	j.directoryWD, err = unix.InotifyAddWatch(j.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), mask)
	if err != nil {
		return nil, err
	}
	rootID, err := nativeRPMDirectoryIdentity(root)
	if err != nil || rootID != receipt.Root {
		return nil, errors.Join(errors.New("RPM coordinator root changed since the reviewed owned create"), err)
	}
	directoryID, err := nativeRPMDirectoryIdentity(d)
	if err != nil || directoryID != receipt.Directory {
		return nil, errors.Join(errors.New("RPM execution directory changed after review"), err)
	}
	members, err := nativeRPMCoordinatorMembers(root)
	if err != nil {
		return nil, err
	}
	delete(members, "execution-"+digest)
	if !reflect.DeepEqual(members, contract.CoordinatorMembers) {
		return nil, errors.New("RPM coordinator membership has an unapproved delta")
	}
	if err := nativeRPMExactNames(d, map[string]bool{"execution-plan.json": true, nativeRPMReviewReceiptName: true}); err != nil {
		return nil, err
	}
	if err := j.events(map[string]bool{}); err != nil {
		return nil, err
	}
	return j, nil
}

func nativeRPMExactNames(d *pinnedServiceDirectory, want map[string]bool) error {
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := f.Readdirnames(len(want) + 1)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != len(want) {
		return errors.New("RPM execution directory membership differs from its owned operations")
	}
	for _, name := range names {
		if !want[name] {
			return errors.New("RPM execution contains an unapproved member")
		}
	}
	return nil
}

func (j *nativeRPMOwnedDelta) events(allowed map[string]bool) error {
	if j == nil || j.watch < 0 {
		return errors.New("RPM owned mutation journal is unavailable")
	}
	var buffer [16384]byte
	for {
		n, err := unix.Read(j.watch, buffer[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("RPM mutation journal closed")
		}
		for offset := 0; offset < n; {
			if n-offset < 16 {
				return errors.New("RPM mutation event is truncated")
			}
			wd := int(int32(binary.NativeEndian.Uint32(buffer[offset : offset+4]))) // #nosec G115 -- Inotify watch IDs use signed 32-bit two's-complement, including the kernel -1 overflow sentinel.
			mask := binary.NativeEndian.Uint32(buffer[offset+4 : offset+8])
			size := int(binary.NativeEndian.Uint32(buffer[offset+12 : offset+16]))
			if size < 0 || size > n-offset-16 {
				return errors.New("RPM mutation event name exceeds bound")
			}
			name := strings.TrimRight(string(buffer[offset+16:offset+16+size]), "\x00")
			offset += 16 + size
			if wd == j.rootWD {
				name = "root/" + name
			} else if wd == j.directoryWD {
				name = "execution/" + name
			} else {
				return errors.New("RPM mutation event has unknown custody")
			}
			if j.sealed || !allowed[name] || mask&^(uint32(unix.IN_CREATE|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_ATTRIB)) != 0 {
				return errors.New("RPM coordinator mutation is outside its exact owned creates")
			}
			if mask&unix.IN_CREATE != 0 {
				if j.created[name] {
					return errors.New("RPM owned member was created twice")
				}
				j.created[name] = true
			}
		}
	}
}

func (j *nativeRPMOwnedDelta) Seal(ctx context.Context, h *nativeUpdateHandoff) error {
	if j == nil || j.sealed || h == nil || h.digest != j.digest {
		return errors.New("RPM owned delta cannot be reused")
	}
	allowed := map[string]bool{"root/active-hook": true, "execution/execution-approval.json": true, "execution/" + nativeUpdateHelper: true, "execution/" + nativeUpdateSocket: true, "execution/armed.json": true, "execution/native-rpm-observed.json": true}
	want := map[string]bool{"execution-plan.json": true, nativeRPMReviewReceiptName: true, "execution-approval.json": true, nativeUpdateHelper: true, nativeUpdateSocket: true, "armed.json": true, "native-rpm-observed.json": true}
	if h.execution.SourceExecutableFence != "" {
		if h.plan.historical == nil {
			return errors.New("RPM source fence lacks live ownership")
		}
		owner := h.plan.historical
		intent := nativeUpdateHistoricalFenceIntent{"syswarden-native-update-source-fence/v1", h.digest, h.armed.Coordinator, nativeHistoricalExecutableIntent{"syswarden-native-executable-fence/v1", nativeHistoricalExecutionFence, qualificationPackageCLIPath, owner.original, owner.original.Identity.Mode &^ 0111}}
		raw, err := apkExecutionJSON(intent)
		if err != nil {
			return err
		}
		var observed nativeUpdateHistoricalFenceIntent
		actual, err := nativeUpdateRead(h.directory, "source-fence-intent.json", &observed)
		if err != nil || !reflect.DeepEqual(actual, raw) {
			return errors.New("RPM owned source fence intent changed")
		}
		var fenced nativeUpdateHistoricalFenced
		if _, err := nativeUpdateRead(h.directory, "source-fenced.json", &fenced); err != nil {
			return err
		}
		if fenced != (nativeUpdateHistoricalFenced{"syswarden-native-update-source-fenced/v1", h.digest, apkTransitionDigest(raw), owner.fenced}) {
			return errors.New("RPM owned source fence outcome changed")
		}
		if err := owner.Validate(false); err != nil {
			return err
		}
		for _, name := range []string{"source-fence-intent.json", "source-fenced.json"} {
			allowed["execution/"+name] = true
			want[name] = true
		}
	}
	var observation nativeRPMApplyObservation
	if _, err := nativeUpdateRead(h.directory, "native-rpm-observed.json", &observation); err != nil {
		return err
	}
	if h.rpm == nil || observation.Schema != "syswarden-rpm-apply-observation/v1" || observation.ExecutionSHA256 != h.digest || observation.NativeGuardHeld || !reflect.DeepEqual(observation.State, h.rpm.state) {
		return errors.New("RPM owned observation record changed")
	}
	if err := j.events(allowed); err != nil {
		return err
	}
	if len(j.created) != len(allowed) {
		return errors.New("RPM owned creates were not all observed")
	}
	for name := range allowed {
		if !j.created[name] {
			return errors.New("RPM owned mutation lacks its creation event")
		}
	}
	if err := nativeRPMExactNames(h.directory, want); err != nil {
		return err
	}
	if err := nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, false); err != nil {
		return err
	}
	helper, err := nativeUpdateHelperIdentity(h.directory, h.execution.CandidateCLISHA256)
	if err != nil || helper != h.armed.Helper {
		return errors.New("RPM owned helper identity changed")
	}
	dispatcher, err := readAPKNativeHookMode(h.root.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(dispatcher, h.armed.Dispatcher) {
		return errors.New("RPM owned dispatcher identity changed")
	}
	socket, err := h.directory.root.Lstat(nativeUpdateSocket)
	if err != nil || apkTransitionStat(socket.Sys().(*syscall.Stat_t)) != h.armed.Socket {
		return errors.New("RPM owned socket identity changed")
	}
	var armed nativeUpdateArmed
	raw, err := nativeUpdateRead(h.directory, "armed.json", &armed)
	if err != nil || !reflect.DeepEqual(armed, h.armed) || apkTransitionDigest(raw) != h.armedSHA {
		return errors.New("RPM owned armed record changed")
	}
	// Re-read root membership with only the exact held dispatcher excluded.
	file, err := h.root.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(4097)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != len(j.contract.CoordinatorMembers)+2 {
		return errors.New("RPM root owned membership delta is incomplete")
	}
	for _, name := range names {
		if name == "active-hook" || name == "execution-"+h.digest {
			continue
		}
		info, err := h.root.root.Lstat(name)
		if err != nil {
			return err
		}
		if expected, ok := j.contract.CoordinatorMembers[name]; !ok || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != expected {
			return errors.New("RPM root has an unrelated mutation")
		}
	}
	before := j.contract.Review.SourceParents[nativeUpdateRoot]
	now, err := nativeRPMDirectoryIdentity(h.root)
	if err != nil || before.Device != now.Device || before.Inode != now.Inode || before.Mode != now.Mode || before.UID != now.UID || before.GID != now.GID {
		return errors.New("RPM coordinator root identity changed")
	}
	if err := j.events(allowed); err != nil {
		return err
	}
	j.sealed = true
	return ctx.Err()
}

func compareNativeRPMExecutionProof(ctx context.Context, contract *nativeRPMExecutionContract, lease *nativeRPMConsumerCustody, journal *nativeRPMOwnedDelta) error {
	if journal == nil || !journal.sealed || journal.contract != contract {
		return errors.New("RPM fresh proof lacks its live owned mutation journal")
	}
	if err := lease.Revalidate(ctx); err != nil {
		return err
	}
	if err := journal.events(nil); err != nil {
		return err
	}
	fresh, review := cloneNativeRPMState(lease.state), cloneNativeRPMState(contract.Review)
	if fresh == nil || review == nil {
		return errors.New("RPM full proof is absent")
	}
	// This one replacement follows exact owned membership/event verification.
	// All original full proofs remain unchanged and are retained independently.
	fresh.SourceParents[nativeUpdateRoot] = review.SourceParents[nativeUpdateRoot]
	fresh.ProofSHA256 = ""
	review.ProofSHA256 = ""
	if !reflect.DeepEqual(fresh, review) {
		return errors.New("RPM execution inputs differ from approved protected semantics")
	}
	return errors.Join(lease.Revalidate(ctx), journal.events(nil))
}

func (j *nativeRPMOwnedDelta) RecordGuardAuthorization(ctx context.Context, h *nativeUpdateHandoff, receipt nativeRPMGuardAuthorization) error {
	const name = "native-rpm-authorized.json"
	if j == nil || !j.sealed || h == nil || h.rpm == nil || j.digest != h.digest || j.contract != h.execution.RPMContract || j.created["execution/"+name] || receipt.Schema != "syswarden-rpm-guard-authorization/v1" || receipt.ExecutionSHA256 != h.digest || receipt.ApprovalSHA256 != h.armed.ApprovalSHA256 || receipt.FreshProofSHA256 != h.rpm.state.ProofSHA256 || receipt.Guard.ExecutionSHA256 != h.digest {
		return errors.New("RPM guard receipt lacks the live owned transition")
	}
	if err := j.events(nil); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Only this exact one-use create is allowed after the initial seal. On
	// failure the journal remains unsealed and cannot authorize native exec.
	j.sealed = false
	if err := nativeUpdateWrite(h.directory, name, receipt); err != nil {
		return err
	}
	if err := j.events(map[string]bool{"execution/" + name: true}); err != nil {
		return err
	}
	if !j.created["execution/"+name] {
		return errors.New("RPM guard receipt lacks its observed owned creation")
	}
	var observed nativeRPMGuardAuthorization
	if _, err := nativeUpdateRead(h.directory, name, &observed); err != nil || observed != receipt {
		return errors.Join(errors.New("RPM guard authorization receipt changed"), err)
	}
	j.sealed = true
	return errors.Join(j.events(nil), ctx.Err())
}
