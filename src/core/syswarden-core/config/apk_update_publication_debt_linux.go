//go:build linux

package config

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

const apkDebtPublicationSchema = "syswarden-apk-gate-publication/v1"
const apkDebtPreExclusionAction = "retire-exact-apk-gates-before-source-exclusion-or-native-dispatch"

type apkDebtGateBirth struct {
	Seconds     int64  `json:"seconds"`
	Nanoseconds uint32 `json:"nanoseconds"`
}
type apkDebtGatePublication struct {
	Name      string                     `json:"name"`
	Parent    nativeDebtFileIdentity     `json:"parent"`
	Anonymous apkDebtTransitionHostEntry `json:"anonymous"`
	Birth     apkDebtGateBirth           `json:"birth"`
}
type apkDebtGatePublicationIntent struct {
	Schema         string                 `json:"schema"`
	PlanSHA256     string                 `json:"plan_sha256"`
	ApprovalSHA256 string                 `json:"approval_sha256"`
	Helper         nativeDebtRuntimeFile  `json:"helper"`
	Coordinator    nativeDebtFenceProcess `json:"coordinator"`
	Dispatcher     apkDebtGatePublication `json:"dispatcher"`
	Hook           apkDebtGatePublication `json:"hook"`
}
type apkDebtAbsentGate struct {
	Schema            string `json:"schema"`
	PublicationSHA256 string `json:"publication_sha256"`
	Name              string `json:"name"`
}

func apkDebtIdentity(info os.FileInfo) (nativeDebtFileIdentity, error) {
	if info == nil {
		return nativeDebtFileIdentity{}, errors.New("APK debt metadata is unavailable")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nativeDebtFileIdentity{}, errors.New("APK debt metadata is unsupported")
	}
	return nativeDebtFileIdentity{Device: st.Dev, Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Links: st.Nlink, Size: st.Size, ModifiedSec: st.Mtim.Sec, ModifiedNS: st.Mtim.Nsec, ChangedSec: st.Ctim.Sec, ChangedNS: st.Ctim.Nsec}, nil
}
func apkDebtSameParent(a, b nativeDebtFileIdentity) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID
}
func apkDebtMatchesPublication(actual apkDebtTransitionHostEntry, publication apkDebtGatePublication) bool {
	if actual.Path != publication.Name || actual.Absent || actual.LinkTarget != "" || actual.Identity.Links != 1 || publication.Anonymous.Identity.Links != 0 {
		return false
	}
	actual.Identity.Links = 0
	actual.Identity.ChangedSec = publication.Anonymous.Identity.ChangedSec
	actual.Identity.ChangedNS = publication.Anonymous.Identity.ChangedNS
	return reflect.DeepEqual(actual, publication.Anonymous)
}
func verifyAPKDebtPublication(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, requireHandoff bool) (apkDebtGatePublicationIntent, error) {
	var publication apkDebtGatePublicationIntent
	if err := r.decode("native-gate-publication.json", &publication); err != nil {
		return publication, err
	}
	if plan.SourceExecutableFence != nativeDebtHistoricalFence || publication.Schema != apkDebtPublicationSchema || publication.PlanSHA256 != digest || publication.ApprovalSHA256 != r.digest("execution-approval.json") || publication.Helper.SHA256 != plan.CandidateCLISHA256 || publication.Coordinator.PID <= 1 || publication.Coordinator.ParentPID <= 0 || publication.Coordinator.Start == 0 || publication.Coordinator.Executable.SHA256 != plan.CandidateCLISHA256 {
		return publication, errors.New("APK publication lacks original approved candidate custody")
	}
	helperSum, helperInfo, err := apkDebtHashBackup(r.root, "candidate-helper", 0700, r.uid, r.gid)
	if err != nil {
		return publication, err
	}
	helperIdentity, err := apkDebtIdentity(helperInfo)
	if err != nil || helperSum != plan.CandidateCLISHA256 || publication.Helper != (nativeDebtRuntimeFile{Identity: helperIdentity, SHA256: helperSum}) {
		return publication, errors.Join(errors.New("APK publication helper identity changed"), err)
	}
	// Retain this separately hashed helper in the reader's final named sweep.
	r.identities["candidate-helper"] = helperInfo
	body := apkDebtGateBytes(digest)
	for _, gate := range []struct {
		value apkDebtGatePublication
		name  string
		mode  uint32
	}{{publication.Dispatcher, "active-hook", 0700}, {publication.Hook, "syswarden-transition-v1", 0755}} {
		p := gate.value
		a := p.Anonymous
		i := a.Identity
		if p.Name != gate.name || a.Path != gate.name || a.Absent || a.LinkTarget != "" || i.Links != 0 || i.Device == 0 || i.Inode == 0 || i.Mode != syscall.S_IFREG|gate.mode || i.UID != 0 || i.GID != 0 || i.Size != int64(len(body)) || !bytes.Equal(a.Content, body) || p.Birth.Seconds <= 0 || p.Birth.Nanoseconds >= 1e9 || p.Parent.Device == 0 || p.Parent.Inode == 0 || p.Parent.Mode&syscall.S_IFMT != syscall.S_IFDIR || p.Parent.Mode&0022 != 0 || p.Parent.UID != 0 || p.Parent.GID != 0 {
			return publication, errors.New("APK publication anonymous gate metadata or bytes are invalid")
		}
	}
	var hooks apkDebtNativeHookProposal
	if nativeDebtJSON(append(bytes.Clone(plan.NativeHooks), '\n'), &hooks) != nil {
		return publication, errors.New("APK publication original hook proposal is invalid")
	}
	found := false
	for _, entry := range hooks.Entries {
		if entry.Path == "etc/apk/commit_hooks.d" && !entry.Absent && apkDebtSameParent(entry.Identity, publication.Hook.Parent) {
			found = true
		}
	}
	if !found {
		return publication, errors.New("APK publication hook parent differs from original review")
	}
	if !r.absent("native-handoff.json") {
		var handoff apkDebtNativeHandoffRecord
		if err := r.decode("native-handoff.json", &handoff); err != nil {
			return publication, err
		}
		if !apkDebtRecoveryHandoffSchema(handoff.Schema) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != publication.ApprovalSHA256 || handoff.Helper != publication.Helper || handoff.Coordinator != publication.Coordinator || !apkDebtMatchesPublication(handoff.Active, publication.Dispatcher) || !apkDebtMatchesPublication(handoff.Hook, publication.Hook) {
			return publication, errors.New("APK completed handoff differs from anonymous publication")
		}
	} else if requireHandoff {
		return publication, errors.New("APK publication has no completed native handoff")
	}
	if err := verifyAPKDebtOriginalRetained(r, plan); err != nil {
		return publication, err
	}
	return publication, nil
}
func verifyAPKDebtOptionalPublication(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, prefix string) error {
	if r.absent("native-gate-publication.json") {
		return nil
	}
	publication, err := verifyAPKDebtPublication(r, digest, plan, true)
	if err != nil {
		return err
	}
	for _, gate := range []struct {
		p      apkDebtGatePublication
		suffix string
	}{{publication.Dispatcher, "dispatcher"}, {publication.Hook, "gate"}} {
		var retired apkDebtTerminalGateRetirement
		if err := r.decode(prefix+"-retire-"+gate.suffix+".json", &retired); err != nil {
			return err
		}
		if !apkDebtSameParent(retired.Parent, gate.p.Parent) || !apkDebtMatchesPublication(retired.Original, gate.p) {
			return errors.New("APK publication retirement parent or inode differs")
		}
	}
	return nil
}

func verifyAPKDebtPreExclusion(r *apkDebtReader, digest string, plan apkDebtExecutionPlan) error {
	if plan.SourceExecutableFence != nativeDebtHistoricalFence {
		return errors.New("APK pre-exclusion closure lacks its original historical source")
	}
	names, err := apkDebtNames(r.root, 64)
	if err != nil {
		return err
	}
	originalNames := strings.Fields("candidate-helper execution-plan.json execution-approval.json pre-dispatch-refused.json native-handoff.json native-gate-intent.json native-gate-publication.json original-runtime.json")
	phaseNames := strings.Fields("original-runtime native-handoff.sock pre-exclusion-approval.json pre-exclusion-retire-dispatcher.json pre-exclusion-retire-gate.json pre-exclusion-absent-dispatcher.json pre-exclusion-absent-gate.json pre-exclusion-closed.json")
	evidence := map[string]string{}
	identities := map[string]os.FileInfo{}
	for _, name := range names {
		if slices.Contains(phaseNames, name) {
			continue
		}
		if !slices.Contains(originalNames, name) {
			return errors.New("APK pre-exclusion closure contains pending, unknown or attempted effects")
		}
		mode := os.FileMode(0600)
		if name == "candidate-helper" {
			mode = 0700
		}
		sum, info, err := apkDebtHashBackup(r.root, name, mode, r.uid, r.gid)
		if err != nil {
			return err
		}
		evidence[name] = sum
		identities[name] = info
	}
	for _, name := range strings.Fields("candidate-helper execution-plan.json execution-approval.json native-gate-intent.json native-gate-publication.json original-runtime.json") {
		if !nativeDebtHex(evidence[name]) {
			return errors.New("APK pre-exclusion closure omits original evidence")
		}
	}
	var closed nativeDebtSourceRestoreClosed
	if err := r.decode("pre-exclusion-closed.json", &closed); err != nil {
		return err
	}
	if closed.Schema != apkDebtPublicationSchema || closed.ExecutionSHA256 != digest || closed.Action != apkDebtPreExclusionAction {
		return errors.New("APK pre-exclusion closure differs from its execution")
	}
	var review apkDebtRestorationReview
	if err := r.decode("pre-exclusion-approval.json", &review); err != nil {
		return err
	}
	original, err := apkDebtOriginal(plan)
	if err != nil {
		return err
	}
	if review.Schema != apkDebtPublicationSchema || review.ExecutionSHA256 != digest || review.PreparationSHA256 != plan.PreparationSHA256 || review.Action != apkDebtPreExclusionAction || review.Original != original || !reflect.DeepEqual(review.Evidence, evidence) {
		return errors.New("APK pre-exclusion closure differs from independently reviewed evidence")
	}
	if err := verifyAPKDebtReviewIdentities(r, review.EvidenceIdentities, evidence); err != nil {
		return err
	}
	publication, err := verifyAPKDebtPublication(r, digest, plan, false)
	if err != nil {
		return err
	}
	var intent struct {
		PlanSHA256 string `json:"plan_sha256"`
		BodySHA256 string `json:"body_sha256"`
	}
	if err := r.decode("native-gate-intent.json", &intent); err != nil {
		return err
	}
	if intent.PlanSHA256 != digest || intent.BodySHA256 != nativeDebtDigest(apkDebtGateBytes(digest)) {
		return errors.New("APK pre-exclusion gate intent changed")
	}
	if !r.absent("pre-dispatch-refused.json") {
		var event apkDebtExecutionEvent
		if err := r.decode("pre-dispatch-refused.json", &event); err != nil {
			return err
		}
		if event.Schema != apkDebtSchema || event.State != "pre-dispatch-refused" || event.PlanSHA256 != digest || event.ApprovalSHA256 != r.digest("execution-approval.json") || event.NativeHandoffSHA256 != "" || event.SourceFenceSHA256 != "" || event.LauncherReceiptSHA256 != "" || event.ObservationSHA256 != "" || event.Failure == "" || event.ProductAccepted {
			return errors.New("APK pre-exclusion refusal event has ambiguous effects")
		}
	}
	evidence["pre-exclusion-approval.json"] = r.digest("pre-exclusion-approval.json")
	for _, gate := range []struct {
		p      apkDebtGatePublication
		suffix string
	}{{publication.Dispatcher, "dispatcher"}, {publication.Hook, "gate"}} {
		retiredName := "pre-exclusion-retire-" + gate.suffix + ".json"
		absentName := "pre-exclusion-absent-" + gate.suffix + ".json"
		retiredAbsent, absentAbsent := r.absent(retiredName), r.absent(absentName)
		if retiredAbsent == absentAbsent {
			return errors.New("APK pre-exclusion closure requires exactly one positive outcome per gate")
		}
		name := retiredName
		if retiredAbsent {
			name = absentName
			var absent apkDebtAbsentGate
			if err := r.decode(name, &absent); err != nil {
				return err
			}
			if absent != (apkDebtAbsentGate{apkDebtPublicationSchema, r.digest("native-gate-publication.json"), gate.p.Name}) {
				return errors.New("APK pre-exclusion absence has unrelated publication authority")
			}
		} else {
			var retired apkDebtTerminalGateRetirement
			if err := r.decode(name, &retired); err != nil {
				return err
			}
			if retired.Schema != apkDebtSchema || retired.Name != gate.p.Name || !apkDebtSameParent(retired.Parent, gate.p.Parent) || !apkDebtMatchesPublication(retired.Original, gate.p) || !apkDebtQuarantineName(retired.Quarantine) {
				return errors.New("APK pre-exclusion retirement has unrelated inode authority")
			}
		}
		evidence[name] = r.digest(name)
	}
	if !reflect.DeepEqual(evidence, closed.Records) {
		return errors.New("APK pre-exclusion closure does not bind every original and outcome record")
	}
	for name, info := range identities {
		mode := os.FileMode(0600)
		if name == "candidate-helper" {
			mode = 0700
		}
		sum, current, err := apkDebtHashBackup(r.root, name, mode, r.uid, r.gid)
		if err != nil || sum != evidence[name] || !nativeDebtSameStat(info, current) {
			return errors.New("APK pre-exclusion original evidence changed before admission")
		}
	}
	for name, info := range identities {
		current, err := r.root.Lstat(name)
		if err != nil || !nativeDebtSameStat(info, current) {
			return errors.New("APK pre-exclusion evidence name changed after hashing")
		}
	}
	confirmed, err := apkDebtNames(r.root, 64)
	if err != nil || !slices.Equal(names, confirmed) {
		return errors.New("APK pre-exclusion complete journal membership changed")
	}
	return r.revalidate()
}
func apkDebtQuarantineName(name string) bool {
	prefix := ".syswarden-apk-retired-"
	return strings.HasPrefix(name, prefix) && len(name) == len(prefix)+32 && strings.Trim(strings.TrimPrefix(name, prefix), "0123456789abcdef") == ""
}

func verifyAPKDebtReviewIdentities(r *apkDebtReader, approved map[string]nativeDebtFileIdentity, evidence map[string]string) error {
	expected := map[string]nativeDebtFileIdentity{}
	for name := range evidence {
		info, err := r.root.Lstat(name)
		if err != nil {
			return err
		}
		identity, err := apkDebtIdentity(info)
		if err != nil {
			return err
		}
		expected[name] = identity
	}
	for _, name := range []string{"original-runtime", "native-handoff.sock"} {
		info, err := r.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		identity, err := apkDebtIdentity(info)
		if err != nil {
			return err
		}
		expected[name] = identity
	}
	if !reflect.DeepEqual(approved, expected) {
		return errors.New("APK recovery review named identities differ from independent approval")
	}
	return nil
}
