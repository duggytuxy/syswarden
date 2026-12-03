//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	FirstHookIntentSchema         = "syswarden-apk-preparation-retirement-intent/v2"
	FirstHookCommitSchema         = "syswarden-apk-preparation-retirement-commit/v2"
	EmptyRepositoriesIntentSchema = "syswarden-apk-preparation-retirement-intent/v3"
	EmptyRepositoriesCommitSchema = "syswarden-apk-preparation-retirement-commit/v3"
	FirstHookOutcome              = "first-hook-held-exact-restoration-archived"
	firstHookPurpose              = "absent-service-image-fence-first-hook-stop-and-exact-restoration"
	firstHookRoot                 = "/run/syswarden-apk-removal-first-hook-v1"
	firstHookGate                 = "etc/apk/commit_hooks.d/00-syswarden-removal-v1"
)

// Select the complete wire generation from the catalog intent before reading
// the chain. A producer identifier inside a receipt cannot select a decoder.
type firstHookGeneration struct {
	journalVersion string
	hookVersion    string
	producer       string
	commit         string
}

func firstHookProfile(intentSchema string) (firstHookGeneration, bool) {
	switch intentSchema {
	case FirstHookIntentSchema:
		return firstHookGeneration{"v2", "v1", "original-supervisor-fd3-interpreter-and-abort/v1", FirstHookCommitSchema}, true
	case EmptyRepositoriesIntentSchema:
		return firstHookGeneration{"v3", "v2", "original-supervisor-fd3-interpreter-fd8-empty-repositories-and-abort/v2", EmptyRepositoriesCommitSchema}, true
	default:
		return firstHookGeneration{}, false
	}
}

func (g firstHookGeneration) journal(kind string) string {
	return "syswarden-apk-removal-preparation-" + kind + "/" + g.journalVersion
}

func (g firstHookGeneration) hook(kind string) string {
	return "syswarden-apk-removal-first-hook-" + kind + "/" + g.hookVersion
}

func (g firstHookGeneration) hasRepositories() bool {
	return g.commit == EmptyRepositoriesCommitSchema
}

type firstHookRepositoryBinding struct {
	Descriptor int      `json:"descriptor"`
	Identity   Identity `json:"identity"`
	SHA256     string   `json:"sha256"`
	Seals      int      `json:"seals"`
}

func (b firstHookRepositoryBinding) valid() bool {
	id := b.Identity
	const seals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_EXEC
	return b.Descriptor == 8 && id.Device != 0 && id.Inode != 0 && id.Mode == 0100400 &&
		id.UID == 0 && id.GID == 0 && id.Links == 0 && id.Size == 0 && id.ModifiedSec >= 0 && id.ChangedSec >= 0 &&
		validTime(id) && b.SHA256 == Digest(nil) && b.Seals == seals
}

func (b firstHookRepositoryBinding) aliases(id Identity) bool {
	return b.Identity.Device == id.Device && b.Identity.Inode == id.Inode
}

// The producer recognizes these exact public product hook implementations.
// A source update must deliberately update this prospective reader allowlist.
const firstHookHistoricalRecoverySHA256 = "c38eb138669360b3d664cc97c390ef5852964be64bc55991b5f664e586084522"
const firstHookCurrentRecoverySHA256 = "3bbcf99328b042cdd1cdd632eeee5603245d9a067e85828b7d9022849585680d"

func firstHookRecognizedRecovery(raw []byte) bool {
	digest := Digest(raw)
	return digest == firstHookHistoricalRecoverySHA256 || digest == firstHookCurrentRecoverySHA256
}

// These separate prospective projections cannot reinterpret historical v1
// receipts. A valid held record describes data, never abort, ACK or ownership.
type firstHookHostEntry struct {
	Path       string   `json:"path"`
	Identity   Identity `json:"identity"`
	Absent     bool     `json:"absent,omitempty"`
	LinkTarget string   `json:"link_target,omitempty"`
	Content    []byte   `json:"content,omitempty"`
}
type firstHookHooks struct {
	Entries []firstHookHostEntry `json:"entries"`
}
type firstHookScopeFields struct {
	Producer         string         `json:"producer"`
	GatePath         string         `json:"gate_path"`
	SourceDescriptor int            `json:"source_descriptor"`
	NativeArguments  []string       `json:"native_arguments"`
	Hooks            firstHookHooks `json:"hooks"`
	AbortOnly        bool           `json:"abort_only"`
}
type firstHookScope struct {
	archivedScope
	FirstHook *firstHookScopeFields `json:"first_hook,omitempty"`
}
type firstHookIntent struct {
	Schema            string                      `json:"schema"`
	Challenge         string                      `json:"challenge"`
	ScopeSHA256       string                      `json:"scope_sha256"`
	SnapshotSHA256    string                      `json:"snapshot_sha256"`
	Keeper            archivedProcess             `json:"keeper"`
	Supervisor        archivedProcess             `json:"supervisor"`
	Native            archivedProcess             `json:"native"`
	GatePath          string                      `json:"gate_path"`
	GateContent       []byte                      `json:"gate_content"`
	BindingPath       string                      `json:"binding_path"`
	SocketPath        string                      `json:"socket_path"`
	HooksBeforeSHA256 string                      `json:"hooks_before_sha256"`
	DeadlineBootNano  int64                       `json:"deadline_boot_nano"`
	Repositories      *firstHookRepositoryBinding `json:"repositories,omitempty"`
}
type firstHookLock struct {
	Schema  string               `json:"schema"`
	Parents []firstHookHostEntry `json:"parents"`
	Lock    Identity             `json:"lock"`
}
type firstHookPlan struct {
	Original       archivedSnapshotBinding     `json:"original"`
	SnapshotSHA256 string                      `json:"snapshot_sha256"`
	Supervisor     archivedProcess             `json:"supervisor"`
	Native         archivedProcess             `json:"native"`
	Helper         image                       `json:"helper"`
	Lock           firstHookLock               `json:"lock"`
	Gate           firstHookHostEntry          `json:"gate"`
	Hooks          firstHookHooks              `json:"hooks"`
	Warnings       []string                    `json:"warnings"`
	RuntimeSHA256  string                      `json:"runtime_sha256,omitempty"`
	StartupSHA256  string                      `json:"startup_sha256,omitempty"`
	Repositories   *firstHookRepositoryBinding `json:"repositories,omitempty"`
}
type firstHookBinding struct {
	Schema       string          `json:"schema"`
	Intent       firstHookIntent `json:"intent"`
	IntentSHA256 string          `json:"intent_sha256"`
	Plan         firstHookPlan   `json:"plan"`
	PlanSHA256   string          `json:"plan_sha256"`
}
type firstHookPacket struct {
	Schema        string `json:"schema"`
	PlanSHA256    string `json:"plan_sha256"`
	HandoffSHA256 string `json:"handoff_sha256"`
	Phase         string `json:"phase"`
	Status        string `json:"status"`
}
type firstHookPeer struct {
	Request    firstHookPacket `json:"request"`
	Supervisor archivedProcess `json:"supervisor"`
	Native     archivedProcess `json:"native"`
	Helper     archivedProcess `json:"helper"`
}
type firstHookDescriptor struct {
	Native       archivedProcess `json:"native"`
	Descriptor   string          `json:"descriptor"`
	Lock         Identity        `json:"lock"`
	MountID      uint64          `json:"mount_id"`
	KernelDevice string          `json:"kernel_device"`
	InfoSHA256   string          `json:"info_sha256"`
}
type firstHookState struct {
	Native         archivedProcess     `json:"native"`
	Supervisor     archivedProcess     `json:"supervisor"`
	Lock           Identity            `json:"lock"`
	DescriptorLock firstHookDescriptor `json:"descriptor_lock"`
	WorldSHA256    string              `json:"world_sha256"`
	DatabaseSHA256 string              `json:"database_sha256"`
}
type firstHookOutput struct {
	Native archivedProcess `json:"native"`
	Output Identity        `json:"output"`
	SHA256 string          `json:"sha256"`
}
type firstHookSummary struct {
	PackageName  string `json:"package_name"`
	Version      string `json:"version"`
	OutputSHA256 string `json:"output_sha256"`
}
type firstHookObservation struct {
	PlanSHA256   string                      `json:"plan_sha256"`
	Peer         firstHookPeer               `json:"peer"`
	State        firstHookState              `json:"state"`
	Output       firstHookOutput             `json:"output"`
	Summary      firstHookSummary            `json:"summary"`
	HooksSHA256  string                      `json:"hooks_sha256"`
	Repositories *firstHookRepositoryBinding `json:"repositories,omitempty"`
}
type firstHookHeld struct {
	Schema        string               `json:"schema"`
	Binding       firstHookBinding     `json:"binding"`
	HandoffSHA256 string               `json:"handoff_sha256"`
	Observation   firstHookObservation `json:"observation"`
}
type firstHookRequest struct {
	archivedRequest
	FirstHookIntent *firstHookIntent `json:"first_hook_intent,omitempty"`
	FirstHookHeld   *firstHookHeld   `json:"first_hook_held,omitempty"`
}
type firstHookReceipt struct {
	Schema               string                      `json:"schema"`
	Transaction          string                      `json:"transaction"`
	Sequence             uint64                      `json:"sequence"`
	PreviousSHA256       string                      `json:"previous_sha256"`
	ScopeSHA256          string                      `json:"scope_sha256"`
	Original             archivedOriginal            `json:"original_snapshot"`
	OriginalRepositories *firstHookRepositoryBinding `json:"original_repositories,omitempty"`
	Request              firstHookRequest            `json:"request"`
	TerminalRestoration  bool                        `json:"terminal_restoration"`
	NativeResume         bool                        `json:"native_resume"`
	PackageErase         bool                        `json:"package_erase"`
	HookAcknowledgment   bool                        `json:"hook_acknowledgment"`
}

func firstHookDigest(value any) string {
	raw, err := CanonicalBytes(value)
	if err != nil {
		return ""
	}
	return Digest(raw)
}
func firstHookDirectory(e firstHookHostEntry) bool {
	id := e.Identity
	return !e.Absent && e.LinkTarget == "" && len(e.Content) == 0 && id.Device != 0 && id.Inode != 0 && id.Links > 0 && id.Mode&syscall.S_IFMT == syscall.S_IFDIR && id.Mode&0022 == 0 && id.UID == 0 && id.GID == 0 && validTime(id)
}
func validateFirstHookScope(s firstHookScope, g firstHookGeneration) error {
	h := s.FirstHook
	args := []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache"}
	if g.hasRepositories() {
		args = append(args, "--repositories-file=/proc/self/fd/8")
	}
	args = append(args, "--uvol-manager=none", "--interactive", "-v", "del", s.Selected.PackageName)
	if s.Schema != g.journal("scope") || s.Purpose != firstHookPurpose || !s.NativeResume || s.PackageErase || s.HookAcknowledgment || h == nil || h.Producer != g.producer || h.GatePath != firstHookGate || h.SourceDescriptor != 3 || !h.AbortOnly || !reflect.DeepEqual(h.NativeArguments, args) {
		return errors.New("APK first-hook archive differs from the selected producer scope")
	}
	required := map[string]bool{".": false, "etc": false, "etc/apk": false, "lib": false, "lib/apk": false, "etc/apk/commit_hooks.d": false, "lib/apk/commit_hooks.d": false}
	if len(h.Hooks.Entries) < 7 || len(h.Hooks.Entries) > 8 {
		return errors.New("APK first-hook original inventory is incomplete")
	}
	previous := ""
	for _, e := range h.Hooks.Entries {
		if e.Path <= previous {
			return errors.New("APK first-hook inventory is not unique and ordered")
		}
		previous = e.Path
		if _, ok := required[e.Path]; ok {
			required[e.Path] = true
			if e.Path == "lib/apk/commit_hooks.d" && e.Absent && e.Identity == (Identity{}) && e.LinkTarget == "" && len(e.Content) == 0 {
				continue
			}
			if !firstHookDirectory(e) {
				return errors.New("APK first-hook ancestry is not an existing protected directory")
			}
		} else if e.Path != "etc/apk/commit_hooks.d/syswarden-recovery" || e.Absent || e.LinkTarget != "" || len(e.Content) == 0 || len(e.Content) > 8192 || !firstHookRecognizedRecovery(e.Content) || e.Identity.Mode != 0100755 || e.Identity.Size != int64(len(e.Content)) || !validFile(image{e.Identity, Digest(e.Content)}) {
			return errors.New("APK first-hook inventory includes an unsupported object")
		}
	}
	for _, present := range required {
		if !present {
			return errors.New("APK first-hook inventory omits an original ancestor")
		}
	}
	return nil
}
func validateFirstHookIntent(h firstHookIntent, s firstHookScope, p archivedInvocation, o archivedOriginal, scopeSHA string, repositories *firstHookRepositoryBinding, g firstHookGeneration) error {
	content := []byte(fmt.Sprintf("#!/proc/%d/fd/3 internal-apk-removal-first-hook\n# binding: %s/binding.json\n", o.Supervisor.PID, firstHookRoot))
	if h.Schema != g.hook("intent") || !reflect.DeepEqual(h.Repositories, repositories) || !hashPattern.MatchString(h.Challenge) || h.ScopeSHA256 != scopeSHA || h.SnapshotSHA256 != o.SnapshotSHA256 || h.Keeper != o.Keeper || h.Supervisor != o.Supervisor || h.Native != o.Native || h.GatePath != firstHookGate || !bytes.Equal(h.GateContent, content) || h.BindingPath != firstHookRoot+"/binding.json" || h.SocketPath != firstHookRoot+"/hook.sock" || h.HooksBeforeSHA256 != firstHookDigest(s.FirstHook.Hooks) || h.DeadlineBootNano != p.DeadlineBootNano {
		return errors.New("APK first-hook intent replaced original scope, processes or deadline")
	}
	return nil
}
func validateFirstHookHeld(h firstHookHeld, intent firstHookIntent, s firstHookScope, invocation archivedInvocation, o archivedOriginal, g firstHookGeneration) error {
	b, p, ob := h.Binding, h.Binding.Plan, h.Observation
	if h.Schema != g.hook("held") || b.Schema != g.hook("binding") || !reflect.DeepEqual(b.Intent, intent) || b.IntentSHA256 != firstHookDigest(intent) || b.PlanSHA256 != firstHookDigest(p) || h.HandoffSHA256 != firstHookDigest(b) || ob.PlanSHA256 != b.PlanSHA256 || ob.HooksSHA256 != firstHookDigest(p.Hooks) {
		return errors.New("APK first-hook held record lost its exact intent, plan or handoff")
	}
	if !reflect.DeepEqual(p.Repositories, intent.Repositories) || !reflect.DeepEqual(ob.Repositories, intent.Repositories) {
		return errors.New("APK first-hook plan or observation changed the original repositories descriptor")
	}
	if g.hasRepositories() && (p.Repositories == nil || p.Warnings == nil || len(p.Warnings) != 0 || p.Repositories.aliases(p.Lock.Lock) || p.Repositories.aliases(ob.Output.Output)) {
		return errors.New("APK first-hook empty repositories plan contains warnings or aliases another retained object")
	}
	if p.Original != o.Binding || p.SnapshotSHA256 != o.SnapshotSHA256 || p.Supervisor != o.Supervisor || p.Native != o.Native || p.Helper != o.Keeper.Executable || p.RuntimeSHA256 != firstHookDigest(s.Runtime) || !hashPattern.MatchString(p.StartupSHA256) {
		return errors.New("APK first-hook plan replaced original source, runtime or process bindings")
	}
	if p.Lock.Schema != "syswarden-apk-database-lock/v1" || len(p.Lock.Parents) != 4 {
		return errors.New("APK first-hook lock ancestry is incomplete")
	}
	for i, e := range p.Lock.Parents {
		if e.Path != []string{".", "lib", "lib/apk", "lib/apk/db"}[i] || !firstHookDirectory(e) {
			return errors.New("APK first-hook lock ancestry changed")
		}
	}
	for _, parent := range p.Lock.Parents[:3] {
		for _, original := range s.FirstHook.Hooks.Entries {
			if original.Path == parent.Path && !reflect.DeepEqual(original, parent) {
				return errors.New("APK first-hook lock and hook ancestry disagree")
			}
		}
	}
	lock := p.Lock.Lock
	if lock.Device == 0 || lock.Inode == 0 || lock.Mode != 0100600 || lock.UID != 0 || lock.GID != 0 || lock.Links != 1 || lock.Size != 0 || !validTime(lock) {
		return errors.New("APK first-hook lock object is malformed")
	}
	gate := p.Gate
	if gate.Path != firstHookGate || gate.Absent || gate.LinkTarget != "" || !bytes.Equal(gate.Content, intent.GateContent) || gate.Identity.Mode != 0100755 || gate.Identity.Size != int64(len(gate.Content)) || !validFile(image{gate.Identity, Digest(gate.Content)}) {
		return errors.New("APK first-hook gate is not the original fixed interpreter")
	}
	if len(p.Hooks.Entries) != len(s.FirstHook.Hooks.Entries)+1 {
		return errors.New("APK first-hook published inventory changed membership")
	}
	originals := map[string]firstHookHostEntry{}
	for _, e := range s.FirstHook.Hooks.Entries {
		originals[e.Path] = e
	}
	previous := ""
	found := false
	for _, e := range p.Hooks.Entries {
		if e.Path <= previous {
			return errors.New("APK first-hook published inventory is not unique and ordered")
		}
		previous = e.Path
		if e.Path == firstHookGate {
			if found || !reflect.DeepEqual(e, gate) {
				return errors.New("APK first-hook published gate differs")
			}
			found = true
			continue
		}
		original, ok := originals[e.Path]
		if !ok {
			return errors.New("APK first-hook published inventory adds an unrelated entry")
		}
		compared := e
		if e.Path == "etc/apk/commit_hooks.d" {
			if !firstHookDirectory(e) {
				return errors.New("APK first-hook parent is no longer protected")
			}
			compared.Identity.Size = original.Identity.Size
			compared.Identity.ModifiedSec = original.Identity.ModifiedSec
			compared.Identity.ModifiedNS = original.Identity.ModifiedNS
			compared.Identity.ChangedSec = original.Identity.ChangedSec
			compared.Identity.ChangedNS = original.Identity.ChangedNS
		}
		if !reflect.DeepEqual(compared, original) {
			return errors.New("APK first-hook publication changed unrelated inventory")
		}
	}
	if !found || len(p.Warnings) > 64 {
		return errors.New("APK first-hook gate or bounded warnings are unavailable")
	}
	warnings := map[string]bool{}
	for _, warning := range p.Warnings {
		if !strings.HasPrefix(warning, "WARNING: ") || len(warning) > 4096 || strings.ContainsAny(warning, "\r\n\x00\x1b") || warnings[warning] {
			return errors.New("APK first-hook warning record is not exact and bounded")
		}
		warnings[warning] = true
	}
	peer := ob.Peer
	packet := peer.Request
	if packet.Schema != "syswarden-apk-removal-hook-observation/v1" || packet.PlanSHA256 != b.PlanSHA256 || packet.HandoffSHA256 != h.HandoffSHA256 || packet.Phase != "pre-commit" || packet.Status != "request" || peer.Supervisor != o.Supervisor || peer.Native != o.Native || !validProcess(peer.Helper) || peer.Helper.ParentPID != o.Native.PID || peer.Helper.Executable != p.Helper {
		return errors.New("APK first-hook peer is not the bound original helper request")
	}
	for _, process := range []archivedProcess{invocation.Creator, o.Keeper, o.Supervisor, o.Native} {
		if peer.Helper.PID == process.PID {
			return errors.New("APK first-hook helper aliases an original process")
		}
	}
	state := ob.State
	fd := state.DescriptorLock
	descriptor, err := strconv.ParseUint(fd.Descriptor, 10, 31)
	device := strings.Split(fd.KernelDevice, ":")
	deviceFields := 3
	if g.hasRepositories() {
		// The v3 writer records only the kernel superblock major and minor.
		// On Btrfs these can differ from the stat device bound by fd.Lock.
		deviceFields = 2
	}
	if err != nil || g.hasRepositories() && (descriptor < 3 || descriptor > 255 || descriptor == 8) || strconv.FormatUint(descriptor, 10) != fd.Descriptor || len(device) != deviceFields {
		return errors.New("APK first-hook descriptor binding is malformed")
	}
	for _, part := range device[:2] {
		number, err := strconv.ParseUint(part, 16, 32)
		if len(part) < 2 || len(part) > 8 || err != nil || g.hasRepositories() && fmt.Sprintf("%02x", number) != part {
			return errors.New("APK first-hook kernel device is malformed")
		}
	}
	if !g.hasRepositories() && device[2] != strconv.FormatUint(lock.Inode, 10) {
		return errors.New("APK first-hook observation replaced original database, lock or descriptor")
	}
	if state.Native != o.Native || state.Supervisor != o.Supervisor || state.Lock != lock || state.WorldSHA256 != s.World.SHA256 || state.DatabaseSHA256 != s.Database.SHA256 || fd.Native != o.Native || fd.Lock != lock || fd.MountID == 0 || !hashPattern.MatchString(fd.InfoSHA256) {
		return errors.New("APK first-hook observation replaced original database, lock or descriptor")
	}
	output := ob.Output
	if output.Native != o.Native || !firstHookAnonymousOutput(output.Output, output.SHA256) || ob.Summary.PackageName != s.Selected.PackageName || ob.Summary.OutputSHA256 != output.SHA256 || !firstHookNativeVersion(ob.Summary.Version, s.Selected) {
		return errors.New("APK first-hook output and summary lack their original selection binding")
	}
	return nil
}

// Anonymous diagnostic bytes are a distinct prospective data profile. The
// generic named-file validator and all historical decoders remain unchanged.
func firstHookAnonymousOutput(id Identity, digest string) bool {
	return id.Device != 0 && id.Inode != 0 && id.Mode == 0100600 && id.UID == 0 && id.GID == 0 && id.Links == 0 && id.Size > 0 && id.Size <= 1<<20 && validTime(id) && hashPattern.MatchString(digest)
}

func firstHookNativeVersion(raw string, selected archivedSelected) bool {
	version, revision, ok := strings.Cut(raw, "-r")
	if !ok && selected.PackageName == "syswarden" && strings.HasPrefix(raw, "4.") {
		revision = "0"
		ok = true
	}
	if !ok || revision == "" || len(revision) > 1 && revision[0] == '0' {
		return false
	}
	for _, c := range revision {
		if c < '0' || c > '9' {
			return false
		}
	}
	if !strings.HasPrefix(version, "4.") && revision != "0" {
		return false
	}
	parts := strings.Split(version, ".")
	if selected.PackageName == "syswarden" && len(parts) == 3 && parts[0] == "4" && len(parts[1]) == 1 {
		version = "4.0" + parts[1] + "." + parts[2]
	}
	return validSelected(selected) && "v"+version == selected.InstalledVersion && (selected.PackageName != "syswarden-base" || !strings.HasPrefix(version, "4."))
}

// Ordinary startup requires both finite first-hook names to be absent even if
// a held catalog is complete. Held inspection deliberately does not call this.
func (r *reader) firstHookAbsent(host *directory) error {
	for _, parts := range [][]string{{"run", "syswarden-apk-removal-first-hook-v1"}, {"etc", "apk", "commit_hooks.d", "00-syswarden-removal-v1"}} {
		d := host
		for i, name := range parts {
			if i == len(parts)-1 {
				if err := absent(d.root, name); err != nil {
					return errors.New("APK preparation retains a first-hook gate or owner namespace")
				}
				parent, entry := d, name
				r.checks = append(r.checks, func() error { return absent(parent.root, entry) })
				break
			}
			next, err := r.openDirectory(d, name, 0)
			if errors.Is(err, os.ErrNotExist) {
				parent, entry := d, name
				r.checks = append(r.checks, func() error { return absent(parent.root, entry) })
				break
			}
			if err != nil {
				return err
			}
			d = next
		}
	}
	return nil
}

func validateFirstHookArchiveChain(intent Intent, head []byte, receipts [][]byte) error {
	g, ok := firstHookProfile(intent.Schema)
	if !ok || intent.PrefixCount != 0 {
		return errors.New("APK first-hook archive cannot reinterpret a historical profile")
	}
	if len(head) == 0 || head[len(head)-1] != '\n' || len(receipts) != 16 {
		return errors.New("APK retired absent-image chain is incomplete")
	}
	lines := bytes.Split(head[:len(head)-1], []byte{'\n'})
	if len(lines) != len(receipts) {
		return errors.New("APK archived head count differs from its immutable receipts")
	}
	operations := []string{"intent", "fence-intent", "fenced", "fence-intent", "fenced", "fence-intent", "fenced", "first-hook-intent", "first-hook-held", "restore-intent", "restored", "restore-intent", "restored", "restore-intent", "restored", "terminal"}
	indices := []int{-1, 0, 0, 1, 1, 2, 2, -1, -1, 2, 2, 1, 1, 0, 0, -1}
	previous := ""
	challenges := map[string]bool{}
	var original archivedOriginal
	var originalRepositories *firstHookRepositoryBinding
	var scope firstHookScope
	var invocation archivedInvocation
	var hookIntent firstHookIntent
	var images [3]image
	for i, raw := range receipts {
		var h archivedHead
		var receipt firstHookReceipt
		if err := errors.Join(canonical(append(append([]byte(nil), lines[i]...), '\n'), &h), canonical(raw, &receipt)); err != nil {
			return err
		}
		sequence := uint64(i + 1)
		sum := Digest(raw)
		if h.Schema != g.journal("head") || h.Transaction != intent.Transaction || h.Sequence != sequence || h.PreviousSHA256 != previous || h.ReceiptSHA256 != sum {
			return errors.New("APK retired preparation head was detached, truncated or replayed")
		}
		request := receipt.Request
		if receipt.Schema != g.journal("receipt") || receipt.Transaction != intent.Transaction || receipt.Sequence != sequence || receipt.PreviousSHA256 != previous || receipt.ScopeSHA256 != intent.ScopeSHA256 || receipt.TerminalRestoration != (i == 15) || receipt.NativeResume != (i >= 8) || receipt.PackageErase || receipt.HookAcknowledgment {
			return errors.New("APK retired preparation receipt exceeds the exact restoration scope")
		}
		if request.Schema != g.journal("request") || request.Sequence != sequence || request.PreviousSHA256 != previous || request.Operation != operations[i] || request.Index != indices[i] || !hashPattern.MatchString(request.Challenge) || challenges[request.Challenge] || len(request.Manager) != 0 || (request.FirstHookIntent != nil) != (i == 7) || (request.FirstHookHeld != nil) != (i == 8) {
			return errors.New("APK retired preparation operation is duplicated, reordered or includes manager effects")
		}
		challenges[request.Challenge] = true
		if i == 0 {
			if request.Invocation == nil || len(request.Scope) == 0 || request.Image != nil {
				return errors.New("APK retired preparation lacks its original complete intent")
			}
			original = receipt.Original
			originalRepositories = receipt.OriginalRepositories
			if (originalRepositories != nil) != g.hasRepositories() || originalRepositories != nil && (!originalRepositories.valid() || originalRepositories.aliases(original.SnapshotIdentity)) {
				return errors.New("APK first-hook original repositories do not match the catalog generation")
			}
			if err := canonical(append(append([]byte(nil), request.Scope...), '\n'), &scope); err != nil {
				return err
			}
			if Digest(append(append([]byte(nil), request.Scope...), '\n')) != intent.ScopeSHA256 {
				return errors.New("APK first-hook scope digest differs")
			}
			if err := validateFirstHookScope(scope, g); err != nil {
				return err
			}
			invocation = *request.Invocation
			if err := validateBindings(scope.archivedScope, invocation, receipt.Original, intent.ScopeSHA256); err != nil {
				return err
			}

			paths := []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"}
			for n, item := range scope.Images {
				id := item.Original.Identity
				if item.Path != paths[n] || item.FencedMode != 0100640 || id.Mode != 0100750 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size <= 0 || !validTime(id) || !hashPattern.MatchString(item.Original.SHA256) {
					return errors.New("APK retired image intent differs from the fixed original image profile")
				}
				images[n] = item.Original
			}
		} else {
			if request.Invocation != nil || len(request.Scope) != 0 || receipt.Original != original || !reflect.DeepEqual(originalRepositories, receipt.OriginalRepositories) {
				return errors.New("APK retired progress replaced its original invocation or snapshot")
			}
			if i == 7 || i == 8 {
				if request.Image != nil {
					return errors.New("APK first-hook phase repeats an image effect")
				}
				if i == 7 {
					hookIntent = *request.FirstHookIntent
					if err := validateFirstHookIntent(hookIntent, scope, invocation, original, intent.ScopeSHA256, originalRepositories, g); err != nil {
						return err
					}
				} else if err := validateFirstHookHeld(*request.FirstHookHeld, hookIntent, scope, invocation, original, g); err != nil {
					return err
				}
			} else if i == 15 {
				if request.Image != nil {
					return errors.New("APK retirement terminal repeats an image effect")
				}
			} else {
				if request.Image == nil {
					return errors.New("APK retirement image observation is missing")
				}
				index := request.Index
				actual := *request.Image
				if request.Operation == "fence-intent" || request.Operation == "restore-intent" {
					if actual != images[index] {
						return errors.New("APK retired effect intent differs from the preceding physical image")
					}
				} else {
					mode := scope.Images[index].FencedMode
					if request.Operation == "restored" {
						mode = scope.Images[index].Original.Identity.Mode
					}
					compared := actual
					compared.Identity.Mode = images[index].Identity.Mode
					compared.Identity.ChangedSec = images[index].Identity.ChangedSec
					compared.Identity.ChangedNS = images[index].Identity.ChangedNS
					if actual.Identity.Mode != mode || !validTime(actual.Identity) || compared != images[index] {
						return errors.New("APK retired effect changed more than the exact original mode and change time")
					}
					images[index] = actual
				}
			}
		}
		previous = sum
	}
	if previous != intent.TerminalReceiptSHA256 {
		return errors.New("APK retirement terminal receipt differs from the catalog intent")
	}
	return nil
}
