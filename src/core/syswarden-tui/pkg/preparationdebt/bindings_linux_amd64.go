//go:build linux && amd64

package preparationdebt

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Strict data shapes mirror source27. They never reconstruct live ownership.
type archivedSelected struct {
	PackageName      string
	InstalledVersion string
	APKChecksum      string
}

type archivedProcess struct {
	PID        int    `json:"pid"`
	ParentPID  int    `json:"parent_pid"`
	Start      uint64 `json:"start"`
	Executable image  `json:"executable"`
}

type archivedSnapshotBinding struct {
	Selected   archivedSelected `json:"selected"`
	BootID     string           `json:"boot_id"`
	PID        int              `json:"pid"`
	StartTicks uint64           `json:"start_ticks"`
	CLISHA256  string           `json:"cli_sha256"`
}

type archivedOriginal struct {
	Schema             string                  `json:"schema"`
	Challenge          string                  `json:"challenge"`
	BootstrapChallenge string                  `json:"bootstrap_challenge"`
	StopChallenge      string                  `json:"stop_challenge"`
	Keeper             archivedProcess         `json:"keeper"`
	Supervisor         archivedProcess         `json:"supervisor"`
	Native             archivedProcess         `json:"native"`
	StopSequence       uint64                  `json:"stop_sequence"`
	Binding            archivedSnapshotBinding `json:"binding"`
	SnapshotSHA256     string                  `json:"snapshot_sha256"`
	SnapshotIdentity   Identity                `json:"snapshot_identity"`
}

type archivedInvocation struct {
	Schema           string           `json:"schema"`
	Operation        string           `json:"operation"`
	Approval         string           `json:"approval_sha256,omitempty"`
	Challenge        string           `json:"challenge"`
	BootID           string           `json:"boot_id"`
	Creator          archivedProcess  `json:"creator"`
	Selected         archivedSelected `json:"selected"`
	Version          string           `json:"version"`
	ManifestSHA256   string           `json:"manifest_sha256"`
	SignatureSHA256  string           `json:"signature_sha256"`
	ArchiveSHA256    string           `json:"archive_sha256"`
	CLISHA256        string           `json:"cli_sha256"`
	DeadlineBootNano int64            `json:"deadline_boot_nano"`
}

type archivedRuntime struct {
	Path string `json:"path"`
	File image  `json:"file"`
}

type archivedPayload struct {
	Path            string   `json:"path"`
	Identity        Identity `json:"identity"`
	SHA256          string   `json:"sha256"`
	NativeSHA1      string   `json:"native_sha1"`
	NativeSHA256160 string   `json:"native_sha256_160"`
}

type archivedServiceInput struct {
	Path             string   `json:"path"`
	Kind             string   `json:"kind"`
	Identity         Identity `json:"identity"`
	ContentSHA256    string   `json:"content_sha256"`
	AttributesSHA256 string   `json:"attributes_sha256,omitempty"`
}

type archivedServices struct {
	EngineSHA256 string                 `json:"engine_sha256"`
	Inputs       []archivedServiceInput `json:"inputs"`
}

var bootPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.[0-9]{2}\.(0|[1-9][0-9]*)$`)

var runtimeProfile = []struct {
	path string
	size int64
	sha  string
}{
	{"/lib/ld-musl-x86_64.so.1", 670312, "095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5"},
	{"/sbin/apk", 115096, "80ac076736f35434f0df4a041578ec8f760eb545a71424fd6b6e1403a8a65312"},
	{"/usr/lib/libapk.so.3.0.0", 277184, "12a612195b5c7918ff48fa2aa84753025be7167f57d055353a81d338d3f1ae13"},
	{"/usr/lib/libcrypto.so.3", 4993808, "bb2d86be6845456696f90f0948b6de6369f66612b7cf3ffa755e664436fdbc88"},
	{"/usr/lib/libssl.so.3", 843640, "ed8d30405217b3904a8df9ac311002d0ae43df516e60c5b3a8a998eda68ee340"},
	{"/usr/lib/libz.so.1.3.2", 108376, "ecc8b9dfc45eb7fa29b410ffaca6257873890de53b80fe91735737b49067c5f2"},
}

func validVersion(value string) bool {
	if !versionPattern.MatchString(value) {
		return false
	}
	parts := strings.Split(value[1:], ".")
	var numbers [3]int64
	for i, part := range parts {
		n, err := strconv.ParseInt(part, 10, 31)
		if err != nil {
			return false
		}
		numbers[i] = n
	}
	return numbers[0] > 4 || numbers[0] == 4 && (numbers[1] > 2 || numbers[1] == 2 && numbers[2] >= 9)
}
func validSelected(s archivedSelected) bool {
	return (s.PackageName == "syswarden" || s.PackageName == "syswarden-base") && validVersion(s.InstalledVersion) && validNativeChecksum(s.APKChecksum)
}
func validNativeChecksum(value string) bool {
	if !strings.HasPrefix(value, "Q1") {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(value, "Q1"))
	return err == nil && len(raw) == 20 && "Q1"+base64.StdEncoding.EncodeToString(raw) == value
}
func validTime(id Identity) bool {
	return id.ModifiedNS >= 0 && id.ModifiedNS < 1_000_000_000 && id.ChangedNS >= 0 && id.ChangedNS < 1_000_000_000
}
func validFile(file image) bool {
	id := file.Identity
	return id.Device != 0 && id.Inode != 0 && id.Mode&syscall.S_IFMT == syscall.S_IFREG && id.Mode&0022 == 0 && id.UID == 0 && id.GID == 0 && id.Links == 1 && id.Size > 0 && id.Size <= 64<<20 && validTime(id) && hashPattern.MatchString(file.SHA256)
}
func validProcess(p archivedProcess) bool {
	return p.PID > 1 && p.PID <= 1<<31-1 && p.ParentPID > 0 && p.ParentPID <= 1<<31-1 && p.PID != p.ParentPID && p.Start > 0 && validFile(p.Executable)
}

func validateBindings(s archivedScope, p archivedInvocation, o archivedOriginal, scopeSHA string) error {
	if !bootPattern.MatchString(s.BootID) || s.BootID == "00000000-0000-0000-0000-000000000000" || !validSelected(s.Selected) || s.SourceVersion != s.Selected.InstalledVersion || !hashPattern.MatchString(s.ManifestSHA256) || !hashPattern.MatchString(s.SignatureSHA256) || !hashPattern.MatchString(s.ArchiveSHA256) || !hashPattern.MatchString(s.ActivationAbsence) {
		return errors.New("APK retired scope lacks its exact original source and selection")
	}
	if len(s.Images) != 3 || p.Schema != "syswarden-apk-removal-preparation-invocation/v1" || p.Operation != "apply" || p.Approval != scopeSHA || !hashPattern.MatchString(p.Challenge) || p.BootID != s.BootID || p.Selected != s.Selected || p.Version != s.SourceVersion || p.ManifestSHA256 != s.ManifestSHA256 || p.SignatureSHA256 != s.SignatureSHA256 || p.ArchiveSHA256 != s.ArchiveSHA256 || p.CLISHA256 != s.Images[0].Original.SHA256 || p.Creator.Executable != s.Images[0].Original || !validProcess(p.Creator) || p.DeadlineBootNano <= 0 {
		return errors.New("APK retired invocation does not bind its approved scope and original creator")
	}
	if len(s.Runtime) != len(runtimeProfile) {
		return errors.New("APK retired runtime profile is incomplete")
	}
	for i, want := range runtimeProfile {
		actual := s.Runtime[i]
		if actual.Path != want.path || actual.File.Identity.Size != want.size || actual.File.SHA256 != want.sha || !validFile(actual.File) {
			return errors.New("APK retired runtime differs from the reviewed original distribution")
		}
	}
	for i, row := range []archivedPayload{s.World, s.Database} {
		name := []string{"etc/apk/world", "lib/apk/db/installed"}[i]
		sha, decodeErr := hex.DecodeString(row.SHA256)
		if row.Path != name || !validFile(image{row.Identity, row.SHA256}) || decodeErr != nil || len(sha) != 32 || !validNativeChecksum(row.NativeSHA1) || row.NativeSHA256160 != "Q1"+base64.StdEncoding.EncodeToString(sha[:20]) || i == 0 && row.Identity.Size > 1<<20 {
			return errors.New("APK retired native database or world binding is malformed")
		}
	}
	if o.Schema != "syswarden-apk-removal-stopped-original-offer/v1" || !hashPattern.MatchString(o.Challenge) || !hashPattern.MatchString(o.BootstrapChallenge) || !hashPattern.MatchString(o.StopChallenge) || !hashPattern.MatchString(o.SnapshotSHA256) || o.StopSequence == 0 || !validProcess(o.Keeper) || !validProcess(o.Supervisor) || !validProcess(o.Native) || o.Keeper.ParentPID != p.Creator.PID || o.Supervisor.ParentPID != o.Keeper.PID || o.Native.ParentPID != o.Supervisor.PID || o.Keeper.PID == o.Supervisor.PID || o.Keeper.PID == o.Native.PID || o.Keeper.Executable != o.Supervisor.Executable || o.Keeper.Executable.SHA256 != p.CLISHA256 || o.Native.Executable != s.Runtime[1].File {
		return errors.New("APK retired snapshot lost its exact original process chain")
	}
	if o.Binding.Selected != s.Selected || o.Binding.BootID != s.BootID || o.Binding.PID != o.Supervisor.PID || o.Binding.StartTicks != o.Supervisor.Start || o.Binding.CLISHA256 != p.CLISHA256 {
		return errors.New("APK retired snapshot binding differs from original source and supervisor")
	}
	seen := map[int]bool{}
	for _, process := range []archivedProcess{p.Creator, o.Keeper, o.Supervisor, o.Native} {
		if seen[process.PID] {
			return errors.New("APK retired original process chain contains a cycle")
		}
		seen[process.PID] = true
	}
	if o.Keeper.Executable.Identity.Mode != 0100500 {
		return errors.New("APK retired keeper source is not the original protected external image")
	}
	id := o.SnapshotIdentity
	if id.Device == 0 || id.Inode == 0 || id.Mode != 0100400 || id.UID != 0 || id.GID != 0 || id.Links != 0 || id.Size <= 4+s.World.Identity.Size+s.Database.Identity.Size || id.Size > 4100+s.World.Identity.Size+s.Database.Identity.Size || !validTime(id) {
		return errors.New("APK retired snapshot does not retain an exact bounded anonymous identity")
	}
	return validateServices(s.Services)
}

func validateServices(s archivedServices) error {
	if !hashPattern.MatchString(s.EngineSHA256) || len(s.Inputs) == 0 || len(s.Inputs) > 4096 {
		return errors.New("APK retired service inventory is unavailable")
	}
	required := map[string]bool{}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			required[prefix+service] = false
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		required[name] = false
	}
	previous := ""
	membership := false
	for _, input := range s.Inputs {
		name := input.Path
		clean := name
		if input.Kind == "directory" && name != "/" {
			if !strings.HasSuffix(name, "/") {
				return errors.New("APK retired directory proof lost its original trailing slash")
			}
			clean = strings.TrimSuffix(name, "/")
		}
		if name == "" || strings.ContainsRune(name, 0) || name == "/" && input.Kind != "directory" || name != "/" && (path.IsAbs(clean) || path.Clean(clean) != clean || clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../")) || previous != "" && name <= previous || !hashPattern.MatchString(input.ContentSHA256) {
			return errors.New("APK retired service inventory is not canonical and unique")
		}
		previous = name
		switch input.Kind {
		case "absent", "membership":
			if input.Identity != (Identity{}) || input.AttributesSHA256 != "" || input.Kind == "absent" && input.ContentSHA256 != Digest(nil) || input.Kind == "membership" && !strings.HasSuffix(name, "/membership") {
				return errors.New("APK retired service absence mixes physical identity")
			}
		case "file", "directory", "symlink":
			id := input.Identity
			kind := map[string]uint32{"file": syscall.S_IFREG, "directory": syscall.S_IFDIR, "symlink": syscall.S_IFLNK}[input.Kind]
			if id.Mode&syscall.S_IFMT != kind || id.Inode == 0 || id.Device == 0 || id.UID != 0 || id.GID != 0 || !hashPattern.MatchString(input.AttributesSHA256) || !validTime(id) {
				return errors.New("APK retired service physical input is malformed")
			}
		default:
			return errors.New("APK retired service input kind is unsupported")
		}
		if _, ok := required[name]; ok {
			if input.Kind != "absent" {
				return errors.New("APK retired image-only scope includes an existing service or manager name")
			}
			required[name] = true
		}
		if name == "run/openrc/exclusive/membership" {
			membership = input.Kind == "membership"
		}
	}
	if !membership {
		return errors.New("APK retired service inventory lacks the original manager namespace membership")
	}
	for _, present := range required {
		if !present {
			return errors.New("APK retired service absence inventory is incomplete")
		}
	}
	return nil
}
