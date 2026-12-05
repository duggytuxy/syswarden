//go:build linux

package config

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// This reader recognizes only harmless prospective RPM reviews. It does not
// grant native transaction or startup acceptance to a new armed RPM execution.
type nativeDebtRPMContract struct {
	Guard               json.RawMessage `json:"guard,omitempty"`
	Schema              string          `json:"schema"`
	PreparationSHA256   string          `json:"preparation_sha256"`
	Review              json.RawMessage `json:"review"`
	CoordinatorMembers  json.RawMessage `json:"coordinator_members"`
	Installer           string          `json:"installer"`
	Arguments           []string        `json:"arguments"`
	NativeGuardRequired bool            `json:"native_guard_required"`
}
type nativeDebtRPMObservation struct {
	Schema         string          `json:"schema"`
	Reasons        string          `json:"reasons"`
	Headers        json.RawMessage `json:"headers"`
	Packages       json.RawMessage `json:"packages"`
	Runtime        json.RawMessage `json:"runtime"`
	RuntimeParents json.RawMessage `json:"runtime_parents"`
	Source         json.RawMessage `json:"source"`
	Absent         json.RawMessage `json:"absent"`
	SourceParents  json.RawMessage `json:"source_parents"`
	RuntimeSHA256  string          `json:"runtime_sha256"`
	ProofSHA256    string          `json:"proof_sha256"`
}
type nativeDebtRPMIdentity struct {
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Links    uint64 `json:"links"`
	Size     int64  `json:"size"`
	Mode     uint32 `json:"mode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Modified int64  `json:"modified"`
	Changed  int64  `json:"changed"`
}
type nativeDebtRPMReviewCustody struct {
	Schema            string                `json:"schema"`
	ExecutionSHA256   string                `json:"execution_sha256"`
	ReviewProofSHA256 string                `json:"review_proof_sha256"`
	Root              nativeDebtRPMIdentity `json:"root"`
	Directory         nativeDebtRPMIdentity `json:"directory"`
}

func verifyNativeDebtRPMReview(root *os.Root, digest string, plan nativeDebtExecution, uid, gid uint32) error {
	if plan.Format != "rpm" {
		return errors.New("non-RPM execution carries RPM review evidence")
	}
	var contract nativeDebtRPMContract
	if err := nativeDebtJSON(append(append([]byte(nil), plan.RPMContract...), '\n'), &contract); err != nil {
		return err
	}
	prefix := filepath.Join(nativeUpdateDebtRoot, "preparation-"+plan.PreparationSHA256, "candidate") + "/"
	if contract.Schema != "syswarden-rpm-execution-contract/v1" && contract.Schema != "syswarden-rpm-execution-contract/v2" && contract.Schema != "syswarden-rpm-execution-contract/v3" || contract.PreparationSHA256 != plan.PreparationSHA256 || contract.Installer != "/usr/bin/rpm" || !contract.NativeGuardRequired || len(contract.Arguments) != 2 || contract.Arguments[0] != "--upgrade" || !strings.HasPrefix(contract.Arguments[1], prefix) || filepath.Clean(contract.Arguments[1]) != contract.Arguments[1] || filepath.Dir(contract.Arguments[1])+"/" != prefix || !strings.HasSuffix(contract.Arguments[1], ".rpm") {
		return errors.New("RPM review execution binding is invalid")
	}
	var observation nativeDebtRPMObservation
	if err := nativeDebtJSON(append(append([]byte(nil), contract.Review...), '\n'), &observation); err != nil {
		return err
	}
	if observation.Schema != "syswarden-native-rpm-query-v4" || !nativeDebtHex(observation.RuntimeSHA256) || !nativeDebtHex(observation.ProofSHA256) {
		return errors.New("RPM review full proof is absent")
	}
	if err := verifyNativeDebtRPMGuard(contract, observation.RuntimeSHA256, &observation); err != nil {
		return err
	}
	proof := observation.ProofSHA256
	observation.ProofSHA256 = ""
	raw, err := json.Marshal(observation)
	if err != nil || nativeDebtDigest(raw) != proof {
		return errors.New("RPM review full proof binding changed")
	}
	var receipt nativeDebtRPMReviewCustody
	raw, err = nativeDebtRead(root, "rpm-review-custody.json", uid, gid)
	if err != nil {
		return err
	}
	if err := nativeDebtJSON(raw, &receipt); err != nil {
		return err
	}
	if receipt.Schema != "syswarden-rpm-review-custody/v1" || receipt.ExecutionSHA256 != digest || receipt.ReviewProofSHA256 != proof || receipt.Root.Inode == 0 || receipt.Directory.Inode == 0 || receipt.Root.Mode != 0700 || receipt.Directory.Mode != 0700 || receipt.Root.UID != uid || receipt.Root.GID != gid || receipt.Directory.UID != uid || receipt.Directory.GID != gid {
		return errors.New("RPM review custody belongs to different evidence")
	}
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(3)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != 2 {
		return errors.New("RPM native transaction custody is unresolved; new runtime activation and publication are refused")
	}
	seen := map[string]bool{}
	for _, name := range names {
		if name != "execution-plan.json" && name != "rpm-review-custody.json" || seen[name] {
			return errors.New("RPM review contains unadmitted execution evidence")
		}
		seen[name] = true
	}
	return nil
}

// Both CLI and core startup readers recognize historical v2 and prospective v3
// review shapes. These readers do not grant execution authority.
// They still reject every armed/authorized RPM directory until its separate
// native closure contract is admitted. A census hash grants no startup right.
type nativeDebtRPMStartup struct {
	Schema        string                           `json:"schema"`
	RuntimeSHA256 string                           `json:"runtime_sha256"`
	Files         map[string]nativeDebtRPMImage    `json:"files"`
	Absent        map[string]bool                  `json:"absent"`
	Parents       map[string]nativeDebtRPMIdentity `json:"parents"`
	Directories   map[string][]string              `json:"directories"`
	SHA256        string                           `json:"sha256"`
}
type nativeDebtRPMImage struct {
	Path     string                `json:"path"`
	Identity nativeDebtRPMIdentity `json:"identity"`
	SHA256   string                `json:"sha256"`
}
type nativeDebtRPMProcessIdentity struct {
	Device      uint64 `json:"device"`
	Inode       uint64 `json:"inode"`
	Mode        uint32 `json:"mode"`
	UID         uint32 `json:"uid"`
	GID         uint32 `json:"gid"`
	Links       uint64 `json:"links"`
	Size        int64  `json:"size"`
	ModifiedSec int64  `json:"modified_sec"`
	ModifiedNS  int64  `json:"modified_ns"`
	ChangedSec  int64  `json:"changed_sec"`
	ChangedNS   int64  `json:"changed_ns"`
}
type nativeDebtRPMInstaller struct {
	Identity nativeDebtRPMProcessIdentity `json:"identity"`
	SHA256   string                       `json:"sha256"`
}
type nativeDebtRPMGuard struct {
	LoaderSHA256     string                       `json:"loader_sha256,omitempty"`
	Loader           *nativeDebtRPMLoaderContract `json:"loader,omitempty"`
	Schema           string                       `json:"schema"`
	Installer        nativeDebtRPMInstaller       `json:"installer"`
	LockPath         string                       `json:"lock_path"`
	Lock             nativeDebtRPMIdentity        `json:"lock"`
	RuntimeSHA256    string                       `json:"runtime_sha256"`
	StartupSHA256    string                       `json:"startup_sha256"`
	Startup          *nativeDebtRPMStartup        `json:"startup"`
	Environment      []string                     `json:"environment"`
	WorkingDirectory string                       `json:"working_directory"`
}

func verifyNativeDebtRPMGuard(contract nativeDebtRPMContract, runtime string, observation *nativeDebtRPMObservation) error {
	if contract.Schema == "syswarden-rpm-execution-contract/v1" {
		if len(contract.Guard) != 0 {
			return errors.New("historical RPM review gained guard authority")
		}
		return nil
	}
	if contract.Schema != "syswarden-rpm-execution-contract/v2" && contract.Schema != "syswarden-rpm-execution-contract/v3" {
		return errors.New("RPM review contract version is unknown")
	}
	var guard nativeDebtRPMGuard
	if err := nativeDebtJSON(append(append([]byte(nil), contract.Guard...), '\n'), &guard); err != nil {
		return err
	}
	expectedSchema := "syswarden-rpm-native-guard-contract/v1"
	if contract.Schema == "syswarden-rpm-execution-contract/v3" {
		expectedSchema = "syswarden-rpm-native-guard-contract/v2"
	}
	if guard.Schema != expectedSchema || guard.LockPath != "/usr/lib/sysimage/rpm/.rpm.lock" || guard.RuntimeSHA256 != runtime || !nativeDebtHex(guard.StartupSHA256) || guard.Startup == nil || guard.Lock.Inode == 0 || guard.Lock.Links != 1 || guard.Lock.Size != 0 || guard.Lock.Mode != 0644 || guard.Lock.UID != 0 || guard.Lock.GID != 0 || guard.WorkingDirectory != "/" || len(guard.Environment) != 3 || guard.Environment[0] != "LC_ALL=C" || guard.Environment[1] != "LANG=C" || guard.Environment[2] != "PATH=/usr/sbin:/usr/bin:/sbin:/bin" {
		return errors.New("RPM prospective guard binding is incomplete")
	}
	image, ok := guard.Startup.Files["/usr/bin/rpm"]
	id := guard.Installer.Identity
	if !ok || !nativeDebtHex(guard.Installer.SHA256) || image.SHA256 != guard.Installer.SHA256 || image.Identity.Device != id.Device || image.Identity.Inode != id.Inode || image.Identity.Mode != id.Mode&0777 || image.Identity.UID != id.UID || image.Identity.GID != id.GID || image.Identity.Links != id.Links || image.Identity.Size != id.Size || image.Identity.Modified != id.ModifiedSec*1e9+id.ModifiedNS || image.Identity.Changed != id.ChangedSec*1e9+id.ChangedNS || id.Mode&0111 == 0 || id.Mode&0022 != 0 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Inode == 0 {
		return errors.New("RPM prospective installer binding changed")
	}
	startup := *guard.Startup
	if startup.Schema != "syswarden-rpm-startup-census/v1" || startup.RuntimeSHA256 != runtime || startup.SHA256 != guard.StartupSHA256 || len(startup.Files) == 0 || len(startup.Files) > 1024 || len(startup.Parents) == 0 || len(startup.Parents) > 1024 {
		return errors.New("RPM prospective startup census is incomplete")
	}
	startup.SHA256 = ""
	raw, err := json.Marshal(startup)
	if err != nil || nativeDebtDigest(raw) != guard.StartupSHA256 {
		return errors.New("RPM prospective startup census binding changed")
	}
	if contract.Schema == "syswarden-rpm-execution-contract/v2" {
		if guard.Loader != nil || guard.LoaderSHA256 != "" {
			return errors.New("historical RPM review gained loader authority")
		}
		return nil
	}
	if observation == nil || guard.Loader == nil || guard.LoaderSHA256 != guard.Loader.SHA256 {
		return errors.New("RPM prospective loader binding is absent")
	}
	var state nativeDebtRPMLoaderRuntime
	state.RuntimeSHA256 = runtime
	if err := nativeDebtJSON(append(append([]byte(nil), observation.Runtime...), '\n'), &state.Runtime); err != nil {
		return err
	}
	if err := nativeDebtJSON(append(append([]byte(nil), observation.RuntimeParents...), '\n'), &state.RuntimeParents); err != nil {
		return err
	}
	return verifyNativeDebtRPMLoaderContract(guard.Loader, &state, guard.Startup)
}

type nativeDebtRPMLoaderContract struct {
	Schema        string                                      `json:"schema"`
	RuntimeSHA256 string                                      `json:"runtime_sha256"`
	Files         map[string]nativeDebtRPMImage               `json:"files"`
	Objects       map[string]nativeDebtRPMELFInputs           `json:"objects"`
	Edges         []nativeDebtRPMLoaderContractEdge           `json:"edges"`
	Aliases       map[string]nativeDebtRPMLoaderContractAlias `json:"aliases"`
	Parents       map[string]nativeDebtRPMIdentity            `json:"parents"`
	Directories   map[string][]string                         `json:"directories"`
	Absent        map[string]bool                             `json:"absent"`
	SHA256        string                                      `json:"sha256"`
}
type nativeDebtRPMLoaderContractEdge struct {
	From      string `json:"from"`
	Needed    string `json:"needed"`
	Lookup    string `json:"lookup"`
	Canonical string `json:"canonical"`
}
type nativeDebtRPMLoaderContractAlias struct {
	Identity nativeDebtRPMIdentity `json:"identity"`
	Target   string                `json:"target"`
}

func nativeDebtRPMLoaderContractDigest(contract *nativeDebtRPMLoaderContract) (string, error) {
	if contract == nil {
		return "", errors.New("RPM loader review is absent")
	}
	copy := *contract
	copy.SHA256 = ""
	raw, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	if len(raw) > 8<<20 {
		return "", errors.New("RPM loader review exceeds its byte bound")
	}
	return nativeDebtDigest(raw), nil
}

func nativeDebtRPMLoaderEdgeLess(a, b nativeDebtRPMLoaderContractEdge) bool {
	if a.From != b.From {
		return a.From < b.From
	}
	if a.Needed != b.Needed {
		return a.Needed < b.Needed
	}
	if a.Lookup != b.Lookup {
		return a.Lookup < b.Lookup
	}
	return a.Canonical < b.Canonical
}

// Historical and prospective reviews remain data only. The exact directory
// reader above still refuses every armed or purported completed RPM execution.
type nativeDebtRPMELFInputs struct {
	Interpreter string   `json:"interpreter"`
	Needed      []string `json:"needed"`
	SONAME      string   `json:"soname"`
	Flags       uint64   `json:"flags"`
	Flags1      uint64   `json:"flags_1"`
}
type nativeDebtRPMLoaderRuntime struct {
	RuntimeSHA256  string
	Runtime        []nativeDebtRPMImage
	RuntimeParents map[string]nativeDebtRPMIdentity
}

// Validate the bounded contract name grammar, not native cache selection.
func nativeDebtRPMLoaderName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return false
	}
	var numeric uint32
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= '0' && c <= '9' {
			digit := uint32(c - '0')
			if numeric > (2147483647-digit)/10 {
				return false
			}
			numeric = numeric*10 + digit
			continue
		}
		numeric = 0
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}
func verifyNativeDebtRPMLoaderContract(c *nativeDebtRPMLoaderContract, state *nativeDebtRPMLoaderRuntime, startup *nativeDebtRPMStartup) error {
	refuse := func() error { return errors.New("RPM loader review graph or protected binding is incomplete") }
	if c == nil || state == nil || startup == nil || c.Schema != "syswarden-rpm-loader-contract/v1" || !nativeDebtHex(c.SHA256) || c.RuntimeSHA256 != state.RuntimeSHA256 || c.RuntimeSHA256 != startup.RuntimeSHA256 || !nativeDebtHex(c.RuntimeSHA256) || len(c.Objects) < 2 || len(c.Objects) > 128 || len(c.Files) != len(c.Objects)+1 || len(c.Edges) == 0 || len(c.Edges) > 1024 || len(c.Aliases) == 0 || len(c.Aliases) > 129 {
		return refuse()
	}
	digest, err := nativeDebtRPMLoaderContractDigest(c)
	if err != nil || digest != c.SHA256 {
		return errors.Join(refuse(), err)
	}
	if len(c.Parents) != 5 || len(c.Directories) != 5 || len(c.Absent) != 2 || !c.Absent["/etc/ld.so.preload"] || !c.Absent["/usr/lib64/glibc-hwcaps"] {
		return refuse()
	}
	for _, name := range []string{"/", "/etc", "/usr", "/usr/bin", "/usr/lib64"} {
		id, ok := c.Parents[name]
		members, memberOK := c.Directories[name]
		if !ok || !memberOK || members == nil || id.Inode == 0 || id.UID != 0 || id.GID != 0 || id.Mode&0022 != 0 || len(members) > 4096 {
			return refuse()
		}
		if other, exists := startup.Parents[name]; !exists || other != id {
			return refuse()
		}
		if other, exists := state.RuntimeParents[name]; exists && other != id {
			return refuse()
		}
		previous := ""
		for _, member := range members {
			if member <= previous || member == "." || member == ".." || filepath.Base(member) != member || strings.ContainsRune(member, 0) {
				return refuse()
			}
			previous = member
		}
	}
	hasMember := func(name string) bool {
		members := c.Directories[filepath.Dir(name)]
		index := sort.SearchStrings(members, filepath.Base(name))
		return index < len(members) && members[index] == filepath.Base(name)
	}
	for name := range c.Absent {
		if hasMember(name) {
			return refuse()
		}
	}
	for _, name := range []string{"/etc", "/usr", "/usr/bin", "/usr/lib64"} {
		if !hasMember(name) {
			return refuse()
		}
	}
	runtime := map[string]nativeDebtRPMImage{}
	for _, image := range state.Runtime {
		if _, duplicate := runtime[image.Path]; duplicate {
			return refuse()
		}
		runtime[image.Path] = image
	}
	var total int64
	for name, image := range c.Files {
		_, object := c.Objects[name]
		id := image.Identity
		if (!object && name != "/etc/ld.so.cache") || filepath.Clean(name) != name || image.Path != name || !hasMember(name) || !nativeDebtHex(image.SHA256) || id.Inode == 0 || id.Links != 1 || id.UID != 0 || id.GID != 0 || id.Mode&0022 != 0 || id.Size < 0 || id.Size > (64<<20) {
			return refuse()
		}
		total += id.Size
		if total > (128 << 20) {
			return refuse()
		}
		if name != "/usr/bin/rpm" && runtime[name] != image {
			return refuse()
		}
		if name == "/usr/bin/rpm" || name == "/etc/ld.so.cache" {
			if startup.Files[name] != image {
				return refuse()
			}
		}
	}
	entry, exists := c.Objects["/usr/bin/rpm"]
	if !exists || entry.Interpreter != "/lib64/ld-linux-x86-64.so.2" || entry.SONAME != "" || c.Files["/usr/bin/rpm"].Identity.Mode&0111 == 0 {
		return refuse()
	}
	if _, exists := c.Files["/etc/ld.so.cache"]; !exists {
		return refuse()
	}
	rootAlias, exists := c.Aliases["/lib64"]
	if !exists || rootAlias.Target != "usr/lib64" {
		return refuse()
	}
	for name, alias := range c.Aliases {
		id := alias.Identity
		if !hasMember(name) || id.Inode == 0 || id.Links != 1 || id.UID != 0 || id.GID != 0 || id.Mode != 0777 || id.Size != int64(len(alias.Target)) || id.Size < 1 || id.Size > 255 {
			return refuse()
		}
		if name != "/lib64" {
			if filepath.Dir(name) != "/usr/lib64" || name != "/usr/lib64/"+filepath.Base(name) {
				return refuse()
			}
			if !nativeDebtRPMLoaderName(filepath.Base(name)) {
				return refuse()
			}
			if !nativeDebtRPMLoaderName(alias.Target) || alias.Target == filepath.Base(name) {
				return refuse()
			}
			if _, exists := c.Objects["/usr/lib64/"+alias.Target]; !exists {
				return refuse()
			}
		}
		if _, exists := c.Files[name]; exists {
			return refuse()
		}
	}
	sonames := map[string]string{}
	wanted := map[string]map[string]bool{}
	for name, object := range c.Objects {
		if _, exists := c.Files[name]; !exists || object.Needed == nil || len(object.Needed) > 128 || object.Flags & ^uint64(0x18) != 0 || object.Flags1 & ^uint64(0x08000009) != 0 {
			return refuse()
		}
		if name != "/usr/bin/rpm" {
			// Shared libraries can also be executable. Their retained PT_INTERP
			// is not a dependency edge; admit only the same fixed interpreter.
			if filepath.Dir(name) != "/usr/lib64" || (object.Interpreter != "" && object.Interpreter != entry.Interpreter) || object.SONAME == "" || sonames[object.SONAME] != "" {
				return refuse()
			}
			if !nativeDebtRPMLoaderName(filepath.Base(name)) {
				return refuse()
			}
			if !nativeDebtRPMLoaderName(object.SONAME) {
				return refuse()
			}
			sonames[object.SONAME] = name
		}
		wanted[name] = map[string]bool{}
		for _, needed := range object.Needed {
			if !nativeDebtRPMLoaderName(needed) || needed == "PT_INTERP" || wanted[name][needed] {
				return refuse()
			}
			wanted[name][needed] = true
		}
	}
	wanted["/usr/bin/rpm"]["PT_INTERP"] = true
	usedAliases := map[string]bool{"/lib64": true}
	reached := map[string]bool{"/usr/bin/rpm": true}
	for i, edge := range c.Edges {
		if i > 0 && !nativeDebtRPMLoaderEdgeLess(c.Edges[i-1], edge) || !wanted[edge.From][edge.Needed] {
			return refuse()
		}
		delete(wanted[edge.From], edge.Needed)
		needed := edge.Needed
		if needed == "PT_INTERP" {
			if edge.From != "/usr/bin/rpm" {
				return refuse()
			}
			needed = "ld-linux-x86-64.so.2"
		}
		if edge.Lookup != "/lib64/"+needed || c.Objects[edge.Canonical].SONAME != needed {
			return refuse()
		}
		canonical := "/usr/lib64/" + needed
		if alias, exists := c.Aliases[canonical]; exists {
			usedAliases[canonical] = true
			canonical = "/usr/lib64/" + alias.Target
		}
		if edge.Canonical != canonical {
			return refuse()
		}
	}
	for _, pending := range wanted {
		if len(pending) != 0 {
			return refuse()
		}
	}
	if len(usedAliases) != len(c.Aliases) {
		return refuse()
	}
	for changed := true; changed; {
		changed = false
		for _, edge := range c.Edges {
			if reached[edge.From] && !reached[edge.Canonical] {
				reached[edge.Canonical] = true
				changed = true
			}
		}
	}
	if len(reached) != len(c.Objects) {
		return refuse()
	}
	return nil
}
