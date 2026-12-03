//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// This review record describes the retained finite graph. It supplies no live
// descriptor, native loader admission, lock owner or transaction authority.
type nativeRPMLoaderContract struct {
	Schema        string                                  `json:"schema"`
	RuntimeSHA256 string                                  `json:"runtime_sha256"`
	Files         map[string]nativeRPMQueryImage          `json:"files"`
	Objects       map[string]nativeRPMELFInputs           `json:"objects"`
	Edges         []nativeRPMLoaderContractEdge           `json:"edges"`
	Aliases       map[string]nativeRPMLoaderContractAlias `json:"aliases"`
	Parents       map[string]nativeRPMQueryIdentity       `json:"parents"`
	Directories   map[string][]string                     `json:"directories"`
	Absent        map[string]bool                         `json:"absent"`
	SHA256        string                                  `json:"sha256"`
}
type nativeRPMLoaderContractEdge struct {
	From      string `json:"from"`
	Needed    string `json:"needed"`
	Lookup    string `json:"lookup"`
	Canonical string `json:"canonical"`
}
type nativeRPMLoaderContractAlias struct {
	Identity nativeRPMQueryIdentity `json:"identity"`
	Target   string                 `json:"target"`
}

func nativeRPMLoaderContractDigest(contract *nativeRPMLoaderContract) (string, error) {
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
	return apkTransitionDigest(raw), nil
}

func nativeRPMLoaderEdgeLess(a, b nativeRPMLoaderContractEdge) bool {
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

// The snapshot shares no mutable maps or slices with the retained resource.
// The production caller additionally requires its authenticated native owner.
func snapshotNativeRPMLoader(ctx context.Context, c *nativeRPMCLILoaderCustody, runtime string) (*nativeRPMLoaderContract, error) {
	if !validSHA256(runtime) {
		return nil, errors.New("RPM loader review lacks its runtime digest")
	}
	if err := c.revalidateInputs(ctx); err != nil {
		return nil, err
	}
	out := &nativeRPMLoaderContract{Schema: "syswarden-rpm-loader-contract/v1", RuntimeSHA256: runtime, Files: map[string]nativeRPMQueryImage{}, Objects: map[string]nativeRPMELFInputs{}, Edges: []nativeRPMLoaderContractEdge{}, Aliases: map[string]nativeRPMLoaderContractAlias{}, Parents: map[string]nativeRPMQueryIdentity{}, Directories: map[string][]string{}, Absent: map[string]bool{"/etc/ld.so.preload": true, "/usr/lib64/glibc-hwcaps": true}}
	out.Files["/usr/bin/rpm"] = c.entryImage
	for name, image := range c.images {
		out.Files[name] = image
	}
	for name, object := range c.objects {
		copy := *object
		copy.Needed = append([]string{}, object.Needed...)
		out.Objects[name] = copy
	}
	for _, edge := range c.edges {
		out.Edges = append(out.Edges, nativeRPMLoaderContractEdge{edge.from, edge.needed, edge.lookup, edge.canonical})
	}
	sort.Slice(out.Edges, func(i, j int) bool { return nativeRPMLoaderEdgeLess(out.Edges[i], out.Edges[j]) })
	for name, alias := range c.aliases {
		out.Aliases[name] = nativeRPMLoaderContractAlias{alias.identity, alias.target}
	}
	for name, id := range c.parentIDs {
		out.Parents[name] = id
	}
	for name, members := range c.membership {
		out.Directories[name] = append([]string{}, members...)
	}
	var err error
	out.SHA256, err = nativeRPMLoaderContractDigest(out)
	return out, errors.Join(err, c.revalidateInputs(ctx))
}

func prepareNativeRPMLoaderContract(ctx context.Context, lease *nativeRPMConsumerCustody) (*nativeRPMLoaderContract, error) {
	if lease == nil || lease.startup == nil || lease.state == nil {
		return nil, errors.New("RPM loader review lacks live startup custody")
	}
	if lease.loader == nil {
		var err error
		lease.loader, err = holdNativeRPMCLILoader(ctx, lease)
		if err != nil {
			return nil, err
		}
	}
	if lease.loader.consumer != lease {
		return nil, errors.New("RPM loader review has a different native owner")
	}
	if err := lease.loader.Revalidate(ctx); err != nil {
		return nil, err
	}
	contract, err := snapshotNativeRPMLoader(ctx, lease.loader, lease.state.RuntimeSHA256)
	if err != nil {
		return nil, err
	}
	return contract, errors.Join(validateNativeRPMLoaderContract(contract, lease.state, lease.startup.contract), lease.loader.Revalidate(ctx))
}

func compareNativeRPMLoaderContract(ctx context.Context, lease *nativeRPMConsumerCustody, expected *nativeRPMLoaderContract) error {
	actual, err := prepareNativeRPMLoaderContract(ctx, lease)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("RPM retained loader differs from the approved exact graph")
	}
	return lease.loader.Revalidate(ctx)
}

func validateNativeRPMLoaderContract(c *nativeRPMLoaderContract, state *nativeRPMStateObservation, startup *nativeRPMStartupContract) error {
	refuse := func() error { return errors.New("RPM loader review graph or protected binding is incomplete") }
	if c == nil || state == nil || startup == nil || c.Schema != "syswarden-rpm-loader-contract/v1" || !validSHA256(c.SHA256) || c.RuntimeSHA256 != state.RuntimeSHA256 || c.RuntimeSHA256 != startup.RuntimeSHA256 || !validSHA256(c.RuntimeSHA256) || len(c.Objects) < 2 || len(c.Objects) > 128 || len(c.Files) != len(c.Objects)+1 || len(c.Edges) == 0 || len(c.Edges) > 1024 || len(c.Aliases) == 0 || len(c.Aliases) > 129 {
		return refuse()
	}
	digest, err := nativeRPMLoaderContractDigest(c)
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
	runtime := map[string]nativeRPMQueryImage{}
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
		if (!object && name != "/etc/ld.so.cache") || filepath.Clean(name) != name || image.Path != name || !hasMember(name) || !validSHA256(image.SHA256) || id.Inode == 0 || id.Links != 1 || id.UID != 0 || id.GID != 0 || id.Mode&0022 != 0 || id.Size < 0 || id.Size > nativeRPMQueryFileLimit {
			return refuse()
		}
		total += id.Size
		if total > nativeRPMQueryLimit {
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
			if _, ok := nativeRPMLoaderCacheKey(filepath.Base(name)); !ok {
				return refuse()
			}
			if _, ok := nativeRPMLoaderCacheKey(alias.Target); !ok || alias.Target == filepath.Base(name) {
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
			if _, ok := nativeRPMLoaderCacheKey(filepath.Base(name)); !ok {
				return refuse()
			}
			if _, ok := nativeRPMLoaderCacheKey(object.SONAME); !ok {
				return refuse()
			}
			sonames[object.SONAME] = name
		}
		wanted[name] = map[string]bool{}
		for _, needed := range object.Needed {
			if _, ok := nativeRPMLoaderCacheKey(needed); !ok || needed == "PT_INTERP" || wanted[name][needed] {
				return refuse()
			}
			wanted[name][needed] = true
		}
	}
	wanted["/usr/bin/rpm"]["PT_INTERP"] = true
	usedAliases := map[string]bool{"/lib64": true}
	reached := map[string]bool{"/usr/bin/rpm": true}
	for i, edge := range c.Edges {
		if i > 0 && !nativeRPMLoaderEdgeLess(c.Edges[i-1], edge) || !wanted[edge.From][edge.Needed] {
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
