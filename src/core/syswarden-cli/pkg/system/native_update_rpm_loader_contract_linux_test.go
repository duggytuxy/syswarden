//go:build linux

package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func nativeRPMLoaderReviewedFixture(t *testing.T) (*nativeRPMGuardContract, *nativeRPMStateObservation) {
	t.Helper()
	f := newNativeRPMLoaderCustodyFixture(t)
	c := f.inspect(t)
	state := &nativeRPMStateObservation{RuntimeSHA256: strings.Repeat("f", 64), RuntimeParents: map[string]nativeRPMQueryIdentity{}}
	guard := nativeRPMGuardContractFixture(t, state)
	loader, err := snapshotNativeRPMLoader(t.Context(), c, state.RuntimeSHA256)
	if err != nil {
		t.Fatal(err)
	}
	// Root identities below are explicit structural data only. The component
	// filesystem resource remains unprivileged and has no native consumer.
	for name, image := range loader.Files {
		image.Identity.UID = 0
		image.Identity.GID = 0
		loader.Files[name] = image
	}
	for name, id := range loader.Parents {
		id.UID = 0
		id.GID = 0
		loader.Parents[name] = id
		guard.Startup.Parents[name] = id
		state.RuntimeParents[name] = id
	}
	for name, alias := range loader.Aliases {
		alias.Identity.UID = 0
		alias.Identity.GID = 0
		loader.Aliases[name] = alias
	}
	for name, image := range loader.Files {
		if name != "/usr/bin/rpm" {
			state.Runtime = append(state.Runtime, image)
		}
		if name == "/usr/bin/rpm" || name == "/etc/ld.so.cache" {
			guard.Startup.Files[name] = image
		}
	}
	sort.Slice(state.Runtime, func(i, j int) bool { return state.Runtime[i].Path < state.Runtime[j].Path })
	id := loader.Files["/usr/bin/rpm"].Identity
	guard.Installer = nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: id.Device, Inode: id.Inode, Mode: 0100000 | id.Mode, UID: id.UID, GID: id.GID, Links: id.Links, Size: id.Size, ModifiedSec: id.Modified / 1e9, ModifiedNS: id.Modified % 1e9, ChangedSec: id.Changed / 1e9, ChangedNS: id.Changed % 1e9}, SHA256: loader.Files["/usr/bin/rpm"].SHA256}
	guard.Schema = "syswarden-rpm-native-guard-contract/v2"
	guard.Loader = loader
	nativeRPMLoaderResealFixture(t, guard)
	if err := validateNativeRPMGuardContract(guard, state); err != nil {
		t.Fatal(err)
	}
	return guard, state
}

func nativeRPMLoaderResealFixture(t *testing.T, guard *nativeRPMGuardContract) {
	t.Helper()
	nativeRPMGuardResealFixture(t, guard)
	if guard.Loader != nil {
		var err error
		guard.Loader.SHA256, err = nativeRPMLoaderContractDigest(guard.Loader)
		if err != nil {
			t.Fatal(err)
		}
		guard.LoaderSHA256 = guard.Loader.SHA256
	}
}

func TestNativeRPMLoaderContractSnapshotsActualRetainedInputs(t *testing.T) {
	f := newNativeRPMLoaderCustodyFixture(t)
	c := f.inspect(t)
	first, err := snapshotNativeRPMLoader(t.Context(), c, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	second, err := snapshotNativeRPMLoader(t.Context(), c, strings.Repeat("a", 64))
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("unchanged retained graph has unstable canonical review", err)
	}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var decoded nativeRPMLoaderContract
	if err := decodeAPKTransitionJSON(append(raw, '\n'), &decoded); err != nil || !reflect.DeepEqual(first, &decoded) {
		t.Fatal("canonical review failed roundtrip", err)
	}
	object := first.Objects["/usr/bin/rpm"]
	object.Needed[0] = "changed.so"
	first.Objects["/usr/bin/rpm"] = object
	first.Directories["/"][0] = "changed"
	if c.objects["/usr/bin/rpm"].Needed[0] == "changed.so" || c.membership["/"][0] == "changed" {
		t.Fatal("review aliases live mutable input storage")
	}
	if err := os.Rename(filepath.Join(f.root, "usr/lib64/libc.so.6"), filepath.Join(f.root, "usr/lib64/retired-alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotNativeRPMLoader(t.Context(), c, strings.Repeat("a", 64)); err == nil {
		t.Fatal("snapshot ignored retained filesystem mutation")
	}
}

func TestNativeRPMLoaderContractRefusesResealedGraphChanges(t *testing.T) {
	for _, name := range []string{"missing-edge", "extra-edge", "edge-order", "edge-role", "lookup", "canonical", "alias-target", "alias-inode", "runtime-image", "startup-image", "parent-metadata", "parent-member", "missing-member", "extra-alias", "missing-absence", "preload-membership", "hwcaps-membership", "soname", "missing-object", "orphan-object", "missing-cache", "runtime-digest", "unknown-schema", "guard-downgrade", "missing-loader", "wrong-loader-digest"} {
		t.Run(name, func(t *testing.T) {
			guard, state := nativeRPMLoaderReviewedFixture(t)
			c := guard.Loader
			switch name {
			case "missing-edge":
				c.Edges = c.Edges[1:]
			case "extra-edge":
				c.Edges = append(c.Edges, c.Edges[0])
			case "edge-order":
				c.Edges[0], c.Edges[1] = c.Edges[1], c.Edges[0]
			case "edge-role":
				c.Edges[0].From = "/usr/lib64/libc-real.so.6"
			case "lookup":
				c.Edges[0].Lookup = "/usr/lib64/ld-linux-x86-64.so.2"
			case "canonical":
				c.Edges[0].Canonical = "/usr/lib64/libc-real.so.6"
			case "alias-target":
				a := c.Aliases["/usr/lib64/libc.so.6"]
				a.Target = "ld-linux-x86-64.so.2"
				a.Identity.Size = int64(len(a.Target))
				c.Aliases["/usr/lib64/libc.so.6"] = a
			case "alias-inode":
				a := c.Aliases["/lib64"]
				a.Identity.Inode = 0
				c.Aliases["/lib64"] = a
			case "runtime-image":
				image := c.Files["/usr/lib64/libc-real.so.6"]
				image.Identity.Inode++
				c.Files[image.Path] = image
			case "startup-image":
				image := c.Files["/usr/bin/rpm"]
				image.Identity.Inode++
				c.Files[image.Path] = image
			case "parent-metadata":
				id := c.Parents["/usr"]
				id.Modified++
				c.Parents["/usr"] = id
			case "parent-member":
				c.Directories["/usr"] = []string{"lib64", "bin"}
			case "missing-member":
				c.Directories["/usr/bin"] = []string{}
			case "extra-alias":
				c.Aliases["/usr/lib64/unused.so"] = c.Aliases["/usr/lib64/libc.so.6"]
			case "missing-absence":
				delete(c.Absent, "/etc/ld.so.preload")
			case "preload-membership":
				c.Directories["/etc"] = append(c.Directories["/etc"], "ld.so.preload")
				sort.Strings(c.Directories["/etc"])
			case "hwcaps-membership":
				c.Directories["/usr/lib64"] = append(c.Directories["/usr/lib64"], "glibc-hwcaps")
				sort.Strings(c.Directories["/usr/lib64"])
			case "soname":
				object := c.Objects["/usr/lib64/libc-real.so.6"]
				object.SONAME = "different.so"
				c.Objects["/usr/lib64/libc-real.so.6"] = object
			case "missing-object":
				delete(c.Objects, "/usr/lib64/libc-real.so.6")
			case "orphan-object":
				c.Objects["/usr/lib64/orphan.so"] = nativeRPMELFInputs{Needed: []string{}, SONAME: "orphan.so"}
			case "missing-cache":
				delete(c.Files, "/etc/ld.so.cache")
			case "runtime-digest":
				c.RuntimeSHA256 = strings.Repeat("a", 64)
			case "unknown-schema":
				c.Schema = "syswarden-rpm-loader-contract/v2"
			case "guard-downgrade":
				guard.Schema = "syswarden-rpm-native-guard-contract/v1"
			case "missing-loader":
				guard.Loader = nil
			}
			nativeRPMLoaderResealFixture(t, guard)
			if name == "wrong-loader-digest" {
				guard.LoaderSHA256 = strings.Repeat("0", 64)
			}
			if err := validateNativeRPMGuardContract(guard, state); err == nil {
				t.Fatal("resealed loader binding was accepted")
			}
		})
	}
}

func TestNativeRPMLoaderContractRequiresActualConsumerAuthority(t *testing.T) {
	f := newNativeRPMLoaderCustodyFixture(t)
	c := f.inspect(t)
	guard, state := nativeRPMLoaderReviewedFixture(t)
	lease := &nativeRPMConsumerCustody{loader: c, state: state, startup: &nativeRPMStartupCustody{contract: guard.Startup}}
	if _, err := prepareNativeRPMLoaderContract(t.Context(), lease); err == nil {
		t.Fatal("component resource acquired a production owner")
	}
	if err := compareNativeRPMLoaderContract(t.Context(), lease, guard.Loader); err == nil {
		t.Fatal("serialized review authorized a component resource")
	}
	if _, err := holdNativeRPMCLILoader(t.Context(), lease); err == nil {
		t.Fatal("unattached consumer acquired native loader authority")
	}
	f.requireBorrowedOpen(t)
}
