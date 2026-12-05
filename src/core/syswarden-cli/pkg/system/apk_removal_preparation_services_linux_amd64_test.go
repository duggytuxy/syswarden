//go:build linux && amd64

package system

import (
	"sort"
	"strings"
	"syscall"
	"testing"
)

// These are structural parser inputs only, never a live service observation or
// manager owner. Actual admission still captures and compares the live host.
func preparationServiceParserFixture() apkRemovalPreparationServices {
	s := apkRemovalPreparationServices{EngineSHA256: strings.Repeat("a", 64)}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			s.Inputs = append(s.Inputs, apkRemovalDormantInput{Path: prefix + service, Kind: "absent", ContentSHA256: apkTransitionDigest(nil)})
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		s.Inputs = append(s.Inputs, apkRemovalDormantInput{Path: name, Kind: "absent", ContentSHA256: apkTransitionDigest(nil)})
	}
	s.Inputs = append(s.Inputs, apkRemovalDormantInput{Path: openRCWireGuardMutexDirectory + "/membership", Kind: "membership", ContentSHA256: apkTransitionDigest(nil)})
	sort.Slice(s.Inputs, func(i, j int) bool { return s.Inputs[i].Path < s.Inputs[j].Path })
	return s
}

func TestAPKPreparationServiceScopeRejectsMissingOrAmbiguousInputs(t *testing.T) {
	tests := map[string]func(*apkRemovalPreparationServices){
		"missing original absence": func(s *apkRemovalPreparationServices) { s.Inputs = s.Inputs[1:] },
		"duplicate name":           func(s *apkRemovalPreparationServices) { s.Inputs = append(s.Inputs, s.Inputs[len(s.Inputs)-1]) },
		"unsorted":                 func(s *apkRemovalPreparationServices) { s.Inputs[0], s.Inputs[1] = s.Inputs[1], s.Inputs[0] },
		"absolute name":            func(s *apkRemovalPreparationServices) { s.Inputs[0].Path = "/etc/init.d/syswarden-core" },
		"traversal":                func(s *apkRemovalPreparationServices) { s.Inputs[0].Path = "../etc/init.d/syswarden-core" },
		"nonempty absence": func(s *apkRemovalPreparationServices) {
			s.Inputs[0].ContentSHA256 = apkTransitionDigest([]byte("unexpected"))
		},
		"physical absence": func(s *apkRemovalPreparationServices) { s.Inputs[0].Identity.Inode = 7 },
		"lost membership": func(s *apkRemovalPreparationServices) {
			for i := range s.Inputs {
				if s.Inputs[i].Kind == "membership" {
					s.Inputs[i].Kind = "absent"
				}
			}
		},
		"unknown engine": func(s *apkRemovalPreparationServices) { s.EngineSHA256 = "" },
	}
	if err := validateAPKRemovalPreparationServices(preparationServiceParserFixture()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			s := preparationServiceParserFixture()
			mutate(&s)
			if err := validateAPKRemovalPreparationServices(s); err == nil {
				t.Fatal("malformed service scope accepted")
			}
		})
	}
}

func TestAPKPreparationServiceScopeRequiresPhysicalKindBinding(t *testing.T) {
	for _, kind := range []string{"file", "directory", "symlink"} {
		for _, mode := range []uint32{syscall.S_IFREG | 0644, syscall.S_IFDIR | 0755, syscall.S_IFLNK | 0777} {
			s := preparationServiceParserFixture()
			name := "zz-parser-input"
			if kind == "directory" {
				name += "/"
			}
			s.Inputs = append(s.Inputs, apkRemovalDormantInput{Path: name, Kind: kind, ContentSHA256: apkTransitionDigest(nil), AttributesSHA256: apkTransitionDigest(nil), Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: mode}})
			want := map[string]uint32{"file": syscall.S_IFREG, "directory": syscall.S_IFDIR, "symlink": syscall.S_IFLNK}[kind]
			err := validateAPKRemovalPreparationServices(s)
			if (err == nil) != (mode&syscall.S_IFMT == want) {
				t.Fatalf("kind %s mode %o: %v", kind, mode, err)
			}
		}
	}
}

// Existing OpenRC observations keep trailing directory separators. This parser
// regression preserves that input convention without claiming a live owner.
func TestAPKPreparationServiceScopePreservesDirectoryProofKeys(t *testing.T) {
	for _, name := range []string{"/", "etc/", "run/openrc/"} {
		s := preparationServiceParserFixture()
		row := apkRemovalDormantInput{Path: name, Kind: "directory", ContentSHA256: apkTransitionDigest(nil), AttributesSHA256: apkTransitionDigest(nil), Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFDIR | 0755}}
		s.Inputs = append(s.Inputs, row)
		sort.Slice(s.Inputs, func(i, j int) bool { return s.Inputs[i].Path < s.Inputs[j].Path })
		if err := validateAPKRemovalPreparationServices(s); err != nil {
			t.Fatalf("original key %q: %v", name, err)
		}
	}
	for _, name := range []string{"etc", "etc//", "/etc/", "etc/../", "./", "../"} {
		s := preparationServiceParserFixture()
		s.Inputs = append(s.Inputs, apkRemovalDormantInput{Path: name, Kind: "directory", ContentSHA256: apkTransitionDigest(nil), AttributesSHA256: apkTransitionDigest(nil), Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFDIR | 0755}})
		sort.Slice(s.Inputs, func(i, j int) bool { return s.Inputs[i].Path < s.Inputs[j].Path })
		if err := validateAPKRemovalPreparationServices(s); err == nil {
			t.Fatalf("noncanonical key %q accepted", name)
		}
	}
}
