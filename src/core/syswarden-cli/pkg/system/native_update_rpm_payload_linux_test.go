//go:build linux

package system

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"strings"
	"testing"
)

func nativeUpdateRPMFixtureSize(t *testing.T, value int) uint32 {
	t.Helper()
	result, ok := checkedSystemTestIdentity(value)
	if !ok {
		t.Fatal("native RPM fixture size exceeds uint32")
	}
	return result
}

func nativeUpdateRPMHeaderFixture(t *testing.T, name, kind, target string, flags uint32) authenticatedRPMHeader {
	t.Helper()
	header := authenticatedRPMHeader{entries: map[uint32]authenticatedRPMEntry{}}
	addStrings := func(tag uint32, values []string) {
		offset := len(header.data)
		for _, v := range values {
			header.data = append(header.data, []byte(v)...)
			header.data = append(header.data, 0)
		}
		header.entries[tag] = authenticatedRPMEntry{tag: tag, kind: 8, offset: nativeUpdateRPMFixtureSize(t, offset), end: nativeUpdateRPMFixtureSize(t, len(header.data)), count: nativeUpdateRPMFixtureSize(t, len(values))}
	}
	addNumber := func(tag, kind, value uint32) {
		offset := len(header.data)
		if kind == 3 {
			if value > 1<<16-1 {
				t.Fatal("native RPM fixture value exceeds uint16")
				return
			}
			header.data = binary.BigEndian.AppendUint16(header.data, uint16(value))
		} else {
			header.data = binary.BigEndian.AppendUint32(header.data, value)
		}
		header.entries[tag] = authenticatedRPMEntry{tag: tag, kind: kind, offset: nativeUpdateRPMFixtureSize(t, offset), end: nativeUpdateRPMFixtureSize(t, len(header.data)), count: 1}
	}
	split := strings.LastIndex(name, "/")
	addStrings(1117, []string{name[split+1:]})
	addStrings(1118, []string{"/" + name[:split+1]})
	addNumber(1116, 4, 0)
	mode, size, digest := uint32(0100750), uint32(3), apkTransitionDigest([]byte("one"))
	switch kind {
	case "directory":
		mode, size, digest = 0040755, 0, ""
	case "symlink":
		mode, size, digest = 0120777, nativeUpdateRPMFixtureSize(t, len(target)), ""
	}
	addNumber(1030, 3, mode)
	addNumber(1028, 4, size)
	addNumber(1037, 4, flags)
	addNumber(5011, 4, 8)
	addStrings(1035, []string{digest})
	addStrings(1036, []string{target})
	addStrings(1039, []string{"root"})
	addStrings(1040, []string{"root"})
	return header
}
func TestNativeUpdateRPMBuildIDFlagsAreConfinedToExactArtifactPaths(t *testing.T) {
	link := nativeUpdateBuildIDRoot + "/ab/" + strings.Repeat("c", 38)
	target := "../../../../opt/syswarden/bin/syswarden-core"
	for _, test := range []struct {
		name, kind, target string
		flags              uint32
		allowed            bool
	}{
		{link, "symlink", target, 4096, true},
		{nativeUpdateBuildIDRoot, "directory", "", 4096, true},
		{qualificationPackageCLIPath, "file", "", 0, true},
		{qualificationPackageCLIPath, "file", "", 4096, false},
		{link, "symlink", target, 4097, false},
		{link, "symlink", target, 64, false},
		{nativeUpdateBuildIDRoot + "/../foreign", "file", "", 4096, false},
	} {
		header := nativeUpdateRPMHeaderFixture(t, test.name, test.kind, test.target, test.flags)
		_, err := nativeUpdateRPMHeaderMembers(header)
		if (err == nil) != test.allowed {
			t.Fatalf("%s flags %d: %v", test.name, test.flags, err)
		}
	}
	for _, name := range []string{nativeUpdateBuildIDRoot + "/AB", nativeUpdateBuildIDRoot + "/ab/" + strings.Repeat("c", 37), nativeUpdateBuildIDRoot + "/ab/" + strings.Repeat("g", 38), nativeUpdateBuildIDRoot + "/ab/../foreign"} {
		if nativeUpdateBuildIDKind(name) != "" {
			t.Fatal("unbounded build-ID path accepted", name)
		}
	}
	for _, target := range []string{"../../../../etc/ssh/sshd_config", "/opt/syswarden/bin/syswarden-core", "../../../../opt/syswarden/bin/syswarden-core/../administrator"} {
		if nativeUpdateBuildIDTarget(target) {
			t.Fatal("foreign build-ID target accepted")
		}
	}
}
func TestNativeUpdateRPMHeaderRejectsMalformedNativeFileArrays(t *testing.T) {
	for _, change := range []string{"short-flags", "wrong-digest-algorithm", "header-path-alias", "foreign-owner", "unbounded-script"} {
		header := nativeUpdateRPMHeaderFixture(t, qualificationPackageCLIPath, "file", "", 0)
		switch change {
		case "short-flags":
			entry := header.entries[1037]
			entry.end--
			header.entries[1037] = entry
		case "wrong-digest-algorithm":
			entry := header.entries[5011]
			header.data[entry.end-1] = 1
		case "header-path-alias":
			entry := header.entries[1117]
			header.data[entry.offset] = '/'
		case "foreign-owner":
			entry := header.entries[1039]
			header.data[entry.offset] = 'b'
		case "unbounded-script":
			header.entries[1023] = authenticatedRPMEntry{kind: 6, count: 1, offset: 0, end: nativeUpdateRPMFixtureSize(t, len(header.data)+1)}
			if _, err := nativeUpdateRPMScript(header, 1023); err == nil {
				t.Fatal("unbounded script read accepted")
			}
			continue
		}
		if _, err := nativeUpdateRPMHeaderMembers(header); err == nil {
			t.Fatal(change, "accepted")
		}
	}
}

func TestNativeUpdateRPMSharedTreeMonitorAllowsOnlyReviewedNativeEffects(t *testing.T) {
	allow := nativeUpdateWatchAllowance{Names: map[string]bool{"owned": true}, Metadata: true, Retire: true}
	for _, test := range []struct {
		name     string
		mask     uint32
		accepted bool
	}{
		{"owned", unix.IN_CREATE, true}, {"owned", unix.IN_DELETE, true}, {"owned", unix.IN_MOVED_TO, true},
		{"unrelated", unix.IN_CREATE, false}, {"unrelated", unix.IN_CLOSE_WRITE, false}, {"unrelated", unix.IN_DELETE, false},
		{"", unix.IN_ATTRIB, true}, {"", unix.IN_DELETE_SELF, true}, {"", unix.IN_IGNORED, true},
		{"owned", unix.IN_Q_OVERFLOW, false}, {"", unix.IN_UNMOUNT, false}, {"", unix.IN_MOVE_SELF, false},
	} {
		if allow.accepts(test.name, test.mask) != test.accepted {
			t.Fatal(test)
		}
	}
	allow.Retire = false
	if allow.accepts("", unix.IN_DELETE_SELF) || allow.accepts("", unix.IN_IGNORED) {
		t.Fatal("original shared directory retirement accepted")
	}
	if (nativeUpdateWatchAllowance{}).accepts("owned", unix.IN_CLOSE_WRITE) {
		t.Fatal("unrelated shared directory mutation accepted")
	}
}
