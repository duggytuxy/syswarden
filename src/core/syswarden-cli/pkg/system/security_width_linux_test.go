//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestAPKHistoricalPermissionWidthsCannotAliasNativeModes(t *testing.T) {
	checksum := "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
	dependencies, err := apkExecutionJSON([]string{"fixture-dependency"})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []int64{0755, 1<<32 + 0755, -1<<32 + 0755} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			root := t.TempDir()
			installed := []byte("P:syswarden\nV:4.10.4\nA:x86_64\nC:" + checksum + "\nD:fixture-dependency\nF:opt\nM:0:0:755\n\n")
			freshAPKFixtureWrite(t, root, "lib/apk/db/installed", installed, 0644)
			var scripts bytes.Buffer
			writer := tar.NewWriter(&scripts)
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureWrite(t, root, "lib/apk/db/scripts.tar", scripts.Bytes(), 0644)
			source := nativeUpdateArtifactRecord{Version: "v4.10.4", Archive: nativeUpdateArchive{DependenciesSHA256: apkTransitionDigest(dependencies), Members: []nativeUpdateMember{{Path: "opt", Kind: "directory", Mode: mode}}}}
			_, err := observeAPKHistoricalSource(t.Context(), root, source, checksum)
			if mode == 0755 {
				if err != nil {
					t.Fatal("valid exact mode refused", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "permission bits exceed") {
				t.Fatal("wide permission alias was not rejected at the numeric boundary", err)
			}
		})
	}
}

func TestNativeRPMQueryConfinementRejectsDescriptorOverflowBeforeSyscalls(t *testing.T) {
	for _, fd := range []int{-1, 1 << 31, 1 << 32} {
		if err := restrictNativeRPMQueryWrites(fd); err == nil || !strings.Contains(err.Error(), "descriptor range") {
			t.Fatalf("descriptor %d not rejected before Landlock calls: %v", fd, err)
		}
	}
}
