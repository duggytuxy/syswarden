//go:build linux

package system

import (
	"os"
	"testing"
)

func TestAPKProcessEvidenceRequiresProcfsAndFixedLink(t *testing.T) {
	process, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := process.Close(); err != nil {
			t.Error(err)
		}
	})
	temp, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := temp.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := temp.WriteFile("exe", []byte("ordinary file"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		root *os.Root
		name string
	}{{temp, "exe"}, {process, "status"}} {
		file, err := openAPKProcessEvidence(tc.root, tc.name)
		if err == nil {
			t.Errorf("unexpectedly opened %q", tc.name)
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	file, err := openAPKProcessEvidence(process, "exe")
	if err != nil {
		t.Fatal(err)
	}
	actual, statErr := file.Stat()
	closeErr := file.Close()
	expected, err := os.Stat("/proc/self/exe")
	if statErr != nil || closeErr != nil || err != nil || !os.SameFile(expected, actual) {
		t.Fatalf("executable evidence differs: stat=%v close=%v expected=%v", statErr, closeErr, err)
	}
}
