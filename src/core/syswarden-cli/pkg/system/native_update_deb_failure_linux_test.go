//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeUpdateDPKGFailureUsesBoundDiagnostics(t *testing.T) {
	for _, altered := range []bool{false, true} {
		name := "original"
		if altered {
			name = "changed-log"
		}
		t.Run(name, func(t *testing.T) {
			d, digest, execution := nativeRepairClosedFixture(t)
			var result nativeUpdateNativeResult
			if _, err := nativeUpdateRead(d, "native-result.json", &result); err != nil {
				t.Fatal(err)
			}
			result.Completed, result.ExitCode = false, 2
			raw, err := apkExecutionJSON(result)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d.file.Name(), "native-result.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if altered {
				if err := os.WriteFile(filepath.Join(d.file.Name(), "native-output.log"), []byte("different output"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, got, evidence, err := inspectNativeUpdatePositiveRecords(t.Context(), d, digest, execution)
			if err == nil || got != result || evidence != nil {
				t.Fatalf("unexpected Debian failure result: %+v, %v", got, err)
			}
			path := filepath.Join(nativeUpdateRoot, "execution-"+digest, "native-output.log")
			if altered {
				if strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "differs from the original result") {
					t.Fatalf("referred to unverified output: %v", err)
				}
			} else if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "original dpkg exited with status 2") {
				t.Fatalf("lost the original exit or matching log: %v", err)
			}
		})
	}
}
