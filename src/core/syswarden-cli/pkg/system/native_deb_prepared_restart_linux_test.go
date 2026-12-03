//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func preparedPublicationFixture(t *testing.T) debPreparedPublication {
	t.Helper()
	parent := t.TempDir()
	pin := func(path string) *pinnedServiceDirectory {
		t.Helper()
		dir, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(dir.close)
		return dir
	}
	state := filepath.Join(parent, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	return debPreparedPublication{pin(t.TempDir()), pin(state), pin(parent), debPreparedSource{"syswarden-base", strings.Repeat("a", 64)}}
}

func startPreparedAttempt(t *testing.T, p debPreparedPublication) *debPreparedAttempt {
	t.Helper()
	basis, err := p.coordinates()
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("filesystem lacks persistent generation: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.begin(basis)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Stop between successive durable operations without disturbing live processes.
// The retry reopens every object and does not receive a previous handle.
func TestDEBPreparedRestartFromDurableBoundaries(t *testing.T) {
	for _, boundary := range []string{"attempt", "staged", "committed", "renamed", "published"} {
		t.Run(boundary, func(t *testing.T) {
			p := preparedPublicationFixture(t)
			a := startPreparedAttempt(t, p)
			var first *debPreparedBarrier
			if boundary != "attempt" {
				f, err := p.stage(*a)
				if err != nil {
					t.Fatal(err)
				}
				observed, err := p.bind(f)
				if err != nil {
					t.Fatal(err)
				}
				first = &observed
				if boundary != "staged" {
					b, err := p.commit(f, *a, nil)
					if err != nil || b != *first {
						t.Fatal("commit original", err)
					}
					switch boundary {
					case "renamed":
						if err := unix.Renameat2(p.state.fd, debPreparedStage, p.state.fd, removalTombstoneName, unix.RENAME_NOREPLACE); err != nil {
							t.Fatal(err)
						}
					case "published":
						if err := p.promote(f, b, *a); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			path := p.state.root.Name()
			before, err := debPreparedMarker(p.custody, path, p.source, false)
			if boundary == "renamed" || boundary == "published" {
				if err != nil || before == nil || *before != *first {
					t.Fatal("read-only original", err)
				}
			} else {
				if err == nil || before != nil {
					t.Fatal("native admission accepted an unfinished preparation")
				}
				if _, err := p.state.root.Lstat(removalTombstoneName); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("read-only check exposed a public marker", err)
				}
			}
			original, err := debPreparedMarker(p.custody, path, p.source, true)
			if err != nil || original == nil || first != nil && *original != *first {
				t.Fatal("retry lost original identity", err)
			}
			checked, err := debPreparedMarker(p.custody, path, p.source, false)
			if err != nil || checked == nil || *checked != *original {
				t.Fatal("failed completed readback", err)
			}
			if _, err := p.state.root.Lstat(debPreparedStage); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stage survived promotion", err)
			}
		})
	}
}

func TestDEBPreparedRestartPreservesUnprovenAndReplacedObjects(t *testing.T) {
	for _, boundary := range []string{"unowned-stage", "active-before-authority", "active-after-attempt", "both", "replacement-before-commit", "replacement-after-commit", "missing-after-commit", "cross-source", "lost-attempt"} {
		t.Run(boundary, func(t *testing.T) {
			p := preparedPublicationFixture(t)
			var a *debPreparedAttempt
			if boundary != "unowned-stage" && boundary != "active-before-authority" {
				a = startPreparedAttempt(t, p)
			}
			put := func(name string) *os.File {
				t.Helper()
				f, err := p.state.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.WriteString(RemovalTombstoneRecord); err != nil {
					t.Fatal(err)
				}
				return f
			}
			var preserved string
			switch boundary {
			case "unowned-stage":
				preserved = debPreparedStage
			case "active-before-authority", "active-after-attempt":
				preserved = removalTombstoneName
			default:
				f, err := p.stage(*a)
				if err != nil {
					t.Fatal(err)
				}
				if boundary != "replacement-before-commit" && boundary != "cross-source" {
					if _, err := p.commit(f, *a, nil); err != nil {
						t.Fatal(err)
					}
				}
				switch boundary {
				case "both":
					preserved = removalTombstoneName
				case "replacement-before-commit", "replacement-after-commit":
					tag, err := readDebPreparedXattr[debPreparedStageWitness](f, debPreparedStageAttribute)
					if err != nil || tag == nil {
						t.Fatal(err)
					}
					if err := p.state.root.Rename(debPreparedStage, "original-stage"); err != nil {
						t.Fatal(err)
					}
					replacement := put(debPreparedStage)
					if err := writeDebPreparedXattr(replacement, debPreparedStageAttribute, *tag); err != nil {
						t.Fatal(err)
					}
					if err := replacement.Close(); err != nil {
						t.Fatal(err)
					}
				case "missing-after-commit":
					if err := p.state.root.Rename(debPreparedStage, "original-stage"); err != nil {
						t.Fatal(err)
					}
				case "cross-source":
					p.source.Package = "syswarden"
				case "lost-attempt":
					if err := p.state.root.Rename(debPreparedStage, removalTombstoneName); err != nil {
						t.Fatal(err)
					}
					if err := unix.Fremovexattr(p.custody.fd, debPreparedAttemptAttribute); err != nil {
						t.Fatal(err)
					}
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if preserved != "" {
				f := put(preserved)
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			inventory := func() map[string]debFinishFile {
				t.Helper()
				out := map[string]debFinishFile{}
				for _, name := range []string{debPreparedStage, removalTombstoneName, "original-stage"} {
					f, err := openDebPreparedMarker(p.state, name)
					if err != nil {
						t.Fatal(err)
					}
					if f == nil {
						continue
					}
					facts, err := inspectDEBFinishFile(f, 0600, int64(len(RemovalTombstoneRecord)))
					if err != nil {
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
					out[name] = facts
				}
				return out
			}
			before := inventory()
			for _, create := range []bool{false, true} {
				if _, err := debPreparedMarker(p.custody, p.state.root.Name(), p.source, create); err == nil {
					t.Fatalf("unproven boundary accepted, create %v", create)
				}
			}
			after := inventory()
			if len(before) != len(after) {
				t.Fatal("refusal changed retained names")
			}
			for n, b := range before {
				if after[n] != b {
					t.Fatal("refusal changed retained object", n)
				}
			}
		})
	}
}

func TestDEBPreparedPromotionRechecksHeldOriginalAndCustody(t *testing.T) {
	for _, change := range []string{"bytes", "stage-tag", "attempt", "receipt", "stage-name", "existing-active"} {
		t.Run(change, func(t *testing.T) {
			p := preparedPublicationFixture(t)
			a := startPreparedAttempt(t, p)
			f, err := p.stage(*a)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.Close(); err != nil {
					t.Error(err)
				}
			})
			b, err := p.commit(f, *a, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "bytes":
				_, err = f.WriteAt([]byte("X"), 0)
			case "stage-tag":
				err = unix.Fremovexattr(int(f.Fd()), debPreparedStageAttribute)
			case "attempt":
				err = unix.Fremovexattr(p.custody.fd, debPreparedAttemptAttribute)
			case "receipt":
				err = unix.Fremovexattr(p.custody.fd, debPreparedAttribute)
			case "stage-name":
				err = p.state.root.Rename(debPreparedStage, "original-stage")
			case "existing-active":
				err = p.state.root.WriteFile(removalTombstoneName, []byte("other removal"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := p.promote(f, b, *a); err == nil {
				t.Fatal("changed publication accepted")
			}
			if change == "existing-active" {
				data, err := p.state.root.ReadFile(removalTombstoneName)
				if err != nil || string(data) != "other removal" {
					t.Fatal("overwrote existing active marker", err)
				}
			} else if _, err := p.state.root.Lstat(removalTombstoneName); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published a changed original", err)
			}
		})
	}
}

func TestDebPreparedOriginSelectsAuthenticatedClosure(t *testing.T) {
	execution := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	fresh := debInstallClosed{Intent: other, Postinstall: execution, ManagerPID: 24}
	repair := nativeRepairTerminalClosed{
		Schema: "syswarden-native-repair-closed/v1", Operation: nativeRepairOperation,
		ExecutionSHA256: execution, Mode: "inactive", ActivationAuthorityUnchanged: true,
	}
	directory := nativeRepairTestDirectory(t)
	for _, record := range []struct {
		name string
		data any
	}{{"closed.json", fresh}, {"terminal-closed.json", repair}} {
		if err := nativeUpdateWrite(directory, record.name, record.data); err != nil {
			t.Fatal(err)
		}
	}
	freshDigest, err := debFinishDigest(fresh)
	if err != nil {
		t.Fatal(err)
	}
	repairDigest, err := debFinishDigest(repair)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, execution, receipt, path string
		valid                          bool
	}{
		{"fresh", "", freshDigest, filepath.Join(debInstallOrigins, "syswarden"), true},
		{"repair", execution, repairDigest, filepath.Join(nativeRepairRoot, "execution-"+execution), true},
		{"fresh-receipt-in-repair", execution, freshDigest, filepath.Join(nativeRepairRoot, "execution-"+execution), false},
		{"repair-receipt-in-fresh", "", repairDigest, filepath.Join(debInstallOrigins, "syswarden"), false},
		{"other-execution", other, repairDigest, filepath.Join(nativeRepairRoot, "execution-"+other), false},
		{"invalid-selector", "../execution", repairDigest, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := nativeDEBFinishOrigin{Package: "syswarden", RepairExecutionSHA256: tc.execution, InstallationReceiptSHA256: tc.receipt}
			path, err := origin.preparationLocation()
			if path != tc.path || (err == nil) != (tc.path != "") {
				t.Fatalf("custody path %q, want %q: %v", path, tc.path, err)
			}
			if err == nil {
				err = origin.attestPreparationClosure(directory)
			}
			if (err == nil) != tc.valid {
				t.Fatalf("custody acceptance differs: %v", err)
			}
		})
	}
}
