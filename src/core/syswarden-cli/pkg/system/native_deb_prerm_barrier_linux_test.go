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

func TestDEBNativePrermBarrier(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		kind := "ordinary"
		if prepared {
			kind = "prepared"
		}
		for _, change := range []string{"unchanged", "missing", "replacement", "state-directory", "installation", "transaction", "shell", "dpkg", "arguments", "foreign-attempt", "staged", "deferred", "finalizing", "lost-attempt"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				p := preparedPublicationFixture(t)
				statePath := p.state.root.Name()
				pin := func() *pinnedServiceDirectory {
					t.Helper()
					d, err := openExistingPinnedServiceDirectory(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(d.close)
					return d
				}
				dir, installed := pin(), p.custody
				prerm := debNativePrerm{
					intent: debFinishIntent{Manager: apkNativeProcess{PID: 271, Start: 101}, ArgumentsSHA256: strings.Repeat("a", 64)},
					shell:  apkNativeProcess{PID: 314, ParentPID: 271, Start: 128},
				}
				custody, other := dir, installed
				if prepared {
					marker, err := debPreparedMarker(installed, statePath, p.source, true)
					if err != nil {
						t.Fatal(err)
					}
					prerm.intent.Prepared = &debPreparedHandoff{Original: *marker}
					custody, other = installed, dir
				}
				digest, err := debFinishDigest(prerm.intent)
				if err != nil {
					t.Fatal(err)
				}
				prerm.intentSHA256 = digest
				// The package inventory is still live at this phase.
				if err := p.state.root.WriteFile("generated-state", []byte("pending cleanup\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := prerm.barrierAt(dir, installed, statePath, p.source, false); err == nil {
					t.Fatal("terminal observation accepted a missing native publication")
				}
				first, err := prerm.barrierAt(dir, installed, statePath, p.source, true)
				if err != nil {
					t.Fatal(err)
				}
				switch change {
				case "missing", "replacement":
					err = p.state.root.Rename(removalTombstoneName, "saved-marker")
					if err == nil && change == "replacement" {
						err = p.state.root.WriteFile(removalTombstoneName, []byte(RemovalTombstoneRecord), 0600)
					}
				case "state-directory":
					if err = os.Rename(statePath, statePath+".original"); err == nil {
						err = os.Mkdir(statePath, 0700)
					}
					if err == nil {
						err = os.Rename(filepath.Join(statePath+".original", removalTombstoneName), filepath.Join(statePath, removalTombstoneName))
					}
				case "installation":
					installed = pin()
				case "transaction":
					dir = pin()
				case "shell":
					prerm.shell.Start++
				case "dpkg":
					prerm.intent.Manager.Start++
					prerm.intentSHA256, err = debFinishDigest(prerm.intent)
				case "arguments":
					prerm.intent.ArgumentsSHA256 = strings.Repeat("b", 64)
					prerm.intentSHA256, err = debFinishDigest(prerm.intent)
				case "foreign-attempt":
					err = writeDebPreparedXattr(other.file, debPreparedAttemptAttribute, debPreparedAttempt{})
				case "lost-attempt":
					err = unix.Fremovexattr(custody.fd, debPreparedAttemptAttribute)
				case "staged", "deferred", "finalizing":
					named := map[string]string{"staged": debPreparedStage, "deferred": "removed-awaiting-purge-v1", "finalizing": removalFinalizingName}
					parent := p.state
					if change == "finalizing" {
						parent = p.parent
					}
					err = parent.root.WriteFile(named[change], []byte(RemovalTombstoneRecord), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				current, err := prerm.barrierAt(dir, installed, statePath, p.source, false)
				if change == "unchanged" {
					if err != nil || current == nil || *current != *first {
						t.Fatalf("original marker refused: %v", err)
					}
				} else if err == nil {
					t.Fatal("changed transaction or barrier accepted")
				}
			})
		}
	}
}

func TestDEBNativePrermNeverAdoptsExistingOrdinaryMarker(t *testing.T) {
	p := preparedPublicationFixture(t)
	dir, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := p.state.root.WriteFile(removalTombstoneName, []byte(RemovalTombstoneRecord), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := p.state.root.Stat(removalTombstoneName)
	if err != nil {
		t.Fatal(err)
	}
	for _, publish := range []bool{true, false} {
		if _, err := (debNativePrerm{}).barrierAt(dir, p.custody, p.state.root.Name(), p.source, publish); err == nil {
			t.Fatal("foreign public marker accepted")
		}
	}
	now, err := p.state.root.Stat(removalTombstoneName)
	if err != nil || !os.SameFile(original, now) {
		t.Fatal("foreign marker replaced", err)
	}
	if _, err := p.state.root.Lstat(debPreparedStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected staging file", err)
	}
	if attempt, err := readDebPreparedXattr[debPreparedAttempt](dir.file, debPreparedAttemptAttribute); err != nil || attempt != nil {
		t.Fatal("foreign marker received an attempt", err)
	}
}
