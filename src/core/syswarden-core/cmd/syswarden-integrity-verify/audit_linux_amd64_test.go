package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"syswarden-core/capsule"
)

// Limit the permission change to the test directory. Confirm the exact
// mode before relying on a refusal or a successful review.
func auditFixtureAccess(t *testing.T, dir *os.File, shared bool) {
	t.Helper()
	var err error
	want := os.ModeDir | 0700
	if shared {
		want = os.ModeDir | 0750
		err = dir.Chmod(0750) // #nosec G302 -- [0750] Exercise refusal of group access on an isolated synthetic audit directory.
	} else {
		err = dir.Chmod(0700) // #nosec G302 -- [0700] Restrict the synthetic audit directory to its owner before verifying private records.
	}
	if err != nil {
		t.Fatal(err)
	}
	st, err := dir.Stat()
	if err != nil || st.Mode() != want {
		t.Fatal("unexpected audit fixture mode", err)
	}
}

func privateAuditDirectory(t *testing.T) (*os.File, *os.Root) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	auditFixtureAccess(t, dir, false)
	return dir, root
}

func auditNames(t *testing.T, root *os.Root, count int) []string {
	t.Helper()
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	names, err := dir.Readdirnames(-1)
	if err != nil || len(names) != count {
		t.Fatal("unexpected audit entry count", len(names), err)
	}
	return names
}

func TestIntegrityVerifierAuditedOfflinePermit(t *testing.T) {
	at, uid := time.Now().Unix(), os.Geteuid()
	proof, raw := issue(t, at, at+600, at+600, at+600)
	permit := permitFixture(t, proof, raw, uid, at-1, at+300)
	grant, err := capsule.ResolveIntegrityDeliveryPermit(permit, uid, time.Unix(at, 0))
	if err != nil {
		t.Fatal(err)
	}
	p, trusted, delivery := inputFile(t, proof, 0600), inputFile(t, raw, 0400), inputFile(t, permit, 0400)
	dir, root := privateAuditDirectory(t)
	check := func(ok bool, files ...*os.File) {
		t.Helper()
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestIntegrityVerifierProcess$", "--",
			"--trusted-fd=3", "--delivery-fd=4", "--audit-dir-fd=5")
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = p, files, &stdout, &stderr
		err := cmd.Run()
		if ok {
			if err != nil || stdout.String() != auditSuccess || stderr.Len() != 0 {
				t.Fatal("verified delivery was not recorded", err)
			}
		} else if err == nil || stdout.Len() != 0 || stderr.String() != failure {
			t.Fatal("unconfirmed audit released success or private details")
		}
	}
	check(false, trusted, delivery)
	check(false, trusted, delivery, delivery)
	check(false, trusted, inputFile(t, permitFixture(t, proof, raw, uid^1, at-1, at+300), 0400), dir)
	auditFixtureAccess(t, dir, true)
	check(false, trusted, delivery, dir)
	auditNames(t, root, 0)
	auditFixtureAccess(t, dir, false)
	check(true, trusted, delivery, dir)
	check(true, trusted, delivery, dir)
	for _, name := range auditNames(t, root, 2) {
		info, err := root.Lstat(name)
		if err != nil || info.Mode() != 0600 {
			t.Fatal("audit record is not private", err)
		}
		b, err := root.ReadFile(name)
		var entry privateReview
		if err != nil || json.Unmarshal(b, &entry) != nil || entry.Attempt == "" || name != "review-"+entry.Attempt+".json" ||
			entry.CheckedAt.Unix() < at || entry.CheckedAt.Unix() >= at+300 || entry.CheckedAt.Location() != time.UTC {
			t.Fatal("lost the private attempt or verification time", err)
		}
		expected, err := json.Marshal(privateReview{entry.Attempt, grant.RecipientSHA256, grant.VerifierSHA256, grant.ProofSHA256, entry.CheckedAt})
		if err != nil || !bytes.Equal(b, expected) {
			t.Fatal("unexpected fields or transfer digests in private record", err)
		}
	}
}

func TestIntegrityVerifierWithholdsChangedAudit(t *testing.T) {
	proof, raw := issue(t, 120, 180, 190, 200)
	permit := permitFixture(t, proof, raw, os.Geteuid(), 125, 135)
	v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0400), delivery: inputFile(t, permit, 0400)}
	for _, change := range []string{"none", "directory", "file", "link", "rename", "bytes", "deadline"} {
		t.Run(change, func(t *testing.T) {
			dir, root := privateAuditDirectory(t)
			v.audit = dir
			calls := 0
			v.now = func() time.Time {
				calls++
				if calls == 3 {
					name := auditNames(t, root, 1)[0]
					var err error
					switch change {
					case "directory":
						auditFixtureAccess(t, dir, true)
					case "file":
						err = root.Chmod(name, 0400)
					case "link":
						err = root.Link(name, "another")
					case "rename":
						err = root.Rename(name, "held")
					case "bytes":
						err = root.WriteFile(name, []byte("different"), 0600)
					case "deadline":
						return time.Unix(135, 0)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				return time.Unix(130, 0)
			}
			if v.verify() != (change == "none") || calls != 3 {
				t.Fatal("wrong audit decision after the last permit check", calls)
			}
			count := 1
			if change == "link" {
				count++
			}
			auditNames(t, root, count)
		})
	}
}

func TestIntegrityVerifierPreservesDuplicateAttempt(t *testing.T) {
	dir, root := privateAuditDirectory(t)
	a := localAudit{dir: dir}
	if err := unix.Fstat(int(dir.Fd()), &a.parent); err != nil {
		t.Fatal(err)
	}
	const name = "review-fixture.json"
	if err := root.WriteFile(name, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.record(capsule.IntegrityDeliveryReview{Attempt: "fixture"}); err == nil || a.file != nil {
		t.Fatal("a duplicate attempt opened the original")
	}
	if data, err := root.ReadFile(name); err != nil || string(data) != "preserve" {
		t.Fatal("existing record changed", err)
	}
}
