//go:build linux

package system

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func apkKeeperHostFixture(t *testing.T, name string) (string, *apkRemovalKeeperJournal) {
	t.Helper()
	host, legacy := apkKeeperPayloadFixture(t, name)
	// The payload-only fixture remains immutable and separately attributable.
	for _, dir := range []string{"etc/syswarden", "etc/init.d", "etc/conf.d", "etc/runlevels/default", "etc/nftables.d", "run/openrc/started"} {
		if err := mkdirAllSystemTestAt(host, dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for name, raw := range map[string][]byte{"etc/syswarden/99-user.toml": []byte("# administrator configuration\nsecret = 'private fixture'\n"), "etc/init.d/admin-service": []byte("#!/sbin/openrc-run\n# inert administrator fixture\n"), "etc/conf.d/admin-service": {0xff, 0, 0xfe, 10}, "etc/nftables.d/admin.nft": []byte("table inet administrator_fixture {}\n"), "etc/syswarden/membership": []byte("legitimate file named membership\n")} {
		if err := os.WriteFile(filepath.Join(host, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/init.d/admin-service", filepath.Join(host, "etc/runlevels/default/admin-service")); err != nil {
		t.Fatal(err)
	}
	e, err := captureAPKRemovalHostEvidence(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(e)
	if err != nil {
		t.Fatal(err)
	}
	record := legacy.record
	proposal, err := captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := apkExecutionJSON(proposal)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalPayload = proposal
	record.OriginalPayloadSHA256 = apkTransitionDigest(payloadRaw)
	record.Schema = apkRemovalKeeperHostJournalSchema
	record.OriginalHostSHA256 = apkTransitionDigest(raw)
	encoded, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := legacy.originalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	j, err := createAPKRemovalKeeperJournalWithHost(t.Context(), host, filepath.Join(filepath.Dir(legacy.path), apkTransitionDigest(encoded)), record, snapshot, e)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return host, j
}

func TestAPKRemovalKeeperHostSurvivesConfigurationLoss(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, j := apkKeeperHostFixture(t, name)
			before, err := os.ReadFile(filepath.Join(j.path, apkRemovalHostLeaf))
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := j.readHostEvidence()
			if err != nil {
				t.Fatal(err)
			}
			found := map[string]bool{}
			for _, r := range evidence.Entries {
				switch r.Path {
				case "etc/conf.d/admin-service":
					if !bytes.Equal(r.Content, []byte{0xff, 0, 0xfe, 10}) {
						t.Fatal("binary bytes rewritten")
					}
					found[r.Path] = true
				case "etc/runlevels/default/admin-service":
					if r.Kind != "symlink" || r.Target != "/etc/init.d/admin-service" {
						t.Fatal("service link lost")
					}
					found[r.Path] = true
				case "etc/nftables.d/admin.nft", "etc/syswarden/99-user.toml", "etc/syswarden/membership":
					if r.Kind != "file" || len(r.Content) == 0 {
						t.Fatal("private shared evidence missing")
					}
					found[r.Path] = true
				}
			}
			if len(found) != 5 {
				t.Fatal("selected original evidence missing")
			}
			if err = j.revalidateHostSource(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			// Remove only inert fixture trees. Durable inspection must not reinstall or
			// infer ownership of shared configuration, service definitions or rules.
			for _, tree := range []string{"etc/syswarden", "etc/init.d", "etc/conf.d", "etc/runlevels", "etc/nftables.d"} {
				if err = os.RemoveAll(filepath.Join(host, tree)); err != nil {
					t.Fatal(err)
				}
			}
			if err = j.revalidateHostSource(t.Context(), host); err == nil {
				t.Fatal("lost source accepted")
			}
			if err = j.Revalidate(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, j.digest)
				if err != nil {
					t.Fatal(err)
				}
				if !review.HostEvidenceRetained || review.HostEvidenceSHA256 != j.record.OriginalHostSHA256 || review.RuntimeRulesRetained || !review.RecoveryRequired || review.MutationAuthorized {
					t.Fatal("inspection changed scope or authority", review)
				}
			}
			after, err := os.ReadFile(filepath.Join(j.path, apkRemovalHostLeaf))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("private evidence changed", err)
			}
			if _, err = os.Lstat(filepath.Join(host, "etc/syswarden")); !os.IsNotExist(err) {
				t.Fatal("inspection restored configuration", err)
			}
		})
	}
}

func TestAPKRemovalKeeperHostRejectsSourceDrift(t *testing.T) {
	for _, kind := range []string{"configuration", "service", "rule", "new-file", "link-target", "same-byte-replacement", "hardlink", "unsafe-mode", "oversized", "root-symlink", "invalid-name", "invalid-target"} {
		t.Run(kind, func(t *testing.T) {
			host, j := apkKeeperHostFixture(t, "syswarden-base")
			name := filepath.Join(host, "etc/syswarden/99-user.toml")
			var err error
			switch kind {
			case "configuration":
				err = os.WriteFile(name, []byte("changed\n"), 0600)
			case "service":
				err = os.WriteFile(filepath.Join(host, "etc/init.d/admin-service"), []byte("changed service\n"), 0600)
			case "rule":
				err = os.WriteFile(filepath.Join(host, "etc/nftables.d/admin.nft"), []byte("changed rule\n"), 0600)
			case "new-file":
				err = os.WriteFile(filepath.Join(host, "etc/syswarden/new.toml"), []byte("new\n"), 0600)
			case "link-target":
				name = filepath.Join(host, "etc/runlevels/default/admin-service")
				err = os.Remove(name)
				if err == nil {
					err = os.Symlink("/different", name)
				}
			case "same-byte-replacement":
				var raw []byte
				raw, err = readSystemTestFileAt(host, systemFixtureRelative(t, host, name))
				if err == nil {
					err = os.Rename(name, name+".saved")
				}
				if err == nil {
					err = writeSystemTestFileAt(host, systemFixtureRelative(t, host, name), raw, 0600)
				}
				if err == nil {
					err = os.Remove(name + ".saved")
				}
			case "hardlink":
				err = os.Link(name, filepath.Join(t.TempDir(), "linked"))
			case "unsafe-mode":
				err = chmodSystemTestPathAt(host, "etc/syswarden/99-user.toml", 0660)
			case "oversized":
				err = os.WriteFile(name, bytes.Repeat([]byte{0}, (1<<20)+1), 0600)
			case "invalid-name":
				err = os.WriteFile(filepath.Join(host, "etc/syswarden/invalid-"+string([]byte{0xff})), []byte("inert"), 0600)
			case "invalid-target":
				err = os.Symlink(string([]byte{0xff}), filepath.Join(host, "etc/syswarden/invalid-target"))
			case "root-symlink":
				other := host + "-link"
				err = os.Symlink(host, other)
				if err == nil {
					t.Cleanup(func() { _ = os.Remove(other) })
					host = other
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = j.revalidateHostSource(t.Context(), host); err == nil {
				t.Fatal("changed source accepted")
			}
			if err = j.Revalidate(t.Context()); err != nil {
				t.Fatal("source change damaged retained evidence", err)
			}
		})
	}
}

func TestAPKRemovalKeeperHostRejectsIncompleteCustody(t *testing.T) {
	for _, kind := range []string{"missing", "bytes", "same-byte-replacement", "hardlink", "symlink", "mode", "pending", "extra"} {
		t.Run(kind, func(t *testing.T) {
			host, j := apkKeeperHostFixture(t, "syswarden")
			name := filepath.Join(j.path, apkRemovalHostLeaf)
			var err error
			switch kind {
			case "missing":
				err = os.Remove(name)
			case "bytes":
				err = os.Chmod(name, 0600)
				if err == nil {
					err = os.WriteFile(name, []byte("{}\n"), 0400)
				}
			case "same-byte-replacement":
				var raw []byte
				raw, err = readSystemTestFileAt(j.path, apkRemovalHostLeaf)
				if err == nil {
					err = os.Rename(name, name+".saved")
				}
				if err == nil {
					err = writeSystemTestFileAt(j.path, apkRemovalHostLeaf, raw, 0400)
				}
				if err == nil {
					err = os.Remove(name + ".saved")
				}
			case "hardlink":
				err = os.Link(name, filepath.Join(t.TempDir(), "linked"))
			case "symlink":
				err = os.Rename(name, name+".saved")
				if err == nil {
					err = os.Symlink(name+".saved", name)
				}
			case "mode":
				err = chmodSystemTestPathAt(j.path, apkRemovalHostLeaf, 0644)
			case "pending", "extra":
				err = os.WriteFile(filepath.Join(j.path, kind), []byte("{}\n"), 0400)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = j.Revalidate(t.Context()); err == nil {
				t.Fatal("changed held evidence accepted")
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			// Same-byte replacement after all handles close is a new descriptor custody,
			// still bound to the original digest. No historical inode claim is invented.
			review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, j.digest)
			if kind == "same-byte-replacement" {
				if err != nil || review == nil || review.MutationAuthorized {
					t.Fatal("digest-bound reopen failed", err)
				}
			} else if err == nil || review != nil {
				t.Fatal("incomplete evidence reopened", err)
			}
		})
	}
}

func TestAPKRemovalKeeperHostRejectsForgedShape(t *testing.T) {
	_, j := apkKeeperHostFixture(t, "syswarden")
	original, err := j.readHostEvidence()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"authority", "runtime-claim", "schema", "missing-root", "missing-scope", "duplicate", "unsorted", "outside", "missing-child", "members", "owner", "content", "type", "size"} {
		t.Run(kind, func(t *testing.T) {
			var e apkRemovalHostEvidence
			if err := decodeAPKTransitionJSON(raw, &e); err != nil {
				t.Fatal(err)
			}
			idx := 0
			for i, r := range e.Entries {
				if r.Path == "etc/syswarden/99-user.toml" {
					idx = i
				}
			}
			switch kind {
			case "authority":
				e.RecoveryAuthorized = true
			case "runtime-claim":
				e.RuntimeRulesIncluded = true
			case "schema":
				e.Schema = "unknown"
			case "missing-root":
				e.Entries = e.Entries[1:]
			case "missing-scope":
				for i, r := range e.Entries {
					if r.Path == "etc/anacrontab" {
						e.Entries = append(e.Entries[:i], e.Entries[i+1:]...)
						break
					}
				}
			case "duplicate":
				e.Entries = append(e.Entries, e.Entries[len(e.Entries)-1])
			case "unsorted":
				e.Entries[0], e.Entries[1] = e.Entries[1], e.Entries[0]
			case "outside":
				e.Entries[idx].Path = "outside"
			case "missing-child":
				e.Entries = append(e.Entries[:idx], e.Entries[idx+1:]...)
			case "members":
				for i, r := range e.Entries {
					if r.Path == "etc/syswarden" {
						e.Entries[i].Children = nil
					}
				}
			case "owner":
				e.Entries[idx].Identity.UID++
			case "content":
				e.Entries[idx].Content = nil
			case "type":
				e.Entries[idx].Kind = "socket"
			case "size":
				e.Entries[idx].Identity.Size++
			}
			if err := validateAPKRemovalHostEvidence(&e); err == nil {
				t.Fatal("forged host scope accepted")
			}
		})
	}
	if !reflect.DeepEqual(original.Entries[0].Content, []byte(nil)) {
		t.Fatal("unexpected root content")
	}
	for _, schema := range []string{apkRemovalKeeperJournalSchema, apkRemovalKeeperPayloadJournalSchema} {
		r := j.record
		r.Schema = schema
		if err := validateAPKRemovalKeeperJournalRecord(r); err == nil {
			t.Fatal("legacy claimed host evidence")
		}
	}
	r := j.record
	r.OriginalHostSHA256 = strings.Repeat("F", 64)
	if err := validateAPKRemovalKeeperJournalRecord(r); err == nil {
		t.Fatal("invalid digest accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := captureAPKRemovalHostEvidence(ctx, "/"); err == nil {
		t.Fatal("canceled capture accepted")
	}
}
