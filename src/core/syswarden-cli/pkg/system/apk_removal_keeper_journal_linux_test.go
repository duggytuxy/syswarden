//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// These identities are deliberately inert. Journal tests establish evidence
// custody, not live four-role admission; the native bridge scenario does that.
func apkKeeperJournalFixture(t *testing.T, name string) (apkRemovalKeeperJournalRecord, *os.File) {
	t.Helper()
	selected, world, database, _, _ := apkRemovalTestState(name)
	executable := nativeActivationRuntimeFile{SHA256: strings.Repeat("a", 64), Identity: apkTransitionIdentity{Inode: 1}}
	keeper := apkNativeProcess{PID: 100, ParentPID: 99, Start: 1, Executable: executable}
	supervisor := apkNativeProcess{PID: 101, ParentPID: 100, Start: 2, Executable: executable}
	native := apkNativeProcess{PID: 102, ParentPID: 101, Start: 3, Executable: executable}
	helper := apkNativeProcess{PID: 103, ParentPID: 102, Start: 4, Executable: executable}
	binding := apkRemovalSnapshotBinding{selected, "11111111-1111-4111-8111-111111111111", supervisor.PID, supervisor.Start, executable.SHA256}
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	gate := apkTransitionHostEntry{Path: apkTransitionGateDirectory + "/" + apkRemovalGateName, Content: []byte("#!/bin/sh\nexit 1\n")}
	plan := apkRemovalBarrierPlan{Original: binding, SnapshotSHA256: digest, Supervisor: supervisor, Native: native, Helper: executable, Lock: apkDatabaseLockProposal{Lock: apkTransitionIdentity{Inode: 2}}, Gate: gate, Hooks: apkNativeHookProposal{Entries: []apkTransitionHostEntry{gate}}}
	record := apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: plan, Keeper: keeper, Helper: helper}
	if err = validateAPKRemovalKeeperJournalRecord(record); err != nil {
		t.Fatal(err)
	}
	return record, snapshot
}

func newAPKKeeperJournalTest(t *testing.T, name string) *apkRemovalKeeperJournal {
	t.Helper()
	record, snapshot := apkKeeperJournalFixture(t, name)
	parent := t.TempDir()
	if err := chmodSystemTestPathAt(parent, ".", 0700); err != nil {
		t.Fatal(err)
	}
	j, err := createAPKRemovalKeeperJournal(t.Context(), filepath.Join(parent, "transaction"), record, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestAPKRemovalKeeperJournalDurableOriginal(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			j := newAPKKeeperJournalTest(t, name)
			digest, path := j.digest, j.path
			original, err := j.originalSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			want, err := readAPKRemovalOriginalSnapshot(original, j.record.Plan.SnapshotSHA256, j.record.Plan.Original)
			if err != nil {
				t.Fatal(err)
			}
			if err = original.Close(); err != nil {
				t.Fatal(err)
			}
			if second, err := reopenAPKRemovalKeeperJournal(t.Context(), path, digest); err == nil || second != nil {
				t.Fatal("concurrent journal owner accepted")
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := reopenAPKRemovalKeeperJournal(t.Context(), path, digest)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			restored, err := reopened.originalSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			got, err := readAPKRemovalOriginalSnapshot(restored, reopened.record.Plan.SnapshotSHA256, reopened.record.Plan.Original)
			if err != nil || !bytes.Equal(got.World, want.World) || !bytes.Equal(got.Database, want.Database) {
				t.Fatal("durable original bytes differ", err)
			}
			if seals, err := unix.FcntlInt(restored.Fd(), unix.F_GET_SEALS, 0); err != nil || seals != apkRemovalSnapshotSeals {
				t.Fatal("restored snapshot is mutable", err)
			}
			if _, err = restored.WriteAt([]byte{0}, 0); err == nil {
				t.Fatal("restored snapshot accepted writes")
			}
			if err = reopened.Revalidate(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAPKRemovalKeeperJournalDetectsEvidenceDrift(t *testing.T) {
	for _, kind := range []string{"same-byte-replacement", "in-place-drift", "hardlink", "symlink", "mode", "unexpected", "missing", "pending", "directory-replacement", "directory-mode", "parent-replacement", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			j := newAPKKeeperJournalTest(t, "syswarden-base")
			path := filepath.Join(j.path, "original.json")
			raw, err := readSystemTestFileAt(j.path, "original.json")
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			switch kind {
			case "same-byte-replacement":
				err = os.Rename(path, path+".saved")
				if err == nil {
					err = writeSystemTestFileAt(j.path, "original.json", raw, 0400)
				}
				if err == nil {
					err = os.Remove(path + ".saved")
				}
			case "in-place-drift":
				err = os.Chmod(path, 0600)
				if err == nil {
					err = writeSystemTestFileAt(j.path, "original.json", append(raw, ' '), 0600)
				}
				if err == nil {
					err = os.Chmod(path, 0400)
				}
			case "hardlink":
				err = os.Link(path, filepath.Join(t.TempDir(), "linked"))
			case "symlink":
				err = os.Rename(path, path+".saved")
				if err == nil {
					err = os.Symlink("original.json.saved", path)
				}
			case "mode":
				err = chmodSystemTestPathAt(j.path, "original.json", 0644)
			case "unexpected":
				err = os.WriteFile(filepath.Join(j.path, "complete.json"), []byte("{}"), 0400)
			case "missing":
				err = os.Remove(path)
			case "pending":
				err = writeSystemTestFileAt(j.path, ".original.json.pending", raw, 0400)
			case "directory-replacement":
				err = os.Rename(j.path, j.path+".saved")
				if err == nil {
					err = os.Mkdir(j.path, 0700)
				}
			case "directory-mode":
				err = chmodSystemTestPathAt(j.path, ".", 0755)
			case "parent-replacement":
				parent := filepath.Dir(j.path)
				err = os.Rename(parent, parent+".saved")
				if err == nil {
					err = os.Mkdir(parent, 0700)
				}
				t.Cleanup(func() { _ = os.RemoveAll(parent + ".saved") })
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = j.Revalidate(ctx); err == nil {
				t.Fatal("changed evidence accepted", kind)
			}
		})
	}
}

func TestAPKRemovalKeeperJournalPreservesIncompletePublication(t *testing.T) {
	j := newAPKKeeperJournalTest(t, "syswarden")
	if err := j.publish(t.Context(), "keeper-loss-observed.json", strings.NewReader("partial"), 100); err == nil {
		t.Fatal("short publication accepted")
	}
	raw, err := readSystemTestFileAt(j.path, ".keeper-loss-observed.json.pending")
	if err != nil || string(raw) != "partial" {
		t.Fatal("failed evidence discarded", err)
	}
	if err = j.Revalidate(t.Context()); err == nil {
		t.Fatal("incomplete journal accepted")
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if next, err := reopenAPKRemovalKeeperJournal(t.Context(), j.path, j.digest); err == nil || next != nil {
		t.Fatal("incomplete journal reopened as complete")
	}
	if actual, err := readSystemTestFileAt(j.path, ".keeper-loss-observed.json.pending"); err != nil || !bytes.Equal(actual, raw) {
		t.Fatal("reopen changed incomplete evidence", err)
	}
}

func TestAPKRemovalKeeperJournalNeverReusesOrClearsDebt(t *testing.T) {
	for _, kind := range []string{"valid-observation", "clear-debt", "foreign-original", "foreign-plan", "foreign-world", "unreaped", "unknown-field", "trailing-record", "oversized", "observation-symlink"} {
		t.Run(kind, func(t *testing.T) {
			j := newAPKKeeperJournalTest(t, "syswarden-base")
			f, err := j.originalSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			original, err := readAPKRemovalOriginalSnapshot(f, j.record.Plan.SnapshotSHA256, j.record.Plan.Original)
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			digest, err := apkRemovalBarrierPlanDigest(j.record.Plan)
			if err != nil {
				t.Fatal(err)
			}
			observation := apkRemovalKeeperJournalObservation{"syswarden-apk-removal-keeper-observation/v1", j.digest, true, apkRemovalKeeperRecoveryObservation{digest, 4, j.record.Plan.Original.BootID, apkTransitionDigest(original.World), apkTransitionDigest(original.Database)}}
			switch kind {
			case "clear-debt":
				observation.RecoveryRequired = false
			case "foreign-original":
				observation.OriginalSHA256 = strings.Repeat("f", 64)
			case "foreign-plan":
				observation.Observation.PlanSHA256 = strings.Repeat("f", 64)
			case "foreign-world":
				observation.Observation.WorldSHA256 = strings.Repeat("f", 64)
			case "unreaped":
				observation.Observation.OriginalHandlesReaped = 3
			}
			raw, err := apkExecutionJSON(observation)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "unknown-field":
				raw = bytes.Replace(raw, []byte("{"), []byte("{\"complete\":true,"), 1)
			case "trailing-record":
				raw = append(raw, []byte("{}\n")...)
			case "oversized":
				raw = bytes.Repeat([]byte(" "), 4097)
			}
			path := filepath.Join(j.path, "keeper-loss-observed.json")
			if kind == "observation-symlink" {
				err = os.Symlink("original.json", path)
			} else {
				err = os.WriteFile(path, raw, 0400)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			next, err := reopenAPKRemovalKeeperJournal(t.Context(), j.path, j.digest)
			if kind == "valid-observation" {
				if err != nil {
					t.Fatal(err)
				}
				defer next.Close()
				if next.digest != j.digest || len(next.leaves) != 3 {
					t.Fatal("original debt lost")
				}
			} else if err == nil || next != nil {
				t.Fatal("unproven observation accepted", kind)
			}
		})
	}
	record, snapshot := apkKeeperJournalFixture(t, "syswarden-base")
	j := newAPKKeeperJournalTest(t, "syswarden-base")
	path, digest := j.path, j.digest
	_ = j.Close()
	if next, err := createAPKRemovalKeeperJournal(t.Context(), path, record, snapshot); err == nil || next != nil {
		t.Fatal("existing journal overwritten")
	}
	if next, err := reopenAPKRemovalKeeperJournal(t.Context(), path, strings.Repeat("f", 64)); err == nil || next != nil {
		t.Fatal("foreign expected digest accepted")
	}
	if next, err := reopenAPKRemovalKeeperJournal(t.Context(), path, digest); err != nil {
		t.Fatal("refusal damaged original", err)
	} else {
		_ = next.Close()
	}
}

func TestAPKRemovalKeeperBridgeRefusesMissingAuthority(t *testing.T) {
	r, f := apkKeeperJournalFixture(t, "syswarden-base")
	path := filepath.Join(t.TempDir(), "not-created")
	b, err := armAPKRemovalKeeperBridge(t.Context(), t.TempDir(), path, r.Plan, f, r.Keeper, r.Helper, nil)
	if err == nil || b != nil {
		t.Fatal("unauthenticated roles armed bridge")
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed admission created journal", err)
	}
	for _, b := range []*apkRemovalKeeperBridge{nil, {}, {closed: true}, {attempted: true}} {
		if l, err := b.ObserveLoss(t.Context()); err == nil || l != nil {
			t.Fatal("absent bridge recovered")
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAPKRemovalKeeperHandoffRejectsNonPacketTransport(t *testing.T) {
	r, snapshot := apkKeeperJournalFixture(t, "syswarden-base")
	for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		left := os.NewFile(uintptr(pair[0]), "inert-control")
		right := os.NewFile(uintptr(pair[1]), "inert-control-peer")
		if err = sendAPKRemovalKeeperHandoff(t.Context(), left, r.Plan, r.Helper, nil); err == nil {
			t.Fatal("non-packet sender accepted")
		}
		if _, err = attestAPKRemovalKeeperSocket(right, true); err == nil {
			t.Fatal("non-packet receiver accepted")
		}
		_ = left.Close()
		_ = right.Close()
	}
	if _, err := attestAPKRemovalKeeperSocket(snapshot, false); err == nil {
		t.Fatal("regular control file accepted")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	left := os.NewFile(uintptr(pair[0]), "inert-control")
	right := os.NewFile(uintptr(pair[1]), "inert-control-peer")
	defer left.Close()
	defer right.Close()
	if _, err = attestAPKRemovalKeeperSocket(left, true); err == nil {
		t.Fatal("credential-free socket accepted")
	}
	if err = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = attestAPKRemovalKeeperSocket(left, true); err != nil {
		t.Fatal(err)
	}
	if h, err := receiveAPKRemovalKeeperHandoff(t.Context(), left, nil, r.Keeper, r.Plan); err == nil || h != nil {
		t.Fatal("foreign launcher accepted")
	}
	var absent *apkRemovalKeeperHandoff
	if err = absent.Close(); err != nil {
		t.Fatal(err)
	}
}
