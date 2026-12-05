//go:build linux

package integration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func TestOptionalRsyslogRemovalRequiresPositiveAbsence(t *testing.T) {
	sentinel := errors.New("ambiguous optional consumer")
	for _, row := range []struct {
		name    string
		absent  bool
		failure error
		want    RsyslogPackageRemovalOutcome
	}{
		{"absent", true, nil, RsyslogPackageRemovalOptionalAbsent},
		{"present", false, nil, RsyslogPackageRemovalActiveQuiesced},
		{"inspection-error", false, sentinel, RsyslogPackageRemovalOutcomeUnknown},
		{"conflicting-inspection", true, sentinel, RsyslogPackageRemovalOutcomeUnknown},
	} {
		t.Run(row.name, func(t *testing.T) {
			parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
			restarts, absence := 0, 0
			outcome, err := removeOwnedRsyslogArtifactsForPackageRemovalWithOptionalAtUsing(config.NewFailSafeConfig(), parent, uid, gid, defaultExactOwnedArtifactRemovalOptions(), func() (string, error) { return "ACTIVE", nil }, func() error { t.Fatal("offline attestation used for active path"); return nil }, func(bool) error { restarts++; return nil }, func() (bool, error) { absence++; return row.absent, row.failure })
			if outcome != row.want || !errors.Is(err, row.failure) || absence != 1 {
				t.Fatalf("outcome=%v error=%v calls=%d", outcome, err, absence)
			}
			expected := 0
			if row.name == "present" {
				expected = 1
			}
			if restarts != expected {
				t.Fatalf("restarts=%d want=%d", restarts, expected)
			}
		})
	}
	for _, state := range []string{"OFFLINE", "UNKNOWN"} {
		outcome, err := removeOwnedRsyslogArtifactsForPackageRemovalWithOptionalAtUsing(nil, "/unused", 0, 0, defaultExactOwnedArtifactRemovalOptions(), func() (string, error) { return state, nil }, func() error { return nil }, nil, func() (bool, error) { t.Fatal("optional path used without active manager"); return true, nil })
		if state == "OFFLINE" && (err != nil || outcome != RsyslogPackageRemovalOfflineAlreadyComplete) || state == "UNKNOWN" && err == nil {
			t.Fatalf("state=%s outcome=%d err=%v", state, outcome, err)
		}
	}
}

func TestOptionalRsyslogProcessAbsenceRefusesLiveAndAmbiguousConsumers(t *testing.T) {
	for _, row := range []struct {
		name, comm, exe, stat string
		reject                bool
	}{
		{"unrelated", "systemd\n", "/usr/lib/systemd/systemd", "", false},
		{"exact-name", "rsyslogd\n", "/usr/sbin/rsyslogd", "", true},
		{"renamed-comm", "other\n", "/usr/sbin/rsyslogd", "", true},
		{"deleted-executable", "other\n", "/usr/sbin/rsyslogd (deleted)", "", true},
		{"lookalike", "rsyslogd-test\n", "/usr/bin/rsyslogd-test", "", false},
		{"zombie", "other\n", "", "12 (other) Z 1 1 1 1 1 0 0\n", false},
		{"kernel-thread", "kworker\n", "", "12 (kworker) S 1 1 1 1 1 2097152 0\n", false},
		{"unobservable-live", "other\n", "", "12 (other) S 1 1 1 1 1 0 0\n", true},
		{"wrong-pid", "other\n", "", "13 (other) Z 1 1 1 1 1 0 0\n", true},
		{"malformed-stat", "other\n", "", "12 invalid\n", true},
		{"relative-executable", "other\n", "relative", "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, "12")
			if err := os.Mkdir(p, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "comm"), []byte(row.comm), 0600); err != nil {
				t.Fatal(err)
			}
			if row.exe != "" {
				if err := os.Symlink(row.exe, filepath.Join(p, "exe")); err != nil {
					t.Fatal(err)
				}
			}
			if row.stat != "" {
				if err := os.WriteFile(filepath.Join(p, "stat"), []byte(row.stat), 0600); err != nil {
					t.Fatal(err)
				}
			}
			proc, err := os.Open(root) // #nosec G304 -- root is a private t.TempDir process-inventory fixture, never operator input
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			err = attestNoOptionalRsyslogProcessIn(proc)
			if (err != nil) != row.reject {
				t.Fatalf("error=%v reject=%t", err, row.reject)
			}
		})
	}
}

func TestOptionalRsyslogProcessInventoryRejectsRedirectedPID(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "12")); err != nil {
		t.Fatal(err)
	}
	proc, err := os.Open(root) // #nosec G304 -- root is a private t.TempDir process-inventory fixture, never operator input
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	if err := attestNoOptionalRsyslogProcessIn(proc); err == nil {
		t.Fatal("redirected PID accepted")
	}
}

func TestOptionalRsyslogAbsentPathsPreserveAmbiguity(t *testing.T) {
	for _, kind := range []string{"missing-parent", "missing-leaf", "file", "dangling-link", "redirected-parent", "writable-parent"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "etc")
			if kind != "missing-parent" {
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "file":
				if err := os.WriteFile(filepath.Join(parent, "rsyslog.conf"), []byte("administrator config"), 0600); err != nil {
					t.Fatal(err)
				}
			case "dangling-link":
				if err := os.Symlink("missing", filepath.Join(parent, "rsyslog.conf")); err != nil {
					t.Fatal(err)
				}
			case "redirected-parent":
				if err := os.Remove(parent); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(t.TempDir(), parent); err != nil {
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(parent, 0777); err != nil { // #nosec G302 -- deliberately unsafe private fixture verifies rejection of writable ancestors
					t.Fatal(err)
				}
			}
			fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			var owner unix.Stat_t
			if err := unix.Fstat(fd, &owner); err != nil {
				t.Fatal(err)
			}
			err = attestOptionalRsyslogPathAbsentAt(fd, []string{"etc", "rsyslog.conf"}, owner.Uid, owner.Gid)
			want := kind != "missing-parent" && kind != "missing-leaf"
			if (err != nil) != want {
				t.Fatalf("error=%v reject=%t", err, want)
			}
			if kind == "file" {
				data, e := os.ReadFile(filepath.Join(parent, "rsyslog.conf")) // #nosec G304 -- fixed filename under the private t.TempDir fixture verifies preserved administrator bytes
				if e != nil || string(data) != "administrator config" {
					t.Fatal("administrator content changed")
				}
			}
		})
	}
}

func TestOptionalRsyslogAncestorAcceptsOnlyExactOpenRCRuntimeMode(t *testing.T) {
	for _, path := range []string{"", "etc", "etc/init.d", "run", "run/openrc", "run/openrc/started", "run/openrc/starting", "run/openrc/stopping", "run/openrc/daemons", "run/openrc/other", "run/openrc-lookalike"} {
		for _, mode := range []uint32{0755, 0700, 0775, 0777, 0770, 01775, 02775} {
			status := unix.Stat_t{Uid: 123, Gid: 456, Mode: unix.S_IFDIR | mode}
			want := mode == 0755 || mode == 0700 || mode == 0775 && (path == "run/openrc" || path == "run/openrc/started" || path == "run/openrc/starting" || path == "run/openrc/stopping" || path == "run/openrc/daemons")
			if got := trustedOptionalRsyslogAncestor(status, path, 123, 456); got != want {
				t.Fatalf("path=%q mode=%o got=%t want=%t", path, mode, got, want)
			}
			if trustedOptionalRsyslogAncestor(status, path, 124, 456) || trustedOptionalRsyslogAncestor(status, path, 123, 457) {
				t.Fatal("foreign owner accepted")
			}
			status.Mode = unix.S_IFLNK | mode
			if trustedOptionalRsyslogAncestor(status, path, 123, 456) {
				t.Fatal("redirected ancestor accepted")
			}
		}
	}
}

func TestOptionalRsyslogAbsenceTraversesOpenRCRuntimeDirectories(t *testing.T) {
	root := t.TempDir()
	for _, relative := range []string{"run", "run/openrc", "run/openrc/started"} {
		if err := os.Mkdir(filepath.Join(root, relative), 0700); err != nil {
			t.Fatal(err)
		}
		if relative != "run" {
			if err := os.Chmod(filepath.Join(root, relative), 0775); err != nil { // #nosec G302 -- exact OpenRC runtime mode in a private fixture exercises the bounded root-group exception
				t.Fatal(err)
			}
		}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var status unix.Stat_t
	if err := unix.Fstat(fd, &status); err != nil {
		t.Fatal(err)
	}
	parts := []string{"run", "openrc", "started", "rsyslog"}
	if err := attestOptionalRsyslogPathAbsentAt(fd, parts, status.Uid, status.Gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/init.d/rsyslog", filepath.Join(root, "run/openrc/started/rsyslog")); err != nil {
		t.Fatal(err)
	}
	if err := attestOptionalRsyslogPathAbsentAt(fd, parts, status.Uid, status.Gid); err == nil {
		t.Fatal("remaining OpenRC service link accepted as absence")
	}
}
