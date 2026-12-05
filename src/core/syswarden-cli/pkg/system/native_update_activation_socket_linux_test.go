//go:build linux

package system

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoricalLoggingSocketRequiresAbsenceAndPreservesEndpoint(t *testing.T) {
	// Linux limits sockaddr_un.sun_path to 108 bytes.
	root, err := os.MkdirTemp("", "sw-log-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	directory, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := directory.Close(); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(root, "syswarden.sock")
	if err := requireHistoricalLoggingSocketAbsent(path); err != nil {
		t.Fatal(err)
	}
	peer, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := requireHistoricalLoggingSocketAbsent(path); err == nil || !strings.Contains(err.Error(), "separately approved cold restart") {
			t.Fatalf("unrecognized historical endpoint: %v", err)
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("occupied entry changed: %v", err)
		}
	}
	check()
	client, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("administrator")); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	n, _, err := peer.ReadFromUnix(buf[:])
	if err != nil || string(buf[:n]) != "administrator" {
		t.Fatalf("foreign endpoint lost delivery: %v", err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	check()
	if err := directory.Remove("syswarden.sock"); err != nil {
		t.Fatal(err)
	}
	if err := directory.Symlink("independent-target", "syswarden.sock"); err != nil {
		t.Fatal(err)
	}
	check()
	if err := directory.Remove("syswarden.sock"); err != nil {
		t.Fatal(err)
	}
	if err := directory.WriteFile("syswarden.sock", []byte("administrator"), 0600); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestHistoricalLoggingSocketSelectsOnlyTheActivePublicDEBCandidate(t *testing.T) {
	image := strings.Repeat("a", 64)
	plan := nativeUpdatePreparation{Mode: "active", Format: packageFormatDEB, PackageName: "syswarden", SourceContract: "historical-4.10.4-deb-noop-upgrade-v1"}
	plan.Source.Version = "v4.10.4"
	plan.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	plan.Candidate.Archive.Members = []nativeUpdateMember{{Path: nativeActivationCorePath, Kind: "file", SHA256: image}}
	if !matchesHistoricalLoggingCandidate(&plan, image) || matchesHistoricalLoggingCandidate(&plan, strings.Repeat("b", 64)) {
		t.Fatal("historical execution selected an unrelated candidate")
	}
	plan.Mode = "inactive"
	if matchesHistoricalLoggingCandidate(&plan, image) {
		t.Fatal("inactive update selected as an active origin")
	}
	plan.Mode = "active"
	plan.Source.Artifact.SHA256 = strings.Repeat("c", 64)
	if matchesHistoricalLoggingCandidate(&plan, image) {
		t.Fatal("unrecognized historical archive selected as the public predecessor")
	}
}
