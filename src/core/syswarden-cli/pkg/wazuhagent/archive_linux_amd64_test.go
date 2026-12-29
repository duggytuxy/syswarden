//go:build linux && amd64

package wazuhagent

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func stagedInput(t *testing.T) (*os.File, *os.Root, artifact, uint32) {
	t.Helper()
	dir := t.TempDir()
	stage := fixtureRoot(t, dir)
	raw := []byte("bounded test archive")
	if err := stage.WriteFile("input", raw, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	var st unix.Stat_t
	if err := unix.Fstat(int(d.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(raw)
	return d, stage, artifact{Filename: "input", Bytes: int64(len(raw)), SHA512: hex.EncodeToString(sum[:])}, st.Uid
}

func TestPackageSnapshotRemainsSealedAcrossNativeCalls(t *testing.T) {
	dir, root, a, uid := stagedInput(t)
	file, err := snapshot(dir, a, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := root.WriteFile("input", []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("X"), 0); err == nil {
		t.Fatal("sealed input remained writable")
	}
	for _, family := range []string{"deb", "rpm"} {
		for _, test := range []bool{true, false} {
			cmd, err := nativeCommand(t.Context(), family, file, test)
			if err != nil {
				t.Fatal(err)
			}
			argv := strings.Join(cmd.Args, " ")
			if !strings.HasSuffix(argv, " --install /proc/self/fd/3") || len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != file || cmd.Dir != "/" {
				t.Fatal("package path or descriptor changed")
			}
			if strings.Contains(argv, "--test") != (test && family == "rpm") || strings.Contains(argv, "--no-act") != (test && family == "deb") {
				t.Fatal("simulation and application confused")
			}
			if family == "rpm" && !strings.Contains(argv, "_pkgverify_level all") {
				t.Fatal("signature policy weakened")
			}
			if strings.Contains(strings.Join(cmd.Env, " "), "WAZUH") {
				t.Fatal("unexpected agent environment")
			}
			got, err := io.ReadAll(io.LimitReader(file, 64))
			if err != nil || string(got) != "bounded test archive" {
				t.Fatal("input reopened or not rewound")
			}
		}
	}
	if _, err = nativeCommand(t.Context(), "apk", file, true); err == nil {
		t.Fatal("unexpected APK support")
	}
	if _, err = nativeCommand(t.Context(), "deb", dir, false); err == nil {
		t.Fatal("ordinary fd accepted")
	}
}

func TestRejectUntrustedArchive(t *testing.T) {
	for _, change := range []string{"missing", "mode", "hardlink", "symlink", "fifo", "bytes", "digest", "owner", "traversal"} {
		t.Run(change, func(t *testing.T) {
			dir, r, a, uid := stagedInput(t)
			var err error
			switch change {
			case "missing":
				a.Filename = "absent"
			case "mode":
				err = r.Chmod("input", 0644) // #nosec G302 -- [0644] Make the archive public to test the private input requirement.
			case "hardlink":
				err = r.Link("input", "link")
			case "symlink":
				err = r.Symlink("input", "link")
				a.Filename = "link"
			case "fifo":
				err = unix.Mkfifoat(int(dir.Fd()), "pipe", 0600)
				a.Filename = "pipe"
			case "bytes":
				a.Bytes--
			case "digest":
				a.SHA512 = strings.Repeat("a", 128)
			case "owner":
				uid ^= 1
			case "traversal":
				a.Filename = "../" + filepath.Base(dir.Name()) + "/input"
			}
			if err != nil {
				t.Fatal(err)
			}
			if file, err := snapshot(dir, a, uid); err == nil || file != nil {
				t.Fatal("unreviewed input accepted")
			}
		})
	}
}

func TestNativeHandoffRequiresLiveParent(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) }()
	if trustedParent(pair[0]) || awaitReady(ctx, pair[0]) || awaitReady(t.Context(), -1) {
		t.Fatal("accepted unauthenticated or canceled receiver")
	}
	if _, err := unix.Write(pair[0], []byte("approval")); err != nil {
		t.Fatal(err)
	}
	if !awaitReady(t.Context(), pair[1]) || authorizedReply(pair[1], []byte("approval"), os.Getpid()) {
		t.Fatal("accepted a message without sender proof")
	}
	if err := unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(pair[0], []byte("approval")); err != nil {
		t.Fatal(err)
	}
	if authorizedReply(pair[1], []byte("approval"), os.Getpid()+1) {
		t.Fatal("accepted another sender")
	}
	if _, err := openNativeLock("apk"); err == nil {
		t.Fatal("unexpected native lock")
	}
	if err := transact(ctx, review{}, nil, nil); err == nil {
		t.Fatal("unapproved child started")
	}
}

func TestRecoveryProofIsBoundToOneRequest(t *testing.T) {
	f := newFirstInstall(t, "deb")
	if _, err := f.attempt(t.Context(), f.token); err != nil {
		t.Fatal(err)
	}
	root := fixtureRoot(t, f.dir)
	altered := f.scope
	altered.Host = strings.Repeat("d", 64)
	f.scope = altered
	if _, err := f.attempt(t.Context(), ""); err == nil {
		t.Fatal("reused a record for another host")
	}
	if err := root.WriteFile(outcomeName, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	f.scope.Host = strings.Repeat("b", 64)
	if _, err := f.attempt(t.Context(), ""); err == nil {
		t.Fatal("accepted a changed result")
	}
}
