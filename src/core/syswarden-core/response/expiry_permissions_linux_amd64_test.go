package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const expiryTestGroup = 65030
const expiryPermissionChild = "SYSWARDEN_EXPIRY_PERMISSION_CHILD"

type expiryIdentity struct {
	name     string
	uid, gid uint32
	groups   []uint32
}

var expiryIdentities = [...]expiryIdentity{
	{"ordinary_user", 65001, 65001, []uint32{}},
	{"unrelated_service", 65002, 65022, []uint32{}},
	{"unintended_group", 65003, 65003, []uint32{expiryTestGroup}},
}

// The ordinary suite checks the authorized path. Only an explicitly
// provisioned guest can produce the three additional identity results.
func TestPrivateExpiryFileControls(t *testing.T) {
	if role, ok := os.LookupEnv(expiryPermissionChild); ok {
		checkExpiryIdentity(t, role)
		return
	}
	c := unverifiedExpiryFixture(t, Block, true, true)
	approved := func(t *testing.T) {
		result, err := c.compare(c.measure)
		if err != nil || result.History != "expired" || result.Kind != Block || !slices.Equal(result.Timeline, c.timeline) {
			t.Fatal("authorized expiry review failed", err)
		}
	}
	if !t.Run("authorized-before", approved) {
		return
	}
	run, ok := os.LookupEnv("SYSWARDEN_PRIVATE_ISOLATION_RUN")
	if ok {
		recordExpiryHarness(t, run)
		checkPrivateExpiryFiles(t, c)
	}
	t.Run("authorized-after", approved)
}

func recordExpiryHarness(t *testing.T, run string) {
	id, err := hex.DecodeString(run)
	if err != nil || len(id) != sha256.Size || hex.EncodeToString(id) != run || run == strings.Repeat("0", 64) ||
		os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("private expiry controls require a guest controller and test identity")
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal("missing response harness")
	}
	defer func() { _ = self.Close() }()
	h := sha256.New()
	const limit = 128 << 20
	n, err := io.Copy(h, io.LimitReader(self, limit+1))
	if err != nil || n < 1 || n > limit {
		t.Fatal("invalid response harness")
	}
	t.Logf("SYSWARDEN_PRIVATE_EXPIRY_V2 %s %x", run, h.Sum(nil))
}

// Create one exclusive, read-only control per identity beside the private
// file. Only the supplementary group can read the group-owned control.
func createExpiryControl(t *testing.T, root *os.Root, identity expiryIdentity) {
	t.Helper()
	f, err := root.OpenFile(identity.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err = f.WriteString("ok"); err != nil {
		t.Fatal(err)
	}
	if len(identity.groups) == 0 {
		if err = f.Chown(int(identity.uid), -1); err != nil {
			t.Fatal(err)
		}
		if err = f.Chmod(0400); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err = f.Chown(-1, expiryTestGroup); err != nil {
		t.Fatal(err)
	}
	if err = f.Chmod(0040); err != nil { // #nosec G302 -- [0040] This mode makes the positive read control accessible only through the guest's supplementary group.
		t.Fatal(err)
	}
}

// The owner keeps the descriptor so that the child cannot substitute
// another file for the positive write control during its check.
func expiryWriteControl(t *testing.T, root *os.Root, name string, uid int) *os.File {
	t.Helper()
	f, err := root.OpenFile(name+".probe", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if uid != os.Geteuid() {
		if err := f.Chown(uid, -1); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// Write only to an empty, singly linked fixture owned by this process.
// Never request creation, truncation or a write to the protected evidence.
func writeExpiryProbe(dir int, role string) bool {
	fd, err := unix.Openat(dir, role+".probe", unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode != unix.S_IFREG|0600 || info.Nlink != 1 ||
		int(info.Uid) != unix.Geteuid() || info.Size != 0 {
		return false
	}
	n, err := unix.Pwrite(fd, []byte{1}, 0)
	return err == nil && n == 1
}

func expiryProbeObserved(f, parent *os.File, role string) bool {
	var named, held unix.Stat_t
	var data [2]byte
	n, err := f.ReadAt(data[:], 0)
	return n == 1 && errors.Is(err, io.EOF) && data[0] == 1 &&
		unix.Fstat(int(f.Fd()), &held) == nil && held.Size == 1 && held.Nlink == 1 &&
		unix.Fstatat(int(parent.Fd()), role+".probe", &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		held.Dev == named.Dev && held.Ino == named.Ino
}

func TestExpiryWriteProbeRequiresFreshOwnedControl(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	parent, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	const role = "fixture"
	fd := int(parent.Fd())
	if writeExpiryProbe(fd, role) {
		t.Fatal("missing probe accepted")
	}
	f := expiryWriteControl(t, root, role, os.Geteuid())
	if expiryProbeObserved(f, parent, role) || !writeExpiryProbe(fd, role) ||
		!expiryProbeObserved(f, parent, role) || writeExpiryProbe(fd, role) {
		t.Fatal("expected exactly one write to a new control")
	}
	if err := root.Rename(role+".probe", "previous"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(role+".probe", []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	if expiryProbeObserved(f, parent, role) {
		t.Fatal("replacement control accepted")
	}
}

func checkPrivateExpiryFiles(t *testing.T, c *unverifiedAppendCase) {
	files := []*os.File{c.prefix, c.capsule, c.files[0], c.files[1]}
	var parents []*os.File
	probes := make(map[string][]*os.File)
	var original []unix.Stat_t
	for _, f := range files {
		_, st, ok := readPrivateEvidence(f, 1<<20)
		if !ok {
			t.Fatal("unavailable private fixture")
		}
		for _, other := range original {
			if st.Dev == other.Dev && st.Ino == other.Ino {
				t.Fatal("duplicate private fixture")
			}
		}
		original = append(original, st)
		// Expose traversal only in the temporary fixture. Each child receives
		// a directory descriptor, never a descriptor for the protected bytes.
		root, err := os.OpenRoot(filepath.Dir(f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		parent, err := root.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = parent.Close() })
		var named unix.Stat_t
		if unix.Fstatat(int(parent.Fd()), "received", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Dev != st.Dev || named.Ino != st.Ino {
			t.Fatal("private fixture directory changed")
		}
		parents = append(parents, parent)
		if err = parent.Chmod(0711); err != nil { // #nosec G302 -- [0711] This mode allows guest identities to traverse the temporary parent without listing or writing it so file access checks reach their targets.
			t.Fatal(err)
		}
		for _, identity := range expiryIdentities {
			createExpiryControl(t, root, identity)
			probes[identity.name] = append(probes[identity.name], expiryWriteControl(t, root, identity.name, int(identity.uid)))
		}
	}
	for _, identity := range expiryIdentities {
		if !t.Run(identity.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestPrivateExpiryFileControls$", "-test.timeout=15s")
			cmd.Dir = "/"
			cmd.Env = []string{expiryPermissionChild + "=" + identity.name, "GOMAXPROCS=1"}
			cmd.ExtraFiles = parents
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: identity.uid, Gid: identity.gid, Groups: identity.groups}}
			output, err := cmd.CombinedOutput()
			if err != nil || !bytes.Equal(output, []byte("expiry permissions checked\nPASS\n")) {
				t.Fatal("guest permission checks did not complete", err)
			}
			for i, f := range files {
				if !expiryProbeObserved(probes[identity.name][i], parents[i], identity.name) {
					t.Fatal("positive write control missing or replaced")
				}
				_, after, ok := readPrivateEvidence(f, 1<<20)
				var named unix.Stat_t
				if !ok || after != original[i] || unix.Fstatat(int(parents[i].Fd()), "received", &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
					named.Dev != after.Dev || named.Ino != after.Ino {
					t.Fatal("private fixture changed")
				}
			}
			t.Logf("SYSWARDEN_PRIVATE_EXPIRY_WRITE_V2 %s %d", identity.name, len(files))
		}) {
			return
		}
	}
}

func checkExpiryIdentity(t *testing.T, role string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		t.Fatal("no-new-privileges required")
	}
	raw, err := os.ReadFile("/proc/thread-self/status")
	if err != nil || !bytes.Contains(raw, []byte("NoNewPrivs:\t1\n")) {
		t.Fatal("cannot verify privilege state")
	}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if !bytes.Contains(raw, []byte(key+":\t0000000000000000\n")) {
			t.Fatal("unexpected capabilities")
		}
	}
	index := slices.IndexFunc(expiryIdentities[:], func(v expiryIdentity) bool { return v.name == role })
	if index < 0 {
		t.Fatal("unknown guest identity")
	}
	identity := expiryIdentities[index]
	groups, err := os.Getgroups()
	if err != nil || os.Getuid() != int(identity.uid) || os.Geteuid() != int(identity.uid) || os.Getgid() != int(identity.gid) || os.Getegid() != int(identity.gid) ||
		len(groups) != len(identity.groups) || len(groups) > 0 && groups[0] != int(identity.groups[0]) {
		t.Fatal("unexpected guest identity")
	}
	for dir := 3; dir < 7; dir++ {
		fd, err := unix.Openat(dir, identity.name, unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal("positive control unavailable")
		}
		var data [3]byte
		n, err := unix.Read(fd, data[:])
		if unix.Close(fd) != nil || err != nil || n != 2 || string(data[:2]) != "ok" {
			t.Fatal("positive control failed")
		}
		for _, other := range expiryIdentities {
			if other.name != role && !errors.Is(unix.Faccessat2(dir, other.name, unix.R_OK, unix.AT_EACCESS), unix.EACCES) {
				t.Fatal("unexpected access to another identity's control")
			}
		}
		fd, err = unix.Openat(dir, "received", unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		if !errors.Is(err, unix.EACCES) || !errors.Is(unix.Faccessat2(dir, "received", unix.W_OK, unix.AT_EACCESS), unix.EACCES) {
			t.Fatal("expected read and write permission denial")
		}
		if !writeExpiryProbe(dir, role) {
			t.Fatal("positive write control unavailable")
		}
		if !errors.Is(unix.Faccessat2(dir, ".", unix.W_OK, unix.AT_EACCESS), unix.EACCES) {
			t.Fatal("expected parent write permission denial")
		}
		fd, err = unix.Openat(dir, "received", unix.O_NOFOLLOW|unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		if !errors.Is(err, unix.EACCES) {
			t.Fatal("expected write open denial")
		}
	}
	fmt.Println("expiry permissions checked")
}
