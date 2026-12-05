//go:build linux && amd64

package system

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This checks kernel descriptor evidence only. It constructs no production
// launch, publication issuer, receiver claim or removal permission.
func TestAPKConfigurationDescriptorDistinguishesOriginalOFDFromFreshOpen(t *testing.T) {
	path := t.TempDir()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	held := os.NewFile(uintptr(fd), "private-original-directory-lock")
	defer held.Close()
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	info, err := held.Stat()
	if err != nil {
		t.Fatal(err)
	}
	identity := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	binding, err := apkRemovalConfigurationLockMount(held, identity.Device)
	if err != nil {
		t.Fatal(err)
	}
	device, inode, mount := binding.device, identity.Inode, binding.mountID
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type == unix.BTRFS_SUPER_MAGIC {
		if binding.row == "" {
			t.Fatal("Btrfs directory lock lacks its original mount mapping")
		}
	} else if device != identity.Device {
		t.Fatal("directory lock device differs from the original stat device")
	}
	flags, err := unix.FcntlInt(held.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readAPKRemovalProducerStoreLock(t.Context(), held)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseAPKRemovalConfigurationFlock(raw, os.Getpid(), device, inode, mount, flags); err != nil {
		t.Fatal("real exclusive directory description refused", err)
	}
	if device != identity.Device && parseAPKRemovalConfigurationFlock(raw, os.Getpid(), identity.Device, inode, mount, flags) == nil {
		t.Fatal("directory lock accepted the subvolume device as the superblock device")
	}
	if identity.UID == 0 && identity.GID == 0 {
		observed, err := observeAPKRemovalConfigurationReference(t.Context(), held, identity, os.Getpid())
		if err != nil || observed != mount {
			t.Fatal("original protected directory reference failed revalidation", err)
		}
	}
	duplicate, err := unix.FcntlInt(held.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	shared := os.NewFile(uintptr(duplicate), "private-shared-directory-reference")
	defer shared.Close()
	sharedRaw, err := readAPKRemovalProducerStoreLock(t.Context(), shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseAPKRemovalConfigurationFlock(sharedRaw, os.Getpid(), device, inode, mount, flags); err != nil {
		t.Fatal("actual duplicate lost original flock", err)
	}
	otherFD, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	other := os.NewFile(uintptr(otherFD), "private-fresh-directory-open")
	defer other.Close()
	freshRaw, err := readAPKRemovalProducerStoreLock(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseAPKRemovalConfigurationFlock(freshRaw, os.Getpid(), device, inode, mount, flags); err == nil {
		t.Fatal("same inode fresh open substituted for locked description")
	}
	if err := shared.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(otherFD, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("closing duplicate unlocked original description", err)
	}
	replaceField := func(pattern, replacement string) []byte {
		t.Helper()
		matches := regexp.MustCompile(pattern).FindAllSubmatchIndex(raw, 2)
		if len(matches) != 1 {
			t.Fatalf("expected one kernel flock field matching %q", pattern)
		}
		start, end := matches[0][2], matches[0][3]
		changed := append([]byte(nil), raw[:start]...)
		changed = append(changed, replacement...)
		changed = append(changed, raw[end:]...)
		if bytes.Equal(changed, raw) {
			t.Fatal("negative fixture did not change the kernel flock field")
		}
		return changed
	}
	for name, changed := range map[string][]byte{
		"owner":     replaceField(`(?m)^lock:[\t ]+[0-9]+:[\t ]+FLOCK[\t ]+ADVISORY[\t ]+WRITE[\t ]+(`+fmt.Sprint(os.Getpid())+`)[\t ]+`, fmt.Sprint(os.Getpid()+1)),
		"range":     replaceField(`(?m)^lock:[^\n]*[\t ](0)[\t ]+EOF$`, "1"),
		"duplicate": append(append([]byte{}, raw...), []byte("lock:\t2: FLOCK ADVISORY WRITE 1 00:01:1 0 EOF\n")...),
		"unlocked":  freshRaw,
	} {
		if err := parseAPKRemovalConfigurationFlock(changed, os.Getpid(), device, inode, mount, flags); err == nil {
			t.Fatal("hostile directory flock evidence accepted", name)
		}
	}
	if err := parseAPKRemovalConfigurationFlock(raw, os.Getpid(), device^1, inode, mount, flags); err == nil {
		t.Fatal("directory reference admitted a different device")
	}
	if err := parseAPKRemovalConfigurationFlock(raw, os.Getpid(), device, inode, mount, flags|unix.O_RDWR); err == nil {
		t.Fatal("directory reference admitted writable access")
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(otherFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("final description close did not release original lock", err)
	}
}

func TestAPKConfigurationDispatchInventoryAllowsOnlyExplicitZeroOrOne(t *testing.T) {
	for _, count := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			ctx, peer, handle := apkRemovalDispatchTestPeer(t)
			left, right, err := newAPKRemovalDispatchSocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			defer right.Close()
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			var files []*os.File
			for i := 0; i < count; i++ {
				files = append(files, write)
			}
			if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("transport-only fixture\n"), files); err != nil {
				t.Fatal(err)
			}
			received, err := receiveAPKRemovalDispatchPacketInventory(ctx, right, peer, handle, []int{0, 1})
			if count == 2 {
				if err == nil || received != nil {
					t.Fatal("extra reference accepted")
				}
				if err := write.Close(); err != nil {
					t.Fatal(err)
				}
				if err := read.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := read.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatal("refused received reference leaked", err)
				}
				return
			}
			if err != nil || len(received.files) != count || int(received.credentials.Pid) != peer.PID {
				t.Fatal("explicit receipt inventory differs", err)
			}
			if err := received.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAPKConfigurationTransferRejectsUnissuedOriginalOwners(t *testing.T) {
	if err := new(apkRemovalOutsideKeeperLaunch).RetainConfigurationReference(t.Context()); err == nil {
		t.Fatal("unissued outside acquired reference")
	}
	if _, err := receiveAPKRemovalConfigurationRequest(t.Context(), &apkRemovalKeeperEntryBootstrap{}); err == nil {
		t.Fatal("unissued bootstrap consumed request")
	}
	if err := new(apkRemovalConsumerCustody).SendConfigurationReference(t.Context(), new(apkRemovalKeeperEntryBootstrap), new(apkRemovalConfigurationRequest)); err == nil {
		t.Fatal("unissued consumers issued reference")
	}
	if err := new(apkRemovalConfigurationReference).closeAfterKeeperReaping(t.Context(), new(apkRemovalOutsideKeeperLaunch)); err == nil {
		t.Fatal("unissued receipt closed original custody")
	}
}
