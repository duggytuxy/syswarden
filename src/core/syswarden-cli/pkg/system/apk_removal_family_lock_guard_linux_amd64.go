//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func (b *apkRemovalFamilyLockBoundary) checkEntry(ctx context.Context, entry apkRemovalNativeSyscall) error {
	a := entry.Arguments
	b.entryPath, b.entryKind = "", ""
	// Only the handles from this transition's bounded native open result and
	// the standard diagnostic descriptors can participate in these operations.
	descriptor := func(raw uint64) int {
		if raw > 255 {
			return -1
		}
		return int(raw)
	}
	switch entry.Number {
	case unix.SYS_OPEN, unix.SYS_OPENAT:
		dirfd, address, flags, mode := uint64(0xffffffffffffff9c), a[0], a[1], a[2]
		if entry.Number == unix.SYS_OPENAT {
			dirfd, address, flags, mode = a[0], a[1], a[2], a[3]
		}
		// Pinned musl passes the Linux ABI O_LARGEFILE bit even though Go's
		// AMD64 constant is zero. Normalize only that bit for comparisons;
		// retain the actual raw flags in any private refusal diagnostic.
		comparisonFlags := flags &^ uint64(0100000)
		name, err := b.resolvePath(b.native.PID, dirfd, address)
		if err != nil {
			return err
		}
		b.entryPath = name
		switch {
		case name == b.host:
			if b.rootFD >= 0 || comparisonFlags != unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC {
				return errors.New("APK native root open differs from the original fixed transition")
			}
			b.entryKind = "root"
		case name == "/lib/apk/db/lock":
			if b.lockFD >= 0 || entry.Number != unix.SYS_OPENAT || b.rootFD < 0 || dirfd != uint64(b.rootFD) || comparisonFlags != unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC || mode != 0600 {
				return errors.New("APK native lock open differs from the original fixed transition")
			}
			if err := b.named.Revalidate(ctx); err != nil {
				return err
			}
			b.entryKind = "lock"
		default:
			if comparisonFlags&unix.O_ACCMODE != unix.O_RDONLY || comparisonFlags&^uint64(unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_LARGEFILE) != 0 {
				return newAPKRemovalNativeOpenRefusal(b.sequence, entry, name, flags, mode)
			}
			if b.absent[name] || name == "/etc/apk/config" || name == "/lib/apk/config" {
				b.entryKind = "absent"
			} else if _, exists := b.readable[name]; exists {
				b.entryKind = "input"
			} else if name == "/proc/sys/vm/memfd_noexec" {
				b.entryKind = "proc"
			} else {
				return errors.New("APK pre-lock open is outside the retained runtime inputs")
			}
		}
		return nil
	case unix.SYS_FLOCK:
		if b.lockFD < 0 || a[0] != uint64(b.lockFD) || a[1] != unix.LOCK_EX|unix.LOCK_NB {
			return errors.New("APK native flock differs from the original exclusive nonblocking acquisition")
		}
		return b.checkOpened(b.lockFD)
	case unix.SYS_CLOSE:
		fd := descriptor(a[0])
		if fd <= 2 || fd == b.rootFD || fd == b.lockFD {
			return errors.New("APK pre-lock close would release an original lifetime or lock descriptor")
		}
		return b.checkOpened(fd)
	case unix.SYS_READ, unix.SYS_PREAD64:
		fd := descriptor(a[0])
		input, exists := b.opened[fd]
		if !exists || input.kind != "input" && input.kind != "proc" || a[2] > 1<<20 || input.kind == "proc" && (entry.Number != unix.SYS_READ || a[2] > 8) {
			return errors.New("APK pre-lock read lacks an exact bounded retained input")
		}
		return b.checkOpened(fd)
	case unix.SYS_WRITE:
		return b.checkDiagnosticWrite(descriptor(a[0]), a[2])
	case unix.SYS_MMAP:
		if a[1] == 0 || a[1] > 512<<20 || a[2]&^uint64(unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC) != 0 || a[2]&(unix.PROT_WRITE|unix.PROT_EXEC) == unix.PROT_WRITE|unix.PROT_EXEC || a[3]&unix.MAP_TYPE != unix.MAP_PRIVATE || a[3]&^uint64(unix.MAP_PRIVATE|unix.MAP_FIXED|unix.MAP_ANONYMOUS|unix.MAP_DENYWRITE|unix.MAP_NORESERVE|unix.MAP_STACK) != 0 {
			return errors.New("APK pre-lock mapping has unreviewed shared writes or flags")
		}
		if a[3]&unix.MAP_ANONYMOUS != 0 {
			return nil
		}
		input, exists := b.opened[descriptor(a[4])]
		if !exists || input.kind != "input" {
			return errors.New("APK pre-lock mapping lacks its retained runtime descriptor")
		}
		return b.checkOpened(descriptor(a[4]))
	case unix.SYS_FCNTL:
		if a[1] != unix.F_GETFD && a[1] != unix.F_GETFL && !(a[1] == unix.F_SETFD && a[2] == unix.FD_CLOEXEC) {
			return errors.New("APK pre-lock fcntl may not replace or normalize descriptor custody")
		}
		return b.checkOpened(descriptor(a[0]))
	case unix.SYS_LSEEK:
		input, exists := b.opened[descriptor(a[0])]
		if !exists || input.kind != "input" {
			return errors.New("APK pre-lock seek lacks an original read-only runtime input")
		}
		return b.checkOpened(descriptor(a[0]))
	case unix.SYS_FSTAT, unix.SYS_FSTATFS:
		if a[0] == 1 || a[0] == 2 {
			return b.checkOutput(descriptor(a[0]))
		}
		return b.checkOpened(descriptor(a[0]))
	case unix.SYS_IOCTL:
		if a[1] != unix.TIOCGWINSZ && a[1] != unix.TCGETS {
			return errors.New("APK pre-lock ioctl is not a reviewed terminal query")
		}
		return b.checkOutput(descriptor(a[0]))
	case unix.SYS_STAT, unix.SYS_LSTAT, unix.SYS_ACCESS, unix.SYS_STATFS:
		_, err := b.resolvePath(b.native.PID, 0xffffffffffffff9c, a[0])
		return err
	case unix.SYS_NEWFSTATAT, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2, unix.SYS_STATX:
		_, err := b.resolvePath(b.native.PID, a[0], a[1])
		return err
	default:
		return apkRemovalNativeScalarSyscall(entry)
	}
}

func (b *apkRemovalFamilyLockBoundary) checkDiagnosticWrite(fd int, size uint64) error {
	if err := b.checkOutput(fd); err != nil {
		return err
	}
	identity, raw, err := b.nativeOutputDescriptor(fd)
	if err != nil || identity.Size < 0 || identity.Size > 1<<20 || size > 1<<20 {
		return errors.Join(errors.New("APK pre-lock diagnostic write exceeds its total bound"), err)
	}
	position, count := uint64(0), 0
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "pos:" {
			position, err = strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return err
			}
			count++
		}
	}
	start := max(position, uint64(identity.Size))
	if count != 1 || start > 1<<20 || size > 1<<20-start {
		return errors.New("APK pre-lock diagnostic write would exceed the original sink budget")
	}
	return nil
}

func (b *apkRemovalFamilyLockBoundary) checkExit(ctx context.Context, entry, exit apkRemovalNativeSyscall) error {
	if (exit.Result < 0) != exit.Error {
		return errors.New("APK native syscall exit result and error flag differ")
	}
	switch entry.Number {
	case unix.SYS_OPEN, unix.SYS_OPENAT:
		if b.entryKind == "absent" {
			if !exit.Error || exit.Result != -int64(unix.ENOENT) {
				return errors.New("APK pre-lock absent configuration unexpectedly opened or failed ambiguously")
			}
			return nil
		}
		if exit.Error || exit.Result < 3 || exit.Result > 255 {
			return errors.New("APK pre-lock original open did not produce its expected descriptor")
		}
		fd := int(exit.Result)
		if _, exists := b.opened[fd]; exists {
			return errors.New("APK pre-lock original descriptor was replaced")
		}
		identity, mount, raw, err := b.nativeDescriptor(fd)
		if err != nil {
			return err
		}
		switch b.entryKind {
		case "root":
			if len(b.named.proposal.Parents) != 4 || !apkLauncherSameParent(identity, b.named.proposal.Parents[0].Identity) {
				return errors.New("APK native root descriptor differs from its original protected host")
			}
			b.rootFD = fd
		case "lock":
			if identity != b.named.proposal.Lock || !apkRemovalNativeFDFlags(raw, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC) {
				return errors.New("APK native lock descriptor differs from its original inode or flags")
			}
			b.lockFD, b.lockMount = fd, mount
		case "input":
			if identity != b.readable[b.entryPath].Identity {
				return errors.New("APK native read input differs from retained startup")
			}
		case "proc":
			var fs unix.Statfs_t
			if err := unix.Statfs(fmt.Sprintf("/proc/%d/fd/%d", b.native.PID, fd), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC || identity.Mode&unix.S_IFMT != unix.S_IFREG {
				return errors.Join(errors.New("APK native sysctl input is not the original kernel procfs object"), err)
			}
		default:
			return errors.New("APK native open lacks its original classified entry")
		}
		b.opened[fd] = apkRemovalNativeOpenedInput{b.entryPath, identity, mount, b.entryKind}
	case unix.SYS_CLOSE:
		rawFD := entry.Arguments[0]
		if exit.Error || exit.Result != 0 || rawFD < 3 || rawFD > 255 {
			return errors.New("APK pre-lock descriptor close failed")
		}
		fd := int(rawFD)
		if _, exists := b.opened[fd]; !exists || fd == b.rootFD || fd == b.lockFD {
			return errors.New("APK pre-lock close lacks its original disposable descriptor")
		}
		delete(b.opened, fd)
	case unix.SYS_FLOCK:
		if exit.Error || exit.Result != 0 || b.lockFD < 0 || entry.Arguments[0] != uint64(b.lockFD) || entry.Arguments[1] != unix.LOCK_EX|unix.LOCK_NB {
			return errors.New("APK original native flock did not acquire the expected lock")
		}
		identity, mount, raw, err := b.nativeDescriptor(b.lockFD)
		if err != nil || identity != b.named.proposal.Lock || mount != b.lockMount {
			return errors.Join(errors.New("APK native successful flock changed its original descriptor"), err)
		}
		if _, err := parseAPKRemovalDescriptorFlock([]byte(raw), b.native.PID, identity.Inode, mount); err != nil {
			return err
		}
		if err := b.named.Revalidate(ctx); err != nil {
			return err
		}
		if b.startup != nil {
			if err := b.startup.Revalidate(ctx); err != nil {
				return err
			}
		}
		if err := b.revalidateArch(); err != nil {
			return err
		}
		b.held = true
	}
	return nil
}

func apkRemovalNativeFDFlags(raw string, opened int) bool {
	flags, count := uint64(0), 0
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "flags:" {
			var err error
			flags, err = strconv.ParseUint(fields[1], 8, 64)
			if err != nil {
				return false
			}
			count++
		}
	}
	// Creation flags are not retained by F_GETFL. Linux may report O_LARGEFILE
	// in fdinfo even when its userspace AMD64 constant is zero.
	if opened < 0 {
		return false
	}
	want := uint64(opened) &^ uint64(unix.O_CREAT)
	return count == 1 && flags&^uint64(0100000) == want
}
