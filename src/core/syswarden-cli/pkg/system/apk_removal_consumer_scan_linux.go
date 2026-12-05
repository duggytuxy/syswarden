//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// These are exact observed image bindings, not an installed-origin capability.
// The held removal owner supplies its authenticated original or fenced images.
// A zero optional image requires actual path absence; CLI is always required.
type apkRemovalConsumerImages struct {
	CLI, TUI, Core nativeActivationRuntimeFile
}

// This finite observation belongs under actual native, writer and execution
// custody. It does not acquire those owners or authorize package mutation.
// There is no PID, command-line or read-only recovery exemption, including self.
func scanAPKRemovalConsumers(ctx context.Context, images apkRemovalConsumerImages) error {
	scanner := productionFirewallRemovalProcessScanner()
	scanner.openRoot = func(name string) (*os.Root, error) {
		if name != "/proc" {
			return nil, errors.New("APK removal process source is not kernel procfs")
		}
		return openAPKRemovalFamilyProc()
	}
	return scanner.scanRemovalConsumers(ctx, images)
}

type apkRemovalConsumerProcess struct {
	Start           uint64
	Parent          int
	UID             uint32
	DirectoryDevice uint64
	DirectoryInode  uint64
	Executable      apkTransitionIdentity
	Target, NoImage string
}

type apkRemovalConsumerStat struct {
	start  uint64
	parent int
	state  string
	flags  uint64
}

func decodeAPKRemovalConsumerStat(raw []byte, pid int) (value apkRemovalConsumerStat, result error) {
	text := string(raw)
	begin, end := strings.Index(text, " ("), strings.LastIndex(text, ") ")
	if begin <= 0 || end <= begin || text[:begin] != strconv.Itoa(pid) {
		return value, errors.New("APK removal process stat lacks its exact PID")
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 || len(fields[0]) != 1 {
		return value, errors.New("APK removal process stat is incomplete")
	}
	value.state = fields[0]
	value.parent, result = strconv.Atoi(fields[1])
	if result != nil || value.parent < 0 {
		return value, errors.New("APK removal process parent is invalid")
	}
	value.flags, result = strconv.ParseUint(fields[6], 10, 64)
	if result != nil {
		return value, errors.New("APK removal process flags are invalid")
	}
	value.start, result = strconv.ParseUint(fields[19], 10, 64)
	if result != nil || value.start == 0 {
		return value, errors.New("APK removal process start identity is invalid")
	}
	return value, nil
}

func (scanner firewallRemovalProcessScanner) removalConsumerPIDs() ([]int, error) {
	entries, err := scanner.readDir(scanner.procRoot)
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0)
	seen := map[int]bool{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if pid <= 0 || pid > 1<<31-1 || strconv.Itoa(pid) != entry.Name() || seen[pid] {
			return nil, errors.New("APK removal process inventory contains an ambiguous PID")
		}
		seen[pid] = true
		pids = append(pids, pid)
		if len(pids) > maximumFirewallRemovalProcesses {
			return nil, errors.New("APK removal process inventory exceeds its bound")
		}
	}
	if len(pids) == 0 {
		return nil, errors.New("APK removal process inventory is empty")
	}
	sort.Ints(pids)
	return pids, nil
}

func (scanner firewallRemovalProcessScanner) removalConsumerImage(name string, expected nativeActivationRuntimeFile) (_ os.FileInfo, result error) {
	before, err := scanner.lstat(name)
	if expected == (nativeActivationRuntimeFile{}) {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Join(errors.New("APK removal optional executable is not absent"), err)
	}
	if err != nil || !validSHA256(expected.SHA256) || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.Join(errors.New("APK removal executable binding is unavailable"), err)
	}
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errors.New("APK removal executable path is not canonical")
	}
	ancestors, err := pinAPKOriginalAncestry(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKOriginalAncestry(ancestors)) }()
	parent := ancestors[len(ancestors)-1].root
	file, err := parent.OpenFile(filepath.Base(name), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.Join(errors.New("APK removal executable changed before reading"), err, file.Close())
	}
	actual, readErr := historicalNativeFile(file)
	closeErr := file.Close()
	after, statErr := scanner.lstat(name)
	if readErr != nil || closeErr != nil || statErr != nil || actual != expected || !os.SameFile(before, after) {
		return nil, errors.Join(errors.New("APK removal executable differs from its original bound inode and bytes"), readErr, closeErr, statErr)
	}
	st, ok := after.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(st) != expected.Identity {
		return nil, errors.New("APK removal executable changed after observation")
	}
	return after, revalidateAPKOriginalAncestry(ancestors)
}

func (scanner firewallRemovalProcessScanner) removalConsumerProcess(root *os.Root, pid int) (value apkRemovalConsumerProcess, result error) {
	name := strconv.Itoa(pid)
	path := filepath.Join(scanner.procRoot, name)
	before, err := scanner.lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return value, errors.Join(errors.New("APK removal process disappeared or has unsafe evidence"), err)
	}
	directory, ok := before.Sys().(*syscall.Stat_t)
	uid, uidOK := scanner.ownerUID(before)
	if !ok || !uidOK {
		return value, errors.New("APK removal process ownership is unreadable")
	}
	readStat := func() (apkRemovalConsumerStat, error) {
		raw, err := readBoundedFirewallRemovalProcFile(root, name+"/stat", 8192)
		if err != nil {
			return apkRemovalConsumerStat{}, err
		}
		return decodeAPKRemovalConsumerStat(raw, pid)
	}
	first, err := readStat()
	if err != nil {
		return value, err
	}
	value.Start, value.Parent, value.UID = first.start, first.parent, uid
	value.DirectoryDevice, value.DirectoryInode = directory.Dev, directory.Ino
	executable := filepath.Join(path, "exe")
	info, err := scanner.stat(executable)
	if errors.Is(err, os.ErrNotExist) {
		switch {
		case first.flags&0x00200000 != 0: // Linux PF_KTHREAD, not a userspace image.
			value.NoImage = "kernel-thread"
		case first.state == "Z" || first.state == "X":
			value.NoImage = "terminal"
		default:
			return value, errors.New("APK removal live process executable is unavailable")
		}
	} else if err != nil {
		return value, err
	} else {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() {
			return value, errors.New("APK removal process executable metadata is unsafe")
		}
		value.Executable = apkTransitionStat(st)
		value.Target, err = scanner.readlink(executable)
		if err != nil || value.Target == "" || len(value.Target) > 4096 {
			return value, errors.Join(errors.New("APK removal process executable target is unreadable"), err)
		}
		confirmed, statErr := scanner.stat(executable)
		target, linkErr := scanner.readlink(executable)
		if statErr != nil || linkErr != nil || !os.SameFile(info, confirmed) || target != value.Target {
			return value, errors.Join(errors.New("APK removal process executable changed"), statErr, linkErr)
		}
		st, ok = confirmed.Sys().(*syscall.Stat_t)
		if !ok || apkTransitionStat(st) != value.Executable {
			return value, errors.New("APK removal process executable metadata changed")
		}
	}
	second, err := readStat()
	after, afterErr := scanner.lstat(path)
	if err != nil || afterErr != nil || !os.SameFile(before, after) || second.start != first.start || second.parent != first.parent || (second.flags&0x00200000 != 0) != (first.flags&0x00200000 != 0) || value.NoImage == "terminal" && second.state != "Z" && second.state != "X" {
		return value, errors.Join(errors.New("APK removal process start or ancestry changed"), err, afterErr)
	}
	afterUID, ok := scanner.ownerUID(after)
	if !ok || afterUID != uid {
		return value, errors.New("APK removal process owner changed")
	}
	return value, nil
}

func (scanner firewallRemovalProcessScanner) scanRemovalConsumers(ctx context.Context, images apkRemovalConsumerImages) error {
	return scanner.scanRemovalConsumersWithImages(ctx, images, nil)
}

// A non-nil retained set is only used by the concrete removal preparation.
// Each member is independently checked as an original live descriptor owner;
// this is not a callback or data-only alternative to image authentication.
func (scanner firewallRemovalProcessScanner) scanRemovalConsumersWithImages(ctx context.Context, images apkRemovalConsumerImages, retained *[3]*nativeExecutableFenceAttempt) error {
	if ctx == nil || images.CLI == (nativeActivationRuntimeFile{}) {
		return errors.New("APK removal consumer scan requires its exact original CLI binding")
	}
	if err := errors.Join(ctx.Err(), scanner.validateDependencies()); err != nil {
		return err
	}
	root, err := scanner.openRoot(scanner.procRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	anchor, err := root.Stat(".")
	if err != nil {
		return err
	}
	roles := []struct {
		path, role string
		image      nativeActivationRuntimeFile
		info       os.FileInfo
	}{{scanner.cliPath, "CLI", images.CLI, nil}, {scanner.tuiPath, "TUI", images.TUI, nil}, {scanner.corePath, "Core", images.Core, nil}}
	checkImages := func() error {
		for i := range roles {
			var err error
			if retained == nil {
				roles[i].info, err = scanner.removalConsumerImage(roles[i].path, roles[i].image)
			} else {
				roles[i].info, err = scanner.removalConsumerRetainedImage(ctx, roles[i].path, roles[i].image, retained[i], i)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := checkImages(); err != nil {
		return err
	}
	var previous map[int]apkRemovalConsumerProcess
	var lastPIDs []int
	for pass := 0; pass < 2; pass++ {
		pids, err := scanner.removalConsumerPIDs()
		if err != nil {
			return err
		}
		current := make(map[int]apkRemovalConsumerProcess, len(pids))
		for _, pid := range pids {
			if err := ctx.Err(); err != nil {
				return err
			}
			observed, err := scanner.removalConsumerProcess(root, pid)
			if err != nil {
				return fmt.Errorf("APK removal process %d cannot be excluded: %w", pid, err)
			}
			for _, role := range roles {
				if observed.NoImage != "" {
					continue
				}
				matched := observed.Target == role.path || observed.Target == role.path+" (deleted)"
				if role.info != nil {
					matched = matched || observed.Executable.Device == role.image.Identity.Device && observed.Executable.Inode == role.image.Identity.Inode
				}
				if matched {
					return fmt.Errorf("SYSwarden %s consumer remains active as process %d under UID %d", role.role, pid, observed.UID)
				}
			}
			current[pid] = observed
		}
		if previous != nil && !reflect.DeepEqual(previous, current) {
			return errors.New("APK removal process inventory changed during exclusion observation")
		}
		previous, lastPIDs = current, pids
	}
	finalPIDs, err := scanner.removalConsumerPIDs()
	named, namedErr := scanner.lstat(scanner.procRoot)
	if err != nil || namedErr != nil || !reflect.DeepEqual(lastPIDs, finalPIDs) || !os.SameFile(anchor, named) {
		return errors.Join(errors.New("APK removal process inventory or root changed after observation"), err, namedErr)
	}
	return errors.Join(checkImages(), ctx.Err())
}
