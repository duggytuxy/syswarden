//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Only bounded identifier names are retained for guarded native diagnostics;
// process environment values never enter an error or diagnostic result.
type sshQualifiedEnvironmentError struct {
	cause  error
	fields []string
}

func (e *sshQualifiedEnvironmentError) Error() string { return e.cause.Error() }
func (e *sshQualifiedEnvironmentError) Unwrap() error { return e.cause }

type sshQualifiedMapping struct {
	start, end, offset uint64
	permissions, name  string
}

func readSSHQualifiedMaps(process *sshProcessBinding, q *sshQualifiedBuild) ([]sshQualifiedMapping, error) {
	if process == nil || q == nil {
		return nil, ErrInventoryUnsafe
	}
	if err := errors.Join(process.alive(), process.checkMountView(), q.check()); err != nil {
		return nil, err
	}
	fd, err := unix.Openat2(int(process.proc.Fd()), "maps", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "qualified-ssh-mappings")
	var state unix.Stat_t
	var fs unix.Statfs_t
	err = errors.Join(unix.Fstat(fd, &state), unix.Fstatfs(fd, &fs))
	if err != nil || fs.Type != unix.PROC_SUPER_MAGIC || state.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.Join(ErrInventoryUnsafe, err, file.Close())
	}
	wire, readErr := io.ReadAll(io.LimitReader(file, 128<<10+1))
	err = errors.Join(readErr, file.Close())
	if err != nil || len(wire) == 0 || len(wire) > 128<<10 || wire[len(wire)-1] != '\n' {
		return nil, errors.Join(ErrInventoryBounds, err)
	}
	var result []sshQualifiedMapping
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(wire), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields) > 6 || len(result) >= 1024 {
			return nil, ErrInventoryBounds
		}
		begin, end, ok := strings.Cut(fields[0], "-")
		if !ok {
			return nil, ErrInventoryUnsafe
		}
		start, e1 := strconv.ParseUint(begin, 16, 64)
		finish, e2 := strconv.ParseUint(end, 16, 64)
		offset, e3 := strconv.ParseUint(fields[2], 16, 64)
		major, minor, ok := strings.Cut(fields[3], ":")
		if !ok {
			return nil, ErrInventoryUnsafe
		}
		maj, e4 := strconv.ParseUint(major, 16, 32)
		min, e5 := strconv.ParseUint(minor, 16, 32)
		inode, e6 := strconv.ParseUint(fields[4], 10, 64)
		if errors.Join(e1, e2, e3, e4, e5, e6) != nil || start >= finish || (len(result) > 0 && start < result[len(result)-1].end) || len(fields[1]) != 4 || fields[1][3] != 'p' {
			return nil, ErrInventoryUnsafe
		}
		perms := fields[1]
		if (perms[0] != 'r' && perms[0] != '-') || (perms[1] != 'w' && perms[1] != '-') || (perms[2] != 'x' && perms[2] != '-') || (perms[1] == 'w' && perms[2] == 'x') {
			return nil, ErrInventoryUnsafe
		}
		name := ""
		if len(fields) == 6 {
			name = fields[5]
		}
		if inode == 0 {
			if maj != 0 || min != 0 {
				return nil, ErrInventoryUnsafe
			}
			switch name {
			case "", "[heap]", "[stack]", "[vvar]", "[vvar_vclock]", "[vdso]", "[vsyscall]":
			default:
				return nil, ErrInventoryUnsafe
			}
			if perms[2] == 'x' && name != "[vdso]" && name != "[vsyscall]" {
				return nil, ErrInventoryUnsafe
			}
		} else {
			name = q.canonicalLibrary(name)
			expected, ok := q.inventory.nodes[name]
			if _, qualified := q.manifest.Files[name]; !ok || !qualified || expected.ino != inode || uint64(unix.Major(expected.dev)) != maj || uint64(unix.Minor(expected.dev)) != min {
				return nil, errors.New("SSH process maps an unqualified executable or library image")
			}
			seen[name] = true
		}
		result = append(result, sshQualifiedMapping{start, finish, offset, perms, name})
	}
	for _, name := range []string{"/usr/sbin/sshd", sshQualifiedLoader, sshQualifiedLibc} {
		if !seen[name] {
			return nil, ErrInventoryUnsafe
		}
	}
	return result, errors.Join(process.alive(), q.check())
}

// OpenSSH relocates environ before setproctitle overwrites the original kernel
// argument area. /proc/PID/environ is therefore not a reliable absence proof.
// Read only the qualified libc's exported environ object and its bounded string
// array in the retained address space. Never return or log unqualified values.
func readSSHQualifiedEnvironment(ctx context.Context, process *sshProcessBinding, q *sshQualifiedBuild, memory *sshExecMemory) ([]string, error) {
	if ctx == nil || memory == nil || memory.file == nil {
		return nil, ErrInventoryUnsafe
	}
	maps, err := readSSHQualifiedMaps(process, q)
	if err != nil {
		return nil, fmt.Errorf("qualified process mapping inventory: %w", err)
	}
	var base uint64
	for _, mapping := range maps {
		if mapping.name == sshQualifiedLibc && mapping.offset == 0 {
			if base != 0 {
				return nil, ErrInventoryUnsafe
			}
			base = mapping.start
		}
	}
	if base == 0 {
		return nil, ErrInventoryUnsafe
	}
	reader := inventoryReader{root: q.root, uid: q.uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	directory, err := reader.openDirectory(path.Dir(sshQualifiedLibc))
	if err != nil || directory == nil {
		return nil, errors.Join(ErrInventoryUnsafe, err)
	}
	file, stamp, hash, err := readSSHQualifiedImage(directory, path.Base(sshQualifiedLibc), q.uid)
	closeErr := directory.Close()
	if err != nil || closeErr != nil || stamp != q.inventory.nodes[sshQualifiedLibc] || hash != q.manifest.Files[sshQualifiedLibc].SHA256 {
		if file != nil {
			_ = file.Close()
		}
		return nil, errors.Join(ErrInventoryChanged, err, closeErr)
	}
	defer file.Close()
	image, err := elf.NewFile(file)
	if err != nil {
		return nil, err
	}
	if image.Type != elf.ET_DYN || image.Machine != elf.EM_X86_64 || image.ByteOrder != binary.LittleEndian {
		return nil, ErrInventoryUnsafe
	}
	symbols, err := image.DynamicSymbols()
	if err != nil {
		return nil, err
	}
	var symbol uint64
	for _, candidate := range symbols {
		if candidate.Name == "__environ" {
			if symbol != 0 || candidate.Size != 8 || candidate.Value == 0 || candidate.Section == elf.SHN_UNDEF || elf.ST_TYPE(candidate.Info) != elf.STT_OBJECT {
				return nil, ErrInventoryUnsafe
			}
			symbol = candidate.Value
		}
	}
	if symbol == 0 || symbol > 1<<32 {
		return nil, ErrInventoryUnsafe
	}
	read := func(address uint64, out []byte) error {
		if address < 4096 || address >= 1<<47 || uint64(len(out)) > 1<<47-address {
			return ErrInventoryUnsafe
		}
		allowed := false
		for _, mapping := range maps {
			if mapping.permissions[0] == 'r' && address >= mapping.start && address+uint64(len(out)) <= mapping.end {
				allowed = true
				break
			}
		}
		if !allowed {
			return ErrInventoryUnsafe
		}
		n, err := memory.file.ReadAt(out, int64(address))
		if err != nil || n != len(out) {
			return errors.Join(ErrInventoryChanged, err)
		}
		return nil
	}
	pointer := func(address uint64) (uint64, error) {
		var wire [8]byte
		err := read(address, wire[:])
		return binary.LittleEndian.Uint64(wire[:]), err
	}
	readValues := func() ([]string, error) {
		array, err := pointer(base + symbol)
		if err != nil || array == 0 {
			return nil, errors.Join(ErrInventoryUnsafe, err)
		}
		var values []string
		total := 0
		for i := 0; i <= 128; i++ {
			address, err := pointer(array + uint64(i)*8)
			if err != nil {
				return nil, err
			}
			if address == 0 {
				return values, nil
			}
			if i == 128 {
				return nil, ErrInventoryBounds
			}
			var text []byte
			for len(text) <= 4096 {
				var next [1]byte
				if err := read(address+uint64(len(text)), next[:]); err != nil {
					clear(text)
					return nil, err
				}
				if next[0] == 0 {
					break
				}
				text = append(text, next[0])
			}
			total += len(text)
			if len(text) > 4096 || total > 64<<10 {
				clear(text)
				return nil, ErrInventoryBounds
			}
			values = append(values, string(text))
			clear(text)
		}
		return nil, ErrInventoryBounds
	}
	before, err := readValues()
	if err != nil {
		return nil, fmt.Errorf("qualified relocated environment read: %w", err)
	}
	if err := qualifySSHEnvironment(before); err != nil {
		fields := []string{}
		for _, entry := range before {
			name, _, found := strings.Cut(entry, "=")
			if found && len(name) > 0 && len(name) <= 64 && strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") == "" {
				fields = append(fields, name)
			}
		}
		return nil, &sshQualifiedEnvironmentError{fmt.Errorf("qualified relocated environment constraints: %w", err), fields}
	}
	after, err := readValues()
	if err != nil || !reflect.DeepEqual(before, after) {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	current, err := readSSHQualifiedMaps(process, q)
	if err != nil || !reflect.DeepEqual(maps, current) {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	if err := errors.Join(ctx.Err(), q.check()); err != nil {
		return nil, err
	}
	return before, nil
}

func (q *sshQualifiedBuild) qualifyProcess(ctx context.Context, process *sshProcessBinding, memory *sshExecMemory) (string, error) {
	environment, err := readSSHQualifiedEnvironment(ctx, process, q, memory)
	if err != nil {
		return "", fmt.Errorf("qualify retained process environment: %w", err)
	}
	if err := q.checkResolution(ctx, environment); err != nil {
		return "", fmt.Errorf("qualify installed loader resolution: %w", err)
	}
	wire := []byte(strings.Join(environment, "\x00"))
	defer clear(wire)
	digest := digestBytes(wire)
	repeated, err := readSSHQualifiedEnvironment(ctx, process, q, memory)
	if err != nil || !bytes.Equal(wire, []byte(strings.Join(repeated, "\x00"))) {
		return "", errors.Join(ErrInventoryChanged, err)
	}
	return digest, nil
}
