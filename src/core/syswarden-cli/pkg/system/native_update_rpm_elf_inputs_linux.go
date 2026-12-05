//go:build linux

package system

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
)

// These are loader-facing byte inputs, not an effective resolution or an
// execution authorization. The caller must retain and revalidate the file,
// resolve each dependency under live path custody, and bind the loader itself.
type nativeLoaderELFInputs struct {
	Interpreter string   `json:"interpreter"`
	Needed      []string `json:"needed"`
	SONAME      string   `json:"soname"`
	Flags       uint64   `json:"flags"`
	Flags1      uint64   `json:"flags_1"`
}

// Preserve the existing RPM consumer type while sharing only ELF byte parsing.
type nativeRPMELFInputs = nativeLoaderELFInputs

type nativeRPMELFSegment struct {
	kind   uint32
	offset uint64
	vaddr  uint64
	filesz uint64
	memsz  uint64
}

// Read PT_DYNAMIC rather than SHT_DYNAMIC: section headers do not determine
// what the native loader consumes. Every allocation and address conversion is
// bounded before reading from the retained descriptor.
func readNativeRPMELFInputs(reader io.ReaderAt, size int64) (*nativeRPMELFInputs, error) {
	return readNativeLoaderELFInputs(reader, size, "/lib64/ld-linux-x86-64.so.2")
}

// The musl entry point admits only the Alpine AMD64 interpreter. Reading ELF
// inputs does not authenticate package bytes, resolve dependency paths or bind
// live mappings. Those independent checks remain mandatory before execution.
func readNativeAPKELFInputs(reader io.ReaderAt, size int64) (*nativeLoaderELFInputs, error) {
	return readNativeLoaderELFInputs(reader, size, "/lib/ld-musl-x86_64.so.1")
}

func readNativeLoaderELFInputs(reader io.ReaderAt, size int64, interpreterPath string) (*nativeLoaderELFInputs, error) {
	if interpreterPath != "/lib64/ld-linux-x86-64.so.2" && interpreterPath != "/lib/ld-musl-x86_64.so.1" {
		return nil, errors.New("native ELF interpreter policy is not admitted")
	}
	refuse := func() (*nativeLoaderELFInputs, error) {
		return nil, errors.New("native ELF startup input is malformed or outside the admitted format")
	}
	if reader == nil || size < 64 || size > 64<<20 {
		return refuse()
	}
	extent := uint64(size)
	read := func(offset, length uint64) ([]byte, error) {
		if length > 1<<20 || offset > 64<<20 || offset > extent || length > extent-offset {
			return nil, errors.New("native ELF read exceeds its byte bound")
		}
		buffer := make([]byte, int(length))
		count, err := reader.ReadAt(buffer, int64(offset))
		if err != nil {
			return nil, err
		}
		if count != len(buffer) {
			return nil, io.ErrUnexpectedEOF
		}
		return buffer, nil
	}
	header, err := read(0, 64)
	if err != nil {
		return nil, err
	}
	order := binary.LittleEndian
	if !bytes.Equal(header[:7], []byte{'\x7f', 'E', 'L', 'F', 2, 1, 1}) ||
		order.Uint16(header[18:20]) != uint16(elf.EM_X86_64) ||
		order.Uint32(header[20:24]) != 1 || order.Uint16(header[52:54]) != 64 ||
		order.Uint16(header[54:56]) != 56 || order.Uint32(header[48:52]) != 0 {
		return refuse()
	}
	kind := elf.Type(order.Uint16(header[16:18]))
	if kind != elf.ET_EXEC && kind != elf.ET_DYN {
		return refuse()
	}
	count := uint64(order.Uint16(header[56:58]))
	if count == 0 || count > 128 {
		return refuse()
	}
	programs, err := read(order.Uint64(header[32:40]), count*56)
	if err != nil {
		return nil, err
	}
	var loads []nativeRPMELFSegment
	var dynamic, interpreter *nativeRPMELFSegment
	for index := uint64(0); index < count; index++ {
		row := programs[index*56 : (index+1)*56]
		segment := nativeRPMELFSegment{order.Uint32(row[:4]), order.Uint64(row[8:16]), order.Uint64(row[16:24]), order.Uint64(row[32:40]), order.Uint64(row[40:48])}
		if segment.offset > uint64(size) || segment.filesz > uint64(size)-segment.offset || segment.filesz > segment.memsz || segment.memsz > ^uint64(0)-segment.vaddr {
			return refuse()
		}
		switch elf.ProgType(segment.kind) {
		case elf.PT_LOAD:
			loads = append(loads, segment)
		case elf.PT_DYNAMIC:
			if dynamic != nil {
				return refuse()
			}
			dynamic = &segment
		case elf.PT_INTERP:
			if interpreter != nil {
				return refuse()
			}
			interpreter = &segment
		}
	}
	// Ambiguous virtual mappings cannot authorize an offline dependency graph.
	mapped := func(address, length uint64) (uint64, bool) {
		var offset uint64
		matches := 0
		for _, segment := range loads {
			if address >= segment.vaddr && address-segment.vaddr <= segment.filesz && length <= segment.filesz-(address-segment.vaddr) {
				offset = segment.offset + address - segment.vaddr
				matches++
			}
		}
		return offset, matches == 1
	}
	if dynamic == nil || dynamic.filesz == 0 || dynamic.filesz > 65536 || dynamic.filesz%16 != 0 {
		return refuse()
	}
	if offset, ok := mapped(dynamic.vaddr, dynamic.filesz); !ok || offset != dynamic.offset {
		return refuse()
	}
	result := &nativeLoaderELFInputs{Needed: []string{}}
	if interpreter != nil {
		if interpreter.filesz < 2 || interpreter.filesz > 256 {
			return refuse()
		}
		wire, err := read(interpreter.offset, interpreter.filesz)
		if err != nil {
			return nil, err
		}
		if wire[len(wire)-1] != 0 || bytes.IndexByte(wire[:len(wire)-1], 0) >= 0 || string(wire[:len(wire)-1]) != interpreterPath {
			return refuse()
		}
		result.Interpreter = string(wire[:len(wire)-1])
	}
	table, err := read(dynamic.offset, dynamic.filesz)
	if err != nil {
		return nil, err
	}
	values := map[uint64]uint64{}
	var needed []uint64
	terminated := false
	var legacyFlags uint64
	for offset := 0; offset < len(table); offset += 16 {
		tag, value := order.Uint64(table[offset:offset+8]), order.Uint64(table[offset+8:offset+16])
		if tag == 0 {
			terminated = true
			break
		}
		switch tag {
		case uint64(elf.DT_TEXTREL):
			return nil, errors.New("native ELF text relocations are not admitted")
		case uint64(elf.DT_SYMBOLIC):
			legacyFlags |= uint64(elf.DF_SYMBOLIC)
		case uint64(elf.DT_BIND_NOW):
			legacyFlags |= uint64(elf.DF_BIND_NOW)
		case uint64(elf.DT_RPATH), uint64(elf.DT_RUNPATH), 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff:
			return nil, errors.New("native ELF search override or audit/filter dependency is not admitted")
		case uint64(elf.DT_NEEDED):
			if len(needed) >= 128 {
				return refuse()
			}
			needed = append(needed, value)
		case uint64(elf.DT_STRTAB), uint64(elf.DT_STRSZ), uint64(elf.DT_SONAME), uint64(elf.DT_FLAGS), uint64(elf.DT_FLAGS_1):
			if _, duplicate := values[tag]; duplicate {
				return refuse()
			}
			values[tag] = value
		}
	}
	address, hasAddress := values[uint64(elf.DT_STRTAB)]
	length, hasLength := values[uint64(elf.DT_STRSZ)]
	stringOffset, unique := mapped(address, length)
	if !terminated || !hasAddress || !hasLength || length == 0 || length > 1<<20 || !unique {
		return refuse()
	}
	strings, err := read(stringOffset, length)
	if err != nil {
		return nil, err
	}
	name := func(offset uint64) (string, bool) {
		if offset >= uint64(len(strings)) {
			return "", false
		}
		end := bytes.IndexByte(strings[offset:], 0)
		if end < 1 || end > 255 {
			return "", false
		}
		wire := strings[offset : offset+uint64(end)]
		for _, character := range wire {
			if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '+' || character == '-') {
				return "", false
			}
		}
		return string(wire), string(wire) != "." && string(wire) != ".."
	}
	seen := map[string]bool{}
	for _, offset := range needed {
		dependency, ok := name(offset)
		if !ok || seen[dependency] {
			return refuse()
		}
		seen[dependency] = true
		result.Needed = append(result.Needed, dependency)
	}
	if offset, present := values[uint64(elf.DT_SONAME)]; present {
		var ok bool
		if result.SONAME, ok = name(offset); !ok {
			return refuse()
		}
	}
	result.Flags = values[uint64(elf.DT_FLAGS)] | legacyFlags
	result.Flags1 = values[uint64(elf.DT_FLAGS_1)]
	// BIND_NOW/STATIC_TLS and NOW/NODELETE/PIE retain their existing profile.
	// Alpine OpenSSL libraries also use SYMBOLIC, which changes symbol binding
	// inside an already selected object, not dependency path selection. Preserve
	// this input explicitly, including its legacy tag form. It is admitted here
	// only for a musl shared library; native semantics still require separate proof.
	allowedFlags := uint64(0x18)
	if interpreterPath == "/lib/ld-musl-x86_64.so.1" && kind == elf.ET_DYN && interpreter == nil {
		allowedFlags |= uint64(elf.DF_SYMBOLIC)
	}
	// TEXTREL, ORIGIN, NODEFLIB and other unreviewed startup flags remain refused.
	if result.Flags & ^allowedFlags != 0 || result.Flags1 & ^uint64(0x08000009) != 0 {
		return refuse()
	}
	return result, nil
}
