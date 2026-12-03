//go:build linux

package system

import (
	"encoding/binary"
	"errors"
	"path"
	"strings"
)

// Bind the native manager's file inventory to the independently decoded CPIO
// payload. RPM artifact flags are confined to the signed GNU build-ID members;
// they never authorize configuration, ghost or unclassified mutable objects.
func nativeUpdateRPMUintArray(header authenticatedRPMHeader, tag, kind uint32, count int) ([]uint32, error) {
	entry, ok := header.entries[tag]
	width := uint32(4)
	if kind == 3 {
		width = 2
	}
	if !ok || entry.kind != kind || count < 0 || count > 96 || entry.count != uint32(count) || entry.offset > entry.end || uint64(entry.end) > uint64(len(header.data)) || entry.end-entry.offset != uint32(count)*width {
		return nil, errors.New("native RPM file metadata array is invalid")
	}
	values := make([]uint32, count)
	for index := range values {
		offset := entry.offset + uint32(index)*width
		if width == 2 {
			values[index] = uint32(binary.BigEndian.Uint16(header.data[offset : offset+2]))
		} else {
			values[index] = binary.BigEndian.Uint32(header.data[offset : offset+4])
		}
	}
	return values, nil
}

func nativeUpdateRPMHeaderMembers(header authenticatedRPMHeader) (map[string]nativeUpdateMember, error) {
	base, err := nativeUpdateRPMStrings(header, 1117)
	if err != nil || len(base) == 0 || len(base) > 96 {
		return nil, errors.New("native RPM file names are unavailable or excessive")
	}
	dirs, err := nativeUpdateRPMStrings(header, 1118)
	if err != nil {
		return nil, err
	}
	indexes, err := nativeUpdateRPMUintArray(header, 1116, 4, len(base))
	if err != nil {
		return nil, err
	}
	flags, err := nativeUpdateRPMUintArray(header, 1037, 4, len(base))
	if err != nil {
		return nil, err
	}
	modes, err := nativeUpdateRPMUintArray(header, 1030, 3, len(base))
	if err != nil {
		return nil, err
	}
	sizes, err := nativeUpdateRPMUintArray(header, 1028, 4, len(base))
	if err != nil {
		return nil, err
	}
	algorithm, err := nativeUpdateRPMUintArray(header, 5011, 4, 1)
	if err != nil || algorithm[0] != 8 {
		return nil, errors.New("native RPM file digest algorithm must be SHA256")
	}
	arrays := map[uint32][]string{}
	for _, tag := range []uint32{1035, 1036, 1039, 1040} {
		values, e := nativeUpdateRPMStrings(header, tag)
		if e != nil || len(values) != len(base) {
			return nil, errors.New("native RPM file metadata count differs")
		}
		arrays[tag] = values
	}
	result := map[string]nativeUpdateMember{}
	for index, name := range base {
		if name == "" || path.Base(name) != name || name == "." || name == ".." || uint64(indexes[index]) >= uint64(len(dirs)) {
			return nil, errors.New("native RPM file name is not canonical")
		}
		directory := dirs[indexes[index]]
		absolute := directory + name
		if !strings.HasPrefix(directory, "/") || !strings.HasSuffix(directory, "/") || path.Clean(absolute) != absolute || arrays[1039][index] != "root" || arrays[1040][index] != "root" {
			return nil, errors.New("native RPM file path or ownership is unreviewed")
		}
		name = strings.TrimPrefix(absolute, "/")
		if _, exists := result[name]; exists {
			return nil, errors.New("native RPM file name is duplicated")
		}
		if flags[index]&^uint32(2|4096) != 0 || flags[index]&4096 != 0 && nativeUpdateBuildIDKind(name) == "" {
			return nil, errors.New("native update RPM config, ghost and mutable file flags require a separate contract")
		}
		member := nativeUpdateMember{Path: name, Mode: int64(modes[index] & 07777), Size: int64(sizes[index]), Target: arrays[1036][index], SHA256: arrays[1035][index]}
		switch modes[index] & 0170000 {
		case 0100000:
			member.Kind = "file"
			if member.Target != "" || !validSHA256(member.SHA256) {
				return nil, errors.New("native RPM regular file metadata is invalid")
			}
		case 0040000:
			member.Kind = "directory"
			if member.Size != 0 || member.Target != "" || member.SHA256 != "" {
				return nil, errors.New("native RPM directory metadata is invalid")
			}
			member.SHA256 = apkTransitionDigest(nil)
		case 0120000:
			member.Kind = "symlink"
			if member.Size != int64(len(member.Target)) || member.Target == "" || member.SHA256 != "" {
				return nil, errors.New("native RPM symlink metadata is invalid")
			}
			member.SHA256 = apkTransitionDigest([]byte(member.Target))
		default:
			return nil, errors.New("native RPM file type is unsupported")
		}
		result[name] = member
	}
	return result, nil
}
