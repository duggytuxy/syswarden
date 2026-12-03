//go:build linux

package system

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"syswarden-cli/config"
)

// This is the complete immutable package payload, not a claim of ownership of
// an installed pathname. Installation separately requires exact signed source
// bytes, native ownership and the retained administrator configuration witness.
type nativeUpdateMember struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   int64  `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Target string `json:"target,omitempty"`
}
type nativeUpdateScript struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type nativeUpdateArchive struct {
	Members            []nativeUpdateMember `json:"members"`
	Scripts            []nativeUpdateScript `json:"scripts"`
	MetadataSHA256     string               `json:"metadata_sha256"`
	DependenciesSHA256 string               `json:"dependencies_sha256"`
	identity           nativePackageHeaderIdentity
	descriptor         NativeActivationCandidate
	contents           map[string][]byte
	debPostInvoke      bool // Derived only from a fully attested three-script archive.
}

func nativeUpdatePayloadPaths(name string) (map[string]int64, map[string]string, error) {
	return config.NativePackageUpdatePayloadPaths(name)
}

type nativeUpdateInventory struct {
	result           nativeUpdateArchive
	seen             map[string]bool
	hashes           []hash.Hash
	descriptor       bytes.Buffer
	cli              io.Writer
	format           string
	debRemovalFinish bool
	rpmMembers       map[string]nativeUpdateMember
}

func newNativeUpdateInventory() *nativeUpdateInventory {
	return &nativeUpdateInventory{result: nativeUpdateArchive{contents: map[string][]byte{}}, seen: map[string]bool{}}
}
func (inventory *nativeUpdateInventory) member(name string, mode int64, uid, gid, links uint64, size int64, kind, target string) (io.Writer, error) {
	// Both format readers populate this identity from the authenticated native
	// header before decoding payload. Caller names never select a doc namespace.
	files, aliases, err := nativeUpdatePayloadPaths(inventory.result.identity.name)
	if err != nil {
		return nil, err
	}
	if inventory.format != packageFormatDEB {
		delete(files, nativeRemovalAdmissionPath)
	}
	name = strings.TrimPrefix(name, "./")
	if kind == "directory" {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "." && kind == "directory" && mode == 0755 && uid == 0 && gid == 0 && size == 0 {
		return io.Discard, nil
	}
	if name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\x00\r\n\t") || inventory.seen[name] || len(inventory.seen) >= 96 || uid != 0 || gid != 0 {
		return nil, errors.New("native update payload contains aliased, duplicated, unsafe or excessive members")
	}
	if name == nativeRemovalAdmissionPath && inventory.format != packageFormatDEB {
		return nil, errors.New("native dpkg admission payload is DEB-only")
	}
	inventory.seen[name] = true
	buildID := inventory.format == packageFormatRPM && nativeUpdateBuildIDKind(name) != ""
	switch kind {
	case "file":
		want, ok := files[name]
		if !ok || mode != want || links != 1 || target != "" || size <= 0 || size > maximumStandalonePayloadBytes {
			return nil, fmt.Errorf("native update refuses immutable payload member %q", name)
		}
	case "symlink":
		if (!(buildID && nativeUpdateBuildIDKind(name) == "symlink" && nativeUpdateBuildIDTarget(target)) && (aliases[name] == "" || aliases[name] != target)) || mode != 0777 || links != 1 || size != int64(len(target)) {
			return nil, errors.New("native update refuses an unclassified launcher")
		}
	case "directory":
		parent := buildID && nativeUpdateBuildIDKind(name) == "directory"
		for file := range files {
			parent = parent || strings.HasPrefix(file, name+"/")
		}
		for file := range aliases {
			parent = parent || strings.HasPrefix(file, name+"/")
		}
		if !parent || mode != 0755 || size != 0 || target != "" {
			return nil, errors.New("native update refuses directory metadata")
		}
	default:
		return nil, errors.New("native update refuses devices, hardlinks and unsupported payload types")
	}
	digest := sha256.New()
	inventory.hashes = append(inventory.hashes, digest)
	inventory.result.Members = append(inventory.result.Members, nativeUpdateMember{Path: name, Kind: kind, Mode: mode, Size: size, Target: target})
	if name == nativeActivationDescriptorPath {
		if size > maximumNativeActivationDescriptorBytes {
			return nil, errors.New("native update descriptor exceeds its bound")
		}
		return io.MultiWriter(digest, &inventory.descriptor), nil
	}
	if name == qualificationPackageCLIPath && inventory.cli != nil {
		return io.MultiWriter(digest, inventory.cli), nil
	}
	return digest, nil
}
func (inventory *nativeUpdateInventory) tarMember(_ string, name string, header *tar.Header) (io.Writer, error) {
	if header.Uid < 0 || header.Gid < 0 || len(header.PAXRecords) != 0 {
		return nil, errors.New("native update tar uses unsupported extended metadata")
	}
	kind := "unsupported"
	size := header.Size
	switch header.Typeflag {
	case tar.TypeReg, byte(0): // The historical zero type denotes a regular member.
		kind = "file"
	case tar.TypeDir:
		kind = "directory"
	case tar.TypeSymlink:
		kind = "symlink"
		if size != 0 {
			return nil, errors.New("native update symlink has payload bytes")
		}
		size = int64(len(header.Linkname))
	}
	sink, err := inventory.member(name, header.Mode, uint64(header.Uid), uint64(header.Gid), 1, size, kind, header.Linkname)
	if err == nil && kind == "symlink" {
		_, err = io.WriteString(sink, header.Linkname)
	}
	return sink, err
}
func (inventory *nativeUpdateInventory) finish() (nativeUpdateArchive, error) {
	empty := nativeUpdateArchive{}
	for index := range inventory.result.Members {
		inventory.result.Members[index].SHA256 = hex.EncodeToString(inventory.hashes[index].Sum(nil))
		if inventory.rpmMembers != nil {
			actual := inventory.result.Members[index]
			if expected, ok := inventory.rpmMembers[actual.Path]; !ok || actual != expected {
				return empty, errors.New("native RPM header and decoded payload disagree")
			}
		}
	}
	if inventory.rpmMembers != nil && len(inventory.rpmMembers) != len(inventory.result.Members) {
		return empty, errors.New("native RPM header and payload inventories differ")
	}
	for _, required := range []string{qualificationPackageCLIPath, nativeActivationCorePath, "opt/syswarden/bin/syswarden-tui", "opt/syswarden/signatures.json", "usr/local/bin/syswarden", "usr/local/bin/syswarden-tui"} {
		if !inventory.seen[required] {
			return empty, fmt.Errorf("native update lacks required payload %q", required)
		}
	}
	if inventory.seen[nativeActivationDescriptorPath] {
		descriptor, err := parseNativeActivationDescriptor(inventory.descriptor.Bytes())
		if err != nil {
			return empty, err
		}
		inventory.result.descriptor = descriptor
		for _, m := range inventory.result.Members {
			if m.Path == qualificationPackageCLIPath && m.SHA256 != descriptor.descriptor.CLISHA256 || m.Path == nativeActivationCorePath && m.SHA256 != descriptor.descriptor.CoreSHA256 {
				return empty, errors.New("native update descriptor disagrees with complete payload")
			}
		}
	}
	if inventory.format == packageFormatRPM {
		roles := map[string]bool{}
		for _, m := range inventory.result.Members {
			if nativeUpdateBuildIDKind(m.Path) == "symlink" {
				if roles[m.Target] || len(roles) >= 3 {
					return empty, errors.New("RPM build-ID links exceed exact runtime role inventory")
				}
				roles[m.Target] = true
			}
		}
	}
	if _, _, err := nativeUpdateCronWriterMember(inventory.result); err != nil {
		return empty, err
	}
	if inventory.debRemovalFinish {
		if err := attestNativeRemovalFinishArchive(inventory.result); err != nil {
			return empty, err
		}
		inventory.result.debPostInvoke = true
	} else if _, _, err := nativeUpdateAdmissionMember(inventory.result); err != nil {
		return empty, err
	}
	sort.Slice(inventory.result.Members, func(i, j int) bool { return inventory.result.Members[i].Path < inventory.result.Members[j].Path })
	sort.Slice(inventory.result.Scripts, func(i, j int) bool { return inventory.result.Scripts[i].Name < inventory.result.Scripts[j].Name })
	return inventory.result, nil
}

func readNativeUpdateArchive(ctx context.Context, target packageTarget, file *os.File) (nativeUpdateArchive, error) {
	return readNativeUpdateArchiveTo(ctx, target, file, nil)
}
func readNativeUpdateArchiveTo(ctx context.Context, target packageTarget, file *os.File, helper io.Writer) (nativeUpdateArchive, error) {
	if ctx == nil || file == nil {
		return nativeUpdateArchive{}, errors.New("native update archive requires bounded authenticated input")
	}
	inventory := newNativeUpdateInventory()
	inventory.cli = helper
	inventory.format = target.format
	var err error
	switch target.format {
	case packageFormatDEB:
		err = readNativeUpdateDEB(ctx, file, inventory)
	case packageFormatRPM:
		err = readNativeUpdateRPM(ctx, file, inventory, runQualificationRPM2CPIO)
	default:
		err = errors.New("native update archive format is unsupported")
	}
	if err != nil {
		return nativeUpdateArchive{}, err
	}
	if err = ctx.Err(); err != nil {
		return nativeUpdateArchive{}, err
	}
	archive, err := inventory.finish()
	if err == nil && archive.debPostInvoke {
		err = attestNativeDEBPostInvokeUpdateScripts(archive)
	}
	if err != nil {
		return nativeUpdateArchive{}, err
	}
	return archive, nil
}

func nativeUpdateGzipTar(ctx context.Context, member io.Reader, kind string, limit int64, observe nativeHeaderMemberObserver) error {
	compressedCount := int64(0)
	compressed := bufio.NewReader(qualificationExpandedReader{reader: member, total: &compressedCount, ctx: ctx})
	stream, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	stream.Multistream(false)
	expanded := int64(0)
	_, _, readErr := readNativeHeaderTarObserved(&nativeHeaderReader{reader: stream, ctx: ctx, limit: limit, total: &expanded}, kind, observe)
	if err := errors.Join(readErr, stream.Close()); err != nil {
		return err
	}
	if _, err := compressed.Peek(1); !errors.Is(err, io.EOF) {
		return errors.New("native update archive has trailing compressed bytes")
	}
	return ctx.Err()
}

func readNativeUpdateDEB(ctx context.Context, file *os.File, inventory *nativeUpdateInventory) error {
	identity, err := readAuthenticatedDEBIdentity(ctx, file)
	if err != nil {
		return err
	}
	inventory.result.identity = identity
	// Identity parsing already requires exactly these three ordered ar members.
	offset := int64(8)
	for _, name := range []string{"debian-binary", "control.tar.gz", "data.tar.gz"} {
		var header [60]byte
		if _, err := file.ReadAt(header[:], offset); err != nil {
			return err
		}
		size, err := parseQualificationARMemberSize(header[48:58])
		if err != nil {
			return err
		}
		offset += 60
		section := io.NewSectionReader(file, offset, size)
		switch name {
		case "control.tar.gz":
			seen := map[string]bool{}
			err = nativeUpdateGzipTar(ctx, section, "deb-control", maximumNativeControlBytes, func(_ string, name string, h *tar.Header) (io.Writer, error) {
				if name == "." && h.Typeflag == tar.TypeDir && h.Size == 0 {
					return io.Discard, nil
				}
				modes := map[string]int64{"control": 0644, "md5sums": 0644, "preinst": 0755, "postinst": 0755, "prerm": 0755, "postrm": 0755}
				want, ok := modes[name]
				if name == "postrm" && inventory.debRemovalFinish {
					return nil, errors.New("DEB post-invoke removal excludes a dpkg-owned postrm")
				}
				if !ok || seen[name] || h.Mode != want || h.Uid != 0 || h.Gid != 0 || h.Linkname != "" || !qualificationTarHeaderIsRegular(h.Typeflag) || len(h.PAXRecords) != 0 || h.Size <= 0 || h.Size > maximumAPKLifecycleScriptBytes {
					return nil, errors.New("native update DEB control is unclassified; conffiles and triggers require a separate contract")
				}
				seen[name] = true
				return nativeUpdateControlWriter{inventory: inventory, name: name, size: h.Size}, nil
			})
			if err == nil {
				// The control archive selects the only possible profile. Its full
				// signed policy and callbacks must still pass finish().
				if !seen["postrm"] {
					inventory.debRemovalFinish = true
				}
				for _, required := range append(inventory.lifecycleScripts(), "control") {
					if !seen[required] {
						return errors.New("native update DEB control is incomplete")
					}
				}
			}
		case "data.tar.gz":
			err = nativeUpdateGzipTar(ctx, section, "apk-data", maximumQualificationPackageExpandedBytes, inventory.tarMember)
		}
		if err != nil {
			return err
		}
		offset += size + size%2
	}
	return inventory.finishControls()
}

type nativeUpdateControlWriter struct {
	inventory *nativeUpdateInventory
	name      string
	size      int64
}

func (writer nativeUpdateControlWriter) Write(data []byte) (int, error) {
	current := writer.inventory.result.contents[writer.name]
	if int64(len(current)+len(data)) > writer.size {
		return 0, errors.New("native update control exceeds declared size")
	}
	writer.inventory.result.contents[writer.name] = append(current, data...)
	return len(data), nil
}
func (inventory *nativeUpdateInventory) lifecycleScripts() []string {
	if inventory.debRemovalFinish {
		return []string{"preinst", "postinst", "prerm"}
	}
	return nativeMaintainerScriptNames()
}

func nativeMaintainerScriptNames() []string {
	return []string{"preinst", "postinst", "prerm", "postrm"}
}

func (inventory *nativeUpdateInventory) finishControls() error {
	for _, name := range inventory.lifecycleScripts() {
		data := inventory.result.contents[name]
		if len(data) == 0 || len(data) > maximumAPKLifecycleScriptBytes || bytes.IndexByte(data, 0) >= 0 {
			return errors.New("native update lifecycle script is empty or malformed")
		}
		inventory.result.Scripts = append(inventory.result.Scripts, nativeUpdateScript{Name: name, Size: int64(len(data)), SHA256: apkTransitionDigest(data)})
	}
	if data := inventory.result.contents["control"]; len(data) > 0 {
		inventory.result.MetadataSHA256 = apkTransitionDigest(data)
		var err error
		inventory.result.DependenciesSHA256, err = nativeUpdateDEBDependencies(data, inventory.result.identity.name)
		if err != nil {
			return err
		}
	}
	return nil
}

func readNativeUpdateRPM(ctx context.Context, file *os.File, inventory *nativeUpdateInventory, convert qualificationRPMPayloadConverter) error {
	identity, err := readAuthenticatedRPMIdentity(ctx, file)
	if err != nil {
		return err
	}
	inventory.result.identity = identity
	size, err := qualificationPackageDescriptorSize(file, "native RPM update")
	if err != nil {
		return err
	}
	signature, err := readAuthenticatedRPMHeader(ctx, file, 96, size, 62)
	if err != nil {
		return err
	}
	header, err := readAuthenticatedRPMHeader(ctx, file, (signature.end+7)&^int64(7), size, 63)
	if err != nil {
		return err
	}
	// These are the standard builder's data and four ordinary scriptlet tags.
	// In particular no trigger, transaction script, file capability or alternate
	// interpreter can acquire effects through an otherwise signed package.
	allowed := map[uint32]bool{}
	for _, tag := range []uint32{100, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1009, 1011, 1014, 1015, 1016, 1020, 1021, 1022, 1023, 1024, 1025, 1026, 1028, 1030, 1033, 1034, 1035, 1036, 1037, 1039, 1040, 1044, 1045, 1047, 1048, 1049, 1050, 1053, 1054, 1055, 1064, 1080, 1081, 1082, 1085, 1086, 1087, 1088, 1095, 1096, 1097, 1098, 1112, 1113, 1116, 1117, 1118, 1122, 1124, 1125, 1126, 1132, 1140, 1141, 1142, 5011, 5062, 5092, 5093, 5097} {
		allowed[tag] = true
	}
	for tag := range header.entries {
		if !allowed[tag] {
			return fmt.Errorf("native update RPM tag %d has no bounded lifecycle contract", tag)
		}
	}
	for tag, name := range map[uint32]string{1023: "preinst", 1024: "postinst", 1025: "prerm", 1026: "postrm"} {
		script, err := nativeUpdateRPMScript(header, tag)
		if err != nil {
			return err
		}
		inventory.result.contents[name] = script
		interpreter, err := nativeUpdateRPMStrings(header, tag+62)
		if err != nil || len(interpreter) != 1 || interpreter[0] != "/bin/sh" {
			return errors.New("native update requires exact /bin/sh lifecycle interpreters")
		}
	}
	inventory.rpmMembers, err = nativeUpdateRPMHeaderMembers(header)
	if err != nil {
		return err
	}
	inventory.result.MetadataSHA256 = apkTransitionDigest(header.data)
	inventory.result.DependenciesSHA256, err = nativeUpdateRPMDependencies(header, identity.name)
	if err != nil {
		return err
	}
	if err := inventory.finishControls(); err != nil {
		return err
	}
	if convert == nil {
		compressor, err := header.scalarString(1125)
		if err != nil || compressor != "gzip" {
			return errors.Join(errors.New("native RPM preflight requires a gzip payload"), err)
		}
		return readNativeUpdateGzipCPIO(ctx, io.NewSectionReader(file, header.end, size-header.end), inventory)
	}
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	converted := make(chan error, 1)
	go func() { err := convert(bounded, file, writer); _ = writer.CloseWithError(err); converted <- err }()
	parseErr := readNativeUpdateCPIO(bounded, reader, inventory)
	_ = reader.CloseWithError(parseErr)
	if parseErr != nil {
		cancel()
	}
	return errors.Join(parseErr, <-converted)
}

// Decode the signed gzip payload directly. The CPIO reader enforces the
// existing member, byte and padding limits. Reject a second compressed stream
// or unused bytes after the first complete gzip member.
func readNativeUpdateGzipCPIO(ctx context.Context, input io.Reader, inventory *nativeUpdateInventory) error {
	raw := bufio.NewReader(input)
	stream, err := gzip.NewReader(raw)
	if err != nil {
		return err
	}
	stream.Multistream(false)
	if err := errors.Join(readNativeUpdateCPIO(ctx, stream, inventory), stream.Close()); err != nil {
		return err
	}
	if _, err := raw.Peek(1); !errors.Is(err, io.EOF) {
		return errors.New("native RPM gzip payload has trailing data")
	}
	return ctx.Err()
}

func readNativeUpdateCPIO(ctx context.Context, input io.Reader, inventory *nativeUpdateInventory) error {
	expanded := int64(0)
	reader := qualificationExpandedReader{reader: input, total: &expanded, ctx: ctx}
	for entries := 0; entries < 96; entries++ {
		var header [110]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return err
		}
		if string(header[:6]) != "070701" {
			return errors.New("native update requires canonical newc payload")
		}
		var fields [13]uint64
		for index := range fields {
			value, err := parseQualificationCPIOHex(header[6+index*8 : 14+index*8])
			if err != nil {
				return err
			}
			fields[index] = value
		}
		size, nameSize := fields[6], fields[11]
		if nameSize < 2 || nameSize > 4096 || size > uint64(maximumStandalonePayloadBytes) || fields[12] != 0 || fields[1]&^uint64(0177777) != 0 {
			return errors.New("native update cpio exceeds framing bounds")
		}
		nameBytes := make([]byte, nameSize)
		if _, err := io.ReadFull(reader, nameBytes); err != nil {
			return err
		}
		if nameBytes[len(nameBytes)-1] != 0 || bytes.IndexByte(nameBytes[:len(nameBytes)-1], 0) >= 0 {
			return errors.New("native update cpio name is malformed")
		}
		if err := readQualificationCPIOPadding(reader, 110+nameSize); err != nil {
			return err
		}
		name := string(nameBytes[:len(nameBytes)-1])
		if name == "TRAILER!!!" {
			if size != 0 {
				return errors.New("native update cpio trailer has content")
			}
			trailing, err := io.ReadAll(io.LimitReader(reader, 4097))
			if err != nil {
				return err
			}
			if len(trailing) > 4096 || !bytes.Equal(trailing, make([]byte, len(trailing))) {
				return errors.New("native update cpio has trailing data")
			}
			return ctx.Err()
		}
		kind := "unsupported"
		target := ""
		switch fields[1] & 0170000 {
		case 0100000:
			kind = "file"
		case 0040000:
			kind = "directory"
		case 0120000:
			kind = "symlink"
			if size > 4096 {
				return errors.New("native update cpio link exceeds bound")
			}
			raw := make([]byte, size)
			if _, err := io.ReadFull(reader, raw); err != nil {
				return err
			}
			target = string(raw)
		}
		sink, err := inventory.member(name, int64(fields[1]&07777), fields[2], fields[3], fields[4], int64(size), kind, target)
		if err != nil {
			return err
		}
		if kind == "symlink" {
			_, err = io.WriteString(sink, target)
		} else {
			_, err = io.CopyN(sink, reader, int64(size))
		}
		if err != nil {
			return err
		}
		if err := readQualificationCPIOPadding(reader, size); err != nil {
			return err
		}
	}
	return errors.New("native update cpio inventory exceeds bound")
}

// A historical source never receives a cooperative capability retroactively.
// These exact hashes cover all four scriptlets in authenticated v4.10.4
// standard release. DEB upgrade is a no-op; RPM postun additionally reloads the
// manager, which requires unchanged unit definitions and process evidence.
func nativeUpdateHistoricalSource(format, version, name string, scripts []nativeUpdateScript) (string, error) {
	if version != "v4.10.4" || name != "syswarden" {
		return "", errors.New("native source lifecycle has no reviewed historical contract")
	}
	expected := map[string]nativeUpdateScript{}
	contract := "historical-4.10.4-deb-noop-upgrade-v1"
	switch format {
	case packageFormatDEB:
		expected["preinst"] = nativeUpdateScript{"preinst", 103870, "463435701de5eeb7a12e552b32bc5b57b7d9ea324a2c2a51201ecb53eb84f5ff"}
		expected["postinst"] = nativeUpdateScript{"postinst", 91749, "0cc5f313a9c90aa53a79877bf5a13e5cabd5c962c6780e60d3399152e5434579"}
		expected["prerm"] = nativeUpdateScript{"prerm", 76470, "bb6f2bd67724c75febf64a28ff18689a864c45fee401a1305adee4947112a000"}
		expected["postrm"] = nativeUpdateScript{"postrm", 101567, "5bcba64141a9166f1858cd402b6559f1695a9466bea7f65a4f68ae686bd3f9ae"}
	case packageFormatRPM:
		contract = "historical-4.10.4-rpm-manager-refresh-v1"
		expected["preinst"] = nativeUpdateScript{"preinst", 103869, "4735fc1aced2342f40474a10a7fd279616a83ec8e9d8460c299c4362bda3483c"}
		expected["postinst"] = nativeUpdateScript{"postinst", 91748, "405fe25336e0ee2a41cf0ba57c305d0caec28bb9bb4300c856bf47e630d1969c"}
		expected["prerm"] = nativeUpdateScript{"prerm", 76469, "0be90bd409c39e7059fb0b87009381dce40150d43b06a2a3986b131761910eea"}
		expected["postrm"] = nativeUpdateScript{"postrm", 101566, "29de482f8b652f2dae955602c0bc255a51091b8889a2b403abdb9c5811b14f4c"}
	default:
		return "", errors.New("historical native source format is unsupported")
	}
	for _, script := range scripts {
		if want, ok := expected[script.Name]; ok {
			if script != want {
				return "", errors.New("historical native source removal script changed")
			}
			delete(expected, script.Name)
		} else {
			return "", errors.New("historical native source has a duplicate or unknown script")
		}
	}
	if len(expected) != 0 {
		return "", errors.New("historical native source removal script is absent")
	}
	return contract, nil
}
