//go:build linux

package config

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const nativeRepairThreePhaseContract = "source-and-candidate-bound-native-preservation-deb-post-invoke-v1"
const nativeRepairFourPhaseContract = "source-and-candidate-bound-native-preservation-v1"
const nativeRepairDPKGPolicy = "etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission"
const nativeRepairDescriptor = "opt/syswarden/activation-contract-v1.json"

// NativePackageUpdatePayloadPaths supplies the native updater and the
// independent repair readers with the same immutable member names and modes.
func NativePackageUpdatePayloadPaths(name string) (map[string]int64, map[string]string, error) {
	if name != "syswarden" && name != "syswarden-base" {
		return nil, nil, errors.New("native update payload requires a supported authenticated package identity")
	}
	return map[string]int64{
		"opt/syswarden/bin/syswarden-cli": 0750, "opt/syswarden/bin/syswarden-core": 0750, "opt/syswarden/bin/syswarden-tui": 0750,
		"opt/syswarden/signatures.json": 0640, "opt/syswarden/activation-contract-v1.json": 0644,
		nativeRepairDPKGPolicy:               0644,
		"usr/lib/syswarden/cron-writer.lock": 0600,
		"usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf":       0644,
		"usr/lib/systemd/system/syswarden-firewall.service.d/10-syswarden-wireguard-ordering.conf": 0644,
		"usr/share/bash-completion/completions/syswarden":                                          0644,
		"usr/share/doc/syswarden/GEOIP-DATA-LICENSE.txt":                                           0644, "usr/share/doc/syswarden/LICENSE.txt": 0644, "usr/share/doc/" + name + "/changelog.gz": 0644,
	}, map[string]string{"usr/local/bin/syswarden": "/opt/syswarden/bin/syswarden-cli", "usr/local/bin/syswarden-tui": "/opt/syswarden/bin/syswarden-tui"}, nil
}

func nativeRepairCheckPayloadMembers(name string, members []nativeRepairDebtMember) error {
	files, aliases, err := NativePackageUpdatePayloadPaths(name)
	if err != nil {
		return err
	}
	required := map[string]bool{"opt/syswarden/bin/syswarden-cli": true, "opt/syswarden/bin/syswarden-core": true, "opt/syswarden/bin/syswarden-tui": true, "opt/syswarden/signatures.json": true, "usr/local/bin/syswarden": true, "usr/local/bin/syswarden-tui": true, nativeRepairDescriptor: true}
	for _, m := range members {
		switch m.Kind {
		case "file":
			if mode, ok := files[m.Path]; !ok || mode != m.Mode {
				return errors.New("unexpected signed repair payload file")
			}
		case "symlink":
			if target, ok := aliases[m.Path]; !ok || target != m.Target {
				return errors.New("unexpected signed repair launcher")
			}
		case "directory":
			valid := false
			for file := range files {
				valid = valid || strings.HasPrefix(file, m.Path+"/")
			}
			for file := range aliases {
				valid = valid || strings.HasPrefix(file, m.Path+"/")
			}
			if !valid {
				return errors.New("unexpected signed repair payload directory")
			}
		default:
			return errors.New("unsupported signed repair payload type")
		}
		delete(required, m.Path)
	}
	if len(required) != 0 {
		return errors.New("incomplete signed repair payload")
	}
	return nil
}

// Consume only the strict gzip ar layout used by the native updater. Every
// payload member is hashed from the descriptor selected by the signed manifest.
func nativeRepairReadDEBProfile(ctx context.Context, file *os.File, expected nativeRepairDebtArtifact, contract string) error {
	var magic [8]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "!<arch>\n" {
		return errors.New("signed repair package is not a Debian archive")
	}
	controls := map[string][]byte{}
	retained := map[string][]byte{}
	var members []nativeRepairDebtMember
	offset := int64(8)
	for _, member := range []string{"debian-binary", "control.tar.gz", "data.tar.gz"} {
		var h [60]byte
		if _, err := file.ReadAt(h[:], offset); err != nil {
			return err
		}
		value := strings.TrimSpace(string(h[48:58]))
		size, err := strconv.ParseInt(value, 10, 64)
		name := strings.TrimSuffix(strings.TrimRight(string(h[:16]), " "), "/")
		if name != member || string(h[58:]) != "`\n" || err != nil || size <= 0 || strconv.FormatInt(size, 10) != value || size > expected.Artifact.Size-offset-60 {
			return errors.New("signed repair package has an invalid ar header")
		}
		offset += 60
		body := io.NewSectionReader(file, offset, size)
		switch member {
		case "debian-binary":
			var ver [4]byte
			if _, err := io.ReadFull(body, ver[:]); err != nil || size != 4 || string(ver[:]) != "2.0\n" {
				return errors.New("signed repair package has an invalid Debian version")
			}
		case "control.tar.gz":
			if size > 8<<20 {
				return errors.New("compressed signed repair control exceeds its bound")
			}
			err = nativeRepairReadTar(ctx, body, 8<<20, func(name string, h *tar.Header, r io.Reader) error {
				mode := int64(0755)
				switch name {
				case "control", "md5sums":
					mode = 0644
				case "preinst", "postinst", "prerm", "postrm":
				default:
					return errors.New("unknown signed repair control member")
				}
				if h.Typeflag != tar.TypeReg || h.Mode != mode || h.Linkname != "" || h.Size <= 0 || h.Size > 256<<10 {
					return errors.New("invalid signed repair control metadata")
				}
				raw, err := io.ReadAll(r)
				if err != nil || int64(len(raw)) != h.Size {
					return errors.New("incomplete signed repair control member")
				}
				controls[name] = raw
				return nil
			})
		case "data.tar.gz":
			err = nativeRepairReadTar(ctx, body, 2<<30, func(name string, h *tar.Header, r io.Reader) error {
				m := nativeRepairDebtMember{Path: name, Mode: h.Mode, Size: h.Size, Target: h.Linkname}
				switch h.Typeflag {
				case tar.TypeReg:
					if h.Linkname != "" || h.Size <= 0 || h.Size > 128<<20 {
						return errors.New("invalid signed repair payload member")
					}
					m.Kind = "file"
					hash := sha256.New()
					var sink io.Writer = hash
					var data bytes.Buffer
					capture := name == nativeRepairDPKGPolicy || name == nativeRepairDescriptor || name == "usr/lib/syswarden/cron-writer.lock"
					if capture {
						if h.Size > 16<<10 {
							return errors.New("signed repair policy or descriptor exceeds its bound")
						}
						sink = io.MultiWriter(hash, &data)
					}
					n, err := io.Copy(sink, r)
					if err != nil || n != h.Size {
						return errors.New("signed repair payload read is incomplete")
					}
					m.SHA256 = hex.EncodeToString(hash.Sum(nil))
					if capture {
						retained[name] = data.Bytes()
					}
				case tar.TypeDir:
					if h.Linkname != "" || h.Size != 0 || h.Mode != 0755 {
						return errors.New("invalid signed repair directory")
					}
					m.Kind = "directory"
					m.SHA256 = nativeDebtDigest(nil)
				case tar.TypeSymlink:
					if h.Linkname == "" || h.Size != 0 || h.Mode != 0777 {
						return errors.New("invalid signed repair symlink")
					}
					m.Kind = "symlink"
					m.Size = int64(len(h.Linkname))
					m.SHA256 = nativeDebtDigest([]byte(h.Linkname))
				default:
					return errors.New("unsupported signed repair payload member")
				}
				members = append(members, m)
				return nil
			})
		}
		if err != nil {
			return err
		}
		offset += size
		if size%2 != 0 {
			var pad [1]byte
			if _, err := file.ReadAt(pad[:], offset); err != nil || pad[0] != '\n' {
				return errors.New("invalid signed repair ar padding")
			}
			offset++
		}
	}
	slices.SortFunc(members, func(a, b nativeRepairDebtMember) int { return strings.Compare(a.Path, b.Path) })
	if offset != expected.Artifact.Size || !slices.Equal(expected.Archive.Members, members) {
		return errors.New("signed repair payload inventory differs from its original preparation")
	}
	return nativeRepairCheckProfile(expected, members, controls, retained, contract)
}

func nativeRepairReadTar(ctx context.Context, body io.Reader, maximum int64, visit func(string, *tar.Header, io.Reader) error) error {
	compressed := bufio.NewReader(body)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	defer gz.Close()
	gz.Multistream(false)
	limit := &io.LimitedReader{R: nativeRepairContextReader{ctx, gz}, N: maximum + 1}
	tr := tar.NewReader(limit)
	seen := map[string]bool{}
	var padding int64
	for {
		before := limit.N
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if len(seen) == 0 || before-limit.N-padding != 1024 {
				return errors.New("incomplete signed repair tar end blocks")
			}
			break
		}
		if err != nil {
			return err
		}
		padding = (512 - h.Size%512) % 512
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if (name == "" || name == ".") && h.Typeflag == tar.TypeDir {
			name = "."
		}
		if seen[name] || len(seen) >= 97 || name == "" || path.Clean(name) != name || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\x00\r\n\t") || h.Uid != 0 || h.Gid != 0 || len(h.PAXRecords) != 0 {
			return errors.New("ambiguous signed repair tar member")
		}
		seen[name] = true
		if name == "." {
			if h.Typeflag != tar.TypeDir || h.Mode != 0755 || h.Size != 0 || h.Linkname != "" {
				return errors.New("invalid signed repair root directory")
			}
			continue
		}
		if err := visit(name, h, tr); err != nil {
			return err
		}
	}
	tail, err := io.ReadAll(io.LimitReader(limit, (64<<10)+1))
	if err != nil || len(tail) > 64<<10 || len(bytes.Trim(tail, "\x00")) != 0 || limit.N <= 0 {
		return errors.New("invalid signed repair tar termination")
	}
	if _, err := compressed.Peek(1); !errors.Is(err, io.EOF) {
		return errors.New("signed repair package has trailing compressed streams")
	}
	return ctx.Err()
}

func nativeRepairCheckProfile(expected nativeRepairDebtArtifact, members []nativeRepairDebtMember, controls, retained map[string][]byte, contract string) error {
	name := expected.Artifact.PackageName
	if err := nativeRepairCheckPayloadMembers(name, members); err != nil {
		return err
	}
	control := controls["control"]
	if len(control) == 0 || len(control) > 64<<10 || control[len(control)-1] != '\n' || nativeDebtDigest(control) != expected.Archive.MetadataSHA256 {
		return errors.New("signed repair control metadata differs")
	}
	if !utf8.Valid(control) || strings.IndexFunc(string(control), func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029')
	}) != -1 {
		return errors.New("signed repair control contains invalid text")
	}
	fields := map[string]string{}
	previous := ""
	ended := false
	for _, line := range strings.Split(strings.TrimSuffix(string(control), "\n"), "\n") {
		if line == "" {
			ended = true
			continue
		}
		if ended {
			return errors.New("multiple signed repair control paragraphs")
		}
		if line[0] == ' ' || line[0] == '\t' {
			if previous == "" || previous == "package" || previous == "version" || previous == "architecture" {
				return errors.New("continued signed repair identity")
			}
			fields[previous] += " " + strings.TrimSpace(line)
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		key = strings.ToLower(key)
		if _, dup := fields[key]; !ok || key == "" || dup || strings.IndexFunc(key, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') }) != -1 {
			return errors.New("ambiguous signed repair control field")
		}
		fields[key] = strings.TrimSpace(value)
		previous = key
	}
	if fields["package"] != name || fields["version"] != expected.Version[1:] || fields["architecture"] != "amd64" {
		return errors.New("signed Debian header differs from its repair identity")
	}
	other := "syswarden-base"
	if name == "syswarden-base" {
		other = "syswarden"
	}
	for _, key := range []string{"conflicts", "breaks", "replaces"} {
		if v := fields[key]; v != "" && v != other {
			return errors.New("unreviewed signed Debian package relationship")
		}
	}
	if v := fields["provides"]; v != "" && v != name {
		return errors.New("foreign signed Debian provided package")
	}
	dependency, _ := json.Marshal(map[string]string{"depends": fields["depends"], "pre-depends": fields["pre-depends"]})
	if nativeDebtDigest(dependency) != expected.Archive.DependenciesSHA256 {
		return errors.New("signed repair dependencies differ")
	}
	var cli, core string
	for _, m := range members {
		switch m.Path {
		case "opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-core":
			if m.Kind != "file" || m.Mode != 0750 || m.Target != "" || m.Size <= 0 || m.Size > 64<<20 {
				return errors.New("signed repair executable is invalid")
			}
			if strings.HasSuffix(m.Path, "-cli") {
				cli = m.SHA256
			} else {
				core = m.SHA256
			}
		case nativeRepairDPKGPolicy, nativeRepairDescriptor:
			if m.Kind != "file" || m.Mode != 0644 {
				return errors.New("signed repair policy is invalid")
			}
		case "usr/lib/syswarden/cron-writer.lock":
			if m.Kind != "file" || m.Mode != 0600 {
				return errors.New("signed repair scheduling lock is invalid")
			}
		}
	}
	descriptor := "{\"schema\":\"syswarden-native-activation-v4\",\"architecture\":\"linux-amd64\",\"approval_schema\":\"syswarden-activation-approval-v2\",\"source_contract\":\"syswarden-toml-source-v1\",\"environment\":\"toml-only-reject-modular-environment-v1\",\"cli_sha256\":\"" + cli + "\",\"core_sha256\":\"" + core + "\",\"publication_exclusion\":\"config-directory-flock-and-native-debt-v1\",\"native_payload_protocol\":\"" + nativeRepairFourPhaseContract + "\"}\n"
	if cli == "" || core == "" || string(retained[nativeRepairDescriptor]) != descriptor {
		return errors.New("signed descriptor lacks its original cooperative executables")
	}
	if raw, ok := retained["usr/lib/syswarden/cron-writer.lock"]; ok && string(raw) != "syswarden-cron-writer-lock/v1\n" {
		return errors.New("signed repair scheduling lock differs")
	}
	names := []string{"postinst", "preinst", "prerm"}
	switch contract {
	case nativeRepairFourPhaseContract:
		names = []string{"postinst", "postrm", "preinst", "prerm"}
		if data, ok := retained[nativeRepairDPKGPolicy]; ok && nativeDebtDigest(data) != "aae3d5b444b7d53d3fa40a028f37a69bf401c353fe6b906afd6598571c43a1c4" {
			return errors.New("legacy signed repair policy differs")
		}
	case nativeRepairThreePhaseContract:
		policy := string(retained[nativeRepairDPKGPolicy])
		if _, found := controls["postrm"]; found || retained["usr/lib/syswarden/cron-writer.lock"] == nil || strings.Count(policy, cli) != 1 || nativeDebtDigest([]byte(strings.Replace(policy, cli, "@CLI_SHA256@", 1))) != "b167f3860335545ac8f91cdb19499d9803e210540c30a4b7c3081cb7c4742e2e" {
			return errors.New("signed post-invoke policy or original script set differs")
		}
		if err := NativeRepairVerifyDEBUpdateScripts(name, cli, controls); err != nil {
			return err
		}
	default:
		return errors.New("unknown signed repair lifecycle")
	}
	if len(expected.Archive.Scripts) != len(names) {
		return errors.New("signed repair script inventory differs")
	}
	for i, phase := range names {
		data := controls[phase]
		if len(data) == 0 || expected.Archive.Scripts[i] != (nativeRepairDebtScript{phase, int64(len(data)), nativeDebtDigest(data)}) {
			return errors.New("signed repair lifecycle script differs from its original preparation")
		}
	}
	return nil
}

// NativeRepairVerifyDEBUpdateScripts checks the generated package-specific
// scripts with the CLI digest rendered into their reviewed positions.
func NativeRepairVerifyDEBUpdateScripts(name, cliDigest string, controls map[string][]byte) error {
	if (name != "syswarden" && name != "syswarden-base") || !nativeDebtHex(cliDigest) {
		return errors.New("invalid cooperative Debian script identity")
	}
	// Preinst has two reviewed orderings. Both require the signed hook from
	// the same package identity, with only its own CLI digest substituted.
	preinst := []string{"9df414f93134a01e460f283e4228de126f2e56c010ec65fa905ae3691a31fb10", "bfbcdcde8584aa5b4615a42a239e5d7ec9d75500c5b7dfff4c8fb82323bcac1b"}
	postinst := "80e1443aaa8f0e9b07d97574657c65a4122aa346811f080d9a98a1a008a9b44a"
	// Full-package signed terminals can retain the reviewed v4.10.4 flat input.
	prerm := []string{"4e0b42caa32ff2405003c228e13f2367b118a5295f833e0227a08e470591c345", "7f8b397d891f032f65decaa98585566c16b0bf869103a64eb4b1e35b6c46989d"}
	if name == "syswarden-base" {
		preinst = []string{"c70a59723061d9cdf49578e5e25bf500e9276a82da8cfde11dd0b3c98069f771", "31a174847aeb8130842d524e78411b09f89b37be60575357189b7d1dcd514ca0"}
		postinst = "941c82e12b5afd94e4ef355ba7ae552c825627257d316742b2eeb1b18f818eac"
		prerm = []string{"3b775e913d1f425ac11ebf45c002f50c32fb9ca0632c99553bea1468488ff138"}
	}
	for _, script := range []struct {
		name     string
		digests  []string
		bindings int
	}{
		{"preinst", preinst, 2},
		{"postinst", []string{postinst}, 1},
		{"prerm", prerm, 1},
	} {
		data := controls[script.name]
		digest := []byte(cliDigest)
		if bytes.Count(data, digest) != script.bindings || bytes.Contains(data, []byte("@CLI_SHA256@")) || !slices.Contains(script.digests, nativeDebtDigest(bytes.ReplaceAll(data, digest, []byte("@CLI_SHA256@")))) {
			return errors.New("Debian " + script.name + " differs from the reviewed update callback profile")
		}
	}
	return nil
}
