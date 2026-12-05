//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Tag values retain native array order and explicit absence. Byte strings are
// base64 in JSON so script bytes never depend on a Unicode replacement policy.
type nativeRPMQueryTag struct {
	Present bool     `json:"present"`
	Kind    string   `json:"kind"`
	Strings [][]byte `json:"strings"`
	Numbers []uint64 `json:"numbers"`
}
type nativeRPMQueryHeader struct {
	Tags map[string]nativeRPMQueryTag `json:"tags"`
}
type nativeRPMStateObservation struct {
	Selection      *nativeRPMDNF4Selection           `json:"selection,omitempty"`
	StoppedPlugins *nativeRPMStoppedPluginReview     `json:"stopped_plugins,omitempty"`
	Schema         string                            `json:"schema"`
	Reasons        string                            `json:"reasons"`
	Headers        []nativeRPMQueryHeader            `json:"headers"`
	Packages       []nativeRPMQueryPackage           `json:"packages"`
	Runtime        []nativeRPMQueryImage             `json:"runtime"`
	RuntimeParents map[string]nativeRPMQueryIdentity `json:"runtime_parents"`
	Source         map[string]nativeRPMQueryImage    `json:"source"`
	Absent         map[string]bool                   `json:"absent"`
	SourceParents  map[string]nativeRPMQueryIdentity `json:"source_parents"`
	RuntimeSHA256  string                            `json:"runtime_sha256"`
	ProofSHA256    string                            `json:"proof_sha256"`
}

func nativeRPMQueryTagKinds() map[string]string {
	out := map[string]string{}
	for _, tag := range strings.Fields("NAME VERSION RELEASE ARCH PREIN POSTIN PREUN POSTUN PRETRANS POSTTRANS PREUNTRANS POSTUNTRANS VERIFYSCRIPT") {
		out[tag] = "string"
	}
	for _, tag := range strings.Fields("EPOCH PREINFLAGS POSTINFLAGS PREUNFLAGS POSTUNFLAGS PRETRANSFLAGS POSTTRANSFLAGS PREUNTRANSFLAGS POSTUNTRANSFLAGS VERIFYSCRIPTFLAGS") {
		out[tag] = "number"
	}
	for _, tag := range strings.Fields("DIRNAMES BASENAMES PREINPROG POSTINPROG PREUNPROG POSTUNPROG PRETRANSPROG POSTTRANSPROG PREUNTRANSPROG POSTUNTRANSPROG VERIFYSCRIPTPROG") {
		out[tag] = "strings"
	}
	for _, tag := range strings.Fields("DIRINDEXES FILESTATES") {
		out[tag] = "numbers"
	}
	for _, prefix := range []string{"TRIGGER", "FILETRIGGER", "TRANSFILETRIGGER"} {
		for _, suffix := range []string{"NAME", "VERSION", "SCRIPTS", "SCRIPTPROG"} {
			out[prefix+suffix] = "strings"
		}
		for _, suffix := range []string{"FLAGS", "INDEX", "SCRIPTFLAGS"} {
			out[prefix+suffix] = "numbers"
		}
		if prefix != "TRIGGER" {
			out[prefix+"PRIORITIES"] = "numbers"
		}
	}
	return out
}
func nativeRPMQueryScalar(h nativeRPMQueryHeader, tag string, required bool) (string, error) {
	v := h.Tags[tag]
	if !v.Present {
		if required {
			return "", fmt.Errorf("native header lacks %s", tag)
		}
		return "", nil
	}
	if v.Kind != "string" || len(v.Strings) != 1 || !utf8.Valid(v.Strings[0]) || len(v.Strings[0]) == 0 || len(v.Strings[0]) > 512 || strings.ContainsAny(string(v.Strings[0]), "\x00\t\r\n") {
		return "", errors.New("native header scalar is ambiguous")
	}
	return string(v.Strings[0]), nil
}
func nativeRPMQueryNEVRA(h nativeRPMQueryHeader) (string, error) {
	fields := []string{}
	name, err := nativeRPMQueryScalar(h, "NAME", true)
	if err != nil {
		return "", err
	}
	fields = append(fields, name)
	epoch := uint64(0)
	if v := h.Tags["EPOCH"]; v.Present {
		if len(v.Numbers) != 1 {
			return "", errors.New("native epoch is ambiguous")
		}
		epoch = v.Numbers[0]
	}
	fields = append(fields, strconv.FormatUint(epoch, 10))
	for _, tag := range []string{"VERSION", "RELEASE", "ARCH"} {
		v, e := nativeRPMQueryScalar(h, tag, tag != "ARCH" || name != "gpg-pubkey")
		if e != nil {
			return "", e
		}
		if v == "" {
			v = "(none)"
		}
		fields = append(fields, v)
	}
	return strings.Join(fields, "\t"), nil
}
func nativeRPMQueryHeaderInventory(headers []nativeRPMQueryHeader) (map[string]bool, error) {
	if len(headers) == 0 || len(headers) > 8192 {
		return nil, errors.New("native header inventory exceeds bound")
	}
	kinds := nativeRPMQueryTagKinds()
	previous := ""
	expected := map[string]bool{}
	total := 0
	for _, h := range headers {
		if len(h.Tags) != len(kinds) {
			return nil, errors.New("native header tag set differs from fixed protocol")
		}
		for tag, kind := range kinds {
			v, ok := h.Tags[tag]
			if !ok || v.Kind != kind {
				return nil, errors.New("native header tag type is unknown")
			}
			if !v.Present {
				if len(v.Strings) != 0 || len(v.Numbers) != 0 {
					return nil, errors.New("absent native header tag carries values")
				}
				continue
			}
			if strings.HasPrefix(kind, "string") {
				if len(v.Numbers) != 0 || len(v.Strings) == 0 || len(v.Strings) > 65536 || kind == "string" && len(v.Strings) != 1 {
					return nil, errors.New("native header string array is malformed")
				}
				for _, s := range v.Strings {
					if len(s) > 1<<20 || strings.ContainsRune(string(s), 0) {
						return nil, errors.New("native header byte string exceeds bound")
					}
					total += len(s)
				}
			} else {
				if len(v.Strings) != 0 || len(v.Numbers) == 0 || len(v.Numbers) > 65536 || kind == "number" && len(v.Numbers) != 1 {
					return nil, errors.New("native header number array is malformed")
				}
				for _, n := range v.Numbers {
					if n > 0xffffffff {
						return nil, errors.New("native header integer exceeds native uint32")
					}
				}
				total += len(v.Numbers) * 4
			}
		}
		if total > 8<<20 {
			return nil, errors.New("native header aggregate exceeds bound")
		}
		key, err := nativeRPMQueryNEVRA(h)
		if err != nil {
			return nil, err
		}
		if key <= previous {
			return nil, errors.New("native headers are not unique canonical order")
		}
		previous = key
		if !strings.HasPrefix(key, "gpg-pubkey\t") {
			expected[key] = true
		}
		dirs, bases, indexes, states := h.Tags["DIRNAMES"], h.Tags["BASENAMES"], h.Tags["DIRINDEXES"], h.Tags["FILESTATES"]
		if bases.Present != dirs.Present || bases.Present != indexes.Present || len(bases.Strings) != len(indexes.Numbers) || states.Present && len(states.Numbers) != len(bases.Strings) {
			return nil, errors.New("native file index association is incomplete")
		}
		seen := map[string]bool{}
		for i, b := range bases.Strings {
			if !utf8.Valid(b) || strings.ContainsAny(string(b), "/\x00") || indexes.Numbers[i] >= uint64(len(dirs.Strings)) {
				return nil, errors.New("native file basename or index is invalid")
			}
			d := string(dirs.Strings[indexes.Numbers[i]])
			if !utf8.ValidString(d) || !strings.HasPrefix(d, "/") || !strings.HasSuffix(d, "/") || filepath.Clean(d)+"/" != d && d != "/" {
				return nil, errors.New("native file directory is noncanonical")
			}
			p := d + string(b)
			if len(b) == 0 && p != "/" || filepath.Clean(p) != p || seen[p] {
				return nil, errors.New("native filename is ambiguous")
			}
			seen[p] = true
		}
		for _, prefix := range []string{"TRIGGER", "FILETRIGGER", "TRANSFILETRIGGER"} {
			names := h.Tags[prefix+"NAME"]
			n := len(names.Strings)
			for _, suffix := range []string{"VERSION", "FLAGS", "INDEX"} {
				v := h.Tags[prefix+suffix]
				count := len(v.Strings) + len(v.Numbers)
				if v.Present != names.Present || count != n {
					return nil, errors.New("native trigger name/index association is incomplete")
				}
			}
			scripts := h.Tags[prefix+"SCRIPTS"]
			programs := h.Tags[prefix+"SCRIPTPROG"]
			if names.Present && (!scripts.Present || !programs.Present) || scripts.Present != programs.Present || len(scripts.Strings) != len(programs.Strings) {
				return nil, errors.New("native trigger script association is incomplete")
			}
			for _, index := range h.Tags[prefix+"INDEX"].Numbers {
				if index >= uint64(len(scripts.Strings)) {
					return nil, errors.New("native trigger script index is outside array")
				}
			}
			for _, suffix := range []string{"SCRIPTFLAGS", "PRIORITIES"} {
				v, exists := h.Tags[prefix+suffix]
				if exists && v.Present && len(v.Numbers) != len(scripts.Strings) {
					return nil, errors.New("native trigger script metadata association is incomplete")
				}
			}
		}
	}
	return expected, nil
}
func validateNativeRPMQueryHeaders(headers []nativeRPMQueryHeader, reasons string) error {
	expected, err := nativeRPMQueryHeaderInventory(headers)
	if err != nil {
		return err
	}
	rows, err := nativeUpdateStableLines([]byte(reasons))
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, row := range rows {
		f := strings.Split(row, "\t")
		if len(f) != 6 {
			return errors.New("native reason row is malformed")
		}
		key := strings.Join(f[:5], "\t")
		if !expected[key] || seen[key] {
			return errors.New("native reasons differ from copied header inventory")
		}
		switch f[5] {
		case "unknown", "dependency", "user", "clean", "weak-dependency", "group":
		default:
			return errors.New("native reason has unsupported semantics")
		}
		seen[key] = true
	}
	if len(seen) != len(expected) {
		return errors.New("native reason inventory omits installed headers")
	}
	return nil
}
func nativeRPMStateDigest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}
func finishNativeRPMStateObservation(ctx context.Context, reply nativeRPMQueryReply, source *nativeRPMQuerySource) (*nativeRPMStateObservation, error) {
	return finishNativeRPMStateObservationAt(ctx, reply, source, "/", 0, 0)
}

// The production caller fixes runtimeRoot to '/'. Explicit fixture roots prevent
// tests from falling through to the host's native database or runtime paths.
func finishNativeRPMStateObservationAt(ctx context.Context, reply nativeRPMQueryReply, source *nativeRPMQuerySource, runtimeRoot string, uid, gid uint32) (*nativeRPMStateObservation, error) {
	if source == nil || reply.Schema != nativeRPMQueryProtocol {
		return nil, errors.New("native state source or schema is absent")
	}
	if err := validateNativeRPMQueryHeaders(reply.Headers, reply.Rows); err != nil {
		return nil, err
	}
	if err := validateNativeRPMQueryPackages(reply.Packages, source.packages, source.images); err != nil {
		return nil, err
	}
	// Only the cooperative preflight accepts external bundles. Its solver output
	// is checked before classification and never persisted as execution authority.
	if err := validateNativeRPMDNF4Selection(source.basePreflight(), reply); err != nil {
		return nil, err
	}
	if err := validateNativeRPMStoppedPlugins(source.stoppedReview, reply.StoppedPlugins, reply.Inputs); err != nil {
		return nil, err
	}
	observation := &nativeRPMStateObservation{Selection: reply.Selection, StoppedPlugins: reply.StoppedPlugins, Schema: nativeRPMQueryProtocol, Reasons: reply.Rows, Headers: reply.Headers, Packages: reply.Packages, Runtime: reply.Inputs, RuntimeParents: map[string]nativeRPMQueryIdentity{}, Source: source.images, Absent: source.absent, SourceParents: map[string]nativeRPMQueryIdentity{}}
	capture := func(root, name string, owner, group uint32, out map[string]nativeRPMQueryIdentity) error {
		for parent := name; ; parent = filepath.Dir(parent) {
			if _, seen := out[parent]; !seen {
				info, err := os.Lstat(nativeRPMQueryLogical(root, parent))
				if err != nil {
					return err
				}
				id, err := nativeRPMQueryInfo(info, owner, group, true)
				if err != nil {
					return err
				}
				out[parent] = id
			}
			if parent == "/" {
				return nil
			}
		}
	}
	for _, input := range reply.Inputs {
		if err := capture(runtimeRoot, filepath.Dir(input.Path), uid, gid, observation.RuntimeParents); err != nil {
			return nil, err
		}
	}
	for name, held := range source.dirs {
		info, err := held.file.Stat()
		if err != nil {
			return nil, err
		}
		id, err := nativeRPMQueryInfo(info, source.uid, source.gid, true)
		if err != nil {
			return nil, err
		}
		observation.SourceParents[name] = id
		if err := capture(source.root, filepath.Dir(name), source.uid, source.gid, observation.SourceParents); err != nil {
			return nil, err
		}
	}
	check := func(root string, owner, group uint32, parents map[string]nativeRPMQueryIdentity) error {
		for name, expected := range parents {
			info, err := os.Lstat(nativeRPMQueryLogical(root, name))
			if err != nil {
				return err
			}
			current, err := nativeRPMQueryInfo(info, owner, group, true)
			if err != nil || current != expected {
				return errors.Join(errors.New("native query proof parent changed"), err)
			}
		}
		return nil
	}
	if err := source.revalidate(ctx); err != nil {
		return nil, err
	}
	if err := validateNativeRPMQueryInputsAt(runtimeRoot, uid, gid, reply.Inputs); err != nil {
		return nil, err
	}
	if err := check(source.root, source.uid, source.gid, observation.SourceParents); err != nil {
		return nil, err
	}
	if err := check(runtimeRoot, uid, gid, observation.RuntimeParents); err != nil {
		return nil, err
	}
	var err error
	observation.RuntimeSHA256, err = nativeRPMStateDigest(struct {
		Schema  string
		Inputs  []nativeRPMQueryImage
		Parents map[string]nativeRPMQueryIdentity
	}{observation.Schema, observation.Runtime, observation.RuntimeParents})
	if err != nil {
		return nil, err
	}
	observation.ProofSHA256, err = nativeRPMStateDigest(observation)
	return observation, err
}
func requireNativeRPMStateProof(approved string, observation *nativeRPMStateObservation) error {
	if observation == nil || observation.Schema != nativeRPMQueryProtocol || len(approved) != 64 || approved != observation.ProofSHA256 {
		return errors.New("native query approval is stale or absent")
	}
	copy := *observation
	copy.ProofSHA256 = ""
	digest, err := nativeRPMStateDigest(&copy)
	if err != nil || digest != approved {
		return errors.Join(errors.New("native query proof changed"), err)
	}
	expected := make([]nativeRPMQueryPackageInput, len(observation.Packages))
	for i, item := range observation.Packages {
		expected[i] = item.Input
	}
	return errors.Join(validateNativeRPMQueryHeaders(observation.Headers, observation.Reasons), validateNativeRPMQueryPackages(observation.Packages, expected, observation.Source))
}
