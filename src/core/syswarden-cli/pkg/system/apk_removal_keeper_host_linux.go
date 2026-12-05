//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

const apkRemovalHostSchema = "syswarden-apk-removal-host-evidence/v1"
const apkRemovalHostAttributesSchema = "syswarden-apk-removal-host-evidence/v2"
const apkRemovalHostLimit = 8 << 20
const apkRemovalHostLeaf = "original-host.json"

// Fixed observation scope, not an ownership list. Shared files and administrator
// entries are retained verbatim. Symlink targets are recorded, never followed.
// This does not capture kernel rules, process state or external include targets,
// and grants no authority to restore, execute, remove or clear recovery debt.
var apkRemovalHostTrees = [...]string{
	"etc/syswarden", "etc/init.d", "etc/conf.d", "etc/runlevels",
	"run/openrc/started", "run/openrc/stopped", "run/openrc/inactive",
	"etc/cron.d", "etc/crontabs", "etc/periodic", "var/spool/cron",
	"etc/nftables.d", "etc/wireguard", "etc/ssh/sshd_config.d",
}
var apkRemovalHostFiles = [...]string{"etc/crontab", "etc/anacrontab", "etc/nftables.nft", "etc/ssh/sshd_config"}

type apkRemovalHostEntry struct {
	SELinuxLabelOnly bool                  `json:"selinux_label_only,omitempty"`
	AttributesSHA256 string                `json:"attributes_sha256,omitempty"`
	Path             string                `json:"path"`
	Kind             string                `json:"kind"`
	Identity         apkTransitionIdentity `json:"identity"`
	Content          []byte                `json:"content,omitempty"`
	Target           string                `json:"target,omitempty"`
	Inventoried      bool                  `json:"inventoried,omitempty"`
	Children         []string              `json:"children,omitempty"`
}

type apkRemovalHostEvidence struct {
	Schema               string                `json:"schema"`
	RecoveryAuthorized   bool                  `json:"recovery_authorized"`
	RuntimeRulesIncluded bool                  `json:"runtime_rules_included"`
	Entries              []apkRemovalHostEntry `json:"entries"`
}

func apkRemovalHostScope(name string) (selected, inside, ancestor bool) {
	for _, tree := range apkRemovalHostTrees {
		selected = selected || name == tree
		inside = inside || name == tree || strings.HasPrefix(name, tree+"/")
		ancestor = ancestor || name == "." || strings.HasPrefix(tree, name+"/")
	}
	for _, file := range apkRemovalHostFiles {
		selected = selected || name == file
		ancestor = ancestor || strings.HasPrefix(file, name+"/")
	}
	return
}

func validateAPKRemovalHostEvidence(e *apkRemovalHostEvidence) error {
	if e == nil || (e.Schema != apkRemovalHostSchema && e.Schema != apkRemovalHostAttributesSchema) || e.RecoveryAuthorized || e.RuntimeRulesIncluded || len(e.Entries) == 0 || len(e.Entries) > nativeOpenRCInventoryLimit {
		return errors.New("APK retained host evidence has unsupported scope or authority")
	}
	rows := map[string]apkRemovalHostEntry{}
	total := 0
	previous := ""
	for _, r := range e.Entries {
		selected, inside, ancestor := apkRemovalHostScope(r.Path)
		if len(r.Path) > 4096 || !utf8.ValidString(r.Path) || r.Path <= previous || path.Clean(r.Path) != r.Path || strings.HasPrefix(r.Path, "/") || (!selected && !inside && !ancestor) {
			return errors.New("APK retained host path is not canonical or in scope")
		}
		for _, tree := range apkRemovalHostTrees {
			if r.Path == tree && r.Kind != "directory" && r.Kind != "absent" {
				return errors.New("APK selected host tree is not a real directory")
			}
			if strings.HasPrefix(r.Path, tree+"/") && len(strings.Split(strings.TrimPrefix(r.Path, tree+"/"), "/")) > 9 {
				return errors.New("APK host evidence exceeds its depth bound")
			}
		}
		previous = r.Path
		rows[r.Path] = r
		if e.Schema == apkRemovalHostSchema || r.Kind == "absent" {
			if r.AttributesSHA256 != "" || r.SELinuxLabelOnly {
				return errors.New("APK legacy or absent host entry cannot claim attributes")
			}
		} else if r.SELinuxLabelOnly && (r.Kind == "symlink" || r.AttributesSHA256 == apkTransitionDigest(nil)) {
			return errors.New("APK attribute classification differs from its evidence")
		} else if !validSHA256(r.AttributesSHA256) {
			return errors.New("APK host attribute witness is absent")
		}
		if r.Kind == "absent" {
			if !selected || r.Identity != (apkTransitionIdentity{}) || len(r.Content) != 0 || r.Target != "" || r.Inventoried || len(r.Children) != 0 {
				return errors.New("APK absent host evidence is ambiguous")
			}
			continue
		}
		id := r.Identity
		if id.Device == 0 || id.Inode == 0 || int64(id.UID) != int64(os.Geteuid()) || int64(id.GID) != int64(os.Getegid()) {
			return errors.New("APK retained host ownership is unsafe")
		}
		switch r.Kind {
		case "directory":
			runtime := r.Path == "run/openrc" || strings.HasPrefix(r.Path, "run/openrc/")
			if id.Mode&syscall.S_IFMT != syscall.S_IFDIR || id.Mode&07000 != 0 || (id.Mode&0022 != 0 && !(runtime && id.Mode&0777 == 0775)) || len(r.Content) != 0 || r.Target != "" || r.Inventoried != inside || id.Links != 0 || id.Size != 0 || id.ModifiedSec != 0 || id.ModifiedNS != 0 || id.ChangedSec != 0 || id.ChangedNS != 0 {
				return errors.New("APK retained host directory is unsafe")
			}
			if !r.Inventoried && len(r.Children) != 0 {
				return errors.New("APK host ancestor cannot claim complete membership")
			}
			last := ""
			for _, child := range r.Children {
				if !utf8.ValidString(child) || child <= last || child == "." || child == ".." || path.Base(child) != child {
					return errors.New("APK retained host membership is ambiguous")
				}
				last = child
			}
		case "file":
			if !selected && !inside || id.Mode&syscall.S_IFMT != syscall.S_IFREG || id.Mode&07022 != 0 || id.Links != 1 || id.Size != int64(len(r.Content)) || id.Size > 1<<20 || r.Target != "" || r.Inventoried || len(r.Children) != 0 {
				return errors.New("APK retained host file is unsafe")
			}
			total += len(r.Content)
		case "symlink":
			if !inside || id.Mode&syscall.S_IFMT != syscall.S_IFLNK || id.Links != 1 || r.Target == "" || !utf8.ValidString(r.Target) || len(r.Target) > 4096 || strings.ContainsRune(r.Target, 0) || id.Size != int64(len(r.Target)) || len(r.Content) != 0 || r.Inventoried || len(r.Children) != 0 {
				return errors.New("APK retained host link is unsafe")
			}
		default:
			return errors.New("APK retained host kind is unsupported")
		}
	}
	if total > 4<<20 {
		return errors.New("APK retained host bytes exceed their limit")
	}
	if root, ok := rows["."]; !ok || root.Kind != "directory" {
		return errors.New("APK retained host root is absent")
	}
	for _, name := range append(apkRemovalHostTrees[:], apkRemovalHostFiles[:]...) {
		if _, ok := rows[name]; !ok {
			return errors.New("APK retained host scope is incomplete")
		}
	}
	for name, r := range rows {
		if name != "." && r.Kind != "absent" {
			if parent, ok := rows[path.Dir(name)]; !ok || parent.Kind != "directory" {
				return errors.New("APK retained host ancestry is incomplete")
			}
		}
		if r.Inventoried {
			var actual []string
			for child := range rows {
				if child != name && path.Dir(child) == name {
					actual = append(actual, path.Base(child))
				}
			}
			sort.Strings(actual)
			if !reflect.DeepEqual(actual, r.Children) {
				return errors.New("APK retained host membership is incomplete")
			}
		}
	}
	return nil
}

// Linux exposes kernel UID and GID values as ints through the Go API.
func nativeRemovalEffectiveIDs() (uint32, uint32, error) {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid < 0 || uid > math.MaxUint32 || gid < 0 || gid > math.MaxUint32 {
		return 0, 0, errors.New("effective removal credentials exceed the Linux identity range")
	}
	return uint32(uid), uint32(gid), nil
}

func apkRemovalOpenRCObserver(host string) (nativeOpenRCObserver, error) {
	uid, gid, err := nativeRemovalEffectiveIDs()
	return nativeOpenRCObserver{host, uid, gid}, err
}

func captureAPKRemovalHostEvidence(ctx context.Context, host string) (*apkRemovalHostEvidence, error) {
	first, err := captureAPKRemovalHostOnce(ctx, host)
	if err != nil {
		return nil, err
	}
	second, err := captureAPKRemovalHostOnce(ctx, host)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(first, second) {
		return nil, errors.New("APK configuration, service or persistent-rule state changed during capture")
	}
	return first, nil
}

func captureAPKRemovalHostOnce(ctx context.Context, host string) (_ *apkRemovalHostEvidence, result error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("APK host evidence requires an exact root and live context")
	}
	ancestors, err := pinAPKOriginalAncestry(host)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKOriginalAncestry(ancestors)) }()
	anchor := ancestors[len(ancestors)-1]
	root := anchor.root
	observer, err := apkRemovalOpenRCObserver(host)
	if err != nil {
		return nil, err
	}
	reader := &nativeOpenRCRead{host: observer, root: root, proofs: map[string]nativeOpenRCProof{}}
	opened, err := root.Stat(".")
	openedIdentity, identityErr := exactRemovalArtifactIdentity(opened)
	if err != nil || identityErr != nil || openedIdentity != anchor.identity || !reader.trusted(opened, true, false) {
		return nil, errors.New("APK host observation root is unsafe")
	}
	reader.proofs["./"] = nativeOpenRCProof{identity: opened}
	members := map[string][]string{}
	remaining := nativeOpenRCInventoryLimit
	var walk func(string, int) error
	walk = func(name string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining--
		if depth > 8 || remaining < 0 {
			return errors.New("APK host tree exceeds its inventory bound")
		}
		entries, err := reader.entries(name)
		if errors.Is(err, fs.ErrNotExist) {
			return reader.absent(name)
		}
		if err != nil {
			return err
		}
		var names []string
		for _, entry := range entries {
			child := path.Join(name, entry.Name())
			names = append(names, entry.Name())
			switch {
			case entry.IsDir():
				if err = walk(child, depth+1); err != nil {
					return err
				}
			case entry.Type()&os.ModeSymlink != 0:
				target, e := root.Readlink(child)
				if e != nil {
					return e
				}
				if _, err = reader.link(child, target); err != nil {
					return err
				}
			default:
				if _, err = reader.file(child, 1<<20); err != nil {
					return err
				}
			}
			if len(reader.proofs) > nativeOpenRCInventoryLimit {
				return errors.New("APK host proof count exceeds its limit")
			}
		}
		members[name] = names
		return nil
	}
	for _, name := range apkRemovalHostTrees {
		if err = walk(name, 0); err != nil {
			return nil, err
		}
	}
	for _, name := range apkRemovalHostFiles {
		if _, err = reader.file(name, 1<<20); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	evidence := &apkRemovalHostEvidence{Schema: apkRemovalHostSchema}
	for key, proof := range reader.proofs {
		name := strings.TrimSuffix(key, "/")
		r := apkRemovalHostEntry{Path: name, Kind: "absent"}
		if proof.identity != nil {
			st, ok := proof.identity.Sys().(*syscall.Stat_t)
			if !ok {
				return nil, errors.New("APK host identity is unavailable")
			}
			r.Identity = apkTransitionStat(st)
			switch {
			case proof.identity.IsDir():
				r.Kind = "directory"
				r.Children, r.Inventoried = members[name]
				// Directory bookkeeping is not a state change. Exact inode, ownership,
				// mode and independently complete selected membership remain bound.
				r.Identity.Links = 0
				r.Identity.Size = 0
				r.Identity.ModifiedSec = 0
				r.Identity.ModifiedNS = 0
				r.Identity.ChangedSec = 0
				r.Identity.ChangedNS = 0
			case proof.identity.Mode()&os.ModeSymlink != 0:
				r.Kind = "symlink"
				r.Target = proof.content
			default:
				r.Kind = "file"
				// Empty content is omitted by the retained JSON contract. Keep
				// the live observation in that same canonical representation so
				// an unchanged empty file compares equal after journal reopen.
				if proof.content != "" {
					r.Content = []byte(proof.content)
				}
			}
		}
		evidence.Entries = append(evidence.Entries, r)
	}
	sort.Slice(evidence.Entries, func(i, j int) bool { return evidence.Entries[i].Path < evidence.Entries[j].Path })
	if err = validateAPKRemovalHostEvidence(evidence); err != nil {
		return nil, err
	}
	if err := revalidateAPKOriginalAncestry(ancestors); err != nil {
		return nil, errors.Join(errors.New("APK host observation root changed"), err)
	}
	return evidence, ctx.Err()
}

func (j *apkRemovalKeeperJournal) publishHostEvidence(ctx context.Context, e *apkRemovalHostEvidence) error {
	if err := validateAPKRemovalHostEvidence(e); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(e)
	if err != nil || len(raw) > apkRemovalHostLimit || apkTransitionDigest(raw) != j.record.OriginalHostSHA256 {
		return errors.Join(errors.New("APK host evidence binding differs"), err)
	}
	if err = j.publish(ctx, apkRemovalHostLeaf, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return err
	}
	return j.capture(apkRemovalHostLeaf, j.record.OriginalHostSHA256, apkRemovalHostLimit)
}

func (j *apkRemovalKeeperJournal) readHostEvidence() (*apkRemovalHostEvidence, error) {
	leaf, ok := j.leaves[apkRemovalHostLeaf]
	if !ok {
		return nil, errors.New("APK host custody is incomplete")
	}
	raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil {
		return nil, err
	}
	var e apkRemovalHostEvidence
	if err = decodeAPKTransitionJSON(raw, &e); err != nil {
		return nil, err
	}
	if err = validateAPKRemovalHostEvidence(&e); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(&e)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errors.New("APK retained host encoding is not canonical")
	}
	return &e, nil
}

func (j *apkRemovalKeeperJournal) revalidateHostSource(ctx context.Context, host string) error {
	original, err := j.readHostEvidence()
	if err != nil {
		return err
	}
	capture := captureAPKRemovalHostEvidence
	if original.Schema == apkRemovalHostAttributesSchema {
		capture = captureAPKRemovalHostAttributes
	}
	current, err := capture(ctx, host)
	if err != nil {
		return err
	}
	raw, err := apkExecutionJSON(current)
	if err != nil || apkTransitionDigest(raw) != j.record.OriginalHostSHA256 {
		return errors.Join(errors.New("APK configuration, service or persistent-rule source changed"), err)
	}
	return nil
}
