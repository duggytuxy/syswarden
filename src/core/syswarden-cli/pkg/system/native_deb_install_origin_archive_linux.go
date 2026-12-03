//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const debInstallOrigins = "/var/backups/syswarden-deb-install-origins-v2"

type debInstallArchive struct {
	Version   string         `json:"release_version"`
	Manifest  string         `json:"manifest_sha256"`
	Signature string         `json:"signature_sha256"`
	Key       string         `json:"trusted_key_id"`
	Artifact  updateArtifact `json:"artifact"`
	Inventory string         `json:"archive_inventory_sha256"`
	Policy    string         `json:"policy_sha256"`
}

func openDEBInstallBundle(ctx context.Context, path, name, version string, retain *pinnedServiceDirectory) (_ debInstallArchive, _ nativeUpdateArchive, result error) {
	var empty debInstallArchive
	var blank nativeUpdateArchive
	if !validNativeProductPackageName(name) || validateQualificationCandidateVersion(version) != nil {
		return empty, blank, errors.New("invalid Debian install origin selection")
	}
	target, err := nativeUpdateTarget(version, packageFormatDEB, name)
	if err != nil {
		return empty, blank, err
	}
	bundle, err := openQualificationBundle(path, 0)
	if err != nil {
		return empty, blank, err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	m, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil {
		return empty, blank, err
	}
	s, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil {
		return empty, blank, err
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return empty, blank, err
	}
	manifest, err := verifySignedManifest(m, s, version, keys)
	if err != nil {
		return empty, blank, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return empty, blank, err
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return empty, blank, err
	}
	if retain != nil {
		fd, err := retain.root.OpenFile(artifact.Filename, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return empty, blank, err
		}
		err = errors.Join(copyVerifiedQualificationPackage(bundle, artifact, fd, 0), fd.Close())
		if err != nil {
			return empty, blank, err
		}
		if err = writeAPKTransitionBytes(retain, updateManifestAssetName, m); err != nil {
			return empty, blank, err
		}
		if err = writeAPKTransitionBytes(retain, updateManifestSignatureAssetName, s); err != nil {
			return empty, blank, err
		}
		if err = retain.sync(); err != nil {
			return empty, blank, err
		}
	}
	file, id, err := openQualificationBundleFile(bundle, artifact.Filename, maxPackageBytes, 0)
	if err != nil {
		return empty, blank, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	verify := func() error {
		if id.size != artifact.Size {
			return errors.New("signed Debian archive size differs")
		}
		hash, err := qualificationFileSHA256(file, artifact.Size)
		if err != nil || fmt.Sprintf("%x", hash) != artifact.SHA256 {
			return errors.Join(errors.New("signed Debian archive digest differs"), err)
		}
		return revalidateQualificationBundleFile(bundle, file, artifact.Filename, id, 0)
	}
	if err = verify(); err != nil {
		return empty, blank, err
	}
	a, err := readNativeRemovalFinishDEB(ctx, file)
	if err != nil {
		return empty, blank, err
	}
	if err = verify(); err != nil {
		return empty, blank, err
	}
	if a.identity.name != name || a.identity.architecture != "amd64" || a.identity.version != strings.TrimPrefix(version, "v") {
		return empty, blank, errors.New("signed Debian archive identity differs")
	}
	manifestNow, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil || !slices.Equal(m, manifestNow) {
		return empty, blank, errors.Join(errors.New("Debian origin manifest changed"), err)
	}
	sigNow, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil || !slices.Equal(s, sigNow) {
		return empty, blank, errors.Join(errors.New("Debian origin signature changed"), err)
	}
	raw, err := apkExecutionJSON(a)
	if err != nil {
		return empty, blank, err
	}
	policy, found := nativeUpdateArchiveMember(a, nativeRemovalAdmissionPath)
	if !found || policy.Kind != "file" || !validSHA256(policy.SHA256) || len(a.Scripts) != 3 {
		return empty, blank, errors.New("missing authenticated three-script Debian removal policy")
	}
	return debInstallArchive{version, apkTransitionDigest(m), apkTransitionDigest(s), manifest.KeyID, artifact, apkTransitionDigest(raw), policy.SHA256}, a, nil
}

type debInstallObject struct {
	AttributesSHA256 string              `json:"attributes_sha256"`
	Generation       debFinishGeneration `json:"generation"`
	Bytes            int64               `json:"bytes,omitempty"`
	SHA256           string              `json:"sha256,omitempty"`
}

func debInstallSharedAttributeParent(m nativeUpdateMember) bool {
	return m.Kind == "parent" && slices.Contains(nativeDEBSharedParents, m.Path)
}

func debInstallSharedDirectoryAttributes(ctx context.Context, file *os.File, checkLabel func([]byte) error) (string, error) {
	var before, after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return "", err
	}
	attributes, err := readNativeDescriptorAttributes(file)
	if err != nil {
		return "", err
	}
	digest, err := debInstallSharedAttributeDigest(attributes, checkLabel)
	if err != nil {
		return "", err
	}
	confirmed, err := readNativeDescriptorAttributes(file)
	if err != nil {
		return "", err
	}
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return "", err
	}
	equal := slices.EqualFunc(attributes, confirmed, func(a, b nativeDescriptorAttribute) bool {
		return a.Name == b.Name && bytes.Equal(a.Value, b.Value)
	})
	if before.Ctim != after.Ctim || !equal {
		return "", errors.New("Debian shared directory attributes changed during observation")
	}
	return digest, ctx.Err()
}

func debInstallSharedAttributeDigest(attributes []nativeDescriptorAttribute, checkLabel func([]byte) error) (string, error) {
	for _, attr := range attributes {
		switch {
		case attr.Name == "security.selinux":
			if len(attr.Value) == 0 || len(attr.Value) > 4096 {
				return "", errors.New("Debian shared directory has an invalid SELinux label")
			}
			if err := checkLabel(attr.Value); err != nil {
				return "", err
			}
		case strings.HasPrefix(attr.Name, "user.") && len(attr.Name) > len("user.") && utf8.ValidString(attr.Name):
			// Record the exact name and value only for preservation.
		default:
			return "", errors.New("Debian shared directory has an ACL, capability or unsupported attribute")
		}
	}
	// Keep the previous empty and default-label-only digests readable.
	if len(attributes) == 0 {
		return apkTransitionDigest(nil), nil
	}
	if len(attributes) == 1 && attributes[0].Name == "security.selinux" {
		return apkTransitionDigest(attributes[0].Value), nil
	}
	raw, err := json.Marshal(attributes)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func debInstallObjectAt(ctx context.Context, path string, member nativeUpdateMember) (_ debInstallObject, result error) {
	var empty debInstallObject
	var dir *os.Root
	var err error
	if filepath.Dir(path) == "/" {
		dir, err = os.OpenRoot("/")
	} else {
		dir, err = openCanonicalQualificationDirectory(filepath.Dir(path), "Debian install member")
	}
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	base := filepath.Base(path)
	flags := os.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW
	shared := debInstallSharedAttributeParent(member)
	if shared {
		flags |= unix.O_DIRECTORY
	} else if member.Kind != "file" {
		flags = unix.O_PATH | unix.O_NOFOLLOW
	}
	f, err := dir.OpenFile(base, flags, 0)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	g, err := debFinishFileGeneration(f)
	if err != nil {
		return empty, err
	}
	if g.UID != 0 || g.GID != 0 || (member.Kind == "parent" && g.Mode&0022 != 0) || (member.Kind != "parent" && int64(g.Mode&07777) != member.Mode) {
		return empty, errors.New("Debian installed member ownership differs")
	}
	var attrs string
	if shared {
		attrs, err = debInstallSharedDirectoryAttributes(ctx, f, func(label []byte) error {
			return attestNativeDefaultSELinuxLabel(ctx, path, label)
		})
	} else {
		attrs, err = nativeUpdatePathAttributes(ctx, dir, base, path)
	}
	if err != nil {
		return empty, err
	}
	obj := debInstallObject{Generation: g, AttributesSHA256: attrs}
	st, err := f.Stat()
	if err != nil {
		return empty, err
	}
	switch member.Kind {
	case "file":
		b, err := inspectDEBFinishFile(f, os.FileMode(g.Mode&07777), maximumStandalonePayloadBytes)
		if err != nil || b.Bytes != member.Size || b.SHA256 != member.SHA256 || b.Generation != g {
			return empty, errors.Join(errors.New("Debian installed file differs from the signed archive"), err)
		}
		obj.Bytes, obj.SHA256 = b.Bytes, b.SHA256
	case "symlink":
		val, err := dir.Readlink(base)
		if err != nil || st.Mode()&os.ModeSymlink == 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || val != member.Target {
			return empty, errors.Join(errors.New("Debian installed alias differs"), err)
		}
	case "directory", "parent":
		if !st.IsDir() {
			return empty, errors.New("Debian directory was replaced")
		}
	default:
		return empty, errors.New("unclassified Debian archive member")
	}
	named, err := dir.Lstat(base)
	if err != nil || !os.SameFile(st, named) {
		return empty, errors.Join(errors.New("Debian installed member changed"), err)
	}
	current, err := debFinishFileGeneration(f)
	if err != nil || g != current {
		return empty, errors.Join(errors.New("Debian installed member generation changed"), err)
	}
	return obj, nil
}

func debInstallMembers(a nativeUpdateArchive, name string) ([]nativeUpdateMember, error) {
	out := slices.Clone(a.Members)
	want := map[string]bool{"preinst": true, "postinst": true, "prerm": true}
	for _, s := range a.Scripts {
		if !want[s.Name] || s.Size <= 0 || !validSHA256(s.SHA256) {
			return nil, errors.New("invalid Debian original script inventory")
		}
		delete(want, s.Name)
		out = append(out, nativeUpdateMember{Path: "var/lib/dpkg/info/" + name + "." + s.Name, Kind: "file", Mode: 0755, Size: s.Size, SHA256: s.SHA256})
	}
	if len(want) != 0 {
		return nil, errors.New("incomplete Debian original script inventory")
	}
	// Pin shared parents omitted from the archive as containment evidence.
	seen := make(map[string]bool, len(out))
	for _, m := range out {
		seen[m.Path] = true
	}
	for _, m := range slices.Clone(out) {
		for parent := filepath.Dir(m.Path); parent != "."; parent = filepath.Dir(parent) {
			if !seen[parent] {
				out = append(out, nativeUpdateMember{Path: parent, Kind: "parent"})
				seen[parent] = true
			}
		}
	}
	return out, nil
}

func captureDEBInstallObjects(ctx context.Context, a nativeUpdateArchive, name string, fresh bool) (map[string]debInstallObject, error) {
	items, err := debInstallMembers(a, name)
	if err != nil {
		return nil, err
	}
	result := make(map[string]debInstallObject, len(items))
	for _, m := range items {
		path := "/" + m.Path
		if fresh {
			_, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if m.Kind != "directory" && m.Kind != "parent" {
				return nil, fmt.Errorf("fresh Debian installation would replace pre-existing member %q", m.Path)
			}
		}
		obj, err := debInstallObjectAt(ctx, path, m)
		if err != nil {
			return nil, fmt.Errorf("Debian install custody for %s: %w", m.Path, err)
		}
		result[m.Path] = obj
	}
	return result, nil
}
