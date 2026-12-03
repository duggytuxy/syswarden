package system

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- verifies the native APK member checksum, not release authenticity
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sort"
	"strings"
)

// Generated lifecycle scripts embed bounded preservation checks and exceed the
// metadata-only limit. This per-script bound remains below the aggregate control
// archive limit; .PKGINFO and signatures keep their smaller metadata bound.
const maximumAPKLifecycleScriptBytes = 256 << 10

const apkRecoveryHookSourcePath = "usr/lib/syswarden/apk-recovery-hook"
const apkRecoveryHookInstalledPath = "etc/apk/commit_hooks.d/syswarden-recovery"

type apkTransitionMember struct {
	Stream    string `json:"stream"`
	Path      string `json:"path"`
	Mode      int64  `json:"mode"`
	Size      int64  `json:"size"`
	Directory bool   `json:"directory"`
	SHA256    string `json:"sha256"`
}

func apkTransitionRecoveryHook(inventory []apkTransitionMember) (apkTransitionMember, error) {
	var hook apkTransitionMember
	for _, member := range inventory {
		if member.Path != apkRecoveryHookSourcePath && member.Path != apkRecoveryHookInstalledPath {
			continue
		}
		if hook.Path != "" || member.Stream != "apk-data" || member.Directory || member.Mode != 0755 || member.SHA256 != APKRecoveryHookSHA256() {
			return apkTransitionMember{}, errors.New("APK recovery hook is ambiguous or differs from the compiled implementation")
		}
		hook = member
	}
	if hook.Path == "" {
		return hook, errors.New("APK candidate omits the bounded recovery hook")
	}
	return hook, nil
}

// This inventory describes the candidate, not ownership of existing host files.
// In particular, neither a native registration nor a canonical-looking alias
// grants permission to replace an administrator's file.
func readAPKTransitionInventory(ctx context.Context, file *os.File) ([]apkTransitionMember, nativePackageHeaderIdentity, error) {
	required := map[string]int64{
		"opt": 0755, "opt/syswarden": 0755, "opt/syswarden/bin": 0755,
		"usr": 0755, "usr/share": 0755, "usr/share/bash-completion": 0755,
		"usr/share/bash-completion/completions": 0755, "usr/share/doc": 0755, "usr/share/doc/syswarden": 0755,
		"etc": 0755, "etc/apk": 0755, "etc/apk/commit_hooks.d": 0755,
	}
	files := map[string]int64{
		"opt/syswarden/bin/syswarden-cli": 0750, "opt/syswarden/bin/syswarden-core": 0750,
		"opt/syswarden/bin/syswarden-tui": 0750, "opt/syswarden/signatures.json": 0640, "opt/syswarden/activation-contract-v1.json": 0644,
		"usr/share/bash-completion/completions/syswarden": 0644,
		"usr/share/doc/syswarden/GEOIP-DATA-LICENSE.txt":  0644,
		"usr/share/doc/syswarden/LICENSE.txt":             0644,
		apkRecoveryHookInstalledPath:                      0755,
	}
	controls := map[string]int64{".PKGINFO": 0644, ".pre-install": 0755, ".post-install": 0755,
		".pre-upgrade": 0755, ".post-upgrade": 0755, ".pre-deinstall": 0755, ".post-deinstall": 0755}
	seen := make(map[string]bool)
	var members []apkTransitionMember
	var digests []hash.Hash
	var nativeDigests []hash.Hash
	var expectedNativeDigests []string
	signatures := 0
	var metadata bytes.Buffer
	identity, err := readAuthenticatedAPKObserved(ctx, file, func(stream, name string, header *tar.Header) (io.Writer, error) {
		key := stream + ":" + name
		if seen[key] || len(seen) >= 64 || header.Name != name && header.Name != name+"/" || header.Uid != 0 || header.Gid != 0 || header.Linkname != "" || header.Format == tar.FormatGNU {
			return nil, errors.New("APK transition inventory has duplicate, aliased or foreign-owned members")
		}
		seen[key] = true
		// The pinned abuild RSA256 producer emits exactly this timestamp pair
		// on its signature member. It grants no control or payload metadata scope.
		signatureTimes := stream == "apk-signature" && len(header.PAXRecords) == 2 &&
			header.PAXRecords["atime"] == "0" && header.PAXRecords["ctime"] == "0"
		for key := range header.PAXRecords {
			if key != "APK-TOOLS.checksum.SHA1" && !signatureTimes {
				return nil, fmt.Errorf("APK transition inventory uses unsupported extended metadata %q", key)
			}
		}
		nativeDigest := header.PAXRecords["APK-TOOLS.checksum.SHA1"]
		if nativeDigest != "" {
			decoded, err := hex.DecodeString(nativeDigest)
			if err != nil || len(decoded) != sha1.Size || hex.EncodeToString(decoded) != nativeDigest {
				return nil, errors.New("APK transition native member checksum is noncanonical")
			}
		}
		directory := header.Typeflag == tar.TypeDir
		if !directory && !qualificationTarHeaderIsRegular(header.Typeflag) || directory && header.Size != 0 || !directory && header.Size <= 0 {
			return nil, errors.New("APK transition inventory requires nonempty regular files and plain directories")
		}
		switch stream {
		case "apk-signature":
			if directory || !validAPKTransitionSignatureName(name) || header.Size > maximumNativeHeaderMetadataBytes || header.Mode != 0644 {
				return nil, errors.New("APK transition requires bounded native RSA or RSA256 signature framing")
			}
			signatures++
		case "apk-control":
			mode, known := controls[name]
			limit := int64(maximumAPKLifecycleScriptBytes)
			modeMatches := header.Mode == mode
			if name == ".PKGINFO" {
				// Pinned nfpm emits private 0600 metadata. Legacy 0644 is also
				// readable; executable or group/world-writable metadata is refused.
				modeMatches = header.Mode == 0600 || header.Mode == 0644
				limit = maximumNativeHeaderMetadataBytes
			}
			if directory || !known || !modeMatches || header.Size > limit {
				return nil, fmt.Errorf("APK transition has an unsupported control member, mode or size %q", name)
			}
		case "apk-data":
			if name == apkRecoveryHookSourcePath {
				files[name] = 0755
			}
			if name == nativeCronWriterPath {
				if directory || header.Mode != 0600 || header.Size != int64(len(nativeCronWriterContent)) {
					return nil, errors.New("APK cron writer lock metadata differs")
				}
				files[name] = 0600
			}
			if directory && (name == "usr/lib" || name == "usr/lib/syswarden") {
				required[name] = 0755
			}
			want, known := files[name]
			if directory {
				want, known = required[name]
			}
			if !known || header.Mode != want {
				return nil, fmt.Errorf("APK transition refuses unexpected payload path, type or mode %q", name)
			}
		default:
			return nil, errors.New("APK transition inventory has an unknown archive stream")
		}
		digest := sha256.New()
		nativeHash := sha1.New() // #nosec G401 -- native format consistency, independent of signed SHA-256 binding
		digests = append(digests, digest)
		nativeDigests = append(nativeDigests, nativeHash)
		expectedNativeDigests = append(expectedNativeDigests, nativeDigest)
		members = append(members, apkTransitionMember{Stream: stream, Path: name, Mode: header.Mode, Size: header.Size, Directory: directory})
		if stream == "apk-control" && name == ".PKGINFO" {
			return io.MultiWriter(digest, nativeHash, &metadata), nil
		}
		return io.MultiWriter(digest, nativeHash), nil
	})
	if err != nil {
		return nil, nativePackageHeaderIdentity{}, err
	}
	for _, line := range strings.Split(metadata.String(), "\n") {
		key, _, _ := strings.Cut(line, " = ")
		if strings.EqualFold(key, "triggers") {
			return nil, nativePackageHeaderIdentity{}, errors.New("APK candidate triggers have no bounded preservation contract")
		}
	}
	if signatures != 1 {
		return nil, nativePackageHeaderIdentity{}, errors.New("APK transition requires exactly one native signature member")
	}
	if seen["apk-data:"+apkRecoveryHookSourcePath] {
		version, err := canonicalInstalledAPKVersionForName(identity.version, identity.name)
		if err != nil || identity.architecture != "x86_64" || !strings.HasPrefix(version, "v5.") {
			return nil, nativePackageHeaderIdentity{}, errors.New("APK managed recovery hook requires an exact v5 AMD64 product identity")
		}
		// In this profile APK only owns the source. Any shared directory
		// claim can remove or change an administrator's original inode.
		for _, name := range []string{"etc", "etc/apk", "etc/apk/commit_hooks.d", apkRecoveryHookInstalledPath} {
			if seen["apk-data:"+name] {
				return nil, nativePackageHeaderIdentity{}, errors.New("APK hook source profile claims the shared hook namespace")
			}
			delete(required, name)
		}
		delete(files, apkRecoveryHookInstalledPath)
		required["usr/lib"], required["usr/lib/syswarden"] = 0755, 0755
		files[nativeCronWriterPath] = 0600
	}
	for name := range controls {
		if !seen["apk-control:"+name] {
			return nil, nativePackageHeaderIdentity{}, fmt.Errorf("APK transition lacks required lifecycle control %q", name)
		}
	}
	for name := range required {
		if !seen["apk-data:"+name] {
			return nil, nativePackageHeaderIdentity{}, fmt.Errorf("APK transition lacks payload directory %q", name)
		}
	}
	for name := range files {
		if !seen["apk-data:"+name] {
			return nil, nativePackageHeaderIdentity{}, fmt.Errorf("APK transition lacks payload file %q", name)
		}
	}
	for index := range members {
		if expectedNativeDigests[index] != "" && hex.EncodeToString(nativeDigests[index].Sum(nil)) != expectedNativeDigests[index] {
			return nil, nativePackageHeaderIdentity{}, errors.New("APK transition native member checksum disagrees with its bytes")
		}
		members[index].SHA256 = hex.EncodeToString(digests[index].Sum(nil))
		if members[index].Path == apkRecoveryHookSourcePath && members[index].SHA256 != APKRecoveryHookSHA256() {
			return nil, nativePackageHeaderIdentity{}, errors.New("APK managed hook source differs from its compiled implementation")
		}
		if members[index].Path == nativeCronWriterPath && members[index].SHA256 != apkTransitionDigest([]byte(nativeCronWriterContent)) {
			return nil, nativePackageHeaderIdentity{}, errors.New("APK cron writer lock content differs")
		}
	}
	sort.Slice(members, func(i, j int) bool {
		return members[i].Stream+":"+members[i].Path < members[j].Stream+":"+members[j].Path
	})
	return members, identity, ctx.Err()
}

// Signature framing is independent of native cryptographic verification. Keep
// legacy RSA compatibility and the exact RSA256 algorithm used by abuild-sign.
func validAPKTransitionSignatureName(name string) bool {
	key := ""
	for _, prefix := range []string{".SIGN.RSA.", ".SIGN.RSA256."} {
		if strings.HasPrefix(name, prefix) {
			key = strings.TrimPrefix(name, prefix)
			break
		}
	}
	if key == "" || key == "." || key == ".." {
		return false
	}
	for _, value := range key {
		if !(value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' ||
			value >= '0' && value <= '9' || strings.ContainsRune("_.+-", value)) {
			return false
		}
	}
	return true
}
