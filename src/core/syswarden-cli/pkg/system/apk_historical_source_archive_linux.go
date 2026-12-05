//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- Native APK checksums only; release authenticity requires the signed SHA-256 manifest.
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
)

const apkHistoricalSourceContract = "historical-4.10.4-apk-source-v1"
const apkHistoricalMetadataSHA256 = "f01b745267314446c95aee24e941b4c771f0b74356c6d6b2dcf7b5dc3ebc4fde"

// This is a reviewed historical script contract, not a release trust anchor.
// The complete archive must independently match its authenticated release bundle.
func apkHistoricalSourceScripts() []nativeUpdateScript {
	return []nativeUpdateScript{
		{".post-deinstall", 101567, "5bcba64141a9166f1858cd402b6559f1695a9466bea7f65a4f68ae686bd3f9ae"},
		{".post-install", 91749, "0cc5f313a9c90aa53a79877bf5a13e5cabd5c962c6780e60d3399152e5434579"},
		{".post-upgrade", 91749, "0cc5f313a9c90aa53a79877bf5a13e5cabd5c962c6780e60d3399152e5434579"},
		{".pre-deinstall", 76470, "bb6f2bd67724c75febf64a28ff18689a864c45fee401a1305adee4947112a000"},
		{".pre-install", 103870, apkDirectorySourceScript},
		{".pre-upgrade", 103870, "463435701de5eeb7a12e552b32bc5b57b7d9ea324a2c2a51201ecb53eb84f5ff"},
	}
}

func readAPKHistoricalSourceArchive(ctx context.Context, file *os.File, inventory *nativeUpdateInventory) error {
	identity, err := readAuthenticatedAPKIdentity(ctx, file)
	if err != nil {
		return err
	}
	if identity.name != "syswarden" || identity.version != "4.10.4" || identity.architecture != "x86_64" {
		return errors.New("historical APK source is outside the reviewed 4.10.4 AMD64 contract")
	}
	inventory.result.identity = identity
	inventory.format = packageFormatAPK
	controls := map[string]bool{}
	signature := false
	type nativeDigest struct {
		expected string
		digest   hash.Hash
	}
	var nativeDigests []nativeDigest
	_, err = readAuthenticatedAPKObserved(ctx, file, func(kind, name string, h *tar.Header) (io.Writer, error) {
		if h.Uid != 0 || h.Gid != 0 {
			return nil, errors.New("historical APK archive ownership is invalid")
		}
		var native hash.Hash
		if kind == "apk-signature" && len(h.PAXRecords) > 0 {
			if len(h.PAXRecords) != 2 || h.PAXRecords["atime"] != "0" || h.PAXRecords["ctime"] != "0" {
				return nil, errors.New("historical APK signature extended metadata differs")
			}
		} else if len(h.PAXRecords) > 0 {
			expected, ok := h.PAXRecords["APK-TOOLS.checksum.SHA1"]
			decoded, e := hex.DecodeString(expected)
			if !ok || len(h.PAXRecords) != 1 || e != nil || len(decoded) != 20 || hex.EncodeToString(decoded) != expected {
				return nil, errors.New("historical APK extended metadata is outside the native checksum contract")
			}
			native = sha1.New() // #nosec G401 -- Verify native PAX checksum consistency after independent SHA-256 authentication.
			nativeDigests = append(nativeDigests, nativeDigest{expected, native})
		}
		var sink io.Writer
		switch kind {
		case "apk-signature":
			if signature || !strings.HasPrefix(name, ".SIGN.RSA256.") || !strings.HasSuffix(name, ".rsa.pub") || h.Size <= 0 || h.Size > 16384 || h.Mode != 0644 {
				return nil, errors.New("historical APK signature framing is invalid")
			}
			signature = true
			sink = io.Discard
		case "apk-control":
			if controls[name] || !qualificationTarHeaderIsRegular(h.Typeflag) || h.Linkname != "" || h.Size <= 0 || h.Size > maximumAPKLifecycleScriptBytes {
				return nil, errors.New("historical APK control is duplicated or unsupported")
			}
			expectedMode := int64(0755)
			known := false
			if name == ".PKGINFO" {
				expectedMode = 0600
				known = true
			} else {
				for _, s := range apkHistoricalSourceScripts() {
					known = known || s.Name == name
				}
			}
			if !known || h.Mode != expectedMode {
				return nil, errors.New("historical APK contains an unreviewed lifecycle script")
			}
			controls[name] = true
			sink = nativeUpdateControlWriter{inventory: inventory, name: name, size: h.Size}
		case "apk-data":
			if name == nativeActivationDescriptorPath || name == nativeCronWriterPath {
				return nil, errors.New("historical APK source cannot claim candidate publication capability")
			}
			copy := *h
			copy.PAXRecords = nil
			if h.Typeflag == tar.TypeSymlink {
				if h.Mode != 0 {
					return nil, errors.New("historical APK symlink archive permissions changed")
				}
				copy.Mode = 0777
			}
			sink, err = inventory.tarMember(kind, name, &copy)
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeSymlink {
				inventory.result.Members[len(inventory.result.Members)-1].Mode = 0
			}
		default:
			return nil, errors.New("historical APK archive framing is unsupported")
		}
		if native != nil {
			return io.MultiWriter(sink, native), nil
		}
		return sink, nil
	})
	if err != nil {
		return err
	}
	if !signature || !controls[".PKGINFO"] || len(controls) != 7 {
		return errors.New("historical APK source lacks its complete signed control contract")
	}
	for _, item := range nativeDigests {
		if hex.EncodeToString(item.digest.Sum(nil)) != item.expected {
			return errors.New("historical APK native member checksum disagrees with bytes")
		}
	}
	for _, script := range apkHistoricalSourceScripts() {
		raw := inventory.result.contents[script.Name]
		if int64(len(raw)) != script.Size || apkTransitionDigest(raw) != script.SHA256 || bytes.IndexByte(raw, 0) >= 0 {
			return errors.New("historical APK lifecycle scripts differ from the reviewed immutable source")
		}
		inventory.result.Scripts = append(inventory.result.Scripts, script)
	}
	inventory.result.MetadataSHA256 = apkTransitionDigest(inventory.result.contents[".PKGINFO"])
	if inventory.result.MetadataSHA256 != apkHistoricalMetadataSHA256 {
		return errors.New("historical APK source metadata differs from the reviewed public contract")
	}
	var dependencies []string
	for _, line := range strings.Split(string(inventory.result.contents[".PKGINFO"]), "\n") {
		if value, ok := strings.CutPrefix(line, "depend = "); ok {
			dependencies = append(dependencies, value)
		}
	}
	sort.Strings(dependencies)
	encoded, err := apkExecutionJSON(dependencies)
	if err != nil {
		return err
	}
	inventory.result.DependenciesSHA256 = apkTransitionDigest(encoded)
	if !reflect.DeepEqual(inventory.result.Scripts, apkHistoricalSourceScripts()) {
		return errors.New("historical APK source lifecycle inventory differs")
	}
	_, err = readAuthenticatedAPKRegistrationChecksum(ctx, file)
	return err
}
