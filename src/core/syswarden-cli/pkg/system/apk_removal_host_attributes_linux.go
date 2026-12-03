//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Attribute hashes are preservation witnesses, not backup values. The bounded restorer
// accepts an empty set or an unchanged SELinux label already present on its
// staged inode. ACLs, capabilities and other sets need a separate contract;
// old evidence never acquires an attribute preservation claim.
func captureAPKRemovalHostAttributes(ctx context.Context, host string) (*apkRemovalHostEvidence, error) {
	first, err := captureAPKRemovalHostAttributesOnce(ctx, host)
	if err != nil {
		return nil, err
	}
	second, err := captureAPKRemovalHostAttributesOnce(ctx, host)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(first, second) {
		return nil, errors.New("APK host attributes or original state changed during capture")
	}
	return first, nil
}

func captureAPKRemovalHostAttributesOnce(ctx context.Context, host string) (_ *apkRemovalHostEvidence, result error) {
	evidence, err := captureAPKRemovalHostOnce(ctx, host)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	for i := range evidence.Entries {
		entry := &evidence.Entries[i]
		if entry.Kind == "absent" {
			continue
		}
		before, err := root.Lstat(entry.Path)
		if err != nil || apkRemovalHostIdentity(before) != entry.Identity {
			return nil, errors.Join(errors.New("APK attribute source differs from original entry"), err)
		}
		// The retained parent descriptor and before/after identity bind a symlink's
		// own attributes. Regular files and directories are opened without following
		// the leaf and additionally bind the opened descriptor identity.
		if entry.Kind == "symlink" {
			entry.AttributesSHA256, err = nativeUpdateDataAttributes(root, entry.Path)
		} else {
			var file *os.File
			file, err = root.OpenFile(entry.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err == nil {
				var info os.FileInfo
				info, err = file.Stat()
				if err == nil && apkRemovalHostIdentity(info) != entry.Identity {
					err = errors.New("APK attribute descriptor differs")
				}
				if err == nil {
					entry.AttributesSHA256, entry.SELinuxLabelOnly, err = apkRemovalDescriptorAttributeWitness(file)
				}
				if err == nil {
					info, err = file.Stat()
					if err == nil && apkRemovalHostIdentity(info) != entry.Identity {
						err = errors.New("APK attribute descriptor changed")
					}
				}
				err = errors.Join(err, file.Close())
			}
		}
		if err != nil {
			return nil, err
		}
		after, err := root.Lstat(entry.Path)
		if err != nil || apkRemovalHostIdentity(after) != entry.Identity {
			return nil, errors.Join(errors.New("APK attribute source changed"), err)
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
	}
	evidence.Schema = apkRemovalHostAttributesSchema
	if err = validateAPKRemovalHostEvidence(evidence); err != nil {
		return nil, err
	}
	return evidence, nil
}

func apkRemovalHostIdentity(info os.FileInfo) apkTransitionIdentity {
	if info == nil {
		return apkTransitionIdentity{}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return apkTransitionIdentity{}
	}
	id := apkTransitionStat(st)
	if info.IsDir() {
		id.Links = 0
		id.Size = 0
		id.ModifiedSec = 0
		id.ModifiedNS = 0
		id.ChangedSec = 0
		id.ChangedNS = 0
	}
	return id
}

// Descriptor-relative reads avoid following a substituted leaf. The existing
// bounded attribute reader handles canonical ordering and complete values.
func apkRemovalDescriptorAttributes(file *os.File) (string, error) {
	digest, _, err := apkRemovalDescriptorAttributeWitness(file)
	return digest, err
}
func apkRemovalDescriptorAttributeWitness(file *os.File) (string, bool, error) {
	values, err := readNativeDescriptorAttributes(file)
	if err != nil {
		return "", false, err
	}
	if len(values) == 0 {
		return apkTransitionDigest(nil), false, nil
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", false, err
	}
	return apkTransitionDigest(raw), len(values) == 1 && values[0].Name == "security.selinux", nil
}

type nativeDescriptorAttribute struct {
	Name  string
	Value []byte
}

func readNativeDescriptorAttributes(file *os.File) ([]nativeDescriptorAttribute, error) {
	if file == nil {
		return nil, errors.New("APK attribute descriptor is absent")
	}
	count, err := unix.Flistxattr(int(file.Fd()), nil)
	if errors.Is(err, unix.ENOTSUP) || err == nil && count == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Capture all values and classify the sole-label case through this same
	// descriptor. Classification never replaces the full digest comparison.
	if count < 0 || count > 8192 {
		return nil, errors.New("APK attributes exceed their bound")
	}
	names := make([]byte, count)
	n, err := unix.Flistxattr(int(file.Fd()), names)
	if err != nil || n != count || names[len(names)-1] != 0 {
		return nil, errors.Join(errors.New("APK attribute names changed"), err)
	}
	keys := strings.Split(string(names[:len(names)-1]), "\x00")
	sort.Strings(keys)
	values := make([]nativeDescriptorAttribute, 0, len(keys))
	total := 0
	for i, key := range keys {
		if key == "" || i > 0 && key == keys[i-1] {
			return nil, errors.New("APK attribute names are ambiguous")
		}
		size, e := unix.Fgetxattr(int(file.Fd()), key, nil)
		if e != nil {
			return nil, e
		}
		if size < 0 || size > 64<<10 || total > 64<<10-size {
			return nil, errors.New("APK attributes exceed their bound")
		}
		total += size
		value := make([]byte, size)
		n, e := unix.Fgetxattr(int(file.Fd()), key, value)
		if e != nil || n != size {
			return nil, errors.Join(errors.New("APK attribute value changed"), e)
		}
		values = append(values, nativeDescriptorAttribute{key, value})
	}
	return values, nil
}
