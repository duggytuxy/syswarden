//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// Inspect administrator options before preparing the transaction. An installed
// post-invoke policy requires the exact signed source archive at this boundary.
// After retention, each observation checks the expected source or target policy.
func attestNativeUpdateSourceDPKGConfiguration(ctx context.Context, request NativeUpdateRequest, name string) error {
	return attestNativeDPKGPolicy(ctx, func(raw []byte) error {
		if raw == nil || string(raw) == nativeRemovalAdmissionConfiguration {
			return nil
		}
		_, source, err := openDEBInstallBundle(ctx, request.SourceBundle, name, request.SourceVersion, nil)
		if err != nil {
			return err
		}
		return attestNativeDPKGArchivePolicy(source, raw)
	})
}

func attestNativeDPKGArchivePolicy(archive nativeUpdateArchive, raw []byte) error {
	member, present, err := nativeUpdateAdmissionMember(archive)
	if err != nil {
		return err
	}
	if present != (raw != nil) || present && (int64(len(raw)) != member.Size || apkTransitionDigest(raw) != member.SHA256) {
		return errors.New("installed dpkg policy differs from the authenticated package phase")
	}
	return nil
}

func attestNativePayloadDPKGConfiguration(ctx context.Context, archive nativeUpdateArchive) error {
	return attestNativeDPKGPolicy(ctx, func(raw []byte) error { return attestNativeDPKGArchivePolicy(archive, raw) })
}

func attestNativeDPKGPolicy(ctx context.Context, validate func([]byte) error) (result error) {
	if ctx == nil {
		return errors.New("native dpkg policy requires a context")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	return attestNativeUpdateDPKGReader(ctx, reader, validate)
}

func attestNativeUpdateDPKGReader(ctx context.Context, reader *nativeOpenRCRead, validate func([]byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	check := func(name string) error {
		raw, err := reader.file(name, 64<<10)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return validateNativeUpdateDPKGOptions(raw)
	}
	if err := check("etc/dpkg/dpkg.cfg"); err != nil {
		return err
	}
	entries, err := reader.entries("etc/dpkg/dpkg.cfg.d")
	if errors.Is(err, fs.ErrNotExist) {
		return validate(nil)
	}
	if err != nil {
		return err
	}
	if len(entries) > 128 {
		return errors.New("native dpkg configuration exceeds its fragment bound")
	}
	var policy []byte
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Inspect every fragment, including currently ignored names, so renaming
		// cannot grant execution authority that was absent from the review.
		name := "etc/dpkg/dpkg.cfg.d/" + entry.Name()
		if name == nativeRemovalAdmissionPath {
			policy, err = readNativeRemovalAdmissionPolicyBytes(reader)
			if err != nil {
				return err
			}
			continue
		}
		if err := check(name); err != nil {
			return err
		}
	}
	return errors.Join(ctx.Err(), validate(policy))
}

func validateNativeUpdateDPKGOptions(raw []byte) error {
	if len(raw) > 64<<10 || bytes.ContainsAny(raw, "\x00\r") {
		return errors.New("native dpkg configuration is malformed or excessive")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.Trim(line, " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "no-debsig" {
			continue
		}
		option, value, found := strings.Cut(line, "=")
		if !found {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				return errors.New("native dpkg configuration has an unreviewed option")
			}
			option, value = fields[0], fields[1]
		}
		if strings.Trim(option, " \t") != "log" || strings.Trim(value, " \t") != "/var/log/dpkg.log" {
			return errors.New("native dpkg configuration has an unreviewed option")
		}
	}
	return nil
}
