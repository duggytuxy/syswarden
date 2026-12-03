//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalOpenSSLConfigurationPath = "/etc/ssl/openssl.cnf"
const apkRemovalOpenSSLConfigurationSHA256 = "a65a2cb9f4ee8ffdc7ef4f0ac600c0bdafb95b7b1ab457188ac610a62f5ad6b3"

type apkRemovalStartupObservation struct {
	Profile       apkRemovalRuntimeProfileObservation `json:"profile"`
	Configuration nativeActivationRuntimeFile         `json:"configuration"`
	InputsSHA256  string                              `json:"inputs_sha256"`
}

// A single coordinator owns the loader and configuration handles. Custody
// detects changes; it is not write exclusion and cannot authorize an erase.
type apkRemovalStartupCustody struct {
	loader *apkRemovalLoaderCustody
	proof  apkRemovalStartupObservation
	failed bool
}

func (c *apkRemovalStartupCustody) Close() error {
	if c == nil {
		return nil
	}
	c.failed = true
	return c.loader.Close()
}

func apkRemovalStartupDigest(profile apkRemovalRuntimeProfileObservation, config nativeActivationRuntimeFile) (string, error) {
	if profile.Profile != apkRemovalRuntimeProfileID || !validSHA256(profile.InputsSHA256) ||
		config.SHA256 != apkRemovalOpenSSLConfigurationSHA256 || config.Identity.Size != 12411 ||
		config.Identity.Inode == 0 || config.Identity.Links != 1 || config.Identity.Mode != unix.S_IFREG|0644 ||
		int64(config.Identity.UID) != int64(os.Geteuid()) || int64(config.Identity.GID) != int64(os.Getegid()) {
		return "", errors.New("APK startup configuration differs from the reviewed distribution profile")
	}
	// The signed libcrypto3 3.5.9-r0 payload binds the exact configuration bytes.
	// Its pinned Alpine recipe uses /etc/ssl as OPENSSLDIR. These bytes select
	// the built-in default provider, with no active include or engine. Arbitrary
	// administrator options or provider policies are not admitted by this profile.
	bound := struct {
		Schema        string                              `json:"schema"`
		Profile       apkRemovalRuntimeProfileObservation `json:"profile"`
		Path          string                              `json:"path"`
		Configuration nativeActivationRuntimeFile         `json:"configuration"`
		Absent        []string                            `json:"absent"`
	}{"apk-removal-startup/v1", profile, apkRemovalOpenSSLConfigurationPath, config, []string{"/etc/apk/config", "/lib/apk/config"}}
	raw, err := apkExecutionJSON(bound)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

// Retain bounded configuration bytes and absence through the same watched
// directories as the loader. The expected hash is supplied independently;
// this mechanism alone does not provide distribution or semantic authority.
// Any failure invalidates the partially extended loader permanently.
func retainAPKRemovalStartupConfiguration(ctx context.Context, loader *apkRemovalLoaderCustody, expectedSHA256 string) (_ nativeActivationRuntimeFile, result error) {
	var empty nativeActivationRuntimeFile
	if loader == nil {
		return empty, errors.New("APK startup configuration lacks held loader custody")
	}
	defer func() {
		if result != nil {
			loader.failed = true
		}
	}()
	if err := loader.Revalidate(ctx); err != nil {
		return empty, err
	}
	if !validSHA256(expectedSHA256) || loader.files[apkRemovalOpenSSLConfigurationPath] != nil {
		return empty, errors.New("APK startup configuration is unbound or already retained")
	}
	for _, name := range []string{"/etc/apk", "/lib/apk", "/etc/ssl"} {
		if err := loader.parent(name, false); err != nil {
			return empty, err
		}
	}
	for _, name := range []string{"/etc/apk/config", "/lib/apk/config"} {
		if err := loader.requireAbsent(name); err != nil {
			return empty, err
		}
	}
	p := loader.parents["/etc/ssl"]
	f, err := p.root.OpenFile("openssl.cnf", os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return empty, err
	}
	loader.files[apkRemovalOpenSSLConfigurationPath] = f
	info, err := f.Stat()
	if err != nil {
		return empty, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Mode != unix.S_IFREG|0644 || st.Nlink != 1 || st.Size != 12411 {
		return empty, errors.New("APK startup configuration has unsupported type, permissions, links or size")
	}
	bound := nativeActivationRuntimeFile{Identity: apkTransitionStat(st), SHA256: expectedSHA256}
	loader.expected[apkRemovalOpenSSLConfigurationPath] = bound
	if err = loader.Revalidate(ctx); err != nil {
		return empty, err
	}
	return bound, nil
}

func inspectAPKRemovalStartup(ctx context.Context, root string, inputs []apkRemovalRuntimeBinding) (_ *apkRemovalStartupCustody, result error) {
	profile, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil {
		return nil, err
	}
	loader, err := inspectAPKRemovalLoader(ctx, root, inputs)
	if err != nil {
		return nil, err
	}
	c := &apkRemovalStartupCustody{loader: loader}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	config, err := retainAPKRemovalStartupConfiguration(ctx, loader, apkRemovalOpenSSLConfigurationSHA256)
	if err != nil {
		return nil, err
	}
	digest, err := apkRemovalStartupDigest(profile, config)
	if err != nil {
		return nil, err
	}
	c.proof = apkRemovalStartupObservation{profile, config, digest}
	if err = c.Revalidate(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *apkRemovalStartupCustody) Revalidate(ctx context.Context) error {
	if c == nil || c.failed || c.loader == nil {
		return errors.New("APK startup custody is absent or permanently refused")
	}
	c.failed = true
	digest, err := apkRemovalStartupDigest(c.proof.Profile, c.proof.Configuration)
	if err != nil || digest != c.proof.InputsSHA256 || c.proof.Profile.InputsSHA256 != c.loader.inputsSHA256 ||
		c.loader.expected[apkRemovalOpenSSLConfigurationPath] != c.proof.Configuration ||
		!c.loader.absent["/etc/apk/config"] || !c.loader.absent["/lib/apk/config"] {
		return errors.Join(errors.New("APK startup custody lost its original configuration or runtime bindings"), err)
	}
	if err = c.loader.Revalidate(ctx); err != nil {
		return err
	}
	c.failed = false
	return nil
}
