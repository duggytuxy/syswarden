package system

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"syswarden-cli/config"

	_ "embed"
)

const (
	updateManifestSchema              = "syswarden-update-manifest/v1"
	updateManifestIdentitySchema      = "syswarden-update-manifest/v3"
	nativeDependencyRetentionContract = "syswarden-native-dependency-retention/v1"
	updateManifestAssetName           = "syswarden-update-manifest-v1.json"
	updateManifestSignatureAssetName  = updateManifestAssetName + ".sig"
	maxReleaseAPIBytes                = 1 << 20
	maxManifestBytes                  = 64 << 10
	maxSignatureAssetBytes            = 256
	maxPackageBytes                   = 1 << 30
	packageFormatDEB                  = "deb"
	packageFormatRPM                  = "rpm"
	packageFormatAPK                  = "apk"
	aptDPkgLockTimeoutOption          = "DPkg::Lock::Timeout=300"
)

//go:embed release_trust_roots.json
var embeddedReleaseTrustRoots []byte

type updateManifest struct {
	Schema           string           `json:"schema"`
	KeyID            string           `json:"key_id"`
	Version          string           `json:"version"`
	NativeTransition string           `json:"native_transition,omitempty"`
	Artifacts        []updateArtifact `json:"artifacts"`
}

type updateArtifact struct {
	PackageName  string `json:"package_name,omitempty"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Format       string `json:"format"`
	Filename     string `json:"filename"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

type packageTarget struct {
	packageName  string
	os           string
	architecture string
	format       string
	filename     string
	installer    string
}

type releaseVersion struct {
	major int64
	minor int64
	patch int64
}

// embeddedTrustedReleaseKeys parses the canonical public trust-root inventory
// compiled into the updater. Any missing or malformed identity fails closed
// before package bytes are downloaded or installed.
func embeddedTrustedReleaseKeys() (map[string]ed25519.PublicKey, error) {
	return config.DecodeReleaseTrustRoots(embeddedReleaseTrustRoots)
}

func parseLatestRelease(data []byte) (string, error) {
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return "", fmt.Errorf("decode release JSON: %w", err)
	}
	if _, err := parseReleaseVersion(release.TagName); err != nil {
		return "", fmt.Errorf("invalid tag_name: %w", err)
	}
	return release.TagName, nil
}

func parseReleaseVersion(raw string) (releaseVersion, error) {
	if len(raw) < len("v1.00.0") || raw[0] != 'v' {
		return releaseVersion{}, fmt.Errorf("invalid SYSwarden version %q", raw)
	}
	parts := strings.Split(raw[1:], ".")
	if len(parts) != 3 || parts[0] == "" || len(parts[1]) != 2 || parts[2] == "" {
		return releaseVersion{}, fmt.Errorf("invalid SYSwarden version %q", raw)
	}
	if (len(parts[0]) > 1 && parts[0][0] == '0') || (len(parts[2]) > 1 && parts[2][0] == '0') {
		return releaseVersion{}, fmt.Errorf("invalid SYSwarden version %q", raw)
	}
	values := make([]int64, len(parts))
	for index, part := range parts {
		for _, character := range part {
			if character < '0' || character > '9' {
				return releaseVersion{}, fmt.Errorf("invalid SYSwarden version %q", raw)
			}
		}
		value, err := strconv.ParseInt(part, 10, 31)
		if err != nil {
			return releaseVersion{}, fmt.Errorf("invalid SYSwarden version %q: %w", raw, err)
		}
		values[index] = value
	}
	return releaseVersion{major: values[0], minor: values[1], patch: values[2]}, nil
}

func compareReleaseVersions(left, right string) (int, error) {
	leftVersion, err := parseReleaseVersion(left)
	if err != nil {
		return 0, fmt.Errorf("left version: %w", err)
	}
	rightVersion, err := parseReleaseVersion(right)
	if err != nil {
		return 0, fmt.Errorf("right version: %w", err)
	}
	leftValues := [...]int64{leftVersion.major, leftVersion.minor, leftVersion.patch}
	rightValues := [...]int64{rightVersion.major, rightVersion.minor, rightVersion.patch}
	for index := range leftValues {
		if leftValues[index] < rightValues[index] {
			return -1, nil
		}
		if leftValues[index] > rightValues[index] {
			return 1, nil
		}
	}
	return 0, nil
}

func verifySignedManifest(
	manifestBytes, signatureBytes []byte,
	expectedVersion string,
	trustedKeys map[string]ed25519.PublicKey,
) (*updateManifest, error) {
	manifest, err := parseCanonicalManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := trustedKeys[manifest.KeyID]
	if !ok {
		return nil, fmt.Errorf("manifest key ID %q is not trusted", manifest.KeyID)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trusted key %q has invalid length", manifest.KeyID)
	}
	if err := config.VerifyNativeReleaseSignature(manifestBytes, signatureBytes, publicKey); err != nil {
		return nil, err
	}
	if err := manifest.validate(); err != nil {
		return nil, err
	}
	if manifest.Version != expectedVersion {
		return nil, fmt.Errorf("manifest version %q does not match release %q", manifest.Version, expectedVersion)
	}
	return manifest, nil
}

func parseCanonicalManifest(data []byte) (*updateManifest, error) {
	if len(data) == 0 || len(data) > maxManifestBytes {
		return nil, fmt.Errorf("manifest size %d is outside the accepted range", len(data))
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest updateManifest
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("decode update manifest: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return nil, err
	}
	canonical, err := marshalCanonicalManifest(&manifest)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, canonical) {
		return nil, errors.New("update manifest is not canonical JSON")
	}
	return &manifest, nil
}

func marshalCanonicalManifest(manifest *updateManifest) ([]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode canonical update manifest: %w", err)
	}
	return append(encoded, '\n'), nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("update manifest contains trailing JSON")
		}
		return fmt.Errorf("decode trailing update manifest data: %w", err)
	}
	return nil
}

func manifestSchemaForVersion(version string) (string, error) {
	parsed, err := parseReleaseVersion(version)
	if err != nil {
		return "", fmt.Errorf("invalid manifest version: %w", err)
	}
	if parsed.major >= 5 {
		return updateManifestIdentitySchema, nil
	}
	return updateManifestSchema, nil
}

func (manifest *updateManifest) validate() error {
	expectedSchema, err := manifestSchemaForVersion(manifest.Version)
	if err != nil {
		return err
	}
	if manifest.Schema != expectedSchema {
		return fmt.Errorf("update manifest schema %q is not %q required for %s", manifest.Schema, expectedSchema, manifest.Version)
	}
	wantTransition := ""
	if expectedSchema == updateManifestIdentitySchema {
		wantTransition = nativeDependencyRetentionContract
	}
	if manifest.NativeTransition != wantTransition {
		return errors.New("update manifest native transition contract does not match its version")
	}
	if !validKeyID(manifest.KeyID) {
		return fmt.Errorf("invalid manifest key ID %q", manifest.KeyID)
	}
	expected, err := expectedManifestIdentities(manifest.Version)
	if err != nil {
		return err
	}
	if len(manifest.Artifacts) != len(expected) {
		return fmt.Errorf("manifest contains %d artifacts, want %d", len(manifest.Artifacts), len(expected))
	}
	for index, identity := range expected {
		artifact := manifest.Artifacts[index]
		packageName := ""
		if expectedSchema == updateManifestIdentitySchema {
			packageName = identity.packageName
		}
		if artifact.PackageName != packageName || artifact.OS != identity.os || artifact.Architecture != identity.architecture || artifact.Format != identity.format {
			return fmt.Errorf(
				"manifest artifact %d identity is %s/%s/%s/%s, want %s/%s/%s/%s",
				index, artifact.PackageName, artifact.OS, artifact.Architecture, artifact.Format,
				packageName, identity.os, identity.architecture, identity.format,
			)
		}
		expectedFilename, err := packageFilenameForName(manifest.Version, artifact.Format, artifact.Architecture, identity.packageName)
		if err != nil {
			return fmt.Errorf("manifest artifact %d: %w", index, err)
		}
		if artifact.Filename != expectedFilename || !safeAssetName(artifact.Filename) {
			return fmt.Errorf("manifest artifact %d filename %q does not match %q", index, artifact.Filename, expectedFilename)
		}
		if artifact.Size <= 0 || artifact.Size > maxPackageBytes {
			return fmt.Errorf("manifest artifact %d size %d is outside the accepted range", index, artifact.Size)
		}
		if !validSHA256(artifact.SHA256) {
			return fmt.Errorf("manifest artifact %d has an invalid SHA-256 digest", index)
		}
	}
	return nil
}

func expectedManifestIdentities(version string) ([]packageTarget, error) {
	parsed, err := parseReleaseVersion(version)
	if err != nil {
		return nil, err
	}
	names := []string{compatibilityNativePackageName}
	if parsed.major >= 5 {
		names = append(names, baseNativePackageName)
	}
	identities := make([]packageTarget, 0, len(names)*3)
	for _, name := range names {
		for _, format := range []string{packageFormatDEB, packageFormatRPM, packageFormatAPK} {
			identities = append(identities, packageTarget{packageName: name, os: "linux", architecture: "amd64", format: format})
		}
	}
	return identities, nil
}

func validKeyID(value string) bool {
	if value == "" || len(value) > 64 || value[0] == '.' {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character) {
			continue
		}
		return false
	}
	return true
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func detectPackageTarget(
	goos, goarch, version string,
	identity nativeUpdateIdentity,
	lookPath func(string) (string, error),
) (packageTarget, error) {
	return detectPackageTargetForMode(goos, goarch, version, identity, lookPath, nativeUpdateStandard)
}

func detectPackageTargetForMode(goos, goarch, version string, identity nativeUpdateIdentity, lookPath func(string) (string, error), mode nativeUpdateMode) (packageTarget, error) {
	if goos != "linux" {
		return packageTarget{}, fmt.Errorf("in-place updater does not support operating system %q", goos)
	}
	if goarch != "amd64" {
		return packageTarget{}, fmt.Errorf("in-place updater does not support architecture %q", goarch)
	}
	if err := identity.validateFor(mode); err != nil {
		return packageTarget{}, err
	}
	if lookPath == nil {
		return packageTarget{}, errors.New("package-manager lookup is unavailable")
	}
	managerCandidates := []struct {
		name      string
		format    string
		authority string
	}{
		{name: "apt-get", format: packageFormatDEB, authority: "dpkg-query"},
		{name: "dnf", format: packageFormatRPM, authority: "rpm"},
		{name: "yum", format: packageFormatRPM, authority: "rpm"},
		{name: "apk", format: packageFormatAPK, authority: "apk"},
	}
	for _, candidate := range managerCandidates {
		if candidate.authority != identity.manager {
			continue
		}
		resolved, err := lookPath(candidate.name)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(resolved, "/") {
			return packageTarget{}, fmt.Errorf("package manager %q did not resolve to an absolute path", candidate.name)
		}
		if !trustedPackageManagerPath(candidate.name, resolved) {
			return packageTarget{}, fmt.Errorf("package manager %q resolved to untrusted path %q", candidate.name, resolved)
		}
		filename, err := packageFilenameForName(version, candidate.format, goarch, identity.name)
		if err != nil {
			return packageTarget{}, err
		}
		return packageTarget{
			packageName:  identity.name,
			os:           goos,
			architecture: goarch,
			format:       candidate.format,
			filename:     filename,
			installer:    resolved,
		}, nil
	}
	return packageTarget{}, fmt.Errorf("no supported package frontend found for registered %s authority; refusing another package manager", identity.manager)
}

func trustedPackageManagerPath(name, resolved string) bool {
	switch name {
	case "apt-get":
		return resolved == "/usr/bin/apt-get"
	case "dnf":
		return resolved == "/usr/bin/dnf"
	case "yum":
		return resolved == "/usr/bin/yum"
	case "apk":
		return resolved == "/sbin/apk" || resolved == "/usr/sbin/apk"
	default:
		return false
	}
}

func packageFilename(version, format, goarch string) (string, error) {
	return packageFilenameForName(version, format, goarch, compatibilityNativePackageName)
}

func packageFilenameForName(version, format, goarch, packageName string) (string, error) {
	parsed, err := parseReleaseVersion(version)
	if err != nil {
		return "", err
	}
	if !validNativeProductPackageName(packageName) || (parsed.major < 5 && packageName != compatibilityNativePackageName) {
		return "", fmt.Errorf("unsupported native package identity %q for %s", packageName, version)
	}
	cleanVersion := strings.TrimPrefix(version, "v")
	switch format {
	case packageFormatDEB:
		if goarch == "amd64" {
			return fmt.Sprintf("%s_%s_amd64.deb", packageName, cleanVersion), nil
		}
	case packageFormatRPM:
		if goarch == "amd64" {
			return fmt.Sprintf("%s-%s-1.x86_64.rpm", packageName, cleanVersion), nil
		}
	case packageFormatAPK:
		if goarch == "amd64" {
			return fmt.Sprintf("%s_%s_x86_64.apk", packageName, cleanVersion), nil
		}
	}
	return "", fmt.Errorf("unsupported package target format=%q architecture=%q", format, goarch)
}

func (target packageTarget) installArguments(packagePath string) []string {
	switch target.format {
	case packageFormatDEB:
		// Wait for ordinary apt-daily contention for at most five minutes. The
		// exact option and value are also enforced by validateExternalCommand;
		// the updater never removes locks, terminates package-manager processes,
		// or retries outside its independent installation deadline.
		return []string{"-o", aptDPkgLockTimeoutOption, "--no-install-recommends", "--no-remove", "install", "-y", packagePath}
	case packageFormatRPM:
		// Keep dependency cleanup and weak/obsolete substitutions out of this
		// transaction. This does not change historical dependency reasons or
		// protect an unprepared direct native upgrade.
		return []string{"--setopt=localpkg_gpgcheck=1", "--setopt=install_weak_deps=False",
			"--setopt=clean_requirements_on_remove=False", "--setopt=obsoletes=False", "install", "-y", packagePath}
	case packageFormatAPK:
		return []string{"add", packagePath}
	default:
		return nil
	}
}

func (manifest *updateManifest) artifactFor(target packageTarget) (updateArtifact, error) {
	if err := manifest.validate(); err != nil {
		return updateArtifact{}, err
	}
	filename, err := packageFilenameForName(manifest.Version, target.format, target.architecture, target.packageName)
	if err != nil || filename != target.filename {
		return updateArtifact{}, fmt.Errorf("package target filename does not match its native identity")
	}
	for _, artifact := range manifest.Artifacts {
		packageName := artifact.PackageName
		if manifest.Schema == updateManifestSchema {
			// The legacy schema has exactly the compatibility artifacts and
			// forbids an explicit package_name field.
			packageName = compatibilityNativePackageName
		}
		if packageName == target.packageName && artifact.OS == target.os && artifact.Architecture == target.architecture && artifact.Format == target.format {
			if artifact.Filename != target.filename {
				return updateArtifact{}, fmt.Errorf("manifest selected filename %q, want %q", artifact.Filename, target.filename)
			}
			return artifact, nil
		}
	}
	return updateArtifact{}, fmt.Errorf("manifest has no artifact for %s/%s/%s/%s", target.packageName, target.os, target.architecture, target.format)
}
