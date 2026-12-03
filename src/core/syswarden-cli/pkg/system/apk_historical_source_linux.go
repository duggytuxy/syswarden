//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" // #nosec G505 -- Compare native APK file registration, never authenticate a release.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

// Historical source evidence is deliberately distinct from a publication
// descriptor. It cannot grant the old binary any candidate capability.
type apkHistoricalSourceRecord struct {
	Contract           string                     `json:"contract"`
	Source             nativeUpdateArtifactRecord `json:"source"`
	APKChecksum        string                     `json:"apk_checksum"`
	RegistrationSHA256 string                     `json:"registration_sha256"`
	PayloadSHA256      string                     `json:"payload_sha256"`
	ScriptsSHA256      string                     `json:"scripts_sha256"`
}

type apkHistoricalSourceAuthority struct {
	record     apkHistoricalSourceRecord
	host       string
	bundle     *os.Root
	files      map[string]*os.File
	identities map[string]qualificationFileIdentity
	closed     bool
}

type apkHistoricalSourceKey struct{}

func withAPKHistoricalSource(ctx context.Context, source *apkHistoricalSourceAuthority) context.Context {
	if source == nil {
		return ctx
	}
	return context.WithValue(ctx, apkHistoricalSourceKey{}, source)
}
func apkHistoricalSourceFromContext(ctx context.Context, original nativeActivationBindingPlan) (*apkHistoricalSourceAuthority, error) {
	if ctx == nil || ctx.Err() != nil || original.HistoricalSource == nil {
		return nil, errors.New("historical APK source capability is unavailable")
	}
	source, _ := ctx.Value(apkHistoricalSourceKey{}).(*apkHistoricalSourceAuthority)
	if source == nil || source.closed || !sameAPKHistoricalSource(&source.record, original.HistoricalSource) {
		return nil, errors.New("historical APK source capability differs from retained evidence")
	}
	return source, source.Revalidate(ctx, true)
}
func (source *apkHistoricalSourceAuthority) Close() error {
	if source == nil || source.closed {
		return nil
	}
	source.closed = true
	var err error
	for _, file := range source.files {
		err = errors.Join(err, file.Close())
	}
	if source.bundle != nil {
		err = errors.Join(err, source.bundle.Close())
	}
	return err
}
func (source *apkHistoricalSourceAuthority) Revalidate(ctx context.Context, installed bool) error {
	if ctx == nil || ctx.Err() != nil || source == nil || source.closed || source.bundle == nil {
		return errors.New("historical APK source custody is closed or cancelled")
	}
	if err := validateQualificationBundle(source.bundle, os.Geteuid()); err != nil {
		return err
	}
	if err := validateQualificationBundleInventory(source.bundle, source.record.Source.Artifact.Filename); err != nil {
		return err
	}
	for name, file := range source.files {
		if err := revalidateQualificationBundleFile(source.bundle, file, name, source.identities[name], os.Geteuid()); err != nil {
			return err
		}
	}
	if !installed {
		return ctx.Err()
	}
	current, err := observeAPKHistoricalSource(ctx, source.host, source.record.Source, source.record.APKChecksum)
	if err != nil || !reflect.DeepEqual(current, source.record) {
		return errors.Join(errors.New("historical APK installed source differs from authenticated original evidence"), err)
	}
	return ctx.Err()
}
func (record *apkHistoricalSourceRecord) valid(original nativeActivationBindingPlan) bool {
	if record == nil || record.Contract != apkHistoricalSourceContract || original.SourcePublicationSHA256 != "" || original.PackageName != "syswarden" || original.InstalledVersion != "v4.10.4" || record.Source.Version != "v4.10.4" || !validAPKRetentionChecksum(record.APKChecksum) || !validSHA256(record.RegistrationSHA256) || !validSHA256(record.PayloadSHA256) || !validSHA256(record.ScriptsSHA256) || !validSHA256(record.Source.Artifact.SHA256) || !validSHA256(record.Source.ManifestSHA256) || !validSHA256(record.Source.SignatureSHA256) {
		return false
	}
	if !reflect.DeepEqual(record.Source.Archive.Scripts, apkHistoricalSourceScripts()) || record.Source.Archive.MetadataSHA256 != apkHistoricalMetadataSHA256 || !validSHA256(record.Source.Archive.DependenciesSHA256) {
		return false
	}
	artifact := record.Source.Artifact
	if artifact.PackageName != "" && artifact.PackageName != "syswarden" || artifact.OS != "linux" || artifact.Architecture != "amd64" || artifact.Format != packageFormatAPK || artifact.Filename != "syswarden_4.10.4_x86_64.apk" || artifact.Size <= 0 || artifact.Size > maxPackageBytes {
		return false
	}
	cli, cliOK := nativeUpdateArchiveMember(record.Source.Archive, qualificationPackageCLIPath)
	core, coreOK := nativeUpdateArchiveMember(record.Source.Archive, nativeActivationCorePath)
	_, descriptor := nativeUpdateArchiveMember(record.Source.Archive, nativeActivationDescriptorPath)
	_, lock := nativeUpdateArchiveMember(record.Source.Archive, nativeCronWriterPath)
	return cliOK && coreOK && !descriptor && !lock && cli.SHA256 == original.Installed.CLI.SHA256 && core.SHA256 == original.Installed.Core.SHA256
}

var apkScriptRegistryV3 = regexp.MustCompile(`^3\.[0-9]+\.[0-9]+(-r[0-9]+)?$`)

// Both the stored file and the decoded archive have the consumer's original size limit.
func readAPKScriptRegistry(version string, limit int64, read func(string) ([]byte, error)) ([]byte, string, error) {
	const plain = "lib/apk/db/scripts.tar"
	stored, err := read(plain)
	compressed := err == errAPKLauncherLeafAbsent && apkScriptRegistryV3.MatchString(version)
	if compressed {
		stored, err = read(plain + ".gz")
	}
	if err != nil {
		return nil, "", err
	}
	if len(stored) == 0 || int64(len(stored)) > limit {
		return nil, "", errors.New("APK stored script database exceeds its bound")
	}
	digest := apkTransitionDigest(stored)
	if !compressed {
		return stored, digest, nil
	}
	input := bytes.NewReader(stored)
	stream, err := gzip.NewReader(input)
	if err != nil {
		return nil, "", err
	}
	stream.Multistream(false)
	content, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if err = errors.Join(err, stream.Close()); err != nil {
		return nil, "", err
	}
	if len(content) == 0 || int64(len(content)) > limit || input.Len() != 0 {
		return nil, "", errors.New("APK compressed script database exceeds its bound or contains trailing data")
	}
	if _, err := read(plain); err != errAPKLauncherLeafAbsent {
		return nil, "", errors.Join(errors.New("preferred APK script database absence changed"), err)
	}
	return content, digest, nil
}

func readAPKLiveScriptRegistry(ctx context.Context, root *os.Root, version string) ([]byte, string, error) {
	return readAPKScriptRegistry(version, maximumAPKInstalledDatabaseSize, func(name string) ([]byte, error) {
		_, data, err := apkLauncherReadFile(ctx, root, name, maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
		return data, err
	})
}

// apk_db_get_pkg indexes the first 20 bytes, even for SHA256. The native
// decoder pulls a prefix, tolerates extra bytes, and decodes a misplaced
// base64 padding character as zero. Treat every matching prefix as a possible
// writer; only the two canonical complete names below may supply evidence.
func apkScriptHashMatches(field string, digest []byte) bool {
	var raw []byte
	var err error
	switch {
	case len(field) >= 42 && (field[:2] == "X1" || field[:2] == "X2"):
		raw, err = hex.DecodeString(field[2:42])
	case len(field) >= 30 && (field[:2] == "Q1" || field[:2] == "Q2"):
		raw, err = base64.StdEncoding.DecodeString(strings.ReplaceAll(field[2:30], "=", "A"))
	default:
		return false
	}
	return err == nil && len(raw) >= 20 && bytes.Equal(raw[:20], digest)
}

func checkAPKScriptRegistration(records map[string]apkLauncherRegistration, selected apkLauncherRegistration) error {
	if !validAPKRetentionChecksum(selected.checksum) {
		return errors.New("APK historical script registration lacks a canonical native identity")
	}
	digest, _ := base64.StdEncoding.DecodeString(selected.checksum[2:])
	for name, record := range records {
		if name != selected.name && apkScriptHashMatches(record.checksum, digest) {
			return errors.New("APK historical script checksum has competing registered packages")
		}
	}
	return nil
}

// APK retains script bodies under checksum-qualified names. Match the checksum
// parsed by apk-tools, including aliases with another display name, so a second
// entry cannot replace the selected hook when the native database is loaded.
func attestAPKHistoricalInstalledScripts(raw []byte, selected apkLauncherRegistration, scripts []nativeUpdateScript) error {
	return checkAPKHistoricalScriptRegistry(raw, selected, scripts, "")
}

// A backup attests only its directory creator. With no expected creator the
// before image must contain no entry able to supply that action.
func checkAPKHistoricalScriptRegistry(raw []byte, selected apkLauncherRegistration, scripts []nativeUpdateScript, onlyAction string) error {
	if !validAPKRetentionChecksum(selected.checksum) {
		return errors.New("APK historical script checksum is invalid")
	}
	digest, _ := base64.StdEncoding.DecodeString(selected.checksum[2:])
	canonicalHex := "X1" + hex.EncodeToString(digest)
	display := selected.name + "-" + selected.version
	if len(raw) == 0 || len(raw) > maximumAPKInstalledDatabaseSize || len(raw)%512 != 0 {
		return errors.New("APK installed script database length is invalid")
	}
	expected := map[string]nativeUpdateScript{}
	for _, script := range scripts {
		action := strings.TrimPrefix(script.Name, ".")
		if onlyAction == "" || onlyAction == action {
			expected[action] = script
		}
	}
	if onlyAction != "" && scripts != nil {
		if _, ok := expected[onlyAction]; !ok {
			return errors.New("APK historical source lacks the required creator script")
		}
	}
	seen := map[string]bool{}
	reader := bytes.NewReader(raw)
	archive := tar.NewReader(reader)
	nextHeader := 0
	for count := 0; ; count++ {
		h, err := archive.Next()
		if errors.Is(err, io.EOF) {
			if len(raw)-reader.Len()-nextHeader < 1024 {
				return errors.New("APK installed script archive lacks its end markers")
			}
			break
		}
		if err != nil {
			return err
		}
		if count >= 16384 || h.Size < 0 || h.Size > maximumAPKInstalledDatabaseSize {
			return errors.New("APK installed script inventory exceeds its bound")
		}
		// Native registries store one ordinary header per action. Reject hidden
		// extension records whose name handling could differ between readers.
		headerEnd := len(raw) - reader.Len()
		if headerEnd != nextHeader+512 || string(raw[nextHeader+257:nextHeader+262]) != "ustar" || h.Format == tar.FormatGNU && raw[nextHeader+345] != 0 {
			return errors.New("APK installed script archive has ambiguous extended headers")
		}
		typeflag := raw[nextHeader+156]
		nextHeader = headerEnd + int((h.Size+511)/512)*512
		last := strings.LastIndexByte(h.Name, '.')
		if last <= 0 {
			continue
		}
		before := strings.LastIndexByte(h.Name[:last], '.')
		if before < 0 {
			continue
		}
		checksum, action := h.Name[before+1:last], h.Name[last+1:]
		if onlyAction != "" && onlyAction != action {
			continue
		}
		if !apkScriptHashMatches(checksum, digest) {
			if strings.HasPrefix(h.Name, display+".") {
				return errors.New("APK historical script has foreign native identity")
			}
			continue
		}
		want, ok := expected[action]
		if !ok || seen[action] || h.Name[:before] != display || checksum != selected.checksum && checksum != canonicalHex {
			return errors.New("APK historical installed script identity is ambiguous")
		}
		if typeflag != tar.TypeReg || h.Mode != 0755 || h.Uid != 0 || h.Gid != 0 || h.Linkname != "" || len(h.PAXRecords) != 0 || h.Size != want.Size {
			return errors.New("APK historical installed script metadata differs")
		}
		if h.Uname != "" && h.Uname != "root" || h.Gname != "" && h.Gname != "root" {
			return errors.New("APK historical installed script has a foreign owner name")
		}
		digest := sha256.New()
		if _, err := io.CopyN(digest, archive, h.Size); err != nil {
			return err
		}
		if hex.EncodeToString(digest.Sum(nil)) != want.SHA256 {
			return errors.New("APK historical installed script bytes differ from signed source")
		}
		seen[action] = true
	}
	if len(seen) != len(expected) {
		return errors.New("APK historical installed lifecycle script is missing")
	}
	if len(bytes.Trim(raw[len(raw)-reader.Len():], "\x00")) != 0 {
		return errors.New("APK installed scripts contain trailing foreign bytes")
	}
	return nil
}

func observeAPKHistoricalSource(ctx context.Context, host string, source nativeUpdateArtifactRecord, checksum string) (record apkHistoricalSourceRecord, result error) {
	if ctx == nil || ctx.Err() != nil || source.Version != "v4.10.4" || !validAPKRetentionChecksum(checksum) {
		return record, errors.New("historical APK source observation is incomplete")
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return record, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	database, raw, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return record, err
	}
	records, err := parseAPKLauncherRegistrations(raw)
	if err != nil {
		return record, err
	}
	selected, ok := records["syswarden"]
	if !ok || selected.version != "4.10.4" || selected.architecture != "x86_64" || selected.checksum != checksum || selected.flags != "" && selected.flags != "S" {
		return record, errors.New("historical APK source native registration differs from authenticated archive")
	}
	if _, exists := records["syswarden-base"]; exists {
		return record, errors.New("historical APK source has competing product identities")
	}
	var dependencies []string
	dependencyFields := 0
	for _, line := range strings.Split(selected.raw, "\n") {
		if value, ok := strings.CutPrefix(line, "D:"); ok {
			dependencyFields++
			dependencies = strings.Fields(value)
		}
	}
	sort.Strings(dependencies)
	dependencyBytes, err := apkExecutionJSON(dependencies)
	if err != nil || dependencyFields != 1 || apkTransitionDigest(dependencyBytes) != source.Archive.DependenciesSHA256 {
		return record, errors.New("historical APK installed dependency metadata differs from signed source")
	}
	if len(selected.entries) != len(source.Archive.Members) {
		return record, errors.New("historical APK source native payload inventory differs")
	}
	var payload []apkLauncherPayloadFile
	for _, member := range source.Archive.Members {
		if member.Mode < 0 || member.Mode > 07777 {
			return record, errors.New("historical APK payload permission bits exceed their bound")
		}
		native, ok := selected.entries[member.Path]
		kind := uint32(syscall.S_IFREG)
		if member.Kind == "directory" {
			kind = syscall.S_IFDIR
		}
		if !ok || native.mode != kind|uint32(member.Mode) {
			return record, errors.New("historical APK native payload permissions differ")
		}
		if member.Kind == "directory" {
			continue
		}
		for name, other := range records {
			if name != selected.name {
				if _, owns := other.entries[member.Path]; owns {
					return record, errors.New("historical APK payload has competing native ownership")
				}
			}
		}
		var actual apkLauncherPayloadFile
		switch member.Kind {
		case "file":
			actual, _, err = apkLauncherReadFile(ctx, root, member.Path, member.Size, syscall.S_IFREG|uint32(member.Mode), false)
			if err != nil || actual.SHA256 != member.SHA256 || actual.Identity.Size != member.Size {
				return record, errors.Join(errors.New("historical APK immutable source bytes differ"), err)
			}
			held, err := root.OpenFile(member.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return record, err
			}
			opened, statErr := held.Stat()
			count, attributeErr := unix.Flistxattr(int(held.Fd()), nil)
			closeErr := held.Close()
			if statErr != nil || attributeErr != nil || closeErr != nil || count != 0 {
				return record, errors.Join(errors.New("historical APK preserves extended source metadata for separate recovery"), statErr, attributeErr, closeErr)
			}
			normalized, err := normalizeHistoricalNativeObservation(ctx, filepath.Join(host, member.Path), nativeActivationRuntimeFile{apkTransitionStat(opened.Sys().(*syscall.Stat_t)), actual.SHA256})
			if err != nil || normalized.Identity != actual.Identity {
				return record, errors.Join(errors.New("historical APK source inode changed during extended metadata check"), err)
			}
		case "symlink":
			// Administrator aliases are independently captured and preserved by the
			// existing launcher plan. Authenticate their original native ownership here.
			nativeDigest := sha1.Sum(nil) // #nosec G401 -- Native registration consistency only.
			strong := sha256.Sum256(nil)
			actual = apkLauncherPayloadFile{Path: member.Path, NativeSHA1: "Q1" + base64.StdEncoding.EncodeToString(nativeDigest[:]), NativeSHA256160: "Q1" + base64.StdEncoding.EncodeToString(strong[:20])}
		default:
			return record, errors.New("historical APK source payload type is unsupported")
		}
		want := actual.NativeSHA1
		if selected.flags == "S" {
			want = actual.NativeSHA256160
		}
		if !native.checksumSeen || native.checksum != want {
			return record, errors.New("historical APK native file checksum differs from signed source")
		}
		if member.Kind == "file" {
			payload = append(payload, actual)
		}
	}
	if err := checkAPKScriptRegistration(records, selected); err != nil {
		return record, err
	}
	scriptBytes, scriptsSHA256, err := readAPKLiveScriptRegistry(ctx, root, records["apk-tools"].version)
	if err != nil {
		return record, err
	}
	if err := attestAPKHistoricalInstalledScripts(scriptBytes, selected, source.Archive.Scripts); err != nil {
		return record, err
	}
	current, _, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, false)
	if err != nil || current != database {
		return record, errors.Join(errors.New("historical APK database changed during source observation"), err)
	}
	raw, err = apkExecutionJSON(payload)
	if err != nil {
		return record, err
	}
	record = apkHistoricalSourceRecord{apkHistoricalSourceContract, source, checksum, apkTransitionDigest([]byte(selected.raw)), apkTransitionDigest(raw), scriptsSHA256}
	return record, ctx.Err()
}

func historicalAPKSourceTarget(installer string) (packageTarget, error) {
	name, err := packageFilenameForName("v4.10.4", packageFormatAPK, "amd64", "syswarden")
	if err != nil {
		return packageTarget{}, err
	}
	if installer != "/sbin/apk" && installer != "/usr/sbin/apk" {
		return packageTarget{}, errors.New("historical APK source manager is unsupported")
	}
	return packageTarget{packageName: "syswarden", os: "linux", architecture: "amd64", format: packageFormatAPK, filename: name, installer: installer}, nil
}

// Keep private source roots separate from installed product state. Review only
// opens and validates them; retained bytes originate in an authenticated bundle.
func historicalAPKSourcePath(directory *pinnedServiceDirectory) string {
	return filepath.Join(directory.file.Name(), "historical-source")
}

func sameAPKScriptChecksum(a, b string) bool {
	decode := func(value string) []byte {
		if len(value) < 2 {
			return nil
		}
		var raw []byte
		var err error
		switch value[:2] {
		case "Q1":
			raw, err = base64.StdEncoding.DecodeString(value[2:])
		case "X1":
			raw, err = hex.DecodeString(value[2:])
		default:
			return nil
		}
		if err != nil || len(raw) != 20 {
			return nil
		}
		return raw
	}
	x, y := decode(a), decode(b)
	return x != nil && y != nil && bytes.Equal(x, y)
}

func sameAPKHistoricalSource(a, b *apkHistoricalSourceRecord) bool {
	left, err := apkExecutionJSON(a)
	if err != nil {
		return false
	}
	right, err := apkExecutionJSON(b)
	return err == nil && bytes.Equal(left, right)
}
