//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// Parsed archive results can be reused only while the exact authenticated bytes,
// named inodes and complete directory membership remain under original custody.
// This guard is local to one non-executing review and never survives Close.
type apkReviewFile struct {
	file     *os.File
	identity qualificationFileIdentity
	digest   string
}

type apkReviewDirectory struct {
	directory  *pinnedServiceDirectory
	files      map[string]apkReviewFile
	historical bool
}

type apkReviewCustody struct {
	prepared *verifiedPreparedAPKTransition
	main     apkReviewDirectory
	source   *apkReviewDirectory
}

func (directory *apkReviewDirectory) capture(ctx context.Context, name, digest string, maximum int64, original *os.File) error {
	if !validSHA256(digest) {
		return errors.New("APK review evidence has no authenticated digest")
	}
	file, identity, err := openQualificationBundleFile(directory.directory.root, name, maximum, os.Geteuid())
	if err != nil {
		return err
	}
	entry := apkReviewFile{file, identity, digest}
	directory.files[name] = entry
	if int64(identity.gid) != int64(os.Getegid()) {
		return errors.New("APK review evidence group changed")
	}
	if original != nil {
		before, err := original.Stat()
		after, statErr := file.Stat()
		if err != nil || statErr != nil || !os.SameFile(before, after) {
			return errors.Join(errors.New("APK review evidence no longer names its authenticated descriptor"), err, statErr)
		}
	}
	return directory.checkFile(ctx, name, entry)
}

func (directory *apkReviewDirectory) checkFile(ctx context.Context, name string, entry apkReviewFile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := revalidateQualificationBundleFile(directory.directory.root, entry.file, name, entry.identity, os.Geteuid()); err != nil {
		return err
	}
	hash := sha256.New()
	var total int64
	reader := &nativeHeaderReader{reader: io.NewSectionReader(entry.file, 0, entry.identity.size), ctx: ctx, limit: entry.identity.size, total: &total}
	count, err := io.Copy(hash, reader)
	if err != nil || count != entry.identity.size || hex.EncodeToString(hash.Sum(nil)) != entry.digest {
		return errors.Join(errors.New("APK retained review bytes changed"), err)
	}
	return revalidateQualificationBundleFile(directory.directory.root, entry.file, name, entry.identity, os.Geteuid())
}

func (directory *apkReviewDirectory) membership() error {
	file, err := directory.directory.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(11)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 9 {
		return errors.Join(errors.New("APK retained review membership exceeds its bound"), readErr, closeErr)
	}
	want := len(directory.files)
	if directory.historical {
		want++
	}
	if len(names) != want {
		return errors.New("APK retained review membership changed")
	}
	for _, name := range names {
		if name == "historical-source" && directory.historical {
			continue
		}
		if _, ok := directory.files[name]; !ok {
			return errors.New("APK retained review contains foreign evidence")
		}
	}
	return nil
}

func (custody *apkReviewCustody) directories() []*apkReviewDirectory {
	result := []*apkReviewDirectory{&custody.main}
	if custody.source != nil {
		result = append(result, custody.source)
	}
	return result
}

func (custody *apkReviewCustody) Close() error {
	if custody == nil {
		return nil
	}
	var result error
	for _, directory := range custody.directories() {
		for _, entry := range directory.files {
			result = errors.Join(result, entry.file.Close())
		}
	}
	if custody.source != nil {
		result = errors.Join(result, closeAPKExecutionDirectory(custody.source.directory))
	}
	return result
}

func captureAPKReviewCustody(ctx context.Context, prepared *verifiedPreparedAPKTransition) (returned *apkReviewCustody, result error) {
	if ctx == nil || prepared == nil || prepared.closed || !prepared.locked {
		return nil, errors.New("APK review requires continuously retained preparation custody")
	}
	custody := &apkReviewCustody{prepared: prepared, main: apkReviewDirectory{directory: prepared.directory, files: map[string]apkReviewFile{}, historical: prepared.plan.HistoricalSource != nil}}
	defer func() {
		if returned == nil {
			result = errors.Join(result, custody.Close())
		}
	}()
	plan := prepared.plan
	marker := []byte("{\"schema\":\"" + plan.Schema + "\",\"state\":\"prepared-only\",\"plan_sha256\":\"" + prepared.digest + "\"}\n")
	controls := []struct {
		name, digest string
		maximum      int64
	}{
		{"plan.json", prepared.digest, 1 << 20},
		{"prepared.json", apkTransitionDigest(marker), 1024},
		{updateManifestAssetName, plan.ManifestSHA256, maxManifestBytes},
		{updateManifestSignatureAssetName, plan.SignatureSHA256, maxSignatureAssetBytes},
		{"host-snapshot.json", plan.HostSnapshotSHA256, 2 * maximumAPKTransitionSnapshotBytes},
		{"native-effects.json", plan.EffectPlanSHA256, 1 << 20},
	}
	for _, entry := range controls {
		if err := custody.main.capture(ctx, entry.name, entry.digest, entry.maximum, nil); err != nil {
			return nil, err
		}
	}
	if err := custody.main.capture(ctx, plan.Artifact.Filename, plan.Artifact.SHA256, plan.Artifact.Size, prepared.candidate.file); err != nil {
		return nil, err
	}
	if _, err := prepared.directory.root.Lstat("approval.json"); err == nil {
		if err := custody.main.capture(ctx, "approval.json", apkTransitionDigest(apkPreparationReviewBytes(prepared)), 1024, nil); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if plan.HistoricalSource != nil {
		source := prepared.candidate.historicalSource
		if source == nil || source.closed || !sameAPKHistoricalSource(plan.HistoricalSource, &source.record) {
			return nil, errors.New("APK review lost authenticated historical source")
		}
		directory, err := openExistingPinnedServiceDirectory(historicalAPKSourcePath(prepared.directory))
		if err != nil {
			return nil, err
		}
		custody.source = &apkReviewDirectory{directory: directory, files: map[string]apkReviewFile{}}
		original, originalErr := source.bundle.Stat(".")
		current, currentErr := directory.file.Stat()
		if originalErr != nil || currentErr != nil || !os.SameFile(original, current) {
			return nil, errors.Join(errors.New("APK review historical source directory changed"), originalErr, currentErr)
		}
		record := source.record.Source
		for _, entry := range []struct {
			name, digest string
			maximum      int64
		}{
			{updateManifestAssetName, record.ManifestSHA256, maxManifestBytes},
			{updateManifestSignatureAssetName, record.SignatureSHA256, maxSignatureAssetBytes},
			{record.Artifact.Filename, record.Artifact.SHA256, record.Artifact.Size},
		} {
			if err := custody.source.capture(ctx, entry.name, entry.digest, entry.maximum, source.files[entry.name]); err != nil {
				return nil, err
			}
		}
	}
	if err := custody.revalidateBytes(ctx); err != nil {
		return nil, err
	}
	return custody, nil
}

func (custody *apkReviewCustody) revalidateBytes(ctx context.Context) error {
	if ctx == nil || custody == nil || custody.prepared == nil || custody.prepared.closed || !custody.prepared.locked {
		return errors.New("APK review lost preparation custody")
	}
	prepared := custody.prepared
	if err := errors.Join(ctx.Err(), attestRetainedDirectoryParent(prepared.services.root, prepared.parent, false)); err != nil {
		return err
	}
	for _, directory := range custody.directories() {
		if err := directory.membership(); err != nil {
			return err
		}
		names := make([]string, 0, len(directory.files))
		for name := range directory.files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := directory.checkFile(ctx, name, directory.files[name]); err != nil {
				return err
			}
		}
	}
	// Recheck every directory and named leaf after all hashing, so a replacement
	// in an earlier member cannot be hidden by the time spent hashing a later one.
	for _, directory := range custody.directories() {
		if err := attestRetainedDirectoryParent(directory.directory.file.Name(), directory.directory, false); err != nil {
			return err
		}
		if err := directory.membership(); err != nil {
			return err
		}
		for name, entry := range directory.files {
			if err := revalidateQualificationBundleFile(directory.directory.root, entry.file, name, entry.identity, os.Geteuid()); err != nil {
				return err
			}
		}
	}
	return errors.Join(ctx.Err(), attestRetainedDirectoryParent(prepared.services.root, prepared.parent, false))
}

func (custody *apkReviewCustody) revalidateAuthority(ctx context.Context) error {
	if err := custody.revalidateBytes(ctx); err != nil {
		return err
	}
	prepared := custody.prepared
	candidate := prepared.candidate
	if _, err := verifySignedManifest(candidate.manifest, candidate.signature, candidate.version, candidate.keys); err != nil {
		return err
	}
	// Native verification observes the current native trust roots. It cannot be
	// replaced by a remembered successful invocation, even for identical bytes.
	if err := prepared.services.verifyNative(ctx, candidate); err != nil {
		return err
	}
	if source := candidate.historicalSource; source != nil {
		record := source.record.Source
		manifest, err := readAPKTransitionBytes(custody.source.directory, updateManifestAssetName, maxManifestBytes)
		if err != nil {
			return err
		}
		signature, err := readAPKTransitionBytes(custody.source.directory, updateManifestSignatureAssetName, maxSignatureAssetBytes)
		if err != nil {
			return err
		}
		if _, err := verifySignedManifest(manifest, signature, record.Version, candidate.keys); err != nil {
			return err
		}
		target, err := historicalAPKSourceTarget(candidate.target.installer)
		if err != nil {
			return err
		}
		cli, ok := nativeUpdateArchiveMember(record.Archive, qualificationPackageCLIPath)
		if !ok {
			return errors.New("APK review historical source CLI disappeared")
		}
		native := authenticatedAPKCandidate{target: target, version: record.Version, artifact: record.Artifact, file: source.files[record.Artifact.Filename], path: filepath.Join(custody.source.directory.file.Name(), record.Artifact.Filename), manifest: manifest, signature: signature, cliSHA256: cli.SHA256, offline: true, uid: os.Geteuid(), keys: candidate.keys}
		if err := prepared.services.verifyNative(ctx, native); err != nil {
			return err
		}
		if err := source.Revalidate(ctx, true); err != nil {
			return err
		}
	}
	if err := prepared.Revalidate(ctx); err != nil {
		return err
	}
	return custody.revalidateBytes(ctx)
}

func reviewAPKTransitionExecution(ctx context.Context, digest string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, factory apkExecutionBoundaryFactory) (_ *APKTransitionExecutionReview, result error) {
	if ctx == nil || factory == nil {
		return nil, errors.New("APK review requires context and qualified planning authority")
	}
	prepared, err := openVerifiedPreparedAPKTransition(ctx, digest, keys, attest, services)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, prepared.Close()) }()
	custody, err := captureAPKReviewCustody(ctx, prepared)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, custody.Close()) }()
	if err := recordAPKPreparationReview(prepared); err != nil {
		return nil, err
	}
	if _, exists := custody.main.files["approval.json"]; !exists {
		if err := custody.main.capture(ctx, "approval.json", apkTransitionDigest(apkPreparationReviewBytes(prepared)), 1024, nil); err != nil {
			return nil, err
		}
	}
	if err := custody.revalidateAuthority(ctx); err != nil {
		return nil, err
	}
	return planRetainedAPKTransitionExecution(ctx, prepared, factory, custody.revalidateBytes)
}
