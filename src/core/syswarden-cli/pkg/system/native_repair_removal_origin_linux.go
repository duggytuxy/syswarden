//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

// This index selects a closed repair by the installed CLI's filesystem
// generation. Its contents alone confer no authority over the installation.
const debRepairOrigins = "/var/backups/syswarden-deb-repair-origins-v2"

type debRepairOriginIndex struct {
	Execution  string `json:"execution_sha256"`
	Package    string `json:"package"`
	Generation string `json:"cli_generation_sha256"`
}

func publishDEBRepairIndex(digest, name, generation string) (result error) {
	if !validSHA256(digest) || !validSHA256(generation) || !validNativeProductPackageName(name) {
		return errors.New("invalid Debian repair index")
	}
	d, err := debFinishRootAt(debRepairOrigins, true)
	if errors.Is(err, os.ErrExist) {
		d, err = debFinishRootAt(debRepairOrigins, false)
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	raw, err := apkExecutionJSON(debRepairOriginIndex{digest, name, generation})
	if err != nil {
		return err
	}
	return publishBoundedHookDirectoryRecord(d, generation+".json", raw, 4096, true)
}

// A missing index selects the fresh-install reader. An existing malformed
// index, journal or package must fail without trying another authority.
func readDEBRepairIndex(name string) (_ *debRepairOriginIndex, result error) {
	if _, err := os.Lstat(debRepairOrigins); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	d, err := debFinishRootAt(debRepairOrigins, false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	cli, err := os.OpenFile("/"+qualificationPackageCLIPath, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, cli.Close()) }()
	gen, err := debFinishFileGeneration(cli)
	if err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(gen)
	if err != nil {
		return nil, err
	}
	key := apkTransitionDigest(raw)
	filename := key + ".json"
	if _, err := d.root.Lstat(filename); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	b, err := readAPKTransitionBytes(d, filename, 4096)
	if err != nil {
		return nil, err
	}
	var index debRepairOriginIndex
	if err := decodeAPKTransitionJSON(b, &index); err != nil {
		return nil, err
	}
	if !validSHA256(index.Execution) || index.Generation != key || index.Package != name {
		return nil, errors.New("Debian repair index differs from the selected generation")
	}
	return &index, nil
}

func readDEBRepairedInstallation(ctx context.Context, index debRepairOriginIndex) (_ nativeDEBFinishOrigin, result error) {
	var empty nativeDEBFinishOrigin
	root, err := openNativeUpdateRoot(false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	repairs, err := openNativeRepairRoot(false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(repairs)) }()
	d, preparation, _, execution, err := loadNativeRepairExecution(ctx, root, index.Execution)
	if err != nil {
		return empty, err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(d), closeAPKExecutionDirectory(preparation))
	}()
	if execution.Schema != nativeRepairReceiptExecutionSchema || execution.Source.PackageName != index.Package {
		return empty, errors.New("the selected repair cannot provide a removal receipt")
	}
	if err := config.VerifyClosedDEBRepair(ctx, d.root, index.Execution); err != nil {
		return empty, err
	}
	_, completed, _, err := inspectNativeRepairPositiveRecords(ctx, d, index.Execution, execution)
	if err != nil {
		return empty, err
	}
	if completed.Receipt == nil || completed.Receipt.CLIGenerationSHA256 != index.Generation {
		return empty, errors.New("Debian repair index differs from its closed original transaction")
	}
	var closure nativeRepairTerminalClosed
	closed, err := nativeUpdateRead(d, "terminal-closed.json", &closure)
	if err != nil {
		return empty, err
	}
	record, err := readAPKTransitionBytes(d, "native-result.json", maxNativeUpdateRecordBytes)
	if err != nil || closure.Records["native-result.json"] != apkTransitionDigest(record) {
		return empty, errors.Join(errors.New("repair closure does not bind the original result"), err)
	}
	artifact := execution.Source.Origin.Artifact
	spec, archive, err := openDEBInstallBundle(ctx, filepath.Dir(nativeRepairOriginalArchivePath(execution.Source)), index.Package, artifact.Version, nil)
	if err != nil {
		return empty, err
	}
	if spec.Artifact != artifact.Artifact || spec.Manifest != artifact.ManifestSHA256 || spec.Signature != artifact.SignatureSHA256 {
		return empty, errors.New("signed Debian repair bundle differs from its closed origin")
	}
	if err := debInstallRegistration(ctx, index.Package, "revalidate", archive.identity.version); err != nil {
		return empty, err
	}
	list, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--listfiles", index.Package)
	if err != nil {
		return empty, err
	}
	if err := validateNativeRepairInstalledPaths(list, archive); err != nil {
		return empty, err
	}
	items, err := debInstallMembers(archive, index.Package)
	if err != nil {
		return empty, err
	}
	inventory := nativeUpdateDEBCandidateGeneration{name: index.Package, archive: archive, members: append(items, nativeUpdateMember{Path: ".", Kind: "parent"})}
	objects, err := inventory.observe(ctx, "/")
	if err != nil {
		return empty, err
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	current, err := debRepairedReceipt(backend.origin, objects, spec.Artifact.SHA256)
	if err != nil || *current != *completed.Receipt {
		return empty, errors.Join(errors.New("installed Debian objects differ from the original repair receipt"), err)
	}
	if err := config.VerifyClosedDEBRepair(ctx, d.root, index.Execution); err != nil {
		return empty, err
	}
	last, err := readAPKTransitionBytes(d, "terminal-closed.json", maxNativeUpdateRecordBytes)
	if err != nil || !bytes.Equal(closed, last) {
		return empty, errors.Join(errors.New("Debian repair closure changed during admission"), err)
	}
	origin := debFinishOriginFor(spec, archive, objects, apkTransitionDigest(closed))
	origin.RepairExecutionSHA256 = index.Execution
	return origin, ctx.Err()
}
