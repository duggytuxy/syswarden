//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
)

// Source path observations are read-only. Every destination write below uses
// a retained child of the original archival journal, never a reopened path.
func retainAPKRemovalProducerPayload(ctx context.Context, host string, journal *apkRemovalKeeperJournal) (_ *apkOriginalPayloadCustody, retainedBin *pinnedServiceDirectory, result error) {
	if ctx == nil || journal == nil {
		return nil, nil, errors.New("APK archival runtime requires retained destination custody")
	}
	if err := journal.checkDirectories(ctx); err != nil {
		return nil, nil, err
	}
	proposal, digest := journal.record.OriginalPayload, journal.record.OriginalPayloadSHA256
	raw, err := apkExecutionJSON(proposal)
	if err != nil || apkTransitionDigest(raw) != digest {
		return nil, nil, errors.Join(errors.New("APK archival runtime proposal differs"), err)
	}
	expected, err := apkOriginalExpected(proposal)
	if err != nil {
		return nil, nil, err
	}
	current, err := captureAPKOriginalPayloadProposalAt(ctx, host)
	if err != nil || !reflect.DeepEqual(current, proposal) {
		return nil, nil, errors.Join(errors.New("APK archival runtime source changed"), err)
	}
	source, err := openExistingPinnedServiceDirectory(filepath.Join(host, "opt/syswarden"))
	if err != nil {
		return nil, nil, err
	}
	defer func() { result = errors.Join(result, source.file.Close(), source.root.Close()) }()
	sourceBin, err := source.root.OpenRoot("bin")
	if err != nil {
		return nil, nil, err
	}
	defer func() { result = errors.Join(result, sourceBin.Close()) }()
	executionPath := filepath.Join(journal.path, apkRemovalKeeperPayloadDirectory)
	execution, err := openAPKRemovalProducerChild(ctx, journal.directory, apkRemovalKeeperPayloadDirectory, true)
	if err != nil {
		return nil, nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			result = errors.Join(result, execution.file.Close(), execution.root.Close())
		}
	}()
	// The old ancestry checker is retained only as a read-only check. Its final
	// observed directory must match the already owned destination descriptor.
	ancestry, err := pinAPKOriginalAncestry(executionPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !transferred {
			result = errors.Join(result, closeAPKOriginalAncestry(ancestry))
		}
	}()
	a, e1 := execution.file.Stat()
	b, e2 := ancestry[len(ancestry)-1].root.Stat(".")
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return nil, nil, errors.Join(errors.New("APK archival runtime ancestry differs from held destination"), e1, e2)
	}
	saved, err := openAPKRemovalProducerChild(ctx, execution, "original-runtime", true)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !transferred {
			result = errors.Join(result, saved.file.Close(), saved.root.Close())
		}
	}()
	// Only the just-created retained directory receives its fixed evidence
	// mode. No existing named directory is repaired or adopted.
	if err := saved.file.Chmod(0750); err != nil { // #nosec G302 -- [0750] Preserve group traversal on the archived runtime root without granting other access.
		return nil, nil, err
	}
	bin, err := openAPKRemovalProducerChild(ctx, saved, "bin", true)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !transferred {
			result = errors.Join(result, bin.file.Close(), bin.root.Close())
		}
	}()
	if err := bin.file.Chmod(0750); err != nil { // #nosec G302 -- [0750] Preserve group traversal on the archived bin directory without granting other access.
		return nil, nil, err
	}
	for _, entry := range proposal.Files {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		mode := os.FileMode(0750)
		src, dst, name := source.root, saved.root, entry.Path
		if strings.HasPrefix(name, "bin/") {
			src, dst, name = sourceBin, bin.root, strings.TrimPrefix(name, "bin/")
		} else if name == "signatures.json" {
			mode = 0640
		} else if name == "activation-contract-v1.json" {
			mode = 0644
		}
		if err := copyAPKRemovalProducerFile(ctx, src, dst, name, mode, entry.SHA256); err != nil {
			return nil, nil, err
		}
	}
	if err := errors.Join(bin.sync(), saved.sync(), execution.sync(), journal.directory.sync()); err != nil {
		return nil, nil, err
	}
	snapshot, err := inspectStandalonePayload(saved, expected)
	if err != nil || snapshot.digest != proposal.PayloadSHA256 {
		return nil, nil, errors.Join(errors.New("APK archival runtime copy did not verify"), err)
	}
	var immutable apkOriginalPayloadProposal
	if err := decodeAPKTransitionJSON(raw, &immutable); err != nil {
		return nil, nil, err
	}
	custody := &apkOriginalPayloadCustody{ancestry: ancestry, hostRoot: host, executionPath: executionPath, proposal: &immutable, proposalSHA256: digest, saved: saved, execution: execution, snapshot: snapshot}
	if err := custody.RevalidateSource(ctx); err != nil {
		return nil, nil, err
	}
	if err := custody.RevalidateRetained(ctx); err != nil {
		return nil, nil, err
	}
	var retained []apkOriginalPayloadEntry
	for name, digest := range snapshot.content {
		retained = append(retained, apkOriginalPayloadEntry{Path: name, Identity: apkOriginalIdentity(snapshot.files[name]), SHA256: string(digest)})
	}
	sort.Slice(retained, func(i, j int) bool { return retained[i].Path < retained[j].Path })
	receipt, err := apkExecutionJSON(apkOriginalPayloadRecord{Schema: apkOriginalPayloadSchema, ProposalSHA256: digest, PayloadSHA256: snapshot.digest, Parent: apkOriginalIdentity(snapshot.directory), Files: retained})
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !transferred {
			result = errors.Join(result, custody.closeReceiptWatch())
		}
	}()
	if err := custody.publishReceipt(receipt); err != nil {
		return nil, nil, err
	}
	if err := custody.RevalidateRetained(ctx); err != nil {
		return nil, nil, err
	}
	if err := attestRetainedDirectoryParent(filepath.Join(executionPath, "original-runtime/bin"), bin, false); err != nil {
		return nil, nil, err
	}
	if err := journal.checkDirectories(ctx); err != nil {
		return nil, nil, err
	}
	transferred = true
	return custody, bin, nil
}

func copyAPKRemovalProducerFile(ctx context.Context, source, destination *os.Root, name string, mode os.FileMode, expected string) (result error) {
	if ctx == nil || ctx.Err() != nil || name == "" || filepath.Base(name) != name {
		return errors.New("APK archival copy requires a live context and exact retained leaf")
	}
	input, err := source.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, input.Close()) }()
	before, digest, err := hashStandalonePayload(input, mode)
	if err != nil || digest != expected {
		return errors.Join(errors.New("APK archival source file differs"), err)
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return err
	}
	output, err := destination.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	count, copyErr := io.Copy(output, io.LimitReader(input, maximumStandalonePayloadBytes+1))
	result = errors.Join(copyErr, output.Chmod(mode), output.Sync(), output.Close())
	if result != nil || count != before.size {
		return errors.Join(errors.New("APK archival file copy is incomplete"), result)
	}
	after, err := input.Stat()
	actual, identityErr := exactRemovalArtifactIdentity(after)
	if err != nil || identityErr != nil || actual != before {
		return errors.Join(errors.New("APK archival source changed during copy"), err, identityErr)
	}
	return ctx.Err()
}
