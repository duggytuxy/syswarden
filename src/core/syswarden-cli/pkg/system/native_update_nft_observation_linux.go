//go:build linux

package system

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"strings"

	"syswarden-cli/pkg/nftpublication"

	"golang.org/x/sys/unix"
)

func (o *nativeDEBFeedObservation) observeAdministratorFile(ctx context.Context, name string) error {
	if "/"+name == nftpublication.PolicyPath {
		return o.reader.observePublishedNFTPolicy(ctx, name)
	}
	return o.observe(ctx, name)
}

// The sorted inventory already observed the writer receipt in the same directory.
// This extension to the preservation read budget grants no ownership or mutation
// authority. The existing fingerprint includes both original files independently.
func (r *nativeOpenRCRead) observePublishedNFTPolicy(ctx context.Context, name string) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if name != strings.TrimPrefix(nftpublication.PolicyPath, "/") {
		return errors.New("invalid native firewall observation path")
	}
	receipt := r.proofs[path.Join(path.Dir(name), nftpublication.ReceiptName)]
	if receipt.identity == nil || !r.trusted(receipt.identity, false, false) || receipt.identity.Mode().Perm() != 0600 ||
		receipt.identity.Size() > nftpublication.MaximumReceiptBytes {
		return r.observeTreeFile(ctx, name)
	}
	binding, err := nftpublication.Decode([]byte(receipt.content))
	if err != nil {
		return r.observeTreeFile(ctx, name)
	}
	original, parent, err := r.entry(name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	if !r.trusted(original, false, false) || original.Mode().Perm() != 0600 {
		return r.observeTreeFile(ctx, name)
	}
	if original.Size() <= 0 || original.Size() > nftpublication.MaximumSourceBytes {
		return r.observeTreeFile(ctx, name)
	}
	checkReceipt := func() error {
		named, err := parent.Lstat(nftpublication.ReceiptName)
		if err != nil || !sameWireGuardDefinitionIdentity(receipt.identity, named) {
			return errors.Join(errors.New("native firewall writer receipt changed during observation"), err)
		}
		return nil
	}
	if err := checkReceipt(); err != nil {
		return err
	}
	basename := path.Base(name)
	file, err := parent.OpenFile(basename, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !sameWireGuardDefinitionIdentity(original, opened) {
		return errors.Join(errors.New("native firewall policy changed while opening"), err)
	}
	sum, err := hashNativeObservedFile(ctx, file, original.Size())
	if err != nil {
		return err
	}
	after, statErr := file.Stat()
	named, nameErr := parent.Lstat(basename)
	if nameErr != nil || statErr != nil || !sameWireGuardDefinitionIdentity(original, after) || !sameWireGuardDefinitionIdentity(original, named) {
		return errors.Join(errors.New("native firewall policy changed during observation"), statErr, nameErr)
	}
	if err := checkReceipt(); err != nil {
		return err
	}
	digest := hex.EncodeToString(sum[:])
	if digest != binding.SourceSHA256 {
		// Small unbound administrator files retain their original general budget.
		return r.observeTreeFile(ctx, name)
	}
	r.proofs[name] = nativeOpenRCProof{identity: named, contentSHA256: digest}
	return ctx.Err()
}
