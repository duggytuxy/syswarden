//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// Only the Debian update and repair inventory uses this additional read budget.
// All files retain the historical content fingerprint. Unmarked files share
// the original general inventory budget.
type nativeDEBFeedObservation struct {
	reader     *nativeOpenRCRead
	ipv4, ipv6 nativeFeedReadBudget
}

type nativeFeedReadBudget struct {
	bytes     int64
	snapshots int
}

const (
	nativeFeedDirectory          = "etc/syswarden/lists"
	maximumNativeFeedFamilyBytes = (1 + MaximumGeneratedFeedSnapshots) * MaximumGeneratedFeedBytes
)

func (o *nativeDEBFeedObservation) observe(ctx context.Context, name string) (result error) {
	r := o.reader
	basename := path.Base(name)
	base, address, snapshot := strings.Cut(strings.TrimPrefix(basename, "."), ".syswarden-snapshot-")
	if path.Dir(name) != nativeFeedDirectory || !IsGeneratedFeedArtifactName(basename) {
		return r.observeTreeFile(ctx, name)
	}
	var budget *nativeFeedReadBudget
	switch base {
	case "syswarden_threatintel.ipv4":
		budget = &o.ipv4
	case "syswarden_threatintel.ipv6":
		budget = &o.ipv6
	default:
		return r.observeTreeFile(ctx, name)
	}
	before, parent, err := r.entry(name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.trusted(before, false, false) || before.Mode().Perm() != 0600 {
		return r.observeTreeFile(ctx, name)
	}
	file, err := parent.OpenFile(basename, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !sameWireGuardDefinitionIdentity(before, opened) {
		return errors.Join(errors.New("Debian feed changed while opening"), err)
	}
	// An absent producer mark cannot transfer any file out of the ordinary
	// administrator budget. A present mark is verified against the complete
	// SHA-256 and original creation identity before the separate charge.
	_, markerErr := unix.Fgetxattr(int(file.Fd()), generatedFeedOriginAttribute, nil)
	if errors.Is(markerErr, unix.ENODATA) || errors.Is(markerErr, unix.ENOTSUP) {
		return r.observeTreeFile(ctx, name)
	}
	if markerErr != nil {
		return markerErr
	}
	if before.Size() > MaximumGeneratedFeedBytes || budget.bytes+before.Size() > maximumNativeFeedFamilyBytes ||
		snapshot && budget.snapshots >= MaximumGeneratedFeedSnapshots {
		return errors.New("Debian feed exceeds its publisher's file or inventory bounds")
	}
	sum, err := hashNativeObservedFile(ctx, file, before.Size())
	if err != nil {
		return err
	}
	digest := hex.EncodeToString(sum[:])
	if snapshot && address != digest {
		return errors.New("Debian snapshot does not match its content address")
	}
	proven, err := HasGeneratedFeedArtifactOrigin(file, basename, sum)
	if err != nil || !proven {
		return errors.Join(errors.New("Debian feed lacks its original inode and content evidence"), err)
	}
	after, statErr := file.Stat()
	named, nameErr := parent.Lstat(basename)
	if statErr != nil || nameErr != nil || !sameWireGuardDefinitionIdentity(before, after) || !sameWireGuardDefinitionIdentity(before, named) {
		return errors.Join(errors.New("Debian feed changed during observation"), statErr, nameErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.proofs[name] = nativeOpenRCProof{identity: named, contentSHA256: digest}
	budget.bytes += before.Size()
	if snapshot {
		budget.snapshots++
	}
	return nil
}

func hashNativeObservedFile(ctx context.Context, file *os.File, size int64) ([sha256.Size]byte, error) {
	h := sha256.New()
	count, err := io.Copy(h, io.LimitReader(nativeObservationHashReader{ctx, file}, size+1))
	if err != nil || count != size {
		return [sha256.Size]byte{}, errors.Join(errors.New("native preservation file changed during capture"), err)
	}
	return [sha256.Size]byte(h.Sum(nil)), ctx.Err()
}

type nativeObservationHashReader struct {
	ctx    context.Context
	source io.Reader
}

func (r nativeObservationHashReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}
