//go:build linux && amd64

package system

import (
	"context"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// Real descriptor, lease, chmod and fsync operations exercise the finite
// mechanics. No fixture manufactures keeper, approval or journal authority.
func TestAPKSettledPrefixRestoresOnlyActualCommittedImages(t *testing.T) {
	for _, count := range []int{1, 2, 3} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			f, images := retainedRemovalConsumerFixture(t)
			var originals [3]nativeActivationRuntimeFile
			for i, a := range images {
				originals[i] = a.image.original
				if i < count {
					if err := a.commitRetainingLease(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := observeAPKSettledPrefixImages(t.Context(), f.scanner, images, originals, count, -1, "begin"); err != nil {
				t.Fatal(err)
			}
			for index := count - 1; index >= 0; index-- {
				if _, err := observeAPKSettledPrefixImages(t.Context(), f.scanner, images, originals, count, index, "before-restore"); err != nil {
					t.Fatal(err)
				}
				if err := images[index].restoreRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
				if _, err := observeAPKSettledPrefixImages(t.Context(), f.scanner, images, originals, count, index, "after-restore"); err != nil {
					t.Fatal(err)
				}
			}
			observed, err := observeAPKSettledPrefixImages(t.Context(), f.scanner, images, originals, count, -1, "terminal")
			if err != nil {
				t.Fatal(err)
			}
			for i, a := range images {
				requireActualRetainedWriteLease(t, a)
				if observed[i].Identity.Mode != originals[i].Identity.Mode || observed[i].SHA256 != originals[i].SHA256 || observed[i].Identity.Inode != originals[i].Identity.Inode {
					t.Fatal("prefix restoration changed image beyond exact permission restoration")
				}
				if i >= count && (observed[i] != originals[i] || a.commitAttempted || a.restoreAttempted) {
					t.Fatal("unchanged suffix was touched or relabeled restored")
				}
			}
		})
	}
}

func TestAPKSettledPrefixRefusesUnknownActualEffects(t *testing.T) {
	for _, kind := range []string{"gap", "suffix-effect", "unsynced-fence", "out-of-order-restore", "lease-break", "copied", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f, images := retainedRemovalConsumerFixture(t)
			var originals [3]nativeActivationRuntimeFile
			for i, a := range images {
				originals[i] = a.image.original
			}
			count := 1
			phase, index := "begin", -1
			ctx := t.Context()
			commit := func(i int) {
				if err := images[i].commitRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "gap":
				commit(1)
			case "suffix-effect":
				commit(0)
				commit(2)
			case "unsynced-fence":
				if err := images[0].changeFenceModeRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "out-of-order-restore":
				count = 2
				phase, index = "after-restore", 0
				commit(0)
				commit(1)
				if err := images[0].restoreRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "lease-break":
				commit(0)
				fd, err := unix.Open(f.scanner.corePath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if fd >= 0 {
					if closeErr := unix.Close(fd); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				if err != unix.EWOULDBLOCK {
					t.Fatal("actual suffix lease break was not requested", err)
				}
			case "copied":
				commit(0)
				copy := *images[1]
				images[1] = &copy
			case "canceled":
				commit(0)
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := observeAPKSettledPrefixImages(ctx, f.scanner, images, originals, count, index, phase); err == nil {
				t.Fatal("prefix observation accepted unreviewed actual state", kind)
			}
		})
	}
}

func TestAPKSettledPrefixCannotReconstructConsumerAuthority(t *testing.T) {
	var p *apkRemovalExecutionPreparation
	if _, _, err := p.journalPrefixObservation(context.Background(), nil, -1, "begin"); err == nil {
		t.Fatal("nil consumer reconstructed a prefix owner")
	}
	original := &apkRemovalExecutionPreparation{}
	original.owner = original
	copy := *original
	if _, _, err := copy.journalPrefixObservation(context.Background(), nil, -1, "terminal"); err == nil {
		t.Fatal("copied preparation reconstructed prefix terminal authority")
	}
}
