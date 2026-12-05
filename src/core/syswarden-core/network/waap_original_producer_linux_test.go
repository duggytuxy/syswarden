//go:build linux

package network

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"syswarden-core/config"
	"testing"
	"time"
)

func originalProducerFixtureID(t *testing.T, value int) uint32 {
	t.Helper()
	if value < 0 || value > math.MaxUint32 {
		t.Fatal("fixture identity is out of range")
		return 0
	}
	return uint32(value)
}

func TestWAAPRecordAuthorityRequiresExplicitOriginalProducer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.log")
	if err := os.WriteFile(path, []byte("event\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uid := originalProducerFixtureID(t, os.Geteuid())
	for _, explicit := range []bool{false, true} {
		access := config.TrustedLogAccess{AuthorityUID: int64(os.Geteuid())}
		if explicit {
			access.ProducerUID = &uid
		}
		follower, err := newSecureWAAPLogFollowerWithAccess(path, false, access)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		line, err := follower.Next(ctx)
		cancel()
		if err != nil || line != "event" {
			t.Fatal(line, err)
		}
		if follower.lastRecordTrusted != (explicit && uid != 0 && uid != 65534) {
			t.Fatal("inferred source trust from file ownership")
		}
		if err := follower.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWAAPNativeRotationCannotTransferOriginalProducerAuthority(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root in an isolated native test environment to change the producer UID")
	}
	path := filepath.Join(t.TempDir(), "application.log")
	if err := os.WriteFile(path, []byte("old-partial"), 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(1001)
	if err := os.Chown(path, int(uid), 0); err != nil {
		t.Fatal(err)
	}
	follower, err := newSecureWAAPLogFollowerWithAccess(path, false, config.TrustedLogAccess{AuthorityUID: 0, ProducerUID: &uid})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("root-aggregate\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	line, err := follower.Next(ctx)
	if err != nil || line != "old-partial" || !follower.lastRecordTrusted {
		t.Fatal("lost original inode authority", line, err)
	}
	line, err = follower.Next(ctx)
	if err != nil || line != "root-aggregate" || follower.lastRecordTrusted {
		t.Fatal("rotated aggregate acquired producer authority", line, err)
	}
}
