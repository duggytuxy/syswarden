//go:build linux

package system

import (
	"strings"
	"testing"
)

func TestRPMRescueColdHelperRequiresOriginalVolumeGenerationAndMetadata(t *testing.T) {
	sha := strings.Repeat("a", 64)
	original := rpmRescueHelperVolume{"syswarden-rpm-rescue-helper-volume/v1", sha, sha, 37, nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 3, Inode: 21, Mode: 0100700, Links: 1}, SHA256: sha}}
	cold := original
	cold.Helper.Identity.Device = 7
	if !original.matchesCold(cold) {
		t.Fatal("verified volume device number could not change across boots")
	}
	for _, change := range []func(*rpmRescueHelperVolume){
		func(v *rpmRescueHelperVolume) { v.Ext4InodeGeneration++ },
		func(v *rpmRescueHelperVolume) { v.Helper.Identity.ChangedNS++ },
		func(v *rpmRescueHelperVolume) { v.Helper.Identity.Inode++ },
		func(v *rpmRescueHelperVolume) { v.Helper.SHA256 = strings.Repeat("f", 64) },
		func(v *rpmRescueHelperVolume) { v.RootFilesystemSHA256 = strings.Repeat("f", 64) },
	} {
		mutated := cold
		change(&mutated)
		if original.matchesCold(mutated) {
			t.Fatal("cold helper accepted changed evidence")
		}
	}
}

func TestRPMRescueColdReaderRetainsOriginalSortedPendingWire(t *testing.T) {
	raw := []byte("{\"candidate_sha256\":\"candidate\",\"execution\":\"execution\",\"files\":{\"file\":\"sha\"},\"ordinary_sha256\":\"ordinary\",\"rescue_boot_sha256\":\"boot\",\"schema\":\"syswarden-rpm-rescue-pending/v1\",\"scope_sha256\":\"scope\"}\n")
	var pending rpmRescuePending
	if err := decodeAPKTransitionJSON(raw, &pending); err != nil || pending.Ordinary != "ordinary" || pending.Files["file"] != "sha" {
		t.Fatal("original pending receipt was refused", err)
	}
	wire, err := apkExecutionJSON(pending)
	if err != nil || string(wire) != string(raw) {
		t.Fatal("new writer changed original canonical pending bytes", err)
	}
}
