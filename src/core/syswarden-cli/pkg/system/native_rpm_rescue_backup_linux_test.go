//go:build linux

package system

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRPMRescueBackupReviewRequiresSpecificSharedDirectoryAction(t *testing.T) {
	r := rpmRescueBackupReview{Action: rpmRescueCreateParent, ParentSHA256: strings.Repeat("a", 64), DefaultLabel: "system_u:object_r:var_t:s0"}
	if !r.valid() {
		t.Fatal("specific creation action rejected")
	}
	r.ChildSHA256 = r.ParentSHA256
	if r.valid() {
		t.Fatal("creation approved for a pre-existing directory")
	}
	r.Action = "retain-existing-shared-directory"
	if !r.valid() {
		t.Fatal("retained shared directory rejected")
	}
	r.ChildSHA256 = ""
	if r.valid() {
		t.Fatal("unobserved shared directory accepted")
	}
	st := unix.Stat_t{Dev: 12, Ino: 17, Mode: unix.S_IFDIR | 0755}
	if _, err := rpmRescueBackupNodeOnVolume(st, 13); err == nil {
		t.Fatal("foreign volume authorized")
	}
	first, err := rpmRescueBackupNodeOnVolume(st, 12)
	st.Dev = 13
	second, e := rpmRescueBackupNodeOnVolume(st, 13)
	if err != nil || e != nil || first != second {
		t.Fatal("verified volume changed only its device number", err, e)
	}
}
