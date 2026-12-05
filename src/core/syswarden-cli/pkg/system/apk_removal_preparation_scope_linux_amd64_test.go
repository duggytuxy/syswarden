//go:build linux && amd64

package system

import (
	"bytes"
	"strings"
	"testing"
)

func TestAPKPreparationScopeSeparatesAbsentImageApproval(t *testing.T) {
	// These are canonical data inputs only. Native validation separately proves
	// that the actual original consumer reproduces the reviewed scope.
	scope := apkPreparationDataScope()
	scope.Schema = apkRemovalPreparationScopeSchema
	scope.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	scope.Selected, _, _, _, _ = apkRemovalTestState("syswarden-base")
	scope.SourceVersion = scope.Selected.InstalledVersion
	scope.ManifestSHA256 = strings.Repeat("a", 64)
	scope.SignatureSHA256 = strings.Repeat("b", 64)
	scope.ArchiveSHA256 = strings.Repeat("c", 64)
	scope.ActivationAbsence = strings.Repeat("d", 64)
	scope.Runtime = apkRemovalProfileFixture()
	scope.Services = preparationServiceParserFixture()
	scope.World = apkLauncherPayloadFile{Path: "etc/apk/world", Identity: apkTransitionIdentity{Inode: 20}, SHA256: strings.Repeat("e", 64)}
	scope.Database = apkLauncherPayloadFile{Path: "lib/apk/db/installed", Identity: apkTransitionIdentity{Inode: 21}, SHA256: strings.Repeat("f", 64)}
	legacyRaw, legacyApproval, err := scope.canonical()
	if err != nil {
		t.Fatal(err)
	}
	scope.Purpose = apkRemovalAbsentImagePurpose
	absentRaw, absentApproval, err := scope.canonical()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(legacyRaw, absentRaw) || legacyApproval == absentApproval || legacyApproval != apkTransitionDigest(legacyRaw) || absentApproval != apkTransitionDigest(absentRaw) {
		t.Fatal("absent-image approval reused the general manager purpose")
	}
	for _, purpose := range []string{"", "other-profile"} {
		scope.Purpose = purpose
		if raw, digest, err := scope.canonical(); err == nil || raw != nil || digest != "" {
			t.Fatal("unsupported purpose acquired approval bytes", purpose, err)
		}
	}
}
