//go:build linux && amd64

package system

import (
	"errors"
)

const apkRemovalPreparationScopeSchema = "syswarden-apk-removal-preparation-scope/v1"
const apkRemovalAbsentImagePurpose = "absent-service-image-fence-and-exact-restoration"

// Scope is the exact operator-reviewed mode-only effect set. It deliberately
// carries no process or descriptor authority. A fresh invocation must reproduce
// it under its actual stopped native, publication and writer owners before an
// explicit apply claim; the independent journal binds that live generation.
type apkRemovalPreparationScope struct {
	Schema             string                        `json:"schema"`
	Purpose            string                        `json:"purpose"`
	BootID             string                        `json:"boot_id"`
	Selected           apkRemovalNativeIdentity      `json:"selected"`
	SourceVersion      string                        `json:"source_version"`
	ManifestSHA256     string                        `json:"manifest_sha256"`
	SignatureSHA256    string                        `json:"signature_sha256"`
	ArchiveSHA256      string                        `json:"archive_sha256"`
	Images             []apkRemovalPreparationImage  `json:"images"`
	Runtime            []apkRemovalRuntimeBinding    `json:"runtime"`
	World              apkLauncherPayloadFile        `json:"world"`
	Database           apkLauncherPayloadFile        `json:"database"`
	ActivationAbsence  string                        `json:"activation_absence_sha256"`
	Services           apkRemovalPreparationServices `json:"services"`
	NativeResume       bool                          `json:"native_resume"`
	PackageErase       bool                          `json:"package_erase"`
	HookAcknowledgment bool                          `json:"hook_acknowledgment"`
	FirstHook          *apkRemovalFirstHookScope     `json:"first_hook,omitempty"`
}

type apkRemovalPreparationImage struct {
	Path       string                      `json:"path"`
	Original   nativeActivationRuntimeFile `json:"original"`
	FencedMode uint32                      `json:"fenced_mode"`
}

func (s apkRemovalPreparationScope) canonical() ([]byte, string, error) {
	combined := s.Purpose == apkRemovalFirstHookPurpose
	schema := apkRemovalPreparationScopeSchema
	if combined {
		schema = apkRemovalFirstHookScopeSchema
	}
	if s.Schema != schema || (s.Purpose != "temporary-execution-fence-and-exact-restoration" && s.Purpose != apkRemovalAbsentImagePurpose && !combined) ||
		!apkRemovalBootIDPattern.MatchString(s.BootID) || s.BootID == "00000000-0000-0000-0000-000000000000" ||
		!validNativeProductPackageName(s.Selected.PackageName) || !validAPKRetentionChecksum(s.Selected.APKChecksum) ||
		s.SourceVersion == "" || s.SourceVersion != s.Selected.InstalledVersion ||
		!validSHA256(s.ManifestSHA256) || !validSHA256(s.SignatureSHA256) || !validSHA256(s.ArchiveSHA256) ||
		!validSHA256(s.ActivationAbsence) || s.NativeResume != combined || s.PackageErase || s.HookAcknowledgment || len(s.Images) != 3 {
		return nil, "", errors.New("APK preparation scope lacks its exact bounded effect set")
	}
	if err := validateAPKRemovalFirstHookScope(s); err != nil {
		return nil, "", err
	}
	paths := []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath}
	for i, image := range s.Images {
		id := image.Original.Identity
		if image.Path != paths[i] || !validSHA256(image.Original.SHA256) || id.Device == 0 || id.Inode == 0 ||
			id.Mode != 0100750 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Size <= 0 ||
			image.FencedMode != id.Mode&^0111 {
			return nil, "", errors.New("APK preparation image scope differs from the fixed signed modes")
		}
	}
	if _, err := bindAPKRemovalRuntimeProfile(s.Runtime); err != nil {
		return nil, "", err
	}
	if err := validateAPKRemovalPreparationServices(s.Services); err != nil {
		return nil, "", err
	}
	if s.World.Path != "etc/apk/world" || s.Database.Path != "lib/apk/db/installed" ||
		s.World.Identity.Inode == 0 || s.Database.Identity.Inode == 0 ||
		!validSHA256(s.World.SHA256) || !validSHA256(s.Database.SHA256) {
		return nil, "", errors.New("APK preparation scope lacks its original native bytes")
	}
	raw, err := apkExecutionJSON(s)
	if err != nil {
		return nil, "", err
	}
	return raw, apkTransitionDigest(raw), nil
}
