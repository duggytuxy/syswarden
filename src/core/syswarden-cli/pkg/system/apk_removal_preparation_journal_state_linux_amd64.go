//go:build linux && amd64

package system

import (
	"errors"
	"reflect"
)

func (s *apkRemovalPreparationJournalState) advance(scope apkRemovalPreparationScope, r apkRemovalPreparationJournalRequest) error {
	if len(scope.Images) != 3 || scope.Purpose != "temporary-execution-fence-and-exact-restoration" && !apkRemovalImageOnlyPurpose(scope.Purpose) {
		return errors.New("APK preparation state requires its exact original profile")
	}
	imageOnly := apkRemovalImageOnlyPurpose(scope.Purpose)
	combined := scope.Purpose == apkRemovalFirstHookPurpose
	if (r.FirstHookIntent != nil) != (r.Operation == "first-hook-intent") || (r.FirstHookHeld != nil) != (r.Operation == "first-hook-held") || !combined && (r.FirstHookIntent != nil || r.FirstHookHeld != nil || s.firstHookIntent != nil || s.firstHookHeld != nil) {
		return errors.New("APK preparation first-hook fields differ from the exact phase generation")
	}
	if imageOnly && (r.Manager != nil || r.Operation == "manager-names" || r.Operation == "manager-created" || r.Operation == "manager-acquired" || s.managersAuthorized || s.managers != [2]string{} || s.managerRows != [2]apkRemovalManagerMutexRecord{}) {
		return errors.New("APK absent-image preparation cannot adopt manager effects")
	}
	managerPaths := []string{openRCWireGuardMutexDirectory + "/syswarden-core", openRCWireGuardMutexDirectory + "/syswarden-firewall"}
	switch r.Operation {
	case "first-hook-intent":
		if !combined || r.Index != -1 || r.Image != nil || r.Manager != nil || s.images != [3]string{"fenced", "fenced", "fenced"} || s.firstHookIntent != nil || s.firstHookHeld != nil {
			return errors.New("APK first-hook intent requires the complete original settled fence")
		}
		s.firstHookIntent = r.FirstHookIntent
	case "first-hook-held":
		if !combined || r.Index != -1 || r.Image != nil || r.Manager != nil || s.images != [3]string{"fenced", "fenced", "fenced"} || s.firstHookIntent == nil || s.firstHookHeld != nil || !reflect.DeepEqual(r.FirstHookHeld.Binding.Intent, *s.firstHookIntent) {
			return errors.New("APK first-hook held phase differs from its original durable intent")
		}
		s.firstHookHeld = r.FirstHookHeld
	case "manager-names":
		if s.managersAuthorized || r.Index != -1 || r.Image != nil || r.Manager != nil {
			return errors.New("APK manager intent is one-shot before either name")
		}
		s.managersAuthorized = true
	case "manager-created", "manager-acquired":
		if !s.managersAuthorized || r.Index < 0 || r.Index >= 2 || r.Image != nil || r.Manager == nil {
			return errors.New("APK manager progress lacks its original two-name intent")
		}
		i, row := r.Index, *r.Manager
		if row.Path != managerPaths[i] || row.Original.Kind != "absent" || row.Original.Path != row.Path || row.Held.Device == 0 || row.Held.Inode == 0 || row.Held.Mode != 0100600 || row.Held.UID != 0 || row.Held.GID != 0 || row.Held.Links != 1 || row.Held.Size != 0 || row.MountID == 0 || row.Parent.Device == 0 || row.Parent.Inode == 0 || row.Parent.Mode&0170000 != 0040000 || row.Parent.Mode&0022 != 0 || row.Parent.UID != 0 || row.Parent.GID != 0 || row.Parent.Links == 0 || !validSHA256(row.FDInfoSHA256) {
			return errors.New("APK manager progress lacks its exact protected physical tuple")
		}
		found := false
		for _, input := range scope.Services.Inputs {
			if input == row.Original {
				found = true
			}
		}
		if !found {
			return errors.New("APK manager creation differs from original scoped absence")
		}
		if r.Operation == "manager-created" {
			if s.managers[i] != "" || i == 1 && s.managers[0] != "acquired" {
				return errors.New("APK manager name creation was repeated or reordered")
			}
			s.managers[i] = "created"
		} else {
			previous := s.managerRows[i]
			previous.FDInfoSHA256 = row.FDInfoSHA256
			if s.managers[i] != "created" || previous != row {
				return errors.New("APK manager acquisition differs from original created inode")
			}
			s.managers[i] = "acquired"
		}
		s.managerRows[i] = row
	case "fence-intent", "fenced", "restore-intent", "restored":
		if !imageOnly && (!s.managersAuthorized || s.managers[0] != "acquired" || s.managers[1] != "acquired") || r.Index < 0 || r.Index >= 3 || r.Image == nil || r.Manager != nil {
			return errors.New("APK image progress precedes actual manager custody or lacks exact image")
		}
		i, image := r.Index, *r.Image
		original := scope.Images[i].Original
		switch r.Operation {
		case "fence-intent":
			if s.firstHookIntent != nil || s.firstHookHeld != nil {
				return errors.New("APK first-hook advancement cannot grant another image fence")
			}
			if s.images[i] != "" || image != original || i > 0 && s.images[i-1] != "fenced" {
				return errors.New("APK image fencing intent repeats or differs from the original image")
			}
			s.images[i] = "fence-authorized"
		case "fenced":
			if s.images[i] != "fence-authorized" || !apkRemovalPreparationModeEffect(original, image, scope.Images[i].FencedMode) {
				return errors.New("APK image fence observation differs from its exact authorized mode effect")
			}
			s.images[i] = "fenced"
			s.imageRows[i] = image
		case "restore-intent":
			if combined && s.firstHookHeld == nil {
				return errors.New("APK first-hook restoration requires the actual held original helper")
			}
			if s.images[i] != "fenced" || image != s.imageRows[i] {
				return errors.New("APK restoration intent lacks its exact original settled fence")
			}
			for n := 0; n < 3; n++ {
				if n > i && s.images[n] != "restored" || n < i && s.images[n] != "fenced" {
					return errors.New("APK restoration requires the complete ordered settled image fence")
				}
			}
			s.images[i] = "restore-authorized"
		case "restored":
			if s.images[i] != "restore-authorized" || !apkRemovalPreparationModeEffect(s.imageRows[i], image, original.Identity.Mode) {
				return errors.New("APK restored image differs from its exact prior physical fence")
			}
			s.images[i] = "restored"
			s.imageRows[i] = image
		}
	case "terminal":
		if combined && s.firstHookHeld == nil {
			return errors.New("APK first-hook terminal lacks its original held phase")
		}
		// Manager namespace restoration has its own concrete owner contract.
		// Until both original absences are durably observed, no image-only
		// restoration can turn the complete preparation into success.
		if r.Index != -1 || r.Image != nil || r.Manager != nil || !imageOnly && (s.managers[0] != "restored" || s.managers[1] != "restored") {
			return errors.New("APK preparation retains original manager-name cleanup debt")
		}
		for _, phase := range s.images {
			if phase != "restored" {
				return errors.New("APK preparation retains unresolved image restoration")
			}
		}
	default:
		return errors.New("APK preparation journal operation is outside its exact phase contract")
	}
	return nil
}

func apkRemovalPreparationModeEffect(before, after nativeActivationRuntimeFile, mode uint32) bool {
	if after.Identity.Mode != mode {
		return false
	}
	after.Identity.Mode = before.Identity.Mode
	after.Identity.ChangedSec = before.Identity.ChangedSec
	after.Identity.ChangedNS = before.Identity.ChangedNS
	return after == before
}
