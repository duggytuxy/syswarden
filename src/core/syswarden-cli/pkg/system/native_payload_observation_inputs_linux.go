//go:build linux

package system

import (
	"errors"
	"slices"
)

// nativePayloadObservationInputs is a private data snapshot for read-only
// observers and preservation custody. It carries no preparation identity,
// approval, original verdict, activation permission, execution journal or
// mutation callback. These inputs never grant package execution authority.
type nativePayloadObservationInputs struct {
	Mode           string
	PackageName    string
	Format         string
	SourceContract string
	Source         nativeUpdateArtifactRecord
	Candidate      nativeUpdateArtifactRecord
	RPMBuildIDs    *nativeUpdateBuildIDPlan
	// Historical v2 preparations bind systemd's set-valued dependency lists.
	canonicalSystemdRelations bool
	// Read-only observation bytes. This pointer grants no execution authority.
	rpmState *nativeRPMStateObservation

	// Only existing historical observation code reads these borrowed handles.
	// The owning coordinator must keep them open for the complete observation.
	// Closing or changing them makes the existing held/named validation refuse.
	// This snapshot never closes, restores or acquires historical custody.
	historical *nativeHistoricalExecutable
}

func cloneNativeObservationArtifact(original nativeUpdateArtifactRecord) nativeUpdateArtifactRecord {
	copy := original
	copy.Archive.Members = slices.Clone(original.Archive.Members)
	copy.Archive.Scripts = slices.Clone(original.Archive.Scripts)
	// Raw control and script bytes are not observation inputs. Their bounded
	// metadata hashes and script records above are retained, while payload
	// observers independently read the actual installed script bytes.
	copy.Archive.contents = nil
	return copy
}

func nativeObservationInputsForUpdate(plan *nativeUpdatePreparation) *nativePayloadObservationInputs {
	if plan == nil {
		return nil
	}
	inputs := &nativePayloadObservationInputs{
		Mode: plan.Mode, PackageName: plan.PackageName, Format: plan.Format, SourceContract: plan.SourceContract,
		Source: cloneNativeObservationArtifact(plan.Source), Candidate: cloneNativeObservationArtifact(plan.Candidate),
		canonicalSystemdRelations: plan.Schema == nativeUpdatePreparationV2 && nativeUpdateHistoricalDEBRelations(plan),
	}
	if plan.rpmState != nil {
		inputs.rpmState = cloneNativeRPMState(plan.rpmState)
	}
	if plan.RPMBuildIDs != nil {
		inputs.RPMBuildIDs = &nativeUpdateBuildIDPlan{Directories: slices.Clone(plan.RPMBuildIDs.Directories)}
	}
	if plan.historical != nil {
		historical := *plan.historical
		inputs.historical = &historical
	}
	return inputs
}

// The caller has independently authenticated a closed update origin and the
// executing original CLI. This conversion does not authenticate that origin
// or approve a reinstall. Both observation sides name the one original image.
func nativeObservationInputsForRepair(source *nativeRepairSource) (*nativePayloadObservationInputs, error) {
	if source == nil || !source.validSchema() || (source.Mode != "active" && source.Mode != "inactive") || !validNativeProductPackageName(source.PackageName) || source.Format != packageFormatDEB || source.Origin.Artifact.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol {
		return nil, errors.New("native exact reinstall observation inputs are incomplete")
	}
	contract := nativeUpdateProtocol
	if source.Origin.Artifact.Archive.debPostInvoke {
		contract = nativeUpdateDEBPostInvokeSource
	}
	return &nativePayloadObservationInputs{
		Mode: source.Mode, PackageName: source.PackageName, Format: source.Format, SourceContract: contract,
		Source: cloneNativeObservationArtifact(source.Origin.Artifact), Candidate: cloneNativeObservationArtifact(source.Origin.Artifact),
		canonicalSystemdRelations: source.Schema == nativeRepairSourceV2,
	}, nil
}
