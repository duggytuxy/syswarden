//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
)

func nativeUpdateAddedPayloadMemberInputs(plan *nativePayloadObservationInputs, member nativeUpdateMember) bool {
	if plan == nil {
		return false
	}
	if member.Path == nativeActivationDescriptorPath {
		return member.Kind == "file" && member.Mode == 0644 && member.Size > 0 && validSHA256(member.SHA256) && member.Target == ""
	}
	return nativeUpdateAdmissionAdditionInputs(plan, member) || nativeUpdateCronWriterAdditionInputs(plan, member)
}

// A signed new pathname is not evidence that its current contents are owned.
// New private files and directories must be absent before dispatch. The three
// existing shared dpkg ancestors are independently retained administrator data.
func verifyNativeUpdateAddedDestinations(ctx context.Context, plan *nativeUpdatePreparation, reader *nativeOpenRCRead) error {
	return verifyNativeUpdateAddedDestinationsInputs(ctx, nativeObservationInputsForUpdate(plan), reader)
}

func verifyNativeUpdateAddedDestinationsInputs(ctx context.Context, plan *nativePayloadObservationInputs, reader *nativeOpenRCRead) error {
	if ctx == nil || plan == nil || reader == nil {
		return errors.New("native added payload custody is incomplete")
	}
	for _, member := range plan.Candidate.Archive.Members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, present := nativeUpdateArchiveMember(plan.Source.Archive, member.Path); present {
			continue
		}
		if plan.Format == packageFormatRPM && nativeUpdateBuildIDKind(member.Path) != "" {
			continue
		}
		if !nativeUpdateAddedPayloadMemberInputs(plan, member) {
			return errors.New("native added payload path has no exact signed contract")
		}
		shared := member.Kind == "directory" && (member.Path == "etc" || member.Path == "etc/dpkg" || member.Path == "etc/dpkg/dpkg.cfg.d")
		if shared {
			info, parent, err := reader.entry(member.Path)
			if err != nil {
				return err
			}
			valid := reader.trusted(info, true, false) && info.Mode() == os.ModeDir|0755
			if err := parent.Close(); err != nil {
				return err
			}
			if !valid {
				return errors.New("native admission preserves modified shared policy ancestry")
			}
			continue
		}
		if err := reader.absent(member.Path); err != nil {
			return errors.New("native update preserves an occupied candidate-only product path for separate recovery")
		}
	}
	return ctx.Err()
}

// Compare the same original ancestry before and after payload replacement.
// Added ancestry is independently checked against the complete candidate and
// its approved absence. It must not be confused with a changed original inode.
func nativeUpdatePayloadParentProofs(plan *nativeUpdatePreparation, after bool, proofs map[string]nativeOpenRCProof) (map[string]nativeOpenRCProof, error) {
	return nativeUpdatePayloadParentProofsInputs(nativeObservationInputsForUpdate(plan), after, proofs)
}

func nativeUpdatePayloadParentProofsInputs(plan *nativePayloadObservationInputs, after bool, proofs map[string]nativeOpenRCProof) (map[string]nativeOpenRCProof, error) {
	if plan == nil {
		return nil, errors.New("native payload parent proof lacks an authenticated plan")
	}
	parents := func(members []nativeUpdateMember) map[string]bool {
		result := map[string]bool{}
		for _, member := range members {
			for parent := path.Dir(member.Path); parent != "." && parent != "/"; parent = path.Dir(parent) {
				if !strings.HasPrefix(parent+"/", nativeUpdateBuildIDRoot+"/") {
					result[parent+"/"] = true
				}
			}
		}
		return result
	}
	original := parents(plan.Source.Archive.Members)
	var additions []nativeUpdateMember
	for _, member := range plan.Candidate.Archive.Members {
		if _, present := nativeUpdateArchiveMember(plan.Source.Archive, member.Path); !present && nativeUpdateAddedPayloadMemberInputs(plan, member) {
			additions = append(additions, member)
		}
	}
	allowed := parents(additions)
	result := map[string]nativeOpenRCProof{}
	for name, proof := range proofs {
		if strings.HasPrefix(name, nativeUpdateBuildIDRoot+"/") {
			continue
		}
		if original[name] {
			if proof.identity == nil || !proof.identity.IsDir() {
				return nil, errors.New("native original payload parent proof is absent or changed")
			}
			result[name] = proof
			delete(original, name)
			continue
		}
		if !after || !allowed[name] || proof.identity == nil || !proof.identity.IsDir() {
			return nil, errors.New("native payload gained unreviewed ancestry")
		}
	}
	if len(original) != 0 {
		return nil, errors.New("native payload lost original ancestry evidence")
	}
	return result, nil
}

// New private directories have no preexisting administrator membership to
// normalize. Refuse every child outside the authenticated candidate payload.
func verifyNativeUpdateAddedDirectoryMembership(ctx context.Context, plan *nativeUpdatePreparation, reader *nativeOpenRCRead) error {
	return verifyNativeUpdateAddedDirectoryMembershipInputs(ctx, nativeObservationInputsForUpdate(plan), reader)
}

func verifyNativeUpdateAddedDirectoryMembershipInputs(ctx context.Context, plan *nativePayloadObservationInputs, reader *nativeOpenRCRead) error {
	if ctx == nil || plan == nil || reader == nil {
		return errors.New("native added directory custody is incomplete")
	}
	for _, member := range plan.Candidate.Archive.Members {
		if member.Path != "usr/lib/syswarden" || member.Kind != "directory" {
			continue
		}
		if _, present := nativeUpdateArchiveMember(plan.Source.Archive, member.Path); present {
			continue
		}
		if !nativeUpdateCronWriterAdditionInputs(plan, member) {
			return errors.New("native private directory has no authenticated addition contract")
		}
		var expected []string
		for _, child := range plan.Candidate.Archive.Members {
			if path.Dir(child.Path) == member.Path {
				expected = append(expected, path.Base(child.Path))
			}
		}
		slices.Sort(expected)
		entries, err := reader.entries(member.Path)
		if err != nil {
			return err
		}
		var actual []string
		for _, entry := range entries {
			actual = append(actual, entry.Name())
		}
		if !slices.Equal(expected, actual) {
			return errors.New("native new private directory contains unreviewed administrator state")
		}
	}
	return ctx.Err()
}
