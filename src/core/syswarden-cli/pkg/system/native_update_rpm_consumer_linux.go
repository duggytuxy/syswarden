//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// Preparation binds semantic headers before its retained directory is renamed.
// No pending pathname, live descriptor or execution approval enters this record.
type nativeRPMPreparedPackage struct {
	Role           string                            `json:"role"`
	ArtifactSHA256 string                            `json:"artifact_sha256"`
	Header         nativeRPMQueryHeader              `json:"header"`
	Verification   nativeRPMQueryPackageVerification `json:"verification"`
}

func cloneNativeRPMState(state *nativeRPMStateObservation) *nativeRPMStateObservation {
	if state == nil {
		return nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil
	}
	var out nativeRPMStateObservation
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return &out
}

func nativeRPMRequests(plan *nativeUpdatePreparation) ([]nativeRPMQueryPackageRequest, error) {
	if plan == nil || plan.Format != packageFormatRPM || plan.retainedPath == "" || filepath.Clean(plan.retainedPath) != plan.retainedPath || filepath.Dir(plan.retainedPath) != nativeUpdateRoot {
		return nil, errors.New("RPM package observation requires retained source and candidate directories")
	}
	return []nativeRPMQueryPackageRequest{{filepath.Join(plan.retainedPath, "source"), plan.Source}, {filepath.Join(plan.retainedPath, "candidate"), plan.Candidate}}, nil
}

func nativeRPMHeaderPaths(header nativeRPMQueryHeader) ([]string, error) {
	if _, err := nativeRPMQueryHeaderInventory([]nativeRPMQueryHeader{header}); err != nil {
		return nil, err
	}
	dirs, bases, indexes := header.Tags["DIRNAMES"], header.Tags["BASENAMES"], header.Tags["DIRINDEXES"]
	out := make([]string, len(bases.Strings))
	for i, base := range bases.Strings {
		out[i] = string(dirs.Strings[indexes.Numbers[i]]) + string(base)
	}
	return out, nil
}

func attestNativeRPMPackageHeader(item nativeRPMPreparedPackage, record nativeUpdateArtifactRecord, role string) error {
	if item.Role != role || item.ArtifactSHA256 != record.Artifact.SHA256 || !validSHA256(item.ArtifactSHA256) || item.Verification != (nativeRPMQueryPackageVerification{Method: "rpmVerifySignatures", RequiredLevel: 3, ConsumedBytes: record.Artifact.Size}) {
		return errors.New("RPM preparation lacks role-bound full package authentication")
	}
	key, err := nativeRPMQueryNEVRA(item.Header)
	name, nameErr := nativeRPMManifestPackageName(role, record.Version, record.Artifact)
	expected := strings.Join([]string{name, "0", strings.TrimPrefix(record.Version, "v"), "1", "x86_64"}, "\t")
	if err != nil || nameErr != nil || key != expected || item.Header.Tags["FILESTATES"].Present {
		return errors.Join(errors.New("RPM preparation package identity differs"), err, nameErr)
	}
	paths, err := nativeRPMHeaderPaths(item.Header)
	if err != nil {
		return err
	}
	expectedPaths := make([]string, len(record.Archive.Members))
	for i, member := range record.Archive.Members {
		expectedPaths[i] = "/" + member.Path
	}
	sort.Strings(paths)
	sort.Strings(expectedPaths)
	if !reflect.DeepEqual(paths, expectedPaths) {
		return errors.New("RPM native header paths differ from independently authenticated payload")
	}
	names := map[string]string{"preinst": "PREIN", "postinst": "POSTIN", "prerm": "PREUN", "postrm": "POSTUN"}
	if len(record.Archive.Scripts) != len(names) {
		return errors.New("RPM package script contract is incomplete")
	}
	seen := map[string]bool{}
	for _, script := range record.Archive.Scripts {
		tag, ok := names[script.Name]
		if !ok || seen[tag] {
			return errors.New("RPM package script role is ambiguous")
		}
		seen[tag] = true
		value, program, flags := item.Header.Tags[tag], item.Header.Tags[tag+"PROG"], item.Header.Tags[tag+"FLAGS"]
		if !value.Present || len(value.Strings) != 1 || int64(len(value.Strings[0])) != script.Size || apkTransitionDigest(value.Strings[0]) != script.SHA256 || !program.Present || len(program.Strings) != 1 || string(program.Strings[0]) != "/bin/sh" || flags.Present && (len(flags.Numbers) != 1 || flags.Numbers[0] != 0) {
			return errors.New("RPM native script bytes, interpreter or flags differ from authenticated archive")
		}
	}
	for tag, value := range item.Header.Tags {
		if strings.HasPrefix(tag, "TRIGGER") || strings.HasPrefix(tag, "FILETRIGGER") || strings.HasPrefix(tag, "TRANSFILETRIGGER") || strings.HasPrefix(tag, "PRETRANS") || strings.HasPrefix(tag, "POSTTRANS") || strings.HasPrefix(tag, "PREUNTRANS") || strings.HasPrefix(tag, "POSTUNTRANS") || strings.HasPrefix(tag, "VERIFYSCRIPT") {
			if value.Present {
				return errors.New("RPM package carries an unreviewed transaction script or trigger")
			}
		}
	}
	return nil
}

func nativeRPMPreparedHeaders(state *nativeRPMStateObservation, plan *nativeUpdatePreparation) ([]nativeRPMPreparedPackage, error) {
	if state == nil || plan == nil || len(state.Packages) != 2 {
		return nil, errors.New("RPM package observation omits authenticated roles")
	}
	if err := requireNativeRPMStateProof(state.ProofSHA256, state); err != nil {
		return nil, err
	}
	out := make([]nativeRPMPreparedPackage, 2)
	records := []nativeUpdateArtifactRecord{plan.Source, plan.Candidate}
	for i, item := range state.Packages {
		record := records[i]
		if item.Input.Artifact != record.Artifact || item.Input.Version != record.Version || item.Input.ManifestSHA256 != record.ManifestSHA256 || item.Input.SignatureSHA256 != record.SignatureSHA256 {
			return nil, errors.New("RPM observed package authentication differs from its preparation role")
		}
		out[i] = nativeRPMPreparedPackage{item.Input.Role, item.Input.Artifact.SHA256, item.Header, item.Verification}
		if err := attestNativeRPMPackageHeader(out[i], records[i], []string{"source", "candidate"}[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func validateNativeRPMPreparedHeaders(plan *nativeUpdatePreparation) error {
	if plan == nil {
		return errors.New("native preparation is absent")
	}
	if plan.Format != packageFormatRPM {
		if len(plan.RPMHeaders) != 0 {
			return errors.New("non-RPM preparation carries RPM authority")
		}
		return nil
	}
	if len(plan.RPMHeaders) != 2 {
		return errors.New("RPM preparation lacks both authenticated native headers")
	}
	for i, record := range []nativeUpdateArtifactRecord{plan.Source, plan.Candidate} {
		if err := attestNativeRPMPackageHeader(plan.RPMHeaders[i], record, []string{"source", "candidate"}[i]); err != nil {
			return err
		}
	}
	return nil
}

func nativeRPMObservedState(plan *nativePayloadObservationInputs) (*nativeRPMStateObservation, error) {
	if plan == nil || plan.Format != packageFormatRPM || plan.rpmState == nil {
		return nil, errors.New("RPM consumer lacks a full native observation")
	}
	state := plan.rpmState
	if err := requireNativeRPMStateProof(state.ProofSHA256, state); err != nil {
		return nil, err
	}
	synthetic := &nativeUpdatePreparation{Source: plan.Source, Candidate: plan.Candidate}
	if _, err := nativeRPMPreparedHeaders(state, synthetic); err != nil {
		return nil, err
	}
	return state, nil
}

func nativeRPMSelectedHeader(plan *nativePayloadObservationInputs, after bool) (nativeRPMQueryHeader, error) {
	state, err := nativeRPMObservedState(plan)
	if err != nil {
		return nativeRPMQueryHeader{}, err
	}
	index := 0
	if after {
		index = 1
	}
	expected := state.Packages[index].Header
	key, err := nativeRPMQueryNEVRA(expected)
	if err != nil {
		return nativeRPMQueryHeader{}, err
	}
	var selected *nativeRPMQueryHeader
	for i, header := range state.Headers {
		name, e := nativeRPMQueryScalar(header, "NAME", true)
		if e != nil {
			return nativeRPMQueryHeader{}, e
		}
		if validNativeProductPackageName(name) && name != plan.PackageName {
			return nativeRPMQueryHeader{}, errors.New("RPM consumer refuses a second product identity")
		}
		if name != plan.PackageName {
			continue
		}
		got, e := nativeRPMQueryNEVRA(header)
		if e != nil || got != key || selected != nil {
			return nativeRPMQueryHeader{}, errors.New("installed RPM source association is ambiguous")
		}
		selected = &state.Headers[i]
	}
	if selected == nil {
		return nativeRPMQueryHeader{}, errors.New("installed RPM source is absent")
	}
	for tag, want := range expected.Tags {
		if tag != "FILESTATES" && !reflect.DeepEqual(selected.Tags[tag], want) {
			return nativeRPMQueryHeader{}, errors.New("installed RPM header differs from authenticated package")
		}
	}
	states := selected.Tags["FILESTATES"]
	if !states.Present || len(states.Numbers) != len(selected.Tags["BASENAMES"].Strings) {
		return nativeRPMQueryHeader{}, errors.New("installed RPM file states are incomplete")
	}
	for _, state := range states.Numbers {
		if state != 0 {
			return nativeRPMQueryHeader{}, errors.New("installed RPM payload has a non-normal file state")
		}
	}
	return *selected, nil
}

func nativeRPMFileSoleOwner(plan *nativePayloadObservationInputs, after bool, name string) (bool, error) {
	selected, err := nativeRPMSelectedHeader(plan, after)
	if err != nil {
		return false, err
	}
	wanted, err := nativeRPMQueryNEVRA(selected)
	if err != nil {
		return false, err
	}
	count := 0
	sole := true
	for _, header := range plan.rpmState.Headers {
		paths, e := nativeRPMHeaderPaths(header)
		if e != nil {
			return false, e
		}
		for _, p := range paths {
			if p == name {
				key, e := nativeRPMQueryNEVRA(header)
				if e != nil {
					return false, e
				}
				if key != wanted {
					sole = false
				}
				count++
			}
		}
	}
	return sole && count == 1, nil
}

func attestNativeRPMFileOwner(plan *nativePayloadObservationInputs, after bool, name string) error {
	sole, err := nativeRPMFileSoleOwner(plan, after, name)
	if err != nil {
		return err
	}
	if !sole {
		return errors.New("RPM payload does not have one exact installed owner")
	}
	return nil
}

func nativeRPMInstalledScript(plan *nativePayloadObservationInputs, after bool, name string) ([]byte, error) {
	header, err := nativeRPMSelectedHeader(plan, after)
	if err != nil {
		return nil, err
	}
	tag, ok := map[string]string{"preinst": "PREIN", "postinst": "POSTIN", "prerm": "PREUN", "postrm": "POSTUN"}[name]
	if !ok || !header.Tags[tag].Present || len(header.Tags[tag].Strings) != 1 {
		return nil, errors.New("RPM script observation is incomplete")
	}
	return append([]byte(nil), header.Tags[tag].Strings[0]...), nil
}

func observeNativeRPMTriggers(ctx context.Context, plan *nativePayloadObservationInputs) (string, error) {
	state, err := nativeRPMObservedState(plan)
	if err != nil {
		return "", err
	}
	type triggerOwner struct {
		Identity string
		Tags     map[string]nativeRPMQueryTag
	}
	owners := []triggerOwner{}
	var fileTriggers []nativeRPMFileTrigger
	for _, header := range state.Headers {
		key, e := nativeRPMQueryNEVRA(header)
		if e != nil {
			return "", e
		}
		tags := map[string]nativeRPMQueryTag{}
		present := false
		for tag, value := range header.Tags {
			if strings.HasPrefix(tag, "TRIGGER") || strings.HasPrefix(tag, "FILETRIGGER") || strings.HasPrefix(tag, "TRANSFILETRIGGER") {
				tags[tag] = value
				present = present || value.Present
			}
		}
		if !present {
			continue
		}
		for _, raw := range header.Tags["TRIGGERNAME"].Strings {
			match, err := nativeRPMTransactionPackageTriggerMatches(string(raw), plan)
			if err != nil {
				return "", err
			}
			if match {
				return "", errors.New("installed RPM package trigger matching is not admitted")
			}
		}
		for _, family := range []string{"FILETRIGGER", "TRANSFILETRIGGER"} {
			matches, err := nativeRPMFileTriggersForHeader(header, key, family, plan)
			if err != nil {
				return "", err
			}
			fileTriggers = append(fileTriggers, matches...)
		}
		owners = append(owners, triggerOwner{key, tags})
	}
	if len(fileTriggers) != 0 {
		return "", &nativeRPMFileTriggerRefusal{StateSHA256: state.ProofSHA256, Triggers: fileTriggers}
	}
	digest, err := nativeRPMStateDigest(owners)
	return digest, errors.Join(err, ctx.Err())
}

func observeNativeRPMDatabase(ctx context.Context, plan *nativePayloadObservationInputs, after bool) (string, string, error) {
	selected, err := nativeRPMSelectedHeader(plan, after)
	if err != nil {
		return "", "", err
	}
	selectedKey, err := nativeRPMQueryNEVRA(selected)
	if err != nil {
		return "", "", err
	}
	triggers, err := observeNativeRPMTriggers(ctx, plan)
	if err != nil {
		return "", "", err
	}
	unrelated, reasons, err := nativeRPMUnrelatedState(plan, selectedKey)
	if err != nil {
		return "", "", err
	}
	packages, err := nativeRPMStateDigest(struct {
		Headers  []nativeRPMQueryHeader
		Triggers string
	}{unrelated, triggers})
	return packages, reasons, errors.Join(err, ctx.Err())
}

// Normalize only the selected package version. Keep every unrelated header and
// every installed DNF reason in the observation used across an authorized reboot.
func nativeRPMUnrelatedState(plan *nativePayloadObservationInputs, selectedKey string) ([]nativeRPMQueryHeader, string, error) {
	unrelated := []nativeRPMQueryHeader{}
	rows := []string{}
	for _, header := range plan.rpmState.Headers {
		key, e := nativeRPMQueryNEVRA(header)
		if e != nil {
			return nil, "", e
		}
		fields := strings.Split(key, "\t")
		rows = append(rows, strings.Join([]string{fields[0], "installed", fields[2] + "-" + fields[3], fields[4]}, "\t"))
		if key != selectedKey {
			unrelated = append(unrelated, header)
		}
	}
	fields := strings.Split(selectedKey, "\t")
	reasons, err := nativeUpdateRPMReasons([]byte(plan.rpmState.Reasons), rows, plan.PackageName, fields[2]+"-"+fields[3])
	if err != nil {
		return nil, "", err
	}
	stable, err := nativeUpdateStableLines(reasons)
	if err != nil {
		return nil, "", err
	}
	return unrelated, apkTransitionDigest([]byte(strings.Join(stable, "\n") + "\n")), nil
}
