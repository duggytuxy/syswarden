//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"strings"
)

const maxSSHRestorationGenerations = 4
const sshRestorationGenerationPurpose = "syswarden-ssh-restoration-exchange-recovery-v1"

type sshRestorationGenerationIntent struct {
	Schema      int               `json:"schema"`
	Purpose     string            `json:"purpose"`
	Generation  int               `json:"generation"`
	Plan        string            `json:"plan_sha256"`
	Recovery    string            `json:"recovery_sha256"`
	Build       string            `json:"qualified_build_sha256"`
	Inputs      string            `json:"qualified_inputs_sha256"`
	BaseRecords string            `json:"base_records_sha256"`
	BaseRequest string            `json:"base_request_sha256"`
	Previous    map[string]string `json:"previous_exchange_records"`
}

type sshRestorationGeneration struct {
	intent sshRestorationGenerationIntent
	image  *sshFileImage
}

// RestorationExchangeRecoveryPreview authorizes no change. Its digest must be
// independently reviewed before an append-only exchange generation is created.
// Previous records are retained as history, never adopted as fresh proof.
type RestorationExchangeRecoveryPreview struct {
	Schema           int               `json:"schema"`
	PlanSHA256       string            `json:"plan_sha256"`
	RecoverySHA256   string            `json:"recovery_sha256"`
	Generation       int               `json:"generation"`
	GenerationSHA256 string            `json:"generation_sha256"`
	PreviousRecords  map[string]string `json:"previous_exchange_records"`
	RecoveryRequired bool              `json:"recovery_required"`
}

func sshRestorationGenerationName(generation int, kind string) string {
	return fmt.Sprintf("restoration-exchange-%02d-%s.json", generation, kind)
}

func parseSSHRestorationGenerationName(name string) (int, string, bool) {
	for generation := 1; generation <= maxSSHRestorationGenerations; generation++ {
		for _, kind := range []string{"intent", "issuance", "evidence", "accepted"} {
			if name == sshRestorationGenerationName(generation, kind) {
				return generation, kind, true
			}
		}
	}
	return 0, "", false
}

func sshRestorationRecordName(journal *sshJournal, name string) string {
	if journal == nil || journal.generation == nil || journal.generation.image == nil {
		return name
	}
	kind := map[string]string{sshRestoredAccessIssuanceName: "issuance", sshRestoredAccessEvidenceName: "evidence", sshRestorationAcceptedName: "accepted"}[name]
	if kind == "" {
		return name
	}
	return sshRestorationGenerationName(journal.generation.intent.Generation, kind)
}

func sshRestorationExchangeRecord(name string) bool {
	if name == sshRestoredAccessIssuanceName || name == sshRestoredAccessEvidenceName || name == sshRestorationAcceptedName {
		return true
	}
	_, _, ok := parseSSHRestorationGenerationName(name)
	return ok
}

func sshRestorationCompleteRecords(journal *sshJournal, base map[string]string) map[string]string {
	result := maps.Clone(base)
	if journal != nil && journal.generation != nil {
		maps.Copy(result, journal.generation.intent.Previous)
		if journal.generation.image != nil {
			result[sshRestorationGenerationName(journal.generation.intent.Generation, "intent")] = sshImageDigest(*journal.generation.image)
		}
	}
	return result
}

func sshRestorationExchangeVersion(journal *sshJournal) int {
	if journal != nil && journal.generation != nil && journal.generation.image != nil {
		return 3
	}
	return 2
}

func sshRestorationRetirementSchema(files map[string]string) int {
	for name := range files {
		if _, _, ok := parseSSHRestorationGenerationName(name); ok {
			return 3
		}
	}
	if files[sshRestorationAcceptedName] != "" {
		return 2
	}
	return 1
}

func requiredSSHGenerationRetirementRecords(files map[string]string) ([]string, error) {
	latest := 0
	for name := range files {
		if generation, _, ok := parseSSHRestorationGenerationName(name); ok && generation > latest {
			latest = generation
		}
	}
	if latest == 0 {
		return nil, ErrInventoryUnsafe
	}
	var required []string
	for _, name := range requiredSSHRuntimeRetirementRecords() {
		if !sshRestorationExchangeRecord(name) {
			required = append(required, name)
		}
	}
	for generation := 1; generation <= latest; generation++ {
		required = append(required, sshRestorationGenerationName(generation, "intent"))
	}
	for _, kind := range []string{"issuance", "evidence", "accepted"} {
		required = append(required, sshRestorationGenerationName(latest, kind))
	}
	return required, nil
}

// Every prior generation commits to the exact previous exchange images. A
// partially written generation can be superseded only by a new explicit review;
// no record is renamed, overwritten, deleted or treated as current authority.
func readSSHRestorationGenerationHistory(journal *sshJournal) (map[string]string, *sshRestorationGeneration, error) {
	if journal == nil {
		return nil, nil, ErrInventoryUnsafe
	}
	names, err := sshDirectoryNames(journal.directory, 26+4*maxSSHRestorationGenerations)
	if err != nil {
		return nil, nil, err
	}
	images := map[string]sshFileImage{}
	for _, name := range names {
		if strings.HasPrefix(name, "restoration-exchange-") && !sshRestorationExchangeRecord(name) {
			return nil, nil, ErrInventoryUnsafe
		}
		if !sshRestorationExchangeRecord(name) {
			continue
		}
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHJournalBytes)
		if err != nil {
			return nil, nil, err
		}
		images[name] = image
	}
	previous := map[string]string{}
	for _, name := range []string{sshRestoredAccessIssuanceName, sshRestoredAccessEvidenceName, sshRestorationAcceptedName} {
		if image, present := images[name]; present {
			previous[name] = sshImageDigest(image)
		}
	}
	if previous[sshRestoredAccessEvidenceName] != "" && previous[sshRestoredAccessIssuanceName] == "" ||
		previous[sshRestorationAcceptedName] != "" && previous[sshRestoredAccessEvidenceName] == "" {
		return nil, nil, ErrInventoryUnsafe
	}
	var latest *sshRestorationGeneration
	for generation := 1; generation <= maxSSHRestorationGenerations; generation++ {
		image, present := images[sshRestorationGenerationName(generation, "intent")]
		if !present {
			continue
		}
		if generation > 1 && (latest == nil || latest.intent.Generation != generation-1) {
			return nil, nil, ErrInventoryUnsafe
		}
		var intent sshRestorationGenerationIntent
		if err := json.Unmarshal(image.data, &intent); err != nil {
			return nil, nil, ErrInventoryUnsafe
		}
		canonical, err := json.Marshal(intent)
		if err != nil || !bytes.Equal(canonical, image.data) || intent.Schema != 1 || intent.Purpose != sshRestorationGenerationPurpose ||
			intent.Generation != generation || len(previous) == 0 || !reflect.DeepEqual(intent.Previous, previous) {
			return nil, nil, errors.Join(ErrInventoryUnsafe, err)
		}
		for _, digest := range []string{intent.Plan, intent.Recovery, intent.Build, intent.Inputs, intent.BaseRecords, intent.BaseRequest} {
			if !lowerDigest.MatchString(digest) {
				return nil, nil, ErrInventoryUnsafe
			}
		}
		if latest != nil && (intent.Plan != latest.intent.Plan || intent.Recovery != latest.intent.Recovery || intent.Build != latest.intent.Build ||
			intent.Inputs != latest.intent.Inputs || intent.BaseRecords != latest.intent.BaseRecords) {
			return nil, nil, ErrInventoryChanged
		}
		latest = &sshRestorationGeneration{intent: intent, image: &image}
		for _, kind := range []string{"intent", "issuance", "evidence", "accepted"} {
			name := sshRestorationGenerationName(generation, kind)
			if image, present := images[name]; present {
				if kind == "evidence" && previous[sshRestorationGenerationName(generation, "issuance")] == "" ||
					kind == "accepted" && previous[sshRestorationGenerationName(generation, "evidence")] == "" {
					return nil, nil, ErrInventoryUnsafe
				}
				previous[name] = sshImageDigest(image)
			}
		}
	}
	if len(previous) != len(images) {
		return nil, nil, ErrInventoryUnsafe
	}
	if err := inspectSSHRestorationExchangeHistory(journal, images); err != nil {
		return nil, nil, err
	}
	return previous, latest, journal.recheck()
}

func selectSSHRestorationGeneration(journal *sshJournal, approved string) error {
	_, latest, err := readSSHRestorationGenerationHistory(journal)
	if err != nil || latest == nil || latest.image == nil || !lowerDigest.MatchString(approved) || digestBytes(latest.image.data) != approved {
		return errors.Join(ErrInventoryChanged, err)
	}
	journal.generation = latest
	return nil
}

func sshRestorationGenerationOpener(open sshRestoredAccessSessionOpen, generation string) sshRestoredAccessSessionOpen {
	if generation == "" {
		return open
	}
	return func(ctx context.Context, plan, recovery, enrollment string) (*sshAccessSession, error) {
		s, err := open(ctx, plan, recovery, enrollment)
		if err != nil {
			return s, err
		}
		if err := selectSSHRestorationGeneration(s.journal, generation); err != nil {
			return nil, errors.Join(err, s.close())
		}
		return s, nil
	}
}

func inspectSSHRestorationGeneration(ctx context.Context, s *sshAccessSession, plan, recovery, build, inputs string, approved string,
	check func() error, publish bool) (preview RestorationExchangeRecoveryPreview, err error) {
	if ctx == nil || s == nil || s.journal == nil || s.authority == nil || check == nil || !lowerDigest.MatchString(build) || !lowerDigest.MatchString(inputs) ||
		(publish && !lowerDigest.MatchString(approved)) {
		return preview, ErrInventoryUnsafe
	}
	originalCheck := check
	check = func() error { return errors.Join(ctx.Err(), originalCheck(), s.authority.recheck()) }
	if err := check(); err != nil {
		return preview, err
	}
	previous, latest, err := readSSHRestorationGenerationHistory(s.journal)
	if err != nil || len(previous) == 0 {
		return preview, errors.Join(ErrInventoryUnsafe, err)
	}
	next := 1
	if latest != nil {
		if latest.intent.Plan != plan || latest.intent.Recovery != recovery || latest.intent.Build != build || latest.intent.Inputs != inputs {
			return preview, ErrInventoryChanged
		}
		if publish && digestBytes(latest.image.data) == approved {
			s.journal.generation = latest
			return RestorationExchangeRecoveryPreview{1, plan, recovery, latest.intent.Generation, approved, maps.Clone(latest.intent.Previous), true}, nil
		}
		next = latest.intent.Generation + 1
	}
	if next > maxSSHRestorationGenerations {
		return preview, ErrInventoryBounds
	}
	s.journal.generation = &sshRestorationGeneration{intent: sshRestorationGenerationIntent{Generation: next, Previous: previous}}
	_, err = withSSHRestoredAccessAssessment(ctx, s.journal, plan, recovery, s.parser, s.run, check, s.observe, nil, nil,
		func(a *sshRestoredAccessAssessment, summary RecoveryAssessment, guard func() error) error {
			observationImage, err := readSSHPrivateChild(s.journal.directory, sshRuntimeRecoveryObservationName, s.journal.uid, maxSSHJournalBytes)
			if err != nil {
				return err
			}
			var observation sshRuntimeRecoveryObservation
			if err := json.Unmarshal(observationImage.data, &observation); err != nil || summary.Schema != 2 || !validSSHRestoredConsumptionObservation(observation) ||
				observation.Schema != 2 || observation.Build != build || observation.Inputs != inputs ||
				summary.ReloadObservationImageSHA256 != sshImageDigest(observationImage) {
				return errors.Join(ErrInventoryUnsafe, err)
			}
			inventory, err := collectInventory(s.journal.root, s.journal.uid)
			if err != nil || observation.Configuration != sshStateInventoryDigest(inventory) {
				return errors.Join(ErrInventoryChanged, err)
			}
			request, err := makeSSHRestoredAccessRequest(a, summary, s.authority.pins)
			if err != nil {
				return err
			}
			history, err := sshActivationDigest(a.records)
			if err != nil {
				return err
			}
			intent := sshRestorationGenerationIntent{1, sshRestorationGenerationPurpose, next, plan, recovery, build, inputs, history, digestBytes(request), maps.Clone(previous)}
			wire, err := json.Marshal(intent)
			if err != nil || len(wire) > maxSSHJournalBytes {
				return errors.Join(ErrInventoryBounds, err)
			}
			preview = RestorationExchangeRecoveryPreview{1, plan, recovery, next, digestBytes(wire), maps.Clone(previous), true}
			if !publish {
				return guard()
			}
			if approved != preview.GenerationSHA256 {
				return ErrInventoryChanged
			}
			if err := guard(); err != nil {
				return err
			}
			image, err := s.journal.writeRecordImage(sshRestorationGenerationName(next, "intent"), wire)
			if err != nil {
				return err
			}
			s.journal.generation = &sshRestorationGeneration{intent: intent, image: &image}
			return guard()
		})
	if err != nil {
		preview = RestorationExchangeRecoveryPreview{}
	}
	return preview, err
}

func InspectSystemdRestorationExchangeRecovery(ctx context.Context, plan, recovery, enrollment string) (preview RestorationExchangeRecoveryPreview, err error) {
	if err := validateSSHRestoredAccessAdapter(ctx, plan, recovery, enrollment, true); err != nil {
		return preview, err
	}
	root, err := os.Open("/")
	if err != nil {
		return preview, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	q, err := pinSSHQualifiedBuild(ctx, root, 0)
	if err != nil {
		return preview, err
	}
	defer func() { err = errors.Join(err, q.check(), q.Close()) }()
	err = withSSHRestoredAccessSession(ctx, plan, recovery, enrollment, openSSHRestoredAccessSession, func(s *sshAccessSession) error {
		var inspectErr error
		preview, inspectErr = inspectSSHRestorationGeneration(ctx, s, plan, recovery, q.digest, sshStateInventoryDigest(q.inventory), "",
			func() error { return errors.Join(s.check(), q.check(), s.authority.recheck()) }, false)
		return inspectErr
	})
	return preview, err
}
