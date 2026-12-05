//go:build linux

package sshpolicy

import (
	"encoding/json"
	"errors"
)

const (
	sshObservedRestoredAccessRequestDomain    = "syswarden-ssh-restoration-access-request-v2"
	sshObservedRestoredAccessIssuanceDomain   = "syswarden-ssh-restoration-access-issuance-v2"
	sshObservedRestoredAccessEvidenceDomain   = "syswarden-ssh-restoration-access-evidence-v2"
	sshGenerationRestoredAccessRequestDomain  = "syswarden-ssh-restoration-access-request-v3"
	sshGenerationRestoredAccessIssuanceDomain = "syswarden-ssh-restoration-access-issuance-v3"
	sshGenerationRestoredAccessEvidenceDomain = "syswarden-ssh-restoration-access-evidence-v3"
)

// The new purpose version binds a recorded post-request observation and its
// current runtime generation. Legacy request bytes remain canonical v1 and are
// never promoted into evidence that an earlier request actually returned.
type sshObservedRestoredAccessRequest struct {
	sshRestoredAccessRequest
	ReloadObservation      string `json:"reload_observation_sha256"`
	ReloadObservationImage string `json:"reload_observation_image_sha256"`
	RuntimeGeneration      string `json:"runtime_generation_sha256"`
}

type sshGenerationRestoredAccessRequest struct {
	sshObservedRestoredAccessRequest
	Generation            int    `json:"exchange_generation"`
	GenerationSHA256      string `json:"exchange_generation_sha256"`
	GenerationImageSHA256 string `json:"exchange_generation_image_sha256"`
}

func canonicalSSHRestoredAccessRequest(wire []byte, request sshRestoredAccessRequest) ([]byte, error) {
	switch {
	case request.Schema == 1 && request.Domain == sshRestoredAccessRequestDomain:
		return json.Marshal(request)
	case request.Schema == 2 && request.Domain == sshObservedRestoredAccessRequestDomain,
		request.Schema == 3 && request.Domain == sshGenerationRestoredAccessRequestDomain:
		var observed sshObservedRestoredAccessRequest
		if err := json.Unmarshal(wire, &observed); err != nil {
			return nil, ErrInventoryUnsafe
		}
		for _, value := range []string{observed.ReloadObservation, observed.ReloadObservationImage, observed.RuntimeGeneration} {
			if !lowerDigest.MatchString(value) {
				return nil, ErrInventoryUnsafe
			}
		}
		if request.Schema == 2 {
			return json.Marshal(observed)
		}
		var generation sshGenerationRestoredAccessRequest
		if err := json.Unmarshal(wire, &generation); err != nil || generation.Generation < 1 || generation.Generation > maxSSHRestorationGenerations ||
			!lowerDigest.MatchString(generation.GenerationSHA256) || !lowerDigest.MatchString(generation.GenerationImageSHA256) {
			return nil, errors.Join(ErrInventoryUnsafe, err)
		}
		return json.Marshal(generation)
	default:
		return nil, ErrInventoryUnsafe
	}
}

func marshalSSHGenerationRestoredAccessRequest(wire []byte, generation *sshRestorationGeneration) ([]byte, error) {
	if generation == nil || generation.image == nil || generation.intent.BaseRequest != digestBytes(wire) {
		return nil, ErrInventoryChanged
	}
	var observed sshObservedRestoredAccessRequest
	if err := json.Unmarshal(wire, &observed); err != nil || observed.Schema != 2 || observed.Domain != sshObservedRestoredAccessRequestDomain ||
		observed.Plan != generation.intent.Plan || observed.Recovery != generation.intent.Recovery {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	observed.Schema, observed.Domain = 3, sshGenerationRestoredAccessRequestDomain
	return json.Marshal(sshGenerationRestoredAccessRequest{observed, generation.intent.Generation, digestBytes(generation.image.data), sshImageDigest(*generation.image)})
}

func marshalSSHRestoredAccessRequest(request sshRestoredAccessRequest, summary RecoveryAssessment) ([]byte, error) {
	if !summary.ReloadObservationObserved {
		if summary.Schema != 1 || summary.ReloadObservationSHA256 != "" || summary.ReloadObservationImageSHA256 != "" || summary.RuntimeGenerationSHA256 != "" {
			return nil, ErrInventoryUnsafe
		}
		return json.Marshal(request)
	}
	if summary.Schema != 2 {
		return nil, ErrInventoryUnsafe
	}
	for _, value := range []string{summary.ReloadObservationSHA256, summary.ReloadObservationImageSHA256, summary.RuntimeGenerationSHA256} {
		if !lowerDigest.MatchString(value) {
			return nil, ErrInventoryUnsafe
		}
	}
	request.Schema, request.Domain = 2, sshObservedRestoredAccessRequestDomain
	return json.Marshal(sshObservedRestoredAccessRequest{request, summary.ReloadObservationSHA256,
		summary.ReloadObservationImageSHA256, summary.RuntimeGenerationSHA256})
}

func validSSHRestoredAccessRecordVersion(schema int, domain string, evidence bool) bool {
	legacy, observed, generation := sshRestoredAccessIssuanceDomain, sshObservedRestoredAccessIssuanceDomain, sshGenerationRestoredAccessIssuanceDomain
	if evidence {
		legacy, observed = sshRestoredAccessEvidenceDomain, sshObservedRestoredAccessEvidenceDomain
		generation = sshGenerationRestoredAccessEvidenceDomain
	}
	return (schema == 1 && domain == legacy) || (schema == 2 && domain == observed) || (schema == 3 && domain == generation)
}
