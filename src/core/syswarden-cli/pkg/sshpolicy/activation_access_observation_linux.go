//go:build linux

package sshpolicy

import "encoding/json"

const sshObservedActivationAccessRequestDomain = "syswarden-ssh-activation-access-request-v2"

// The versioned request binds the original post-reload observation and the
// current matching process/listener generation. Legacy bytes remain unchanged.
type sshObservedActivationAccessRequest struct {
	sshAccessRequest
	ReloadObservation      string `json:"reload_observation_sha256"`
	ReloadObservationImage string `json:"reload_observation_image_sha256"`
	RuntimeGeneration      string `json:"runtime_generation_sha256"`
}

func canonicalSSHActivationAccessRequest(wire []byte, request sshAccessRequest) ([]byte, error) {
	switch {
	case request.Schema == 1 && request.Domain == sshAccessRequestDomain:
		return json.Marshal(request)
	case request.Schema == 2 && request.Domain == sshObservedActivationAccessRequestDomain:
		var observed sshObservedActivationAccessRequest
		if err := json.Unmarshal(wire, &observed); err != nil {
			return nil, ErrInventoryUnsafe
		}
		for _, hash := range []string{observed.ReloadObservation, observed.ReloadObservationImage, observed.RuntimeGeneration} {
			if !lowerDigest.MatchString(hash) {
				return nil, ErrInventoryUnsafe
			}
		}
		return json.Marshal(observed)
	default:
		return nil, ErrInventoryUnsafe
	}
}

func marshalSSHActivationAccessRequest(request sshAccessRequest, summary ActivationAssessment) ([]byte, error) {
	if !summary.ReloadObservationObserved {
		if summary.Schema != 1 || summary.ReloadObservationSHA256 != "" || summary.ReloadObservationImageSHA256 != "" || summary.RuntimeGenerationSHA256 != "" {
			return nil, ErrInventoryUnsafe
		}
		return json.Marshal(request)
	}
	if summary.Schema != 2 {
		return nil, ErrInventoryUnsafe
	}
	for _, hash := range []string{summary.ReloadObservationSHA256, summary.ReloadObservationImageSHA256, summary.RuntimeGenerationSHA256} {
		if !lowerDigest.MatchString(hash) {
			return nil, ErrInventoryUnsafe
		}
	}
	request.Schema, request.Domain = 2, sshObservedActivationAccessRequestDomain
	return json.Marshal(sshObservedActivationAccessRequest{request, summary.ReloadObservationSHA256,
		summary.ReloadObservationImageSHA256, summary.RuntimeGenerationSHA256})
}
