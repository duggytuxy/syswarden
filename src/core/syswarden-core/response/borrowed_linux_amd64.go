//go:build linux && amd64

package response

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"slices"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

// A resolver may refresh storage shared with its caller. Freeze only bounded
// inputs, before the first callback. Recheck the originals after the last
// callback. The caller still holds its exclusive lease across the operation.
func freezeIncident(q Request, b incident.ResponseBasis) (Request, incident.ResponseBasis, bool) {
	q, ok := freezeRequest(q)
	if !ok || len(b.Trust.Source.Authority.PublicKey) != ed25519.PublicKeySize ||
		len(b.Expected) > incident.MaxRelations || len(b.Evaluations) > incident.MaxRelations-len(b.Expected) ||
		len(b.Claims) > incident.MaxRelations || len(b.RequiredNativeSources) > incident.MaxSources ||
		len(b.Records) > incident.MaxRecords {
		return Request{}, incident.ResponseBasis{}, false
	}
	remaining := incident.MaxSupplementBytes
	copyData := func(data []byte) []byte {
		if len(data) > v5.MaxDocumentBytes || len(data) > remaining {
			remaining = -1
			return nil
		}
		remaining -= len(data)
		return bytes.Clone(data)
	}
	b.Claims = slices.Clone(b.Claims)
	for i, c := range b.Claims {
		b.Claims[i] = copyData(c)
	}
	b.Records = slices.Clone(b.Records)
	for i, r := range b.Records {
		b.Records[i].Data = copyData(r.Data)
	}
	if remaining < 0 {
		return Request{}, incident.ResponseBasis{}, false
	}
	b.Trust.Source.Authority.PublicKey = bytes.Clone(b.Trust.Source.Authority.PublicKey)
	b.RequiredNativeSources = slices.Clone(b.RequiredNativeSources)
	b.Expected = slices.Clone(b.Expected)
	b.Evaluations = slices.Clone(b.Evaluations)
	return q, b, true
}

func (r IncidentReview) frozen() (IncidentReview, bool) {
	q, b, ok := freezeIncident(r.Request, r.Basis)
	if !ok {
		return IncidentReview{}, false
	}
	r.Trust, r.Capsule, ok = freezeCapsule(r.Trust, r.Capsule)
	if !ok {
		return IncidentReview{}, false
	}
	r.Request, r.Basis = q, b
	return r, true
}

func (r IncidentReview) sameInputs(other IncidentReview) bool {
	return bytes.Equal(r.Capsule, other.Capsule) && reflect.DeepEqual(r.Trust, other.Trust) &&
		reflect.DeepEqual(r.Request, other.Request) && reflect.DeepEqual(r.Basis, other.Basis)
}
