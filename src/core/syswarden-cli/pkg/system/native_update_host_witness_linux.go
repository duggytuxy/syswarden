//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
)

// Retain every field of the same captured host observation until exact native
// backup custody is proved. No approved digest substitutes for fresh evidence.
type nativeUpdateHostWitness struct {
	States      map[string]string
	Definitions []nativeUpdateUnitDefinition
	NFT         string
	Kernel      nativeInactiveKernelState
	Interfaces  []activationHostInterface
}

func (w nativeUpdateHostWitness) digest() (string, error) {
	raw, err := json.Marshal(w)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func normalizeNativeUpdateHookHost(ctx context.Context, custody *nativeUpdateUnitCustody, phase string, acknowledged int, host nativeUpdateHostWitness, current nativeUpdateObservation) (nativeUpdateObservation, error) {
	if ctx == nil {
		return current, errors.New("native host normalization requires a context")
	}
	if !reflect.DeepEqual(host.Definitions, current.ServiceDefinitions) {
		return current, errors.New("native host definitions differ from the same captured observation")
	}
	normalized, err := custody.normalize(ctx, phase, acknowledged, current)
	if err != nil {
		return current, err
	}
	host.Definitions = normalized.ServiceDefinitions
	normalized.HostSHA256, err = host.digest()
	return normalized, errors.Join(err, ctx.Err())
}
