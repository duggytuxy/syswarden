package feedreview

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
)

const MaxProtectedNetworks = 4096

// ProtectedNetworksSHA256 binds a consumer's independently reviewed local
// exclusions to its selection. Allow private networks here. The feed itself
// must still pass the stricter public-address and width checks.
func ProtectedNetworksSHA256(networks []netip.Prefix) (string, error) {
	if len(networks) == 0 || len(networks) > MaxProtectedNetworks {
		return "", ErrUnavailable
	}
	h := sha256.New()
	h.Write([]byte("syswarden.feed-protected.v1\x00"))
	var previous netip.Prefix
	for _, current := range networks {
		if !current.IsValid() || current.Addr().Is4In6() || current != current.Masked() ||
			previous.IsValid() && (!previous.Addr().Less(current.Addr()) || previous.Overlaps(current)) {
			return "", ErrUnavailable
		}
		h.Write([]byte(current.String() + "\n"))
		previous = current
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Snapshot the bounded local list on both authority reads. An unpinned
// list or a missing pinned list cannot degrade into an unchecked review.
func (g *Grant) checkProtected() bool {
	snapshot, ok := snapshotProtected(g.Selection.ProtectedSHA256, g.Protected)
	if ok {
		g.Protected = snapshot
	}
	return ok
}

func snapshotProtected(pin string, networks []netip.Prefix) ([]netip.Prefix, bool) {
	if pin == "" {
		return nil, networks == nil
	}
	if len(networks) == 0 || len(networks) > MaxProtectedNetworks {
		return nil, false
	}
	snapshot := slices.Clone(networks)
	digest, err := ProtectedNetworksSHA256(snapshot)
	if err != nil || digest != pin {
		return nil, false
	}
	return snapshot, true
}
