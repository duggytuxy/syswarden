package v5

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

// AssetTag is an operator classification for one exact enrollment. Keep
// aliases independent of host names and network identifiers. An unassessed
// dimension must use "unknown" explicitly. An absent tag cannot hide a node.
type AssetTag struct {
	Identity                                 NodeIdentity `json:"-"`
	Alias, OS                                string       `json:"-"`
	Confidentiality, Integrity, Availability string       `json:"-"`
}

// AssetRow deliberately omits routing identities, evidence references,
// addresses and agent-controlled text. Exposure and telemetry are independent.
type AssetRow struct {
	Alias, OS, Confidentiality, Integrity, Availability            string
	Group, Exposure, Classification, Hosting, HostingState, Report string
}

// AssetInventory is one immutable derivative of an authorized fleet view.
// No digest or classification grants permission to display or export it.
type AssetInventory struct {
	scope, policy, selection RateReference
	assessed                 time.Time
	group                    string
	pin                      [sha256.Size]byte
	rows                     []AssetRow
}

func (a AssetInventory) Rows() []AssetRow          { return slices.Clone(a.rows) }
func (a AssetInventory) Digest() [sha256.Size]byte { return a.pin }
func (a AssetInventory) Group() string             { return a.group }
func (a AssetInventory) AssessedAt() time.Time     { return a.assessed }

// Matches requires the caller's independent policy, scope, selection and
// classification digest. A new epoch or a change to any tag invalidates it.
func (a AssetInventory) Matches(scope, policy, selection RateReference, pin [sha256.Size]byte) bool {
	return a.group != "" && a.scope == scope && a.policy == policy && a.selection == selection && a.pin == pin
}

var assetAlias = regexp.MustCompile("^ASSET-[0-9]{4,8}$")

var assetOS = member("unknown", "AlmaLinux", "Alpine", "Debian", "Fedora", "RHEL", "Rocky Linux", "Ubuntu", "Other Linux")
var assetImpact = member("unknown", "low", "moderate", "high", "critical")

func (t AssetTag) valid() bool {
	return len(t.Alias) <= 14 && assetAlias.MatchString(t.Alias) &&
		assetOS(t.OS) &&
		assetImpact(t.Confidentiality) && assetImpact(t.Integrity) && assetImpact(t.Availability)
}

// ClassifyAssets requires exactly one privately assigned alias and reviewed
// tag set per selected member. Bind the input to the trusted snapshot before
// projecting any rows. Input order cannot affect the resulting document.
func (v FleetStateView) ClassifyAssets(selection RateReference, tags []AssetTag) (AssetInventory, error) {
	for _, r := range []RateReference{v.binding.NodeState.Scope, v.binding.NodeState.Policy, selection} {
		if !r.WellFormed() || strings.Trim(r.SHA256, "0") == "" {
			return AssetInventory{}, ErrInvalidFleetState
		}
	}
	ref, err := v.Reference(selection.Ref)
	if err != nil || ref != selection || len(tags) != len(v.entries) {
		return AssetInventory{}, ErrInvalidFleetState
	}
	index := make(map[NodeIdentity]AssetTag, len(tags))
	aliases := make(map[string]bool, len(tags))
	for _, t := range tags {
		if t.Identity.Validate() != nil || !t.valid() || aliases[t.Alias] {
			return AssetInventory{}, ErrInvalidFleetState
		}
		if _, ok := index[t.Identity]; ok {
			return AssetInventory{}, ErrInvalidFleetState
		}
		index[t.Identity] = t
		aliases[t.Alias] = true
	}
	rows := make([]AssetRow, 0, len(tags))
	for _, member := range v.entries {
		tag, ok := index[member.NodeState.Identity]
		if !ok {
			return AssetInventory{}, ErrInvalidFleetState
		}
		e := member.Context.Exposure
		exposure := e.Exposure.Value
		if exposure == "" {
			exposure = "unknown"
		}
		hosting := e.HostingModel.Value
		if hosting == "" {
			hosting = "unknown"
		}
		rows = append(rows, AssetRow{
			Alias: tag.Alias, OS: tag.OS, Confidentiality: tag.Confidentiality, Integrity: tag.Integrity, Availability: tag.Availability,
			Group: e.Group, Exposure: exposure, Classification: e.Exposure.State, Hosting: hosting, HostingState: e.HostingModel.State, Report: member.NodeState.ReportState,
		})
	}
	// The selection binds the canonical identity order, epochs, context and
	// measurement time. Hash in that order before sorting by public alias.
	data, err := json.Marshal(struct {
		Schema    string
		Selection RateReference
		Rows      []AssetRow
	}{"syswarden.asset-inventory.v1", selection, rows})
	if err != nil {
		return AssetInventory{}, ErrInvalidFleetState
	}
	slices.SortFunc(rows, func(a, b AssetRow) int { return strings.Compare(a.Alias, b.Alias) })
	return AssetInventory{scope: v.binding.NodeState.Scope, policy: v.binding.NodeState.Policy, selection: selection,
		assessed: v.AssessedAt(), group: v.Group(), pin: sha256.Sum256(data), rows: rows}, nil
}
