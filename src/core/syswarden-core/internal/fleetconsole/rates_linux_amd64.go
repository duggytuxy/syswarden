// Package fleetconsole renders the offline, read-only fleet panels.
// It has no listener, authentication provider or node credentials.
package fleetconsole

import (
	"bytes"
	_ "embed"
	"html/template"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

//go:embed rates.html
var ratesHTML string

var ratesPage = template.Must(template.New("rates").Funcs(template.FuncMap{
	"words": func(value string) string { return strings.ReplaceAll(value, "_", " ") },
}).Parse(ratesHTML))

// RenderRates returns a complete private document or no bytes. The caller
// supplies fresh, independently resolved grants and contexts on every read.
// Never cache a successful render or use it to authorize an operation.
func RenderRates(view v5.FleetStateView, now time.Time, reports []v5.FleetNodeRateReport, grant v5.FleetRateGrant, access Access) ([]byte, error) {
	role, ok := access.authorize(now, grant)
	if !ok {
		return nil, v5.ErrFleetRatePanel
	}
	panel, err := v5.ReadFleetRatePanel(view, now, reports, grant)
	if err != nil {
		return nil, err
	}
	return render(panel, role)
}

type indicator struct {
	Label   string
	Sectors []sector
	v5.FleetRateCard
}

type panelData struct {
	Structure                       *structurePanel
	BlockUntil, BlockNext           string
	BlockRecorded, BlockTrace       bool
	BlockHistory                    []alertview.BlockMoment
	Block                           *v5.BlockReview
	BlockTiming                     *alertview.BlockTiming
	BlockIncident                   *incident.BlockIncident
	Group, MeasuredAt, ReadAt, Role string
	Indicators                      [3]indicator
	Alerts                          *alertPanel
	Inventory                       *assetPanel
}

func groupName(group string) string {
	return map[string]string{
		"all": "All servers", "internal": "Internal", "external": "External",
		"needs_classification": "Needs classification",
	}[group]
}

func render(panel v5.FleetRatePanel, role string) ([]byte, error) {
	data := panelData{
		Group: groupName(panel.Group), MeasuredAt: panel.MeasuredAt, ReadAt: panel.ReadAt, Role: role,
		Indicators: [3]indicator{
			{Label: "Reporting coverage", FleetRateCard: panel.Reporting},
			{Label: "Verified protection", FleetRateCard: panel.Protection},
			{Label: "Policy conformity", FleetRateCard: panel.Conformity},
		},
	}
	if data.Group == "" {
		return nil, v5.ErrFleetRatePanel
	}
	for i := range data.Indicators {
		arcs, valid := sectors(data.Indicators[i].FleetRateCard)
		if !valid {
			return nil, v5.ErrFleetRatePanel
		}
		data.Indicators[i].Sectors = arcs
	}
	var out bytes.Buffer
	if err := ratesPage.Execute(&out, data); err != nil {
		return nil, v5.ErrFleetRatePanel
	}
	return out.Bytes(), nil
}
