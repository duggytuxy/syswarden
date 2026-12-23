package v5

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// AssetQuery is a private request for one screen. Empty filters are unrestricted
// within the already authorized inventory. "unknown" is an exact match.
type AssetQuery struct {
	AliasPrefix, OS, Confidentiality, Integrity, Availability string
	Sort                                                      string
	Descending                                                bool
	Page, Size                                                int
}

var aliasPrefix = regexp.MustCompile("^ASSET-[0-9]{1,8}$")

// QueryDigest binds all navigation inputs, including the page, to the exact
// classification and selection. Only a trusted resolver may grant it.
func (a AssetInventory) QueryDigest(q AssetQuery) ([sha256.Size]byte, error) {
	validFilter := func(value string, valid func(string) bool) bool { return value == "" || valid(value) }
	if a.group == "" || q.Page < 1 || q.Size < 1 || q.Size > 100 || q.Page > max(1, len(a.rows)) ||
		(q.AliasPrefix != "" && (len(q.AliasPrefix) > 14 || !aliasPrefix.MatchString(q.AliasPrefix))) ||
		!validFilter(q.OS, assetOS) || !validFilter(q.Confidentiality, assetImpact) ||
		!validFilter(q.Integrity, assetImpact) || !validFilter(q.Availability, assetImpact) ||
		!member("alias", "os", "confidentiality", "integrity", "availability")(q.Sort) {
		return [sha256.Size]byte{}, ErrInvalidFleetState
	}
	raw, err := json.Marshal(struct {
		Schema    string
		Inventory [sha256.Size]byte
		Query     AssetQuery
	}{"syswarden.asset-query.v1", a.pin, q})
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidFleetState
	}
	return sha256.Sum256(raw), nil
}

func (q AssetQuery) matches(row AssetRow) bool {
	return strings.HasPrefix(row.Alias, q.AliasPrefix) && (q.OS == "" || q.OS == row.OS) &&
		(q.Confidentiality == "" || q.Confidentiality == row.Confidentiality) &&
		(q.Integrity == "" || q.Integrity == row.Integrity) && (q.Availability == "" || q.Availability == row.Availability)
}

func (q AssetQuery) value(row AssetRow) string {
	switch q.Sort {
	case "os":
		return row.OS
	case "confidentiality":
		return row.Confidentiality
	case "integrity":
		return row.Integrity
	case "availability":
		return row.Availability
	default:
		return row.Alias
	}
}

func (q AssetQuery) compare(a, b AssetRow) int {
	x, y := q.value(a), q.value(b)
	if x == y {
		return strings.Compare(a.Alias, b.Alias)
	}
	// Unassessed values always follow assessed ones. Equal values retain
	// ascending public alias order even in a descending view.
	if x == "unknown" {
		return 1
	}
	if y == "unknown" {
		return -1
	}
	if q.Descending {
		x, y = y, x
	}
	if q.Sort == "alias" || q.Sort == "os" {
		return strings.Compare(x, y)
	}
	levels := []string{"low", "moderate", "high", "critical"}
	return cmp.Compare(slices.Index(levels, x), slices.Index(levels, y))
}

// AssetPage contains only visible rows. Counts describe the same filter over
// the authorized population, never the number of nodes outside that scope.
type AssetPage struct {
	Query                              AssetQuery
	Rows                               []AssetRow
	Matched, Total, Pages, First, Last int
	Critical, Unassessed               int
}

// Page verifies the independently supplied digest before filtering. The
// empty result has exactly one valid page. Never clamp a stale page number.
func (a AssetInventory) Page(q AssetQuery, expected [sha256.Size]byte) (AssetPage, error) {
	if got, err := a.QueryDigest(q); err != nil || got != expected {
		return AssetPage{}, ErrInvalidFleetState
	}
	p := AssetPage{Query: q, Total: len(a.rows)}
	rows := make([]AssetRow, 0, len(a.rows))
	for _, row := range a.rows {
		if !q.matches(row) {
			continue
		}
		rows = append(rows, row)
		if row.Confidentiality == "critical" || row.Integrity == "critical" || row.Availability == "critical" {
			p.Critical++
		}
		if row.Confidentiality == "unknown" || row.Integrity == "unknown" || row.Availability == "unknown" {
			p.Unassessed++
		}
	}
	p.Matched = len(rows)
	p.Pages = max(1, (p.Matched+q.Size-1)/q.Size)
	if q.Page > p.Pages {
		return AssetPage{}, ErrInvalidFleetState
	}
	if p.Matched > 0 {
		slices.SortFunc(rows, q.compare)
		p.First = (q.Page-1)*q.Size + 1
		p.Last = min(p.First-1+q.Size, p.Matched)
		p.Rows = slices.Clone(rows[p.First-1 : p.Last])
	}
	return p, nil
}
