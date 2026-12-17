package investigation

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type responseFrame struct {
	Schema, Scope, Subject string
	Revision               uint64
	At, Until              int64
	Lines                  []string
}

// Bind the display to the current investigation row, including the exact
// attempt and record head. The display itself supplies no identifiers.
func (r row) responseSubject(scope string) string {
	fields := []string{"syswarden.response-subject.v1", scope, r.Cluster, r.Node, r.Epoch, r.Incident,
		r.Action, r.Attempt, r.Head, r.History, strconv.FormatInt(r.EffectUntil, 10)}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (p responseFrame) valid(f frame, r row, at int64) bool {
	return p.Schema == "syswarden.response-incident.v1" && p.Scope == f.Scope && p.Revision == f.Revision &&
		validEvidenceWindow(f, p.At, p.Until, at) && p.Subject == r.responseSubject(f.Scope) &&
		validResponseLines(p.Lines) && strings.HasPrefix(p.Lines[7], "History "+r.History+" / ") &&
		(p.Lines[6] == "Playbook artifact_quarantine") == (r.EffectUntil == 0) &&
		(r.History != "expired" || p.At >= r.EffectUntil)
}

// AttachResponse requires a fresh, independently authorized digest for this
// redacted journal and response review. It replaces any previous evidence.
func (v *View) AttachResponse(raw []byte, expected [32]byte, now time.Time) error {
	var p responseFrame
	if err := v.decodeEvidence(raw, expected, now, &p); err != nil {
		return err
	}
	v.response = p
	return nil
}

const (
	responseCount = `(0|[1-9][0-9]{0,2})`
	responseEmpty = `missing|unavailable|rejected|not_applicable`
)

var (
	responseJournal  = regexp.MustCompile(`^Journal sequence ([1-9][0-9]{0,19}) / Clock (unknown|synchronized|unsynchronized)$`)
	responseDecision = regexp.MustCompile(`^Decision (((stale|partial)/)?(allow|block|observe)|` + responseEmpty +
		`) / Severity (((stale|partial)/)?(informational|low|medium|high|critical)|` + responseEmpty + `)$`)
	responseEvaluations = regexp.MustCompile(`^Evaluations ` + responseCount + ` / Unbound ` + responseCount + ` / Missing claims ` + responseCount + `$`)
	responseSources     = regexp.MustCompile(`^Sources missing ` + responseCount + ` / Contradictions ` + responseCount + ` / Degraded (true|false)$`)
)

// Accept only the redacted projection. Even printable free text could reveal
// a target or present an observation as evidence of current protection.
func validResponseLines(lines []string) bool {
	if len(lines) != 9 || lines[8] != "Redacted evidence / Completeness unknown / Current protection unverified" {
		return false
	}
	for _, line := range lines {
		if len(line) > 80 {
			return false
		}
	}
	journal := responseJournal.FindStringSubmatch(lines[0])
	decision := responseDecision.FindStringSubmatch(lines[3])
	evals := responseEvaluations.FindStringSubmatch(lines[4])
	sources := responseSources.FindStringSubmatch(lines[5])
	if journal == nil || decision == nil || evals == nil || sources == nil {
		return false
	}
	sequence, err := strconv.ParseUint(journal[1], 10, 64)
	if err != nil || sequence == math.MaxUint64 {
		return false
	}
	for i, prefix := range []string{"Receipt UTC ", "Evaluation UTC "} {
		stamp, ok := strings.CutPrefix(lines[i+1], prefix)
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil || at.Year() < 1970 || at.UTC().Format(time.RFC3339Nano) != stamp {
			return false
		}
	}

	// Counts are canonical decimals of at most three digits. Replay bounds
	// each event's fan-out and reserves one evaluation for the bound pair.
	total, _ := strconv.Atoi(evals[1])
	unbound, _ := strconv.Atoi(evals[2])
	claims, _ := strconv.Atoi(evals[3])
	missing, _ := strconv.Atoi(sources[1])
	contradictions, _ := strconv.Atoi(sources[2])
	if total > 32 || unbound >= total || total+claims+contradictions > 256 || missing > 64 {
		return false
	}
	present := decision[1] == "allow" || decision[1] == "block" || decision[1] == "observe"
	if sources[3] == "false" && (!present || journal[2] != "synchronized" || unbound+claims+missing+contradictions != 0) {
		return false
	}

	network := lines[6] == "Playbook temporary_network_block" || lines[6] == "Playbook temporary_outbound_isolation"
	if !network && lines[6] != "Playbook artifact_quarantine" {
		return false
	}
	switch lines[7] {
	case "History pending / Observation missing / Rollback not_applicable",
		"History applied / Observation redacted / Rollback not_applicable",
		"History verified / Observation redacted / Rollback not_applicable",
		"History partial / Observation redacted / Rollback not_applicable",
		"History failed / Observation redacted / Rollback not_applicable":
		return true
	case "History expired / Observation redacted / Rollback not_applicable",
		"History partial / Observation redacted / Rollback missing",
		"History failed / Observation redacted / Rollback missing",
		"History rolled_back / Observation redacted / Rollback redacted":
		return network
	default:
		return false
	}
}
