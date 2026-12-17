package incidentreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

var errResponse = errors.New("response review unavailable")

// ResponseText renders only the redacted historical lines. The caller must
// independently authorize each read and supply its digest, scope, subject and
// revision. The history cannot establish current protection.
func ResponseText(raw []byte, expected [32]byte, scope, subject string, revision uint64, now time.Time) (string, error) {
	if len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		!alertPin(scope) || !alertPin(subject) || revision == 0 {
		return "", errResponse
	}
	var f responseFrame
	at := now.Unix()
	if json.Unmarshal(raw, &f) != nil || f.Schema != "syswarden.response-incident.v1" ||
		f.Scope != scope || f.Subject != subject || f.Revision != revision ||
		f.At <= 0 || f.At > at || f.Until <= at || f.Until > 253402300799 || f.Until-f.At > 90 {
		return "", errResponse
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(encoded, raw) || !validResponseLines(f.Lines) {
		return "", errResponse
	}
	return strings.Join(f.Lines, "\n") + "\n", nil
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
