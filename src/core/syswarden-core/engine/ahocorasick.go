package engine

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"syswarden-core/internal/jsontext"

	goahocorasick "github.com/duggytuxy/ahocorasick"
)

type RuleDef struct {
	ID                 string   `json:"id"`
	Type               string   `json:"type"`
	Pattern            string   `json:"pattern,omitempty"`
	Patterns           []string `json:"patterns,omitempty"`
	Service            string   `json:"service"`
	MatchScope         string   `json:"match_scope,omitempty"`
	Action             string   `json:"action,omitempty"` // "ban" (default), "detect", or "track"
	Threshold          int      `json:"threshold,omitempty"`
	Window             int      `json:"window,omitempty"`
	TrustedHostCapture bool     `json:"trusted_host_capture,omitempty"`
	RiskCategory       string   `json:"-"`
	MetricEligible     bool     `json:"-"`
}

type Config struct {
	CatalogVersion      string              `json:"catalog_version,omitempty"`
	RiskModelVersion    string              `json:"risk_model_version,omitempty"`
	RiskCategories      map[string][]string `json:"risk_categories,omitempty"`
	MetricExcludedRules []string            `json:"metric_excluded_rules,omitempty"`
	Rules               []RuleDef           `json:"rules"`
}

type Engine struct {
	ahoMachine         *goahocorasick.Automaton
	patternToRule      map[string][]RuleDef
	regexRules         []compiledRegex
	requestTargetRules bool

	ahoCount             int
	defaultThreshold     int
	defaultWindow        int
	tracker              map[trackingKey]eventWindow
	trackerPeak          int
	trackerMu            sync.Mutex
	ingressMu            sync.Mutex
	ingressPending       map[[sha256.Size]byte]*ingressPair
	ingressPeak          int
	ingressOrder         *list.List
	ingressCount         int
	ingressTotals        IngressCollectors
	ingressNow           func() time.Time
	ingressWindow        time.Duration
	ingressDegradedUntil time.Time
	catalogVersion       string
	catalogDigest        string
	riskModelVersion     string
}

const (
	matchScopeRecord        = "record"
	matchScopeRequestTarget = "request-target"
	maxRequestTargetBytes   = 16 * 1024
	maxScopedRecordBytes    = 1 << 20
)

// IngressSource identifies an independent delivery path for the same physical
// log record. It is intentionally limited to the two collectors owned by the
// core so duplicates can be paired across collectors without suppressing
// repeated records delivered by one collector.
type IngressSource uint8

const (
	IngressSourceUDS IngressSource = iota + 1
	IngressSourceDirect
	ingressDedupWindow  = 5 * time.Second
	ingressPendingLimit = 16 * 1024
	// IngressCorrelationModel names the bounded cross-collector correlation
	// method persisted with each retained network observation.
	IngressCorrelationModel = "collector-content-window-v1"
	// IngressCorrelationDegradedModel marks observations retained while a
	// bounded cache eviction can no longer guarantee complete pairing.
	IngressCorrelationDegradedModel = "collector-content-window-degraded-v1"
)

// IngressCounts measures collector pairing for the lifetime of one engine.
// Direct and Socket include both sides of each pair. The other fields count
// records. No addresses, signatures or payloads are retained here.
type IngressCounts struct {
	Direct, Socket           uint64
	Paired, Expired, Evicted uint64
	Pending                  int
}

// CollectorCounts attributes a queue departure to the original collector.
// Degraded counts admitted records marked during a loss of pairing coverage.
// Those records can later pair, expire or be evicted.
type CollectorCounts struct {
	Delivered, Pending, Expired, Evicted, Degraded uint64
}

// IngressCollectors reports both collectors at one instant. Each completed
// pair accounts for exactly one delivery from each collector.
type IngressCollectors struct {
	Direct, Socket CollectorCounts
	Paired         uint64
}

func (c *IngressCollectors) collector(source IngressSource) *CollectorCounts {
	if source == IngressSourceUDS {
		return &c.Socket
	}
	return &c.Direct
}

// CollectorAccounting takes a constant-time snapshot without walking or
// expiring the queue. The remainder includes entries awaiting cleanup.
func (e *Engine) CollectorAccounting() IngressCollectors {
	e.ingressMu.Lock()
	defer e.ingressMu.Unlock()
	snapshot := e.ingressTotals
	for _, c := range []*CollectorCounts{&snapshot.Direct, &snapshot.Socket} {
		c.Pending = c.Delivered - snapshot.Paired - c.Expired - c.Evicted
	}
	return snapshot
}

// IngressAccounting takes a consistent snapshot without expiring records.
// Pending includes entries awaiting cleanup at the next eligible delivery.
func (e *Engine) IngressAccounting() IngressCounts {
	e.ingressMu.Lock()
	defer e.ingressMu.Unlock()
	c := e.ingressTotals
	return IngressCounts{
		Direct: c.Direct.Delivered, Socket: c.Socket.Delivered,
		Expired: c.Direct.Expired + c.Socket.Expired, Evicted: c.Direct.Evicted + c.Socket.Evicted,
		Paired: c.Paired, Pending: e.ingressCount,
	}
}

type ingressPair struct {
	uds    ingressQueue
	direct ingressQueue
}

type ingressObservation struct {
	fingerprint [sha256.Size]byte
	source      IngressSource
	observedAt  time.Time
	orderEntry  *list.Element
}

type ingressQueue struct {
	items []*ingressObservation
	head  int
}

func (queue *ingressQueue) len() int {
	return len(queue.items) - queue.head
}

func (queue *ingressQueue) push(observation *ingressObservation) {
	queue.items = append(queue.items, observation)
}

func (queue *ingressQueue) front() *ingressObservation {
	if queue.len() == 0 {
		return nil
	}
	return queue.items[queue.head]
}

func (queue *ingressQueue) popFront() *ingressObservation {
	observation := queue.front()
	if observation == nil {
		return nil
	}
	queue.items[queue.head] = nil
	queue.head++
	if queue.head >= 64 && queue.head*2 >= len(queue.items) {
		queue.items = append([]*ingressObservation(nil), queue.items[queue.head:]...)
		queue.head = 0
	}
	return observation
}

type compiledRegex struct {
	def       RuleDef
	re        *regexp.Regexp
	prefilter *regexPrefilter
}

type Match struct {
	RuleID                        string
	Payload                       string
	Service                       string
	Action                        string
	Threshold                     int
	Window                        int
	RiskCategory                  string
	RiskAttributionRuleID         string
	RiskAttributionCategory       string
	RiskAttributionAction         string
	RiskAttributionThreshold      int
	RiskAttributionWindow         int
	RiskAttributionMetricEligible bool
	CatalogVersion                string
	CatalogDigest                 string
	RiskModelVersion              string
	MetricEligible                bool
	ObservedAt                    time.Time
	ObservationModel              string
	Host                          netip.Addr
}

var supportedRiskCategories = map[string]struct{}{
	"exploit":           {},
	"brute_force":       {},
	"reconnaissance":    {},
	"denial_of_service": {},
	"abuse":             {},
}

func normalizeAndValidateRules(config *Config, defaultThreshold, defaultWindow int) error {
	if config == nil || len(config.Rules) == 0 {
		return fmt.Errorf("catalog has no rules")
	}
	hasRiskCatalog := len(config.RiskCategories) > 0
	if hasRiskCatalog {
		if config.CatalogVersion == "" || config.RiskModelVersion == "" {
			return fmt.Errorf("risk catalog and model versions are required")
		}
		if config.RiskModelVersion != "sw-risk-v1" {
			return fmt.Errorf("unsupported risk model %q", config.RiskModelVersion)
		}
		if len(config.RiskCategories) != len(supportedRiskCategories) {
			return fmt.Errorf("risk catalog must define exactly %d categories", len(supportedRiskCategories))
		}
	} else if config.CatalogVersion != "" || config.RiskModelVersion != "" || len(config.MetricExcludedRules) > 0 {
		return fmt.Errorf("catalog metadata requires an exhaustive risk category mapping")
	}

	categoryByRule := make(map[string]string, len(config.Rules))
	for category, ruleIDs := range config.RiskCategories {
		if _, ok := supportedRiskCategories[category]; !ok {
			return fmt.Errorf("unsupported risk category %q", category)
		}
		if len(ruleIDs) == 0 {
			return fmt.Errorf("risk category %q is empty", category)
		}
		for _, ruleID := range ruleIDs {
			if ruleID == "" {
				return fmt.Errorf("risk category %q contains an empty rule ID", category)
			}
			if previous, exists := categoryByRule[ruleID]; exists {
				return fmt.Errorf("rule %q is classified as both %q and %q", ruleID, previous, category)
			}
			categoryByRule[ruleID] = category
		}
	}

	excluded := make(map[string]struct{}, len(config.MetricExcludedRules))
	for _, ruleID := range config.MetricExcludedRules {
		if ruleID == "" {
			return fmt.Errorf("metric exclusion contains an empty rule ID")
		}
		if _, duplicate := excluded[ruleID]; duplicate {
			return fmt.Errorf("metric exclusion for rule %q is duplicated", ruleID)
		}
		excluded[ruleID] = struct{}{}
	}

	seen := make(map[string]struct{}, len(config.Rules))
	for index := range config.Rules {
		rule := &config.Rules[index]
		if rule.ID == "" {
			return fmt.Errorf("rule at index %d has an empty ID", index)
		}
		if _, duplicate := seen[rule.ID]; duplicate {
			return fmt.Errorf("rule ID %q is duplicated", rule.ID)
		}
		seen[rule.ID] = struct{}{}
		if rule.MatchScope == "" {
			rule.MatchScope = matchScopeRecord
		}
		switch rule.MatchScope {
		case matchScopeRecord, matchScopeRequestTarget:
		default:
			return fmt.Errorf("rule %q has unsupported match scope %q", rule.ID, rule.MatchScope)
		}
		if rule.MatchScope == matchScopeRequestTarget && rule.TrustedHostCapture {
			return fmt.Errorf("request-target rule %q cannot trust a host capture", rule.ID)
		}
		switch rule.Type {
		case "regex", "aho-corasick":
		default:
			return fmt.Errorf("rule %q has unsupported type %q", rule.ID, rule.Type)
		}
		if rule.Action == "" {
			rule.Action = "ban"
		}
		switch rule.Action {
		case "ban", "detect", "track":
		default:
			return fmt.Errorf("rule %q has unsupported action %q", rule.ID, rule.Action)
		}
		if rule.Threshold < 0 || rule.Window < 0 {
			return fmt.Errorf("rule %q has a negative threshold or window", rule.ID)
		}
		if rule.Action == "track" {
			if rule.Threshold == 0 {
				rule.Threshold = defaultThreshold
			}
			if rule.Window == 0 {
				rule.Window = defaultWindow
			}
		} else {
			if rule.Threshold != 0 || rule.Window != 0 {
				return fmt.Errorf("immediate rule %q must not define a threshold or window", rule.ID)
			}
			rule.Threshold = 1
			rule.Window = 0
		}
		rule.MetricEligible = true
		if _, omit := excluded[rule.ID]; omit {
			rule.MetricEligible = false
		}
		if hasRiskCatalog {
			category, classified := categoryByRule[rule.ID]
			if !classified {
				return fmt.Errorf("rule %q has no risk category", rule.ID)
			}
			rule.RiskCategory = category
		} else {
			rule.RiskCategory = "unknown"
		}
	}
	for ruleID := range categoryByRule {
		if _, exists := seen[ruleID]; !exists {
			return fmt.Errorf("risk category references unknown rule %q", ruleID)
		}
	}
	for ruleID := range excluded {
		if _, exists := seen[ruleID]; !exists {
			return fmt.Errorf("metric exclusion references unknown rule %q", ruleID)
		}
	}
	return nil
}

func NewEngine(configFile string, defaultThreshold, defaultWindow int) (*Engine, error) {
	data, err := os.ReadFile(configFile) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("failed to read signatures: %w", err)
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse signatures JSON: %w", err)
	}
	if defaultThreshold <= 0 || defaultWindow <= 0 {
		return nil, fmt.Errorf("default threshold and window must be positive")
	}
	if err := normalizeAndValidateRules(&config, defaultThreshold, defaultWindow); err != nil {
		return nil, fmt.Errorf("invalid signatures catalog: %w", err)
	}
	catalogChecksum := sha256.Sum256(data)

	e := &Engine{
		patternToRule:    make(map[string][]RuleDef),
		defaultThreshold: defaultThreshold,
		defaultWindow:    defaultWindow,
		ingressPending:   make(map[[sha256.Size]byte]*ingressPair),
		ingressOrder:     list.New(),
		ingressNow:       time.Now,
		ingressWindow:    ingressDedupWindow,
		catalogVersion:   config.CatalogVersion,
		catalogDigest:    hex.EncodeToString(catalogChecksum[:]),
		riskModelVersion: config.RiskModelVersion,
	}

	ahoBuilder := goahocorasick.NewBuilder()

	for _, rule := range config.Rules {
		if rule.MatchScope == matchScopeRequestTarget {
			e.requestTargetRules = true
		}
		switch rule.Type {
		case "aho-corasick":
			if rule.TrustedHostCapture {
				return nil, fmt.Errorf("rule %s cannot trust a host capture without a regex placeholder", rule.ID)
			}
			for _, pat := range rule.Patterns {
				ahoBuilder.AddPattern([]byte(pat))
				e.patternToRule[pat] = append(e.patternToRule[pat], rule)
				e.ahoCount++
			}
		case "regex":
			if rule.TrustedHostCapture && (strings.Count(rule.Pattern, "<HOST>") != 1 || !strings.HasPrefix(rule.Pattern, "^")) {
				return nil, fmt.Errorf("rule %s must be anchored and contain exactly one <HOST> placeholder for a trusted capture", rule.ID)
			}
			strictHostRegex := `(?P<host>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-fA-F0-9:]+:[a-fA-F0-9:]+)`
			safePattern := strings.ReplaceAll(rule.Pattern, "<HOST>", strictHostRegex)
			re, err := regexp.Compile("(?i)" + safePattern)
			if err != nil {
				return nil, fmt.Errorf("invalid regex for rule %s: %w", rule.ID, err)
			}
			if rule.TrustedHostCapture && !singleHostCapture(re) {
				return nil, fmt.Errorf("rule %s must compile to exactly one trusted host capture", rule.ID)
			}
			e.regexRules = append(e.regexRules, compiledRegex{def: rule, re: re, prefilter: compileRegexPrefilter(re.String())})
		}
	}

	if e.ahoCount > 0 {
		machine, err := ahoBuilder.Build()
		if err != nil {
			return nil, fmt.Errorf("failed to build aho-corasick machine: %w", err)
		}
		e.ahoMachine = machine
	}

	// Start garbage collector for tracker
	go e.GarbageCollector()

	return e, nil
}

func (e *Engine) RuleCount() int {
	return e.ahoCount + len(e.regexRules)
}

func (e *Engine) Scan(logLine string) *Match {
	structuralHost, hasSourceField := authoritativeRecordHost(logLine)
	requestTarget, hasRequestTarget := "", false
	if e.requestTargetRules {
		requestTarget, hasRequestTarget = extractRequestTarget(logLine)
	}
	type regexCandidate struct {
		match *Match
		start int
	}
	regexCandidates := make([]regexCandidate, 0, len(e.regexRules))
	recordText := regexScanText{text: logLine}
	targetText := regexScanText{text: requestTarget}
	decodedTarget, decodeErr := url.QueryUnescape(requestTarget)
	decodedText := regexScanText{text: decodedTarget}
	hasDecodedTarget := hasRequestTarget && decodeErr == nil && decodedTarget != requestTarget
	var firstRules [2]recordCandidate
	addRegexCandidate := func(rr *compiledRegex, input *regexScanText) {
		if !input.matches(rr.prefilter) {
			return
		}
		content := input.text
		indexes := rr.re.FindStringSubmatchIndex(content)
		if indexes == nil {
			return
		}
		hostIdx := rr.re.SubexpIndex("host")
		host := structuralHost
		if !hasSourceField && hostIdx >= 0 && rr.def.TrustedHostCapture {
			indexOffset := 2 * hostIdx
			if indexOffset+1 >= len(indexes) || indexes[indexOffset] < 0 || indexes[indexOffset+1] < 0 {
				return
			}
			var ok bool
			host, ok = canonicalSourceAddr(content[indexes[indexOffset]:indexes[indexOffset+1]])
			if !ok {
				return
			}
		}

		if len(regexCandidates) < len(firstRules) {
			firstRules[len(regexCandidates)] = recordCandidate{rr, indexes}
		}
		regexCandidates = append(regexCandidates, regexCandidate{match: &Match{
			RuleID:           rr.def.ID,
			Payload:          logLine,
			Service:          rr.def.Service,
			Action:           rr.def.Action,
			Threshold:        rr.def.Threshold,
			Window:           rr.def.Window,
			RiskCategory:     rr.def.RiskCategory,
			CatalogVersion:   e.catalogVersion,
			CatalogDigest:    e.catalogDigest,
			RiskModelVersion: e.riskModelVersion,
			MetricEligible:   rr.def.MetricEligible,
			Host:             host,
		}, start: indexes[0]})
	}
	for i := range e.regexRules {
		rr := &e.regexRules[i]
		if rr.def.MatchScope == matchScopeRecord {
			addRegexCandidate(rr, &recordText)
			continue
		}
		if !hasRequestTarget {
			continue
		}
		addRegexCandidate(rr, &targetText)
		if hasDecodedTarget {
			addRegexCandidate(rr, &decodedText)
		}
	}

	// A numeric final IPv6 group is part of the address. It must not
	// decide a tie against a service that repeats the full source.
	if len(regexCandidates) >= 2 && structuralHost.Is6() && preferCompleteSource(logLine, structuralHost, firstRules) {
		regexCandidates[0], regexCandidates[1] = regexCandidates[1], regexCandidates[0]
	}

	// A syslog record does not have a structural leading or JSON address. In
	// that case, bind the record to the host captured by the earliest matching
	// signature. Later attacker-controlled text may match another service's
	// signature, but it cannot replace that record-level authority.
	var capturedAuthority netip.Addr
	ambiguous := false
	if !hasSourceField {
		authorityStart := len(logLine) + 1
		for _, candidate := range regexCandidates {
			host := candidate.match.Host
			if !host.IsValid() {
				continue
			}
			if candidate.start < authorityStart {
				capturedAuthority, authorityStart, ambiguous = host, candidate.start, false
			} else if candidate.start == authorityStart && host != capturedAuthority {
				// Catalog order cannot settle conflicting captures at the
				// same offset. Keep the detection without a target.
				ambiguous = true
			}
		}
	}

	var best *Match
	var riskAttribution *Match
	consider := func(candidate *Match) {
		best = preferHigherImpactMatch(best, candidate)
		riskAttribution = preferHigherRiskMatch(riskAttribution, candidate)
	}
	for _, candidate := range regexCandidates {
		if ambiguous {
			candidate.match.Host = netip.Addr{}
		} else if capturedAuthority.IsValid() && candidate.match.Host.IsValid() && candidate.match.Host != capturedAuthority {
			continue
		}
		consider(candidate.match)
	}

	if e.ahoMachine != nil {
		addMatches := func(content []byte, scope string) {
			for _, ahoMatch := range e.ahoMachine.FindAllOverlapping(content) {
				for _, rule := range e.patternToRule[string(e.ahoMachine.Pattern(ahoMatch.PatternID))] {
					if rule.MatchScope != scope {
						continue
					}
					consider(&Match{
						RuleID:           rule.ID,
						Payload:          logLine,
						Service:          rule.Service,
						Action:           rule.Action,
						Threshold:        rule.Threshold,
						Window:           rule.Window,
						RiskCategory:     rule.RiskCategory,
						CatalogVersion:   e.catalogVersion,
						CatalogDigest:    e.catalogDigest,
						RiskModelVersion: e.riskModelVersion,
						MetricEligible:   rule.MetricEligible,
						Host:             structuralHost,
					})
				}
			}
		}

		addMatches([]byte(logLine), matchScopeRecord)
		decodedLine, err := url.QueryUnescape(logLine)
		if err == nil && decodedLine != logLine {
			addMatches([]byte(decodedLine), matchScopeRecord)
		}
		if hasRequestTarget {
			addMatches([]byte(requestTarget), matchScopeRequestTarget)
			if hasDecodedTarget {
				addMatches([]byte(decodedTarget), matchScopeRequestTarget)
			}
		}
	}
	if best != nil && riskAttribution != nil && riskAttribution.RuleID != best.RuleID {
		best.RiskAttributionRuleID = riskAttribution.RuleID
		best.RiskAttributionCategory = riskAttribution.RiskCategory
		best.RiskAttributionAction = riskAttribution.Action
		best.RiskAttributionThreshold = riskAttribution.Threshold
		best.RiskAttributionWindow = riskAttribution.Window
		best.RiskAttributionMetricEligible = riskAttribution.MetricEligible
	}

	return best
}

// ScanIngress scans one record and suppresses only the paired copy delivered
// by the other core-owned collector. Identical records seen repeatedly through
// one collector remain distinct attempts and therefore keep their real impact
// on threshold evaluation and telemetry.
func (e *Engine) ScanIngress(source IngressSource, logLine string) *Match {
	transportNormalized := strings.TrimSuffix(logLine, "\n")
	transportNormalized = strings.TrimSuffix(transportNormalized, "\r")
	match := e.Scan(transportNormalized)
	if match == nil || !match.Host.IsValid() {
		return match
	}
	if source != IngressSourceUDS && source != IngressSourceDirect {
		match.ObservedAt = time.Now().UTC()
		return match
	}
	if !e.acceptIngress(source, transportNormalized, match) {
		return nil
	}
	return match
}

func (e *Engine) acceptIngress(source IngressSource, logLine string, match *Match) bool {
	canonical := logLine + "\x00" + match.RuleID + "\x00" + match.Host.String()
	fingerprint := sha256.Sum256([]byte(canonical))

	e.ingressMu.Lock()
	defer e.ingressMu.Unlock()
	defer e.compactIngress()
	now := e.ingressNow()

	e.expireIngressObservations(now)
	match.ObservedAt = now.UTC()
	pair := e.ingressPending[fingerprint]
	if pair == nil {
		pair = &ingressPair{}
	}

	collector := e.ingressTotals.collector(source)
	collector.Delivered++
	switch source {
	case IngressSourceUDS:
		if observation := pair.direct.popFront(); observation != nil {
			e.ingressTotals.Paired++
			e.removeIngressObservation(observation, false)
			e.storeIngressPair(fingerprint, pair)
			return false
		}
	case IngressSourceDirect:
		if observation := pair.uds.popFront(); observation != nil {
			e.ingressTotals.Paired++
			e.removeIngressObservation(observation, false)
			e.storeIngressPair(fingerprint, pair)
			return false
		}
	}

	e.reserveIngressObservation(now)
	match.ObservationModel = IngressCorrelationModel
	if !e.ingressDegradedUntil.IsZero() && !now.After(e.ingressDegradedUntil) {
		match.ObservationModel = IngressCorrelationDegradedModel
		collector.Degraded++
	}
	observation := &ingressObservation{
		fingerprint: fingerprint,
		source:      source,
		observedAt:  now,
	}
	observation.orderEntry = e.ingressOrder.PushBack(observation)
	if source == IngressSourceUDS {
		pair.uds.push(observation)
	} else {
		pair.direct.push(observation)
	}
	e.ingressCount++
	// reserveIngressObservation may have evicted the final prior observation
	// for this fingerprint and removed its map entry. Re-publish the pair after
	// inserting the new record so its counterpart cannot become orphaned.
	e.ingressPending[fingerprint] = pair
	return true
}

// One fingerprint can hold many unpaired copies. Count distinct keys
// after admission under ingressMu, preserving the queues, their order
// and the eviction history when rebuilding a sparse index.
func (e *Engine) compactIngress() {
	live := len(e.ingressPending)
	e.ingressPeak = max(e.ingressPeak, live)
	if e.ingressPeak < 4096 || live > e.ingressPeak/8 {
		return
	}
	compact := make(map[[sha256.Size]byte]*ingressPair, live)
	maps.Copy(compact, e.ingressPending)
	e.ingressPending = compact
	e.ingressPeak = live
}

func (e *Engine) storeIngressPair(fingerprint [sha256.Size]byte, pair *ingressPair) {
	if pair == nil || pair.uds.len() == 0 && pair.direct.len() == 0 {
		delete(e.ingressPending, fingerprint)
	}
}

func (e *Engine) expireIngressObservations(now time.Time) {
	for e.ingressOrder.Len() > 0 {
		observation := e.ingressOrder.Front().Value.(*ingressObservation)
		age := now.Sub(observation.observedAt)
		// time.Now carries a monotonic component in production. If a test clock
		// or wall clock adjustment nevertheless moves backwards, retain the
		// record instead of creating a duplicate-counting window.
		if age <= e.ingressWindow {
			break
		}
		e.ingressTotals.collector(observation.source).Expired++
		e.removeIngressObservation(observation, true)
	}
}

func (e *Engine) reserveIngressObservation(now time.Time) {
	evicted := false
	for e.ingressCount >= ingressPendingLimit && e.ingressOrder.Len() > 0 {
		observation := e.ingressOrder.Front().Value.(*ingressObservation)
		e.ingressTotals.collector(observation.source).Evicted++
		e.removeIngressObservation(observation, true)
		evicted = true
	}
	if evicted {
		e.ingressDegradedUntil = now.Add(e.ingressWindow)
	}
}

// removeIngressObservation removes one active observation in amortized O(1),
// strictly bounded by ingressPendingLimit. When the caller already popped the
// per-source queue, removeFromPair must be false.
func (e *Engine) removeIngressObservation(observation *ingressObservation, removeFromPair bool) {
	if observation == nil || observation.orderEntry == nil {
		return
	}
	if removeFromPair {
		pair := e.ingressPending[observation.fingerprint]
		if pair != nil {
			var removed *ingressObservation
			if observation.source == IngressSourceUDS {
				removed = pair.uds.popFront()
			} else {
				removed = pair.direct.popFront()
			}
			if removed != observation {
				panic("engine ingress queue order invariant violated")
			}
			e.storeIngressPair(observation.fingerprint, pair)
		}
	}
	e.ingressOrder.Remove(observation.orderEntry)
	observation.orderEntry = nil
	e.ingressCount--
	if e.ingressCount < 0 {
		panic("engine ingress observation count invariant violated")
	}
}

func singleHostCapture(re *regexp.Regexp) bool {
	count := 0
	for _, name := range re.SubexpNames() {
		if name == "host" {
			count++
		}
	}
	return count == 1
}

type recordCandidate struct {
	*compiledRegex
	indexes []int
}

// Only break an exact policy tie between two record expressions. Never
// suppress a sole match, promote an untrusted source or change risk ranking.
func preferCompleteSource(line string, source netip.Addr, rules [2]recordCandidate) bool {
	endpoint, service := rules[0], rules[1]
	a, b := &endpoint.def, &service.def
	if a.Action != "track" || b.Action != "track" || a.MatchScope != matchScopeRecord || b.MatchScope != matchScopeRecord ||
		a.Threshold != b.Threshold || a.Window != b.Window || a.MetricEligible != b.MetricEligible || a.RiskCategory != b.RiskCategory ||
		a.TrustedHostCapture || b.TrustedHostCapture || !strings.HasPrefix(a.Pattern, `<HOST>:\d+ `) ||
		strings.Count(b.Pattern, "<HOST>") != 1 || !singleHostCapture(endpoint.re) || !singleHostCapture(service.re) {
		return false
	}
	record := strings.TrimLeftFunc(line, unicode.IsSpace)
	end := strings.IndexAny(record, " \t")
	if end <= 0 {
		return false
	}
	leading, err := netip.ParseAddr(record[:end])
	if err != nil || leading != source {
		return false
	}
	offset := len(line) - len(record)
	hit := endpoint.indexes
	port := strings.LastIndexByte(record[:end], ':')
	if len(hit) < 4 || hit[0] != offset || hit[3] != offset+port || port < 1 {
		return false
	}
	fields := service.indexes
	index := service.re.SubexpIndex("host") * 2
	if index < 2 || index+1 >= len(fields) || fields[0] < offset+end || fields[index] < 0 {
		return false
	}
	repeated, err := netip.ParseAddr(line[fields[index]:fields[index+1]])
	// Keep the normal order when another endpoint in the body
	// independently explains the first service.
	return err == nil && repeated == source && !endpoint.re.MatchString(record[end:])
}

func preferHigherImpactMatch(current, candidate *Match) *Match {
	if current == nil {
		return candidate
	}
	if candidate.Host.IsValid() != current.Host.IsValid() {
		if candidate.Host.IsValid() {
			return candidate
		}
		return current
	}
	if matchImpact(candidate.Action) > matchImpact(current.Action) {
		return candidate
	}
	return current
}

func preferHigherRiskMatch(current, candidate *Match) *Match {
	if current == nil {
		return candidate
	}
	if candidate.Host.IsValid() != current.Host.IsValid() {
		if candidate.Host.IsValid() {
			return candidate
		}
		return current
	}
	if candidate.MetricEligible != current.MetricEligible {
		if candidate.MetricEligible {
			return candidate
		}
		return current
	}
	candidateScore := matchInitialRiskScore(candidate)
	currentScore := matchInitialRiskScore(current)
	if candidateScore != currentScore {
		if candidateScore > currentScore {
			return candidate
		}
		return current
	}
	if matchCategoryBase(candidate.RiskCategory) != matchCategoryBase(current.RiskCategory) {
		if matchCategoryBase(candidate.RiskCategory) > matchCategoryBase(current.RiskCategory) {
			return candidate
		}
		return current
	}
	if matchImpact(candidate.Action) > matchImpact(current.Action) {
		return candidate
	}
	return current
}

// matchInitialRiskScore mirrors the sw-risk-v1 score for one physical
// observation. Selecting the event with the highest evidence-based score
// prevents a generic track rule from hiding a simultaneous exploit signature.
func matchInitialRiskScore(match *Match) int {
	if match == nil {
		return -1
	}
	score := matchCategoryBase(match.RiskCategory)
	switch match.Action {
	case "ban":
		score += 30
	case "detect":
		score += 20
	case "track":
		threshold := match.Threshold
		if threshold <= 1 {
			score += 40
		} else {
			score += (40 + threshold - 1) / threshold
		}
	}
	if score > 100 {
		return 100
	}
	return score
}

func matchCategoryBase(category string) int {
	switch category {
	case "exploit":
		return 50
	case "denial_of_service":
		return 40
	case "brute_force", "reconnaissance":
		return 20
	case "abuse":
		return 10
	default:
		return 0
	}
}

func matchImpact(action string) int {
	switch action {
	case "detect":
		return 1
	case "track":
		return 2
	default:
		return 3
	}
}

var jsonRequestTargetFieldNames = map[string]struct{}{
	"path":           {},
	"uri":            {},
	"request_uri":    {},
	"requestURI":     {},
	"RequestURI":     {},
	"RequestPath":    {},
	"request_target": {},
	"requestTarget":  {},
	"RequestTarget":  {},
}

var jsonRequestLineFieldNames = map[string]struct{}{
	"request":      {},
	"request_line": {},
	"RequestLine":  {},
}

// extractRequestTarget returns only an unambiguous HTTP request-target. It is
// intentionally strict: scoped immediate-ban rules must not fall back to the
// complete record when a supported access-log record is malformed or lacks a
// target.
func extractRequestTarget(logLine string) (string, bool) {
	if len(logLine) == 0 || len(logLine) > maxScopedRecordBytes {
		return "", false
	}
	trimmed := strings.TrimSpace(logLine)
	if trimmed == "" {
		return "", false
	}
	if looksLikeJSONObject(trimmed) {
		return extractTopLevelJSONRequestTarget(logLine)
	}
	if !validTextFraming(logLine) {
		return "", false
	}
	trimmed = strings.Trim(logLine, " \t")
	if target, ok := extractCommonAccessLogRequestTarget(trimmed); ok {
		return target, true
	}
	return extractPrefixedRequestTarget(trimmed)
}

// extractCommonAccessLogRequestTarget accepts the Apache/Nginx common and
// combined access-log prefix:
//
//	host ident user [timestamp] "METHOD request-target HTTP/version" status bytes
//
// The request field is consumed at its structural position, so later quoted
// Referer and User-Agent fields can never be mistaken for request data.
func extractCommonAccessLogRequestTarget(logLine string) (string, bool) {
	position := 0
	host, ok := consumeAccessLogToken(logLine, &position)
	if !ok {
		return "", false
	}
	if _, valid := canonicalSourceAddr(host); !valid {
		return "", false
	}
	if _, ok := consumeAccessLogToken(logLine, &position); !ok {
		return "", false
	}
	if _, ok := consumeAccessLogToken(logLine, &position); !ok {
		return "", false
	}
	consumeAccessLogWhitespace(logLine, &position)
	if position >= len(logLine) || logLine[position] != '[' {
		return "", false
	}
	timestampEnd := strings.IndexByte(logLine[position+1:], ']')
	if timestampEnd < 0 || timestampEnd > 128 {
		return "", false
	}
	position += timestampEnd + 2
	if !consumeAccessLogWhitespace(logLine, &position) || position >= len(logLine) || logLine[position] != '"' {
		return "", false
	}
	position++
	requestEnd := strings.IndexByte(logLine[position:], '"')
	if requestEnd < 0 || requestEnd > maxRequestTargetBytes+64 {
		return "", false
	}
	requestLine := logLine[position : position+requestEnd]
	position += requestEnd + 1
	target, ok := parseHTTPRequestLine(requestLine)
	if !ok {
		return "", false
	}
	if !consumeAccessLogWhitespace(logLine, &position) {
		return "", false
	}
	status, ok := consumeAccessLogToken(logLine, &position)
	if !ok || len(status) != 3 || !allASCIIDigits(status) {
		return "", false
	}
	size, ok := consumeAccessLogToken(logLine, &position)
	if !ok || size != "-" && !allASCIIDigits(size) {
		return "", false
	}
	return target, true
}

// extractPrefixedRequestTarget preserves the compact access-record form used
// by direct collectors and existing integrations: host METHOD target HTTP/x.
func extractPrefixedRequestTarget(logLine string) (string, bool) {
	position := 0
	host, ok := consumeAccessLogToken(logLine, &position)
	if !ok || !isAccessLogSource(host) || !consumeAccessLogWhitespace(logLine, &position) {
		return "", false
	}
	// Keep the exact method, target, version and intervening bytes.
	// Splitting the whole record would normalize ambiguous separators
	// and allocate space for every field in a potentially long trailer.
	start := position
	for range 3 {
		if _, ok := consumeAccessLogToken(logLine, &position); !ok {
			return "", false
		}
	}
	return parseHTTPRequestLine(logLine[start:position])
}

func isAccessLogSource(value string) bool {
	if _, ok := canonicalSourceAddr(value); ok {
		return true
	}
	addressPort, err := netip.ParseAddrPort(value)
	if err != nil {
		return false
	}
	_, ok := canonicalSourceAddr(addressPort.Addr().String())
	return ok && addressPort.Port() != 0
}

func consumeAccessLogToken(input string, position *int) (string, bool) {
	consumeAccessLogWhitespace(input, position)
	if *position >= len(input) {
		return "", false
	}
	start := *position
	for *position < len(input) {
		switch input[*position] {
		case ' ', '\t', '\r', '\n':
			return input[start:*position], *position > start
		default:
			(*position)++
		}
	}
	return input[start:*position], *position > start
}

func consumeAccessLogWhitespace(input string, position *int) bool {
	start := *position
	for *position < len(input) && (input[*position] == ' ' || input[*position] == '\t') {
		(*position)++
	}
	return *position > start
}

func parseHTTPRequestLine(requestLine string) (string, bool) {
	if len(requestLine) == 0 || len(requestLine) > maxRequestTargetBytes+64 || strings.ContainsAny(requestLine, "\t\r\n") {
		return "", false
	}
	parts := strings.Split(requestLine, " ")
	if len(parts) != 3 || !validHTTPMethod(parts[0]) || !validHTTPVersion(parts[2]) || !validRequestTarget(parts[1]) {
		return "", false
	}
	return parts[1], true
}

func validHTTPMethod(method string) bool {
	if len(method) == 0 || len(method) > 32 {
		return false
	}
	for index := 0; index < len(method); index++ {
		character := method[index]
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

func validHTTPVersion(version string) bool {
	if !strings.HasPrefix(version, "HTTP/") {
		return false
	}
	number := strings.TrimPrefix(version, "HTTP/")
	if number == "" {
		return false
	}
	dotSeen := false
	for index := 0; index < len(number); index++ {
		if number[index] == '.' && !dotSeen && index > 0 && index+1 < len(number) {
			dotSeen = true
			continue
		}
		if number[index] < '0' || number[index] > '9' {
			return false
		}
	}
	return true
}

func validRequestTarget(target string) bool {
	if len(target) == 0 || len(target) > maxRequestTargetBytes {
		return false
	}
	for index := 0; index < len(target); index++ {
		if target[index] <= ' ' || target[index] == 0x7f {
			return false
		}
	}
	return true
}

func allASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

// Exact spellings take precedence. An unsupported spelling must not
// shadow a supported key for readers that compare names without case.
func shadowsJSONField(key string, fields map[string]struct{}) bool {
	for name := range fields {
		if strings.EqualFold(name, key) {
			return true
		}
	}
	return false
}

func extractTopLevelJSONRequestTarget(logLine string) (string, bool) {
	if !utf8.ValidString(logLine) || !jsontext.ValidSurrogates(logLine) {
		return "", false
	}
	decoder := json.NewDecoder(strings.NewReader(logLine))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return "", false
	}

	seen := make(map[string]struct{})
	candidate := ""
	fullRequest := ""
	hasCandidate := false
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", false
		}
		key, ok := keyToken.(string)
		if !ok {
			return "", false
		}
		if _, duplicate := seen[key]; duplicate {
			return "", false
		}
		seen[key] = struct{}{}

		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", false
		}
		_, directTarget := jsonRequestTargetFieldNames[key]
		_, requestLine := jsonRequestLineFieldNames[key]
		if !directTarget && !requestLine {
			if shadowsJSONField(key, jsonRequestTargetFieldNames) || shadowsJSONField(key, jsonRequestLineFieldNames) {
				return "", false
			}
			continue
		}
		var encoded string
		if err := json.Unmarshal(value, &encoded); err != nil {
			return "", false
		}
		target := encoded
		if requestLine {
			// Two complete requests can share a target but disagree on
			// method or protocol. Require the same decoded request line.
			if fullRequest != "" && fullRequest != encoded {
				return "", false
			}
			var valid bool
			target, valid = parseHTTPRequestLine(encoded)
			if !valid {
				return "", false
			}
			fullRequest = encoded
		} else if !validRequestTarget(target) {
			return "", false
		}
		if hasCandidate && candidate != target {
			return "", false
		}
		candidate = target
		hasCandidate = true
	}

	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return "", false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", false
	}
	return candidate, hasCandidate
}

type trackingKey struct {
	source, rule string
}

type eventBucket struct {
	second int64
	count  int
}

type eventWindow struct {
	seconds   int64
	events    []eventBucket
	pending   int
	discarded int // Expired prefix still in the current backing array.
}

// Preserve the inclusive cutoff for both admission and cleanup. A wall
// clock correction alone must not erase already recorded attempts.
func (w *eventWindow) trim(now int64) {
	start := now - w.seconds
	for len(w.events) > 0 && w.events[0].second < start {
		w.pending -= w.events[0].count
		w.events = w.events[1:]
		w.discarded++
	}
	// Several small trims can leave the same large allocation behind
	// as one long idle interval. Count only buckets in this allocation.
	if occupied := w.discarded + len(w.events); occupied >= 256 && len(w.events) <= occupied/8 {
		w.events = slices.Clone(w.events)
		w.discarded = 0
	}
}

// Keep one bucket per occupied second. The caller holds trackerMu across
// trim and record. Only a clock rollback requires an interior insertion.
func (w *eventWindow) record(now int64) {
	previousCapacity := cap(w.events)
	last := len(w.events) - 1
	switch {
	case last < 0 || w.events[last].second < now:
		w.events = append(w.events, eventBucket{second: now, count: 1})
	case w.events[last].second == now:
		w.events[last].count++
	default:
		i, found := slices.BinarySearchFunc(w.events, now, func(b eventBucket, second int64) int { return cmp.Compare(b.second, second) })
		if found {
			w.events[i].count++
		} else {
			w.events = slices.Insert(w.events, i, eventBucket{second: now, count: 1})
		}
	}
	// Both append and an out-of-order insertion can move the suffix.
	if cap(w.events) != previousCapacity {
		w.discarded = 0
	}
	w.pending++
}

// EvaluateThreshold returns true once the source reaches the rule limit.
func (e *Engine) EvaluateThreshold(ip string, ruleID string, customThreshold, customWindow int) bool {
	threshold := customThreshold
	window := customWindow

	if threshold <= 0 {
		threshold = e.defaultThreshold
	}
	if window <= 0 {
		window = e.defaultWindow
	}
	if threshold <= 1 {
		return true // Instant ban if threshold is 1 or less
	}

	key := trackingKey{source: ip, rule: ruleID}
	e.trackerMu.Lock()
	defer e.trackerMu.Unlock()
	now := time.Now().Unix()
	state := e.tracker[key]
	state.seconds = int64(window)
	state.trim(now)
	if state.pending >= threshold-1 {
		delete(e.tracker, key)
		return true
	}

	if e.tracker == nil {
		e.tracker = make(map[trackingKey]eventWindow)
	}
	state.record(now)
	e.tracker[key] = state
	e.trackerPeak = max(e.trackerPeak, len(e.tracker))
	return false
}

// A fixed cleanup horizon can discard valid long-window observations or
// keep expired short-window observations for an unnecessarily long time.
func (e *Engine) collectThresholds() {
	e.trackerMu.Lock()
	defer e.trackerMu.Unlock()
	now := time.Now().Unix()
	for key, state := range e.tracker {
		state.trim(now)
		if len(state.events) == 0 {
			delete(e.tracker, key)
		} else {
			e.tracker[key] = state
		}
	}
	// A few long-lived windows can keep a large burst allocation alive.
	// Rebuild only during cleanup after a large drop, including crossings
	// that retired keys before this pass. Keep every live window intact.
	switch live := len(e.tracker); {
	case live == 0:
		e.tracker = nil
		e.trackerPeak = 0
	case e.trackerPeak >= 4096 && live <= e.trackerPeak/8:
		compact := make(map[trackingKey]eventWindow, live)
		maps.Copy(compact, e.tracker)
		e.tracker = compact
		e.trackerPeak = live
	}
}

func (e *Engine) GarbageCollector() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		e.collectThresholds()
	}
}

var jsonIPFieldNames = map[string]struct{}{
	"ClientHost": {},
	"remote_ip":  {},
	"remoteAddr": {},
	"client_ip":  {},
	"ClientAddr": {},
}

func ExtractIP(logLine string) string {
	addr, _ := authoritativeRecordHost(logLine)
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

// Recognize an object even behind a byte order mark. Decode the original
// bytes so only JSON whitespace can surround an authoritative record.
func looksLikeJSONObject(trimmed string) bool {
	if strings.HasPrefix(trimmed, "\ufeff") {
		trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool {
			return r == '\ufeff' || unicode.IsSpace(r)
		})
	}
	return strings.HasPrefix(trimmed, "{")
}

// The collector already removed the transport terminator. A plain record
// must be one line. Only horizontal ASCII separators delimit the first
// field. An ambiguous boundary cannot transfer trust to a later capture.
func validTextFraming(record string) bool {
	if strings.ContainsAny(record, "\x00\r\n") {
		return false
	}
	line := strings.TrimLeft(record, " \t")
	end := strings.IndexFunc(line, func(r rune) bool { return r == '\ufeff' || unicode.IsSpace(r) })
	return end < 0 || line[end] == ' ' || line[end] == '\t'
}

// A leading address or JSON object reserves source attribution even when
// the address is excluded or the object cannot establish a unique host.
// Only records without either structure may use a trusted service capture.
func authoritativeRecordHost(record string) (netip.Addr, bool) {
	logLine := strings.TrimSpace(record)
	if logLine == "" {
		return netip.Addr{}, false
	}
	if looksLikeJSONObject(logLine) {
		addr, _ := extractTopLevelJSONAddr(record)
		return addr, true
	}
	if !validTextFraming(record) {
		return netip.Addr{}, true
	}

	// A leading address is authoritative for conventional access logs. Checking it
	// first prevents attacker-controlled text later in the record from replacing it.
	leadingEnd := strings.IndexAny(logLine, " \t")
	if leadingEnd < 0 {
		leadingEnd = len(logLine)
	}
	leading := logLine[:leadingEnd]
	if addr, err := netip.ParseAddr(leading); err == nil {
		host, _ := validatedSourceAddr(addr)
		return host, true
	}
	// Compact access records may start with an endpoint. Its port does
	// not authenticate the host. Even an invalid port cannot transfer
	// attribution to a service capture later in the record.
	if bracketed, ok := strings.CutPrefix(leading, "["); ok {
		if host, suffix, closed := strings.Cut(bracketed, "]"); closed && (suffix == "" || strings.HasPrefix(suffix, ":")) {
			_, err := netip.ParseAddr(host)
			return netip.Addr{}, err == nil
		}
	} else if host, _, ok := strings.Cut(leading, ":"); ok {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
			return netip.Addr{}, true
		}
	}
	return netip.Addr{}, false
}

func extractTopLevelJSONAddr(logLine string) (netip.Addr, bool) {
	// encoding/json repairs both malformed UTF-8 and unpaired escapes.
	// Keep the raw observation but never attribute a repaired document.
	if !utf8.ValidString(logLine) || !jsontext.ValidSurrogates(logLine) {
		return netip.Addr{}, false
	}
	decoder := json.NewDecoder(strings.NewReader(logLine))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return netip.Addr{}, false
	}

	seen := make(map[string]struct{})
	var candidate netip.Addr
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return netip.Addr{}, false
		}
		key, ok := keyToken.(string)
		if !ok {
			return netip.Addr{}, false
		}
		if _, duplicate := seen[key]; duplicate {
			return netip.Addr{}, false
		}
		seen[key] = struct{}{}

		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return netip.Addr{}, false
		}
		if _, supported := jsonIPFieldNames[key]; !supported {
			if shadowsJSONField(key, jsonIPFieldNames) {
				return netip.Addr{}, false
			}
			continue
		}

		var encodedAddr string
		if err := json.Unmarshal(value, &encodedAddr); err != nil {
			return netip.Addr{}, false
		}
		addr, valid := canonicalSourceAddr(encodedAddr)
		if !valid {
			return netip.Addr{}, false
		}
		if candidate.IsValid() && candidate != addr {
			return netip.Addr{}, false
		}
		candidate = addr
	}

	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return netip.Addr{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return netip.Addr{}, false
	}
	return candidate, candidate.IsValid()
}

func canonicalSourceAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return validatedSourceAddr(addr)
}

func validatedSourceAddr(addr netip.Addr) (netip.Addr, bool) {
	// A zone is local to the originating interface. Never strip it from
	// a mapped address or pass it to an address-only firewall policy.
	if addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() {
		return netip.Addr{}, false
	}
	return addr, true
}
