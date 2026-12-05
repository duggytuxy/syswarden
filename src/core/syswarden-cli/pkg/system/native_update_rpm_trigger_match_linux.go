//go:build linux

package system

import (
	"errors"
	"path"
	"strings"
	"unicode/utf8"
)

// RPM 13b4521341781293c41ac898aa9c2d2f6bc1f21d lib/rpmfi.c cmpPfx
// compares strlen(prefix) bytes with strncmp. The trailing slash is meaningful;
// a prefix is not necessarily a complete directory component. This function
// intentionally does not change the separate dpkg trigger-path contract.
func nativeRPMTriggerPrefixMatches(prefix string, archive nativeUpdateArchive) (bool, error) {
	canonical := strings.TrimSuffix(prefix, "/")
	if prefix == "/" {
		canonical = "/"
	}
	if prefix == "" || len(prefix) > 4096 || prefix != "/" && canonical == "/" || !utf8.ValidString(prefix) || !strings.HasPrefix(prefix, "/") || path.Clean(canonical) != canonical || strings.ContainsAny(prefix, "\x00\r\n\t *?[]") {
		return false, errors.New("installed RPM trigger prefix is ambiguous")
	}
	for _, member := range archive.Members {
		candidate := "/" + member.Path
		if strings.HasPrefix(candidate, prefix) {
			return true, nil
		}
	}
	return false, nil
}

// These entries bind possible script invocations from the reviewed package
// pair. RPM can still skip files during the transaction. Neither the header
// ordering here nor an archive prefix proves execution, ordering or effects.
type nativeRPMFileTriggerPrefix struct {
	Path      string
	Source    bool
	Candidate bool
}

// The reviewed RPM 4.19 addTriggers walks consecutive script indices and
// checks only the first name at each index. rpmdsFilterTi preserves header
// order. Queuing also requires a priority and a file still installed when RPM
// processes the erase. The latter cannot be attested by an archive or an
// earlier RPM database snapshot.
type nativeRPMPostUnQueueInput struct {
	FirstPrefix           string
	EarlierIndicesPresent bool
	SourceArchiveMatches  bool
}

type nativeRPMFileTrigger struct {
	Owner              string
	Family             string
	Index              int
	Sense              uint64
	InputRole          string
	Priority           uint64
	PriorityPresent    bool
	ScriptFlags        uint64
	ScriptFlagsPresent bool
	Interpreter        string
	ScriptSHA256       string
	Prefixes           []nativeRPMFileTriggerPrefix
	PostUnQueueInput   *nativeRPMPostUnQueueInput `json:",omitempty"`
}

// The public diagnostic summarizes the associations without printing local
// paths, interpreters, script bytes or package identities from the host.
type nativeRPMFileTriggerRefusal struct {
	StateSHA256 string
	Triggers    []nativeRPMFileTrigger
}

// The caller has validated the complete header, including every parallel tag
// length and script index, through nativeRPMObservedState. Native rpmds groups
// prefixes by script index and uses the first sense in a group. A mixed group
// is ambiguous for review, even when only a later prefix overlaps our files.
func nativeRPMFileTriggersForHeader(header nativeRPMQueryHeader, owner, family string, plan *nativePayloadObservationInputs) ([]nativeRPMFileTrigger, error) {
	tags := header.Tags
	names := tags[family+"NAME"].Strings
	if len(names) == 0 {
		return nil, nil
	}
	scripts := tags[family+"SCRIPTS"].Strings
	type scriptGroup struct {
		sense     uint64
		overlap   bool
		ambiguous bool
		prefixes  []nativeRPMFileTriggerPrefix
	}
	groups := make([]scriptGroup, len(scripts))
	for i, raw := range names {
		prefix := string(raw)
		source, err := nativeRPMTriggerPrefixMatches(prefix, plan.Source.Archive)
		if err != nil {
			return nil, err
		}
		candidate, err := nativeRPMTriggerPrefixMatches(prefix, plan.Candidate.Archive)
		if err != nil {
			return nil, err
		}
		group := &groups[tags[family+"INDEX"].Numbers[i]]
		sense := tags[family+"FLAGS"].Numbers[i]
		if len(tags[family+"VERSION"].Strings[i]) != 0 || len(group.prefixes) != 0 && group.sense != sense {
			group.ambiguous = true
		}
		group.sense = sense
		group.overlap = group.overlap || source || candidate
		group.prefixes = append(group.prefixes, nativeRPMFileTriggerPrefix{prefix, source, candidate})
	}

	var result []nativeRPMFileTrigger
	earlierIndicesPresent := true
	for index, group := range groups {
		if len(group.prefixes) == 0 {
			earlierIndicesPresent = false
			continue
		}
		if !group.overlap {
			continue
		}
		if group.ambiguous {
			return nil, errors.New("installed RPM file trigger group has an ambiguous condition")
		}
		var role string
		switch group.sense {
		case 1 << 16: // RPMSENSE_TRIGGERIN
			role = "candidate"
		case 1 << 17, 1 << 18: // RPMSENSE_TRIGGERUN, RPMSENSE_TRIGGERPOSTUN
			role = "source"
		default:
			return nil, errors.New("installed RPM file trigger sense is unsupported")
		}
		entry := nativeRPMFileTrigger{
			Owner: owner, Family: family, Index: index, Sense: group.sense, InputRole: role,
			Interpreter: string(tags[family+"SCRIPTPROG"].Strings[index]), ScriptSHA256: apkTransitionDigest(scripts[index]), Prefixes: group.prefixes,
		}
		if family == "TRANSFILETRIGGER" && group.sense == 1<<18 {
			first := group.prefixes[0]
			entry.PostUnQueueInput = &nativeRPMPostUnQueueInput{
				FirstPrefix: first.Path, EarlierIndicesPresent: earlierIndicesPresent, SourceArchiveMatches: first.Source,
			}
		}
		if priority := tags[family+"PRIORITIES"]; priority.Present {
			entry.Priority, entry.PriorityPresent = priority.Numbers[index], true
		}
		if flags := tags[family+"SCRIPTFLAGS"]; flags.Present {
			entry.ScriptFlags, entry.ScriptFlagsPresent = flags.Numbers[index], true
		}
		result = append(result, entry)
	}
	return result, nil
}
