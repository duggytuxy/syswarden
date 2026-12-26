package integrity

import (
	"context"
	"errors"
	"os"
	"reflect"

	"syswarden-core/journal"
)

// MonitorRestart requires a freshly resolved baseline head, both reviewed
// approvals, the full retained rotation interval and an unused writer name.
// Include all scan-only restart publications after the two approvals.
// The entire reviewed suffix must match the independent inputs exactly.
type MonitorRestart struct {
	Current               Head                      `json:"-"`
	Previous, Replacement RetainedAudit             `json:"-"`
	Successors            []RetainedAudit           `json:"-"`
	History               []journal.RetainedSegment `json:"-"`
	Name                  string                    `json:"-"`
	Limits                journal.Limits            `json:"-"`
}

// RestartMonitor requires private review, rotation and monitoring grants
// under one exclusive operation lease. It never trusts a cached report.
// Close the returned monitor before publishing or closing its writer.
// No coverage carries across restart. Poll immediately with a fresh head.
func (p LocationPolicy) RestartMonitor(ctx context.Context, parent, directory *os.File, custody journal.CustodiedWindow, plan MonitorRestart) (Monitor, *journal.Segment, error) {
	if ctx == nil || plan.Current != plan.Replacement.Approval.Expected {
		return Monitor{}, nil, ErrHistory
	}
	history, err := journal.CopyRetainedHistory(plan.History)
	if err != nil || len(history) < 2 || len(plan.Successors) > len(history)-2 {
		return Monitor{}, nil, errors.Join(ErrHistory, err)
	}
	suffix := history[len(history)-2-len(plan.Successors):]
	if !reflect.DeepEqual(suffix[0], plan.Previous.Segment) || !reflect.DeepEqual(suffix[1], plan.Replacement.Segment) {
		return Monitor{}, nil, ErrHistory
	}
	for i, successor := range plan.Successors {
		if !reflect.DeepEqual(suffix[i+2], successor.Segment) {
			return Monitor{}, nil, ErrHistory
		}
	}
	anchor := custody.WatchAnchor()
	if anchor == nil {
		return Monitor{}, nil, ErrAudit
	}
	var monitor Monitor
	var writer *journal.Segment
	rotate := func(review ReplacementAudit, recheck func() error) error {
		if !anchor() || !reflect.DeepEqual(history, plan.History) {
			return ErrHistory
		}
		// Reserve room for at least the mandatory first reconciliation.
		if len(review.replacement.Scans) >= MaxAuditScans {
			return ErrHistory
		}
		var err error
		writer, err = custody.CreateNextSegment(ctx, directory, plan.Name, history, plan.Limits)
		if err != nil {
			return err
		}
		if !anchor() || !reflect.DeepEqual(history, plan.History) {
			return ErrHistory
		}
		if err = recheck(); err != nil {
			return err
		}
		monitor, err = p.NewMonitor(parent, plan.Replacement.Approval, writer, review.restart.cursor)
		if err != nil {
			return err
		}
		// The signed approval can predate the final scan. Never let a
		// backward clock authorize a comparison before that later event.
		monitor.state.last = scanInstant(review.restart.notBefore)
		return nil
	}
	_, err = p.readReplacementAudit(parent, directory, custody, plan.Previous, plan.Replacement, plan.Successors, rotate)
	if err != nil {
		if writer != nil {
			err = errors.Join(err, journal.ErrCommitUncertain, monitor.Close(), writer.Close())
		}
		return Monitor{}, nil, err
	}
	return monitor, writer, nil
}

// RestartPosition is for private verification of the first scan after
// restart. Authenticate its complete group and end cursor independently.
// The group must begin with a stale warning even after a prior match.
func (r ReplacementAudit) RestartPosition() AuditPosition {
	return r.restart
}
