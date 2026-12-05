//go:build linux

package system

import (
	"context"
	"errors"
	"syswarden-cli/pkg/cronstate"
)

const nativeCronWriterPath = cronstate.WriterLockRelativePath
const nativeCronWriterContent = cronstate.WriterLockContent

type nativeCronWriterLease interface {
	Validate() error
	Close() error
}
type nativeCronWriterCustody struct {
	historical        *nativeHistoricalExecutable
	source, candidate nativeCronWriterLease
	acquire           func() (nativeCronWriterLease, error)
}

func acquireNativeCronWriterCustody() (*nativeCronWriterCustody, error) {
	acquire := func() (nativeCronWriterLease, error) { return cronstate.AcquireWriterLease("/", 0, 0) }
	source, err := acquire()
	if err != nil {
		return nil, err
	}
	return &nativeCronWriterCustody{source: source, acquire: acquire}, nil
}

// Keep the old inode locked until closure even after payload replacement.
// New writers must also check native debt under their acquired lock. After the
// authenticated payload boundary, retain the candidate inode as well.
func (c *nativeCronWriterCustody) Revalidate(replaced bool) error {
	if c == nil || c.source == nil && c.historical == nil || c.acquire == nil {
		return errors.New("native scheduling writer custody is unavailable")
	}
	if c.historical != nil {
		if err := c.historical.Validate(replaced); err != nil {
			return err
		}
		if !replaced {
			return nil
		}
	} else if !replaced {
		return c.source.Validate()
	}
	if c.candidate != nil {
		return c.candidate.Validate()
	}
	if c.source != nil {
		if err := c.source.Validate(); err == nil {
			return nil
		}
	}
	candidate, err := c.acquire()
	if err != nil {
		return err
	}
	c.candidate = candidate
	return candidate.Validate()
}
func (c *nativeCronWriterCustody) Close() error {
	if c == nil {
		return nil
	}
	var result error
	if c.historical != nil {
		result = errors.Join(result, c.historical.Close())
		c.historical = nil
	}
	if c.candidate != nil {
		result = errors.Join(result, c.candidate.Close())
		c.candidate = nil
	}
	if c.source != nil {
		result = errors.Join(result, c.source.Close())
		c.source = nil
	}
	return result
}

func nativeUpdateCronWriterMember(archive nativeUpdateArchive) (nativeUpdateMember, bool, error) {
	member, present := nativeUpdateArchiveMember(archive, nativeCronWriterPath)
	if !present {
		return member, false, nil
	}
	if member.Kind != "file" || member.Mode != 0600 || member.Size != int64(len(nativeCronWriterContent)) || member.SHA256 != apkTransitionDigest([]byte(nativeCronWriterContent)) || member.Target != "" {
		return member, true, errors.New("native cron writer payload differs from its exact private contract")
	}
	return member, true, nil
}
func nativeUpdateCronWriterAddition(plan *nativeUpdatePreparation, member nativeUpdateMember) bool {
	return nativeUpdateCronWriterAdditionInputs(nativeObservationInputsForUpdate(plan), member)
}

func nativeUpdateCronWriterAdditionInputs(plan *nativePayloadObservationInputs, member nativeUpdateMember) bool {
	if plan == nil {
		return false
	}
	_, present, err := nativeUpdateCronWriterMember(plan.Candidate.Archive)
	if err != nil || !present {
		return false
	}
	return member.Path == nativeCronWriterPath || member.Kind == "directory" && member.Mode == 0755 && member.Path == "usr/lib/syswarden"
}
func (m *nativeUpdateMonitor) holdCronWriter(plan *nativeUpdatePreparation, recovery bool) error {
	if m == nil || plan == nil {
		return errors.New("native cron writer custody has no plan")
	}
	_, candidate, err := nativeUpdateCronWriterMember(plan.Candidate.Archive)
	if err != nil || !candidate {
		return err
	}
	_, source, err := nativeUpdateCronWriterMember(plan.Source.Archive)
	if err != nil {
		return err
	}
	if !source && !recovery {
		_, err := nativeUpdateRequiredExecutableFence(plan)
		return err
	}
	m.cron, err = acquireNativeCronWriterCustody()
	return err
}

// APK policy custody remains independent from scheduling custody and its
// authenticated native payload boundary. Coordinator identity is checked first.
type apkCronWriterPolicyLease struct {
	apkInactiveLease
	cron       *nativeCronWriterCustody
	historical *apkHistoricalWriter
}

func wrapAPKPolicyCronWriter(ctx context.Context, lease apkInactiveLease) (apkInactiveLease, error) {
	if ctx == nil {
		return nil, errors.Join(errors.New("APK scheduling custody needs a live context"), lease.Close())
	}
	if historical, _ := ctx.Value(apkHistoricalWriterKey{}).(*apkHistoricalWriter); historical != nil {
		if err := historical.Revalidate(false); err != nil {
			return nil, errors.Join(err, lease.Close())
		}
		return &apkCronWriterPolicyLease{apkInactiveLease: lease, historical: historical}, nil
	}
	cron, err := acquireNativeCronWriterCustody()
	if err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	return &apkCronWriterPolicyLease{apkInactiveLease: lease, cron: cron}, nil
}
func (l *apkCronWriterPolicyLease) RevalidateNativePayload(_ context.Context, replaced bool) error {
	if l.historical != nil {
		return l.historical.Revalidate(replaced)
	}
	return l.cron.Revalidate(replaced)
}
func (l *apkCronWriterPolicyLease) Close() error {
	return errors.Join(l.historical.Close(), l.cron.Close(), l.apkInactiveLease.Close())
}
