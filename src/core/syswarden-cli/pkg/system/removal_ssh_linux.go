//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/sshpolicy"
)

// SSH restoration requires a separately approved, fresh independent access
// exchange. Noninteractive removal may only inspect its durable completion and
// relocate verified inactive evidence; it cannot manufacture that exchange.
func PreflightSSHPolicyRemoval() error {
	_, err := sshpolicy.InspectRemovalEvidence(context.Background())
	if err != nil {
		return fmt.Errorf("SSH removal readiness requires completed independent restoration: %w", err)
	}
	return nil
}

func RetireSSHPolicyEvidenceForRemoval() (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	lease, err := sshpolicy.AcquireProductRemovalLifecycle(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lease.Revalidate(), lease.Close()) }()
	if err := RequireRemovalTombstone(); err != nil {
		return err
	}
	summary, err := sshpolicy.RetireRemovalEvidence(ctx, lease, RequireRemovalTombstone)
	if err != nil {
		return fmt.Errorf("retain verified private SSH recovery backups before removal: %w", err)
	}
	if !summary.EvidenceRetired {
		return fmt.Errorf("SSH evidence relocation has not completed")
	}
	return RequireRemovalTombstone()
}

func attestSSHPolicyRemovalComplete() error {
	summary, err := sshpolicy.InspectRemovalEvidence(context.Background())
	if err != nil {
		return err
	}
	if !summary.EvidenceRetired {
		return fmt.Errorf("SSH private evidence must finish verified relocation before removal")
	}
	return nil
}

type sshRemovalLifecycle interface {
	Revalidate() error
	Close() error
}

func beginRemovalWithSSHLifecycle(acquire func() (sshRemovalLifecycle, error), completion, preflight, publish func() error) (err error) {
	if acquire == nil || completion == nil || preflight == nil || publish == nil {
		return fmt.Errorf("incomplete SSH removal lifecycle boundary")
	}
	lease, err := acquire()
	if err != nil {
		return err
	}
	if lease == nil {
		return fmt.Errorf("missing SSH removal lifecycle lease")
	}
	defer func() { err = errors.Join(err, lease.Revalidate(), lease.Close()) }()
	if err := completion(); err != nil {
		return err
	}
	if err := preflight(); err != nil {
		return err
	}
	if err := lease.Revalidate(); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	return lease.Revalidate()
}

func beginSSHRemoval() error {
	return beginSSHRemovalWithPublisher(func() error { return ensureRemovalTombstoneAt(RemovalTombstonePath, 0, 0) })
}

func beginSSHRemovalWithPublisher(publish func() error) error {
	return withProductRemovalReadiness(context.Background(), publish)
}

// Native enrollment and the later prerm barrier are separate publications.
// Each checks pending installation work under the same exclusive lifecycle.
func withProductRemovalReadiness(ctx context.Context, publish func() error) error {
	return beginRemovalWithSSHLifecycle(func() (sshRemovalLifecycle, error) {
		return sshpolicy.AcquireProductRemovalLifecycle(ctx)
	}, config.RefusePendingLegacyCompletionForRemoval, PreflightSSHPolicyRemoval, publish)
}

// These three fixed files are administrator-provisioned declarations or public
// controller enrollment. Their names classify preservation only. They never
// authorize deletion, activation or an authenticated-access acceptance.
func isSSHOperatorConfiguration(path string) bool {
	switch path {
	case "/etc/syswarden/ssh-policy.json", "/etc/syswarden/ssh-access-controller-v1.json", "/etc/syswarden/ssh-restoration-access-controller-v1.json":
		return true
	}
	return false
}
