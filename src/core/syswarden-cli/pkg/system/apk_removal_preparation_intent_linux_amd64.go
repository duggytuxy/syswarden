//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"reflect"
	"sync"
)

const apkRemovalPreparationIntentSchema = "syswarden-apk-removal-preparation-invocation/v1"

func apkRemovalPreparationBootNano() (int64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, err
	}
	value := now.Nano()
	if value <= 0 {
		return 0, errors.New("APK preparation boot clock is invalid")
	}
	return value, nil
}

func checkAPKRemovalPreparationDeadline(record apkRemovalPreparationRecord) error {
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		return err
	}
	_, err = apkRemovalPreparationRemainingAt(record, now, 0)
	return err
}

// These are operator selections, not authority recovered from a stored plan.
// The production entry binds them to the actual original process and signed
// source before the same-process executable replacement.
type APKRemovalPreparationRequest struct {
	Operation, PackageName, SourceBundle, SourceVersion, Approval string
}

type apkRemovalPreparationRecord struct {
	Schema           string                   `json:"schema"`
	Operation        string                   `json:"operation"`
	Approval         string                   `json:"approval_sha256,omitempty"`
	Challenge        string                   `json:"challenge"`
	BootID           string                   `json:"boot_id"`
	Creator          apkNativeProcess         `json:"creator"`
	Selected         apkRemovalNativeIdentity `json:"selected"`
	Version          string                   `json:"version"`
	ManifestSHA256   string                   `json:"manifest_sha256"`
	SignatureSHA256  string                   `json:"signature_sha256"`
	ArchiveSHA256    string                   `json:"archive_sha256"`
	CLISHA256        string                   `json:"cli_sha256"`
	DeadlineBootNano int64                    `json:"deadline_boot_nano"`
}

// This owner is created by the real public source entry, consumed once before
// exec, and never reconstructed from the serialized invocation record.
type apkRemovalPreparationInvocation struct {
	owner   *apkRemovalPreparationInvocation
	backup  *apkRemovalSourceBackup
	record  apkRemovalPreparationRecord
	claimed bool
}

type apkRemovalPreparationIntent struct {
	mu        sync.Mutex
	owner     *apkRemovalPreparationIntent
	record    apkRemovalPreparationRecord
	source    *apkRemovalLaunchSource
	entry     *apkRemovalKeeperEntryBootstrap
	consumers *apkRemovalConsumerCustody
	holder    apkNativeProcess
	claimed   bool
	failed    bool
}

func validateAPKRemovalPreparationRequest(r APKRemovalPreparationRequest) error {
	if r.Operation != "assess" && r.Operation != "apply" || !validNativeProductPackageName(r.PackageName) || r.SourceBundle == "" || r.SourceVersion == "" {
		return errors.New("APK preparation requires assess or apply, an exact package, source version and protected signed bundle")
	}
	if r.Operation == "assess" && r.Approval != "" || r.Operation == "apply" && !validSHA256(r.Approval) {
		return errors.New("only APK preparation apply requires the exact reviewed scope SHA-256")
	}
	return validateQualificationCandidateVersion(r.SourceVersion)
}

func validateAPKRemovalPreparationRecord(p apkRemovalPreparationRecord) error {
	if p.Schema != apkRemovalPreparationIntentSchema || p.Operation != "assess" && p.Operation != "apply" ||
		p.Operation == "assess" && p.Approval != "" || p.Operation == "apply" && !validSHA256(p.Approval) ||
		!validSHA256(p.Challenge) || !apkRemovalBootIDPattern.MatchString(p.BootID) ||
		p.Creator.PID <= 1 || p.Creator.Start == 0 || !validNativeProductPackageName(p.Selected.PackageName) ||
		p.Selected.InstalledVersion != p.Version || !validAPKRetentionChecksum(p.Selected.APKChecksum) ||
		!validSHA256(p.ManifestSHA256) || !validSHA256(p.SignatureSHA256) || !validSHA256(p.ArchiveSHA256) ||
		!validSHA256(p.CLISHA256) || p.Creator.Executable.SHA256 != p.CLISHA256 || p.DeadlineBootNano <= 0 {
		return errors.New("APK preparation lacks its exact original invocation binding")
	}
	return validateQualificationCandidateVersion(p.Version)
}

func validAPKRemovalKeeperEntrySchema(p apkRemovalKeeperEntryPacket) bool {
	if p.Preparation == nil {
		return p.Schema == apkRemovalKeeperEntrySchema
	}
	r := *p.Preparation
	return p.Schema == apkRemovalKeeperPreparationEntrySchema && validateAPKRemovalPreparationRecord(r) == nil &&
		r.Creator.PID == p.Outside.PID && r.Creator.Start == p.Outside.Start && r.Creator.ParentPID == p.Outside.ParentPID &&
		r.CLISHA256 == p.Source.SHA256 && r.BootID == p.BootID && r.Selected == p.Selected && r.Version == p.Version &&
		r.ManifestSHA256 == apkTransitionDigest(p.Manifest) && r.SignatureSHA256 == apkTransitionDigest(p.Signature)
}

func validAPKRemovalSourceExecSchema(p apkRemovalSourceExecPacket) bool {
	if p.Entry.Preparation == nil {
		return p.Schema == apkRemovalSourceExecSchema
	}
	return p.Schema == apkRemovalPreparationSourceExecSchema && validAPKRemovalKeeperEntrySchema(p.Entry) &&
		p.Entry.Preparation.Creator == p.Entry.Outside
}

// Called only after the same original credentialed bootstrap has constructed
// source. It has no path or saved-record caller and grants no mode mutation.
func retainAPKRemovalPreparationIntent(ctx context.Context, source *apkRemovalLaunchSource, record apkRemovalPreparationRecord) (*apkRemovalPreparationIntent, error) {
	if source == nil || source.preparation != nil || ctx == nil {
		return nil, errors.New("APK preparation intent requires unused original source custody")
	}
	if err := validateAPKRemovalPreparationRecord(record); err != nil {
		return nil, err
	}
	if err := source.check(ctx); err != nil {
		return nil, err
	}
	p := &apkRemovalPreparationIntent{record: record, source: source, holder: source.creator}
	p.owner = p
	if err := p.validateSource(ctx); err != nil {
		return nil, err
	}
	source.preparation = p
	return p, nil
}

func (p *apkRemovalPreparationIntent) validateSource(ctx context.Context) error {
	if err := p.validateSourceBindings(ctx); err != nil {
		return err
	}
	return apkRemovalPreparationCheckFailure("intent-source-custody", p.source.check(ctx))
}

// Binding checks do not inspect the mutable archive, executing images or runtime.
// Every caller must still perform its complete original source custody check.
func (p *apkRemovalPreparationIntent) validateSourceBindings(ctx context.Context) error {
	if p == nil || p.owner != p || p.failed || p.source == nil || ctx == nil || p.holder.PID != os.Getpid() {
		return errors.New("APK preparation intent is not its original live owner")
	}
	if err := validateAPKRemovalPreparationRecord(p.record); err != nil {
		return apkRemovalPreparationCheckFailure("intent-record", err)
	}
	if err := checkAPKRemovalPreparationDeadline(p.record); err != nil {
		return apkRemovalPreparationCheckFailure("intent-boot-clock", err)
	}
	s := p.source
	if s.original == nil || s.creator != p.holder || s.boot != p.record.BootID || s.selected != p.record.Selected ||
		s.original.version != p.record.Version || s.sourceIdentity.SHA256 != p.record.CLISHA256 ||
		s.original.artifact.SHA256 != p.record.ArchiveSHA256 || apkTransitionDigest(s.original.manifest) != p.record.ManifestSHA256 ||
		apkTransitionDigest(s.original.signature) != p.record.SignatureSHA256 {
		return errors.New("APK preparation intent differs from its original signed source")
	}
	return nil
}

// The consumer serializes its methods. This validation deliberately does not
// call consumer.Revalidate recursively or acquire the consumer mutex.
func (p *apkRemovalPreparationIntent) validate(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if err := p.validateConsumerAssociations(c); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, p.entry.outsideHandle, p.entry.outside); err != nil {
		return apkRemovalPreparationCheckFailure("intent-outside-peer", err)
	}
	if err := p.validateSourceBindings(ctx); err != nil {
		return apkRemovalPreparationCheckFailure("intent-source-validation", err)
	}
	// validateConsumerAssociations requires c.original(), which binds the kept
	// launch to this exact source. Revalidate below calls that source.check in
	// checkNativeLockPeer before observing the same stopped native and held OFD.
	// Keep this fresh check; no parsed source or prior observation is cached.
	if err := c.revalidateNativePreparation(ctx); err != nil {
		return apkRemovalPreparationCheckFailure("intent-stopped-native", err)
	}
	return errors.Join(apkRemovalPreparationCheckFailure("intent-publication", c.publication.Revalidate(ctx)), apkRemovalPreparationCheckFailure("intent-cron-writer", c.cron.Validate()), apkRemovalPreparationCheckFailure("intent-activation-absence", c.absence.Revalidate(ctx)))
}

// Association checks do not observe kernel custody or authorize an effect.
func (p *apkRemovalPreparationIntent) validateConsumerAssociations(c *apkRemovalConsumerCustody) error {
	if p == nil || c == nil || !c.original() || c.closed || c.failed || p.source != c.source ||
		p.source.preparation != p || c.kept == nil || c.kept.original == nil || !c.kept.original.ready ||
		!c.kept.original.transferred || c.kept.original.consumers != c || c.publication == nil || c.cron == nil || c.absence == nil {
		return errors.New("APK preparation requires the same actual source, stopped native and consumer generation")
	}
	if p.entry == nil || p.entry.owner != p.entry || p.entry.closed || p.entry.sourceOwner != p.source || p.entry.keeper != p.holder {
		return errors.New("APK preparation lost its original outside-to-keeper bootstrap")
	}
	return nil
}

// Called only after the original consumer completed its live assessment. This
// can refuse an already different digest without repeating native preparation.
// A match grants no claim and skips none of claimApply's later live checks.
func (p *apkRemovalPreparationIntent) refuseMismatchedAssessedScope(ctx context.Context, c *apkRemovalConsumerCustody, scope apkRemovalPreparationScope) (result error) {
	if p == nil {
		return errors.New("APK preparation apply has no original invocation")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner != p || p.claimed || p.failed || p.record.Operation != "apply" {
		return errors.New("APK preparation apply is one-shot and original-invocation only")
	}
	defer func() {
		if result != nil {
			p.claimed, p.failed, p.consumers = true, true, c
		}
	}()
	if ctx == nil || p.holder.PID != os.Getpid() {
		return errors.New("APK preparation intent is not its original live owner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK assessed scope comparison requires a finite deadline")
	}
	if err := p.validateConsumerAssociations(c); err != nil {
		return err
	}
	if err := validateAPKRemovalPreparationRecord(p.record); err != nil {
		return err
	}
	if err := checkAPKRemovalPreparationDeadline(p.record); err != nil {
		return err
	}
	_, digest, err := scope.canonical()
	if err != nil {
		return err
	}
	if digest != p.record.Approval {
		return errors.New("APK temporary fencing differs from the explicitly reviewed effect scope")
	}
	return nil
}

func (p *apkRemovalPreparationIntent) claimApply(ctx context.Context, c *apkRemovalConsumerCustody, scope apkRemovalPreparationScope) (result error) {
	if p == nil {
		return errors.New("APK preparation apply has no original invocation")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner != p || p.claimed || p.failed || p.record.Operation != "apply" {
		return errors.New("APK preparation apply is one-shot and original-invocation only")
	}
	p.claimed = true
	p.consumers = c
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	if err := p.validate(ctx, c); err != nil {
		return err
	}
	_, digest, err := scope.canonical()
	if err != nil || digest != p.record.Approval {
		return errors.Join(errors.New("APK temporary fencing differs from the explicitly reviewed effect scope"), err)
	}
	s := c.source
	if scope.BootID != s.boot || scope.Selected != s.selected || scope.SourceVersion != s.original.version ||
		scope.ManifestSHA256 != p.record.ManifestSHA256 || scope.SignatureSHA256 != p.record.SignatureSHA256 || scope.ArchiveSHA256 != p.record.ArchiveSHA256 ||
		!reflect.DeepEqual(scope.Runtime, s.inputs) || scope.World != c.kept.original.world || scope.Database != c.kept.original.database || scope.ActivationAbsence != c.absence.SHA256() {
		return errors.New("APK reviewed effect scope differs from current original native and configuration custody")
	}
	images := []nativeActivationRuntimeFile{c.images.CLI, c.images.TUI, c.images.Core}
	for i := range images {
		if scope.Images[i].Original != images[i] {
			return errors.New("APK reviewed image differs from the original consumer observation")
		}
	}
	return nil
}
