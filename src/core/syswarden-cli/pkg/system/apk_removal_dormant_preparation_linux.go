//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"reflect"
	"sync"

	"golang.org/x/sys/unix"
)

// Preparation distinguishes provisional absent inputs from the later actual
// manager lease. It retains live original-role handles and authenticated bytes;
// a reopened v4/v5 journal cannot be promoted into this type. It has no consumer
// fence, journal publisher, hook release, restoration or activation method.
type apkRemovalDormantPreparation struct {
	mu                             sync.Mutex
	host                           string
	roles                          *apkRemovalKeeperRecovery
	archive                        *os.File
	manifest, signature            []byte
	keys                           map[string]ed25519.PublicKey
	recordRaw, hostRaw, dormantRaw []byte
	recordSHA256                   string
	manager                        *apkRemovalManagerCustody
	attempted, failed, closed      bool
}

func captureAPKRemovalDormantPreparation(ctx context.Context, host string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, original *authenticatedAPKCandidate) (_ *apkRemovalDormantPreparation, result error) {
	if original == nil || original.file == nil {
		return nil, errors.New("APK dormant preparation requires authenticated original archive custody")
	}
	roles, err := captureAPKRemovalKeeperRecovery(ctx, host, plan, snapshot, keeper, helper, handles)
	if err != nil {
		return nil, err
	}
	p := &apkRemovalDormantPreparation{host: host, roles: roles, manifest: bytes.Clone(original.manifest), signature: bytes.Clone(original.signature), keys: make(map[string]ed25519.PublicKey, len(original.keys))}
	defer func() {
		if result != nil {
			result = errors.Join(result, p.Close())
		}
	}()
	for name, key := range original.keys {
		p.keys[name] = bytes.Clone(key)
	}
	fd, err := unix.FcntlInt(original.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	p.archive = os.NewFile(uintptr(fd), "apk-dormant-preparation-original-archive")
	hostEvidence, err := captureAPKRemovalHostAttributes(ctx, host)
	if err != nil {
		return nil, err
	}
	payload, err := captureAPKOriginalPayloadProposalAt(ctx, host)
	if err != nil {
		return nil, err
	}
	p.hostRaw, err = apkExecutionJSON(hostEvidence)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := apkExecutionJSON(payload)
	if err != nil {
		return nil, err
	}
	record := apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperReleaseJournalSchema, Plan: roles.plan, Keeper: keeper, Helper: helper, OriginalRelease: apkRemovalReleaseBinding(original), OriginalPayload: payload, OriginalPayloadSHA256: apkTransitionDigest(payloadRaw), OriginalHostSHA256: apkTransitionDigest(p.hostRaw)}
	if err := verifyAPKRemovalOriginalRelease(ctx, record, p.manifest, p.signature, p.archive, p.keys); err != nil {
		return nil, err
	}
	// These two matching reads are provisional only. No callback converts them
	// to continuous custody. The real manager owner must be acquired next and
	// verify its exact original projection before these bytes can be used.
	first, err := captureAPKRemovalDormantServicesOnce(ctx, host, record, hostEvidence)
	if err != nil {
		return nil, err
	}
	second, err := captureAPKRemovalDormantServicesOnce(ctx, host, record, hostEvidence)
	if err != nil || !reflect.DeepEqual(first, second) {
		return nil, errors.Join(errors.New("APK provisional dormant observations changed"), err)
	}
	p.dormantRaw, err = apkExecutionJSON(second)
	if err != nil {
		return nil, err
	}
	record.Schema = apkRemovalKeeperDormantJournalSchema
	record.OriginalDormantServicesSHA256 = apkTransitionDigest(p.dormantRaw)
	p.recordRaw, err = apkExecutionJSON(record)
	if err != nil {
		return nil, err
	}
	p.recordSHA256 = apkTransitionDigest(p.recordRaw)
	if err := p.RevalidateSources(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *apkRemovalDormantPreparation) decode() (apkRemovalKeeperJournalRecord, *apkRemovalHostEvidence, *apkRemovalDormantServices, error) {
	var record apkRemovalKeeperJournalRecord
	var host apkRemovalHostEvidence
	var dormant apkRemovalDormantServices
	if !validSHA256(p.recordSHA256) || apkTransitionDigest(p.recordRaw) != p.recordSHA256 {
		return record, nil, nil, errors.New("APK dormant preparation original record bytes changed")
	}
	if err := decodeAPKTransitionJSON(p.recordRaw, &record); err != nil {
		return record, nil, nil, err
	}
	if record.Schema != apkRemovalKeeperDormantJournalSchema || apkTransitionDigest(p.hostRaw) != record.OriginalHostSHA256 || apkTransitionDigest(p.dormantRaw) != record.OriginalDormantServicesSHA256 {
		return record, nil, nil, errors.New("APK dormant preparation evidence binding changed")
	}
	if err := decodeAPKTransitionJSON(p.hostRaw, &host); err != nil {
		return record, nil, nil, err
	}
	if err := decodeAPKTransitionJSON(p.dormantRaw, &dormant); err != nil {
		return record, nil, nil, err
	}
	if err := validateAPKRemovalDormantServices(&dormant, record, &host); err != nil {
		return record, nil, nil, err
	}
	return record, &host, &dormant, nil
}

func (p *apkRemovalDormantPreparation) checkRoles(ctx context.Context, record apkRemovalKeeperJournalRecord) error {
	if p.roles == nil || p.roles.closed || p.roles.failed || len(p.roles.handles) != 4 || p.roles.snapshot == nil || p.roles.host != p.host || !reflect.DeepEqual(p.roles.plan, record.Plan) {
		return errors.New("APK dormant preparation lost original live role custody")
	}
	for i, role := range []apkNativeProcess{record.Keeper, record.Plan.Supervisor, record.Plan.Native, record.Helper} {
		if err := validateAPKRemovalProcessHandle(ctx, p.roles.handles[i], role); err != nil {
			return err
		}
	}
	if _, err := readAPKRemovalOriginalSnapshot(p.roles.snapshot, record.Plan.SnapshotSHA256, record.Plan.Original); err != nil {
		return err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != record.Plan.Original.BootID {
		return errors.Join(errors.New("APK dormant preparation original boot changed"), err)
	}
	// This observer supplements original retained handles; it does not claim
	// ownership of the native OFD or complete traced descendant exclusion.
	if _, err := observeAPKRemovalDescriptorFlock(ctx, p.host, record.Plan.Native, &record.Plan.Lock); err != nil {
		return err
	}
	return ctx.Err()
}

func (p *apkRemovalDormantPreparation) checkSources(ctx context.Context) error {
	if ctx == nil || p.closed || p.failed || p.archive == nil || p.roles == nil || p.attempted && p.manager == nil {
		return errors.New("APK dormant source preparation is incomplete, closed or refused")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	record, host, dormant, err := p.decode()
	if err != nil {
		return err
	}
	if err := p.checkRoles(ctx, record); err != nil {
		return err
	}
	if p.manager != nil {
		view := p.manager.Record()
		if p.manager.host != p.host || view.PlanSHA256 != dormant.PlanSHA256 || view.DormantSHA256 != record.OriginalDormantServicesSHA256 || !reflect.DeepEqual(p.manager.original, dormant.Inputs) {
			return errors.New("APK dormant preparation manager belongs to another original")
		}
		if err := p.manager.Revalidate(ctx); err != nil {
			return err
		}
	}
	if err := verifyAPKRemovalOriginalRelease(ctx, record, p.manifest, p.signature, p.archive, p.keys); err != nil {
		return err
	}
	currentHost, err := captureAPKRemovalHostAttributes(ctx, p.host)
	if err != nil || !reflect.DeepEqual(currentHost, host) {
		return errors.Join(errors.New("APK dormant preparation host differs from exact original"), err)
	}
	currentPayload, err := captureAPKOriginalPayloadProposalAt(ctx, p.host)
	if err != nil || !reflect.DeepEqual(currentPayload, record.OriginalPayload) {
		return errors.Join(errors.New("APK dormant preparation runtime differs from authenticated original"), err)
	}
	if p.manager == nil {
		for range 2 {
			current, err := captureAPKRemovalDormantServicesOnce(ctx, p.host, record, host)
			if err != nil || !reflect.DeepEqual(current, dormant) {
				return errors.Join(errors.New("APK provisional original absence changed before manager acquisition"), err)
			}
		}
	}
	// Expensive archive and source hashing cannot leave process or manager
	// checks stale at the caller's prospective publication boundary.
	if err := p.checkRoles(ctx, record); err != nil {
		return err
	}
	if p.manager != nil {
		if err := p.manager.Revalidate(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// RevalidateSources proves only these captured sources and, after acquisition,
// the actual manager lease. It is not a complete consumer or publisher guard.
func (p *apkRemovalDormantPreparation) RevalidateSources(ctx context.Context) (result error) {
	if p == nil {
		return errors.New("APK dormant preparation is absent")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	return p.checkSources(ctx)
}

func (p *apkRemovalDormantPreparation) AcquireManager(ctx context.Context) (result error) {
	return p.acquireManager(ctx, "")
}

// The separate receipt schema binds intent before creating either mutex. It
// records retained cleanup debt and supplies no consumer or publisher authority.
func (p *apkRemovalDormantPreparation) AcquireManagerRetained(ctx context.Context, receiptPath string) error {
	if receiptPath == "" {
		return errors.New("APK retained manager acquisition requires a new private receipt path")
	}
	return p.acquireManager(ctx, receiptPath)
}

func (p *apkRemovalDormantPreparation) acquireManager(ctx context.Context, receiptPath string) (result error) {
	if p == nil {
		return errors.New("APK dormant preparation is absent")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	if p.attempted || p.manager != nil {
		return errors.New("APK dormant preparation manager acquisition is one-shot")
	}
	if err := p.checkSources(ctx); err != nil {
		return err
	}
	record, host, dormant, err := p.decode()
	if err != nil {
		return err
	}
	p.attempted = true
	if receiptPath == "" {
		p.manager, result = acquireAPKRemovalManagerCustody(ctx, p.host, record, dormant, host)
	} else {
		p.manager, result = acquireAPKRemovalManagerCustodyRetained(ctx, p.host, record, dormant, host, receiptPath, p.recordRaw)
	}
	if result != nil {
		return result
	}
	return p.checkSources(ctx)
}

func (p *apkRemovalDormantPreparation) ManagerReceiptBinding() apkRemovalManagerReceiptBinding {
	if p == nil {
		return apkRemovalManagerReceiptBinding{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.manager.ReceiptBinding()
}

// Copies are returned for review and future exact retention. They remain
// original absent-state bytes even while the manager's temporary names exist.
func (p *apkRemovalDormantPreparation) SourceEvidence() (record, host, dormant []byte) {
	if p == nil {
		return nil, nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.recordRaw), bytes.Clone(p.hostRaw), bytes.Clone(p.dormantRaw)
}

func (p *apkRemovalDormantPreparation) ManagerDebt() apkRemovalManagerCustodyRecord {
	if p == nil {
		return apkRemovalManagerCustodyRecord{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.manager.Record()
}

func (p *apkRemovalDormantPreparation) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var result error
	if p.manager != nil {
		result = errors.Join(result, p.manager.Close())
	}
	if p.roles != nil {
		result = errors.Join(result, p.roles.Close())
	}
	if p.archive != nil {
		result = errors.Join(result, p.archive.Close())
	}
	return result
}
