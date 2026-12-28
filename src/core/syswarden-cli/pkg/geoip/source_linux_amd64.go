package geoip

import (
	"crypto/sha256"
	"errors"
	"io"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

const maxMindSourceBytes = 64 << 20

var errMaxMindSource = errors.New("private MaxMind source unavailable, changed or outside review limits")

// MaxMindLocalSource identifies bytes observed during a private review.
// It neither authenticates the publisher nor establishes MMDB semantics.
type MaxMindLocalSource struct {
	DatabaseSHA256, PolicySHA256 [sha256.Size]byte
	Bytes, RemainingSeconds      int64
}

type maxMindSourceIdentity struct {
	parent, file unix.Stat_t
}

func maxMindSourceStat(dir int, name string) (maxMindSourceIdentity, bool) {
	var parent, file unix.Stat_t
	if unix.Fstat(dir, &parent) != nil || int(parent.Uid) != os.Geteuid() ||
		parent.Mode&^0200 != unix.S_IFDIR|0500 ||
		unix.Fstatat(dir, name, &file, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		file.Uid != parent.Uid || file.Mode&^0200 != unix.S_IFREG|0400 ||
		file.Nlink != 1 || file.Size <= 0 || file.Size > maxMindSourceBytes {
		return maxMindSourceIdentity{}, false
	}
	// Reading can change access times. Keep all other metadata, including
	// both change times, even if the new permissions would also be valid.
	parent.Atim, file.Atim = unix.Timespec{}, unix.Timespec{}
	return maxMindSourceIdentity{parent, file}, true
}

func sameMaxMindSource(file *os.File, before unix.Stat_t) bool {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil {
		return false
	}
	st.Atim = unix.Timespec{}
	return st == before
}

// CheckLocalMaxMindSource compares the file named for the approved edition
// in an independently trusted, held directory with a retained projection.
// Keep review inputs immutable. The clock supplies UTC Unix seconds.
func CheckLocalMaxMindSource(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit, clock func() int64) (MaxMindLocalSource, error) {
	var empty MaxMindLocalSource
	if dir == nil || clock == nil {
		return empty, errMaxMindSource
	}
	start := clock()
	if !limit.permits(review.Policy, start) {
		return empty, errMaxMindSource
	}
	fresh, err := review.Preview.Revalidate(review.Generation, review.Policy, review.ReviewedAt, start)
	if err != nil {
		return empty, err
	}
	left := min(limit.DeleteBy-start, review.Policy.MaxAgeSeconds-fresh.AgeSeconds)
	return checkLocalMaxMindFile(dir, fresh, start, left, clock)
}

// MaxMindLocalAccess identifies the reviewed local bytes, policy and the
// complete protected access scope. It carries no activation authority.
type MaxMindLocalAccess struct {
	Source         MaxMindLocalSource
	RequiredSHA256 [sha256.Size]byte
}

// CheckLocalMaxMindAccess revalidates the country projection and required
// access against the same source review. Pin the complete required network
// list independently. Keep the directory open and all inputs immutable.
func CheckLocalMaxMindAccess(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit,
	required []netip.Prefix, approvedRequiredSHA256 [sha256.Size]byte, clock func() int64) (MaxMindLocalAccess, error) {
	access, _, err := checkLocalMaxMindAccess(dir, review, limit, required, approvedRequiredSHA256, clock, nil)
	return access, err
}

// MaxMindSwitchPlan carries the independently retained embedded selections
// and pins for the target policy, review time, exclusive deletion deadline
// and required public ingress networks. Times are UTC Unix seconds.
type MaxMindSwitchPlan struct {
	Allow, Block                     Selection
	TargetPolicy, RequiredSHA256     [sha256.Size]byte
	TargetReviewedAt, TargetDeleteBy int64
}

// CheckLocal rechecks the local file, protected access and proposed switch in
// one review window. A refusal withholds both the identity and the differences.
// Keep all inputs immutable. Success does not establish the active firewall.
func (plan MaxMindSwitchPlan) CheckLocal(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit,
	required []netip.Prefix, clock func() int64) (MaxMindLocalAccess, MaxMindSwitch, error) {
	// The policy digest binds the maximum age, but an independent
	// retention decision or a new review can leave that digest unchanged.
	if plan.TargetReviewedAt != review.ReviewedAt || plan.TargetDeleteBy != limit.DeleteBy {
		return MaxMindLocalAccess{}, MaxMindSwitch{}, errMaxMindSource
	}
	return checkLocalMaxMindAccess(dir, review, limit, required, plan.RequiredSHA256, clock, &plan)
}

func checkLocalMaxMindAccess(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit,
	required []netip.Prefix, approvedRequiredSHA256 [sha256.Size]byte, clock func() int64, plan *MaxMindSwitchPlan) (MaxMindLocalAccess, MaxMindSwitch, error) {
	var empty MaxMindLocalAccess
	if dir == nil || clock == nil || approvedRequiredSHA256 == [sha256.Size]byte{} {
		return empty, MaxMindSwitch{}, errMaxMindSource
	}
	start := clock()
	access, err := CheckMaxMindProtectedAccess(review, limit, required, start)
	if err != nil {
		return empty, MaxMindSwitch{}, err
	}
	if access.RequiredSHA256 != approvedRequiredSHA256 {
		return empty, MaxMindSwitch{}, errors.New("MaxMind protected access scope changed")
	}
	var change MaxMindSwitch
	if plan != nil {
		if plan.TargetPolicy == [sha256.Size]byte{} || plan.TargetPolicy != access.PolicySHA256 {
			return empty, MaxMindSwitch{}, errors.New("MaxMind switch target policy changed")
		}
		change, err = compareEmbeddedSelections(plan.Allow, plan.Block, review.Policy, review.Preview, access.RemainingSeconds)
		if err != nil {
			return empty, MaxMindSwitch{}, err
		}
	}
	source, err := checkLocalMaxMindFile(dir, review.Preview, start, access.RemainingSeconds, clock)
	if err != nil {
		return empty, MaxMindSwitch{}, err
	}
	if plan != nil {
		change.TargetRemainingSeconds = source.RemainingSeconds
	}
	return MaxMindLocalAccess{Source: source, RequiredSHA256: access.RequiredSHA256}, change, nil
}

// MaxMindReturnPlan requires independent approval to return to the embedded
// provider. The earlier switch approval cannot authorize a reverse change.
type MaxMindReturnPlan struct {
	Allow, Block                     Selection
	SourcePolicy, RequiredSHA256     [sha256.Size]byte
	SourceReviewedAt, SourceDeleteBy int64
}

// MaxMindReturn compares address membership from the local generation to
// the embedded snapshot. The remaining lifetime applies to the source only.
type MaxMindReturn struct {
	Previous                                   MaxMindLocalAccess
	EmbeddedSnapshot                           string
	AllowIPv4, AllowIPv6, BlockIPv4, BlockIPv6 AddressChanges
}

// CheckLocal revalidates the local source bytes and checks required
// access on both sides before releasing a comparison. Keep inputs immutable.
// This review cannot establish the active provider or change a firewall.
func (plan MaxMindReturnPlan) CheckLocal(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit,
	required []netip.Prefix, clock func() int64) (MaxMindReturn, error) {
	var empty MaxMindReturn
	if dir == nil || clock == nil || plan.SourceReviewedAt != review.ReviewedAt || plan.SourceDeleteBy != limit.DeleteBy ||
		plan.SourcePolicy != review.Preview.PolicySHA256 || plan.RequiredSHA256 == [sha256.Size]byte{} {
		return empty, errMaxMindSource
	}
	start := clock()
	access, err := CheckMaxMindProtectedAccess(review, limit, required, start)
	if err != nil || access.RequiredSHA256 != plan.RequiredSHA256 {
		return empty, errMaxMindSource
	}
	forward, err := compareEmbeddedSelections(plan.Allow, plan.Block, review.Policy, review.Preview, access.RemainingSeconds)
	if err != nil {
		return empty, err
	}
	networks := func(s Selection) MaxMindCountrySet {
		return MaxMindCountrySet{Countries: s.Countries, IPv4: s.IPv4, IPv6: s.IPv6}
	}
	digest, err := protectedCountryDigest(networks(plan.Allow), networks(plan.Block), required)
	if err != nil || digest != access.RequiredSHA256 {
		return empty, errors.New("embedded country policy cannot confirm required access")
	}
	source, err := checkLocalMaxMindFile(dir, review.Preview, start, access.RemainingSeconds, clock)
	if err != nil {
		return empty, err
	}
	reverse := func(c AddressChanges) AddressChanges { return AddressChanges{Added: c.Removed, Removed: c.Added} }
	return MaxMindReturn{
		Previous: MaxMindLocalAccess{Source: source, RequiredSHA256: digest}, EmbeddedSnapshot: forward.EmbeddedSnapshot,
		AllowIPv4: reverse(forward.AllowIPv4), AllowIPv6: reverse(forward.AllowIPv6),
		BlockIPv4: reverse(forward.BlockIPv4), BlockIPv6: reverse(forward.BlockIPv6),
	}, nil
}

// MaxMindRefreshPlan binds both reviews, deletion deadlines and public ingress to
// independently retained approvals for an ordinary forward refresh.
type MaxMindRefreshPlan struct {
	PreviousPolicy, NextPolicy, RequiredSHA256 [sha256.Size]byte
	PreviousReviewedAt, TargetReviewedAt       int64
	PreviousDeleteBy, TargetDeleteBy           int64
}

// CheckLocal withholds the entire comparison if either generation expires
// during access validation or the target file read. Keep all inputs immutable.
func (plan MaxMindRefreshPlan) CheckLocal(dir *os.File, previous, target MaxMindReview,
	previousLimit, targetLimit MaxMindRetentionLimit, required []netip.Prefix,
	clock func() int64) (MaxMindLocalAccess, MaxMindRetainedRefresh, error) {
	var empty MaxMindLocalAccess
	if dir == nil || clock == nil || len(required) == 0 || len(required) > MaxMindAccessLimit ||
		plan.RequiredSHA256 == [sha256.Size]byte{} || plan.PreviousPolicy != previous.Preview.PolicySHA256 ||
		plan.NextPolicy != target.Preview.PolicySHA256 || plan.PreviousReviewedAt != previous.ReviewedAt ||
		plan.TargetReviewedAt != target.ReviewedAt || plan.PreviousDeleteBy != previousLimit.DeleteBy ||
		plan.TargetDeleteBy != targetLimit.DeleteBy {
		return empty, MaxMindRetainedRefresh{}, errMaxMindSource
	}
	start := clock()
	change, err := CompareRetainedMaxMindRefresh(previous, target, previousLimit, targetLimit, start)
	if err != nil {
		return empty, MaxMindRetainedRefresh{}, err
	}
	access, elapsed, err := checkLocalMaxMindTarget(dir, target.Preview, required, plan.RequiredSHA256,
		start, change.ComparisonRemainingSeconds, change.TargetRemainingSeconds, clock)
	if err != nil {
		return empty, MaxMindRetainedRefresh{}, err
	}
	change.ComparisonRemainingSeconds -= elapsed
	change.TargetRemainingSeconds = access.Source.RemainingSeconds
	return access, change, nil
}

// CheckLocal compares retained generations and checks the exact target file
// against the same protected ingress review. Keep all inputs immutable. The
// independently approved plan can expire before the target itself expires.
func (plan MaxMindRecoveryPlan) CheckLocal(dir *os.File, previous, target MaxMindReview,
	previousLimit, targetLimit MaxMindRetentionLimit, required []netip.Prefix,
	approvedRequiredSHA256 [sha256.Size]byte, clock func() int64) (MaxMindLocalAccess, MaxMindRecovery, error) {
	var empty MaxMindLocalAccess
	if dir == nil || clock == nil || len(required) == 0 || len(required) > MaxMindAccessLimit || approvedRequiredSHA256 == [sha256.Size]byte{} {
		return empty, MaxMindRecovery{}, errMaxMindSource
	}
	start := clock()
	change, err := CompareRetainedMaxMindRecovery(previous, target, plan, previousLimit, targetLimit, start)
	if err != nil {
		return empty, MaxMindRecovery{}, err
	}
	access, elapsed, err := checkLocalMaxMindTarget(dir, target.Preview, required, approvedRequiredSHA256,
		start, plan.ValidUntil-start, change.TargetRemainingSeconds, clock)
	if err != nil {
		return empty, MaxMindRecovery{}, err
	}
	change.PreviousAgeSeconds += elapsed
	change.TargetRemainingSeconds = access.Source.RemainingSeconds
	return access, change, nil
}

// Both retained projections and the access list length have already been
// checked. Enforce the shorter comparison window across the file read but
// report the target's independent remaining lifetime on success.
func checkLocalMaxMindTarget(dir *os.File, target MaxMindCountryPreview, required []netip.Prefix,
	approvedRequiredSHA256 [sha256.Size]byte, start, window, targetLeft int64, clock func() int64) (MaxMindLocalAccess, int64, error) {
	var empty MaxMindLocalAccess
	access, err := checkMaxMindProtectedNetworks(target, required, targetLeft)
	if err != nil {
		return empty, 0, err
	}
	if access.RequiredSHA256 != approvedRequiredSHA256 {
		return empty, 0, errors.New("MaxMind protected access scope changed")
	}
	source, err := checkLocalMaxMindFile(dir, target, start, window, clock)
	if err != nil {
		return empty, 0, err
	}
	elapsed := window - source.RemainingSeconds
	source.RemainingSeconds = targetLeft - elapsed
	return MaxMindLocalAccess{Source: source, RequiredSHA256: access.RequiredSHA256}, elapsed, nil
}

// Callers revalidate the preview at start and bound its lifetime by
// freshness and retention. Charge the review and file read to that window.
func checkLocalMaxMindFile(dir *os.File, fresh MaxMindCountryPreview, start, lifetime int64, clock func() int64) (MaxMindLocalSource, error) {
	var empty MaxMindLocalSource
	// Pin the caller's descriptor during each lookup. Never keep a raw
	// directory descriptor across clock calls that may close the file.
	parent, err := dir.SyscallConn()
	if err != nil {
		return empty, errMaxMindSource
	}
	remaining := func(at int64) int64 { return lifetime - (at - start) }
	ready := clock()
	if ready < start || remaining(ready) <= 0 {
		return empty, errMaxMindSource
	}
	// Revalidation limits Edition to the two exact country database names.
	name := fresh.Edition + ".mmdb"
	var before, after maxMindSourceIdentity
	var ok bool
	var fd int
	var openErr error
	err = parent.Control(func(raw uintptr) {
		before, ok = maxMindSourceStat(int(raw), name)
		if ok {
			fd, openErr = unix.Openat2(int(raw), name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
			})
		}
	})
	if err != nil || !ok || openErr != nil {
		return empty, errMaxMindSource
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }()
	if !sameMaxMindSource(file, before.file) {
		return empty, errMaxMindSource
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, before.file.Size+1))
	if err != nil || n != before.file.Size || [sha256.Size]byte(hash.Sum(nil)) != fresh.DatabaseSHA256 ||
		!matchesCountryMetadata(file, n, fresh) {
		return empty, errMaxMindSource
	}
	end := clock()
	err = parent.Control(func(raw uintptr) { after, ok = maxMindSourceStat(int(raw), name) })
	if end < ready || remaining(end) <= 0 || err != nil || !ok || after != before || !sameMaxMindSource(file, before.file) {
		return empty, errMaxMindSource
	}
	return MaxMindLocalSource{fresh.DatabaseSHA256, fresh.PolicySHA256, n, remaining(end)}, nil
}
