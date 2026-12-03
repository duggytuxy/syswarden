//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// Failure is not release: an outside transaction may still be aborting and
// reaping its original processes. Test the actual retained inode's flock.
func TestActivationAbsenceFailureRetainsActualPublicationLease(t *testing.T) {
	for _, change := range []string{"cancelled", "module-replaced", "root-replaced", "state-appeared"} {
		t.Run(change, func(t *testing.T) {
			policy, store, request := activationApprovalFixture(t)
			contender, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer contender.Close()
			owner, err := policy.holdActivationAbsentAt(t.Context(), store)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			if _, err := policy.approveAt(t.Context(), store, request, func() error { return nil }); err == nil {
				t.Fatal("actual approval publication bypassed absence custody")
			}
			ctx := t.Context()
			switch change {
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "module-replaced":
				path := filepath.Join(policy.root, "modules", "99-user.toml")
				raw, err := os.ReadFile(path) // #nosec G304 -- Exact file in this test's temporary policy.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path, path+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil { // #nosec G703 -- Intentional same-byte replacement in the temporary policy.
					t.Fatal(err)
				}
			case "root-replaced":
				if err := os.Rename(policy.root, policy.root+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(policy.root, 0700); err != nil {
					t.Fatal(err)
				}
			case "state-appeared":
				if err := os.Mkdir(store.path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := owner.Revalidate(ctx); err == nil {
				t.Fatal("changed or interrupted original source remained eligible")
			}
			if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatal("refusal released the original publication inode", err)
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("explicit closure did not release the original inode", err)
			}
		})
	}
}

func TestActivationAbsenceIncompletePolicyCannotAcquireCustody(t *testing.T) {
	for _, missing := range []string{"config.toml", "modules/00-core.toml", "modules/10-network.toml", "modules/20-security.toml", "modules/30-waap.toml", "modules/40-integrations.toml", "modules/99-user.toml", "invalid-user"} {
		t.Run(missing, func(t *testing.T) {
			policy, store, _ := activationApprovalFixture(t)
			if missing == "invalid-user" {
				if err := os.WriteFile(filepath.Join(policy.root, "modules/99-user.toml"), []byte("[invalid\n"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(filepath.Join(policy.root, missing)); err != nil {
				t.Fatal(err)
			}
			if captured, err := CaptureActivationPolicy(t.Context(), policy.root); err == nil || captured != nil {
				t.Fatal("partial policy was captured as a complete absence candidate")
			}
			for _, retain := range []bool{false, true} {
				var owner *ActivationAbsence
				var err error
				if retain {
					owner, err = policy.holdActivationAbsentRetainingFailureAt(t.Context(), store)
				} else {
					owner, err = policy.holdActivationAbsentAt(t.Context(), store)
				}
				if err == nil || owner != nil {
					_ = owner.Close()
					t.Fatal("stale original policy acquired custody before admission")
				}
			}
			f, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("failed acquisition stranded the publication inode", err)
			}
			if _, err := os.Lstat(store.path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed acquisition created activation state", err)
			}
		})
	}
}

// This test context injects failure only after an independent descriptor proves
// an actual conflicting kernel flock. Production has no test hook or success
// callback. The mutex also preserves Context's concurrent method contract.
type activationAbsenceAcquisitionContext struct {
	context.Context
	mu        sync.Mutex
	contender *os.File
	visits    int
	target    int
	change    func()
	err       error
}

func (ctx *activationAbsenceAcquisitionContext) Err() error {
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	if ctx.visits < ctx.target {
		err := unix.Flock(int(ctx.contender.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EWOULDBLOCK) {
			ctx.visits++
			if ctx.visits == ctx.target {
				ctx.change()
			}
		} else if err == nil {
			ctx.err = errors.Join(ctx.err, unix.Flock(int(ctx.contender.Fd()), unix.LOCK_UN))
		} else {
			ctx.err = errors.Join(ctx.err, err)
		}
	}
	return errors.Join(ctx.Context.Err(), ctx.err)
}

func TestActivationAbsenceAcquisitionFailureRetainsKernelLease(t *testing.T) {
	for _, mode := range []string{"retained", "legacy"} {
		for _, failure := range []string{"post-flock-cancel", "post-flock-source", "post-flock-root", "observation-state", "observation-final-cancel"} {
			t.Run(mode+"/"+failure, func(t *testing.T) {
				policy, store, _ := activationApprovalFixture(t)
				contender, err := os.Open(policy.root)
				if err != nil {
					t.Fatal(err)
				}
				defer contender.Close()
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := &activationAbsenceAcquisitionContext{Context: base, contender: contender, target: 1}
				if failure == "observation-final-cancel" {
					ctx.target = 5
				}
				ctx.change = func() {
					switch failure {
					case "post-flock-cancel", "observation-final-cancel":
						cancel()
					case "post-flock-source":
						ctx.err = os.WriteFile(filepath.Join(policy.root, "modules/99-user.toml"), []byte("# acquisition interrupted by independent writer\n"), 0600)
					case "post-flock-root":
						ctx.err = os.Rename(policy.root, policy.root+".retained")
						if ctx.err == nil {
							ctx.err = os.Mkdir(policy.root, 0700)
						}
					case "observation-state":
						ctx.err = os.Mkdir(store.path, 0700)
					}
				}
				var owner *ActivationAbsence
				if mode == "retained" {
					owner, err = policy.holdActivationAbsentRetainingFailureAt(ctx, store)
				} else {
					owner, err = policy.holdActivationAbsentAt(ctx, store)
				}
				defer owner.Close()
				if err == nil || ctx.visits != ctx.target || ctx.err != nil {
					t.Fatal("real post-flock failure was not reached", err, ctx.visits, ctx.err)
				}
				if mode == "legacy" {
					if owner != nil {
						t.Fatal("legacy failure transferred new ownership")
					}
					if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
						t.Fatal("legacy failure leaked custody", err)
					}
					return
				}
				if owner == nil || !owner.failed || owner.lease == nil || owner.observation != nil || owner.SHA256() != "" {
					t.Fatal("partial acquisition did not return an ineligible concrete owner")
				}
				if failure == "observation-state" {
					if err := os.Remove(store.path); err != nil {
						t.Fatal(err)
					}
					if err := policy.Revalidate(t.Context()); err != nil {
						t.Fatal("test did not restore the original eligible policy", err)
					}
				}
				if err := owner.Revalidate(t.Context()); err == nil {
					t.Fatal("failed acquisition regained authority")
				}
				if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("failed acquisition released actual custody", err)
				}
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
				if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal("explicit close did not release partial custody", err)
				}
			})
		}
	}
}

func TestActivationAbsenceRetainsPostFlockIdentityFailure(t *testing.T) {
	for _, retained := range []bool{false, true} {
		name := "legacy"
		if retained {
			name = "retained"
		}
		t.Run(name, func(t *testing.T) {
			policy, store, _ := activationApprovalFixture(t)
			wrong, err := os.Stat(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			contender, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer contender.Close()
			var lease *activationPolicyLease
			if retained {
				lease, err = lockConfigurationDirectoryRetainingFailure(policy.root, store.uid, wrong, unix.LOCK_EX)
			} else {
				lease, err = lockConfigurationDirectory(policy.root, store.uid, wrong, unix.LOCK_EX)
			}
			defer lease.Close()
			if err == nil {
				t.Fatal("wrong original inode was accepted")
			}
			if retained {
				if lease == nil || lease.file == nil || lease.root == nil {
					t.Fatal("post-flock identity refusal discarded actual custody")
				}
				if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("identity failure released actual lock", err)
				}
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			} else if lease != nil {
				t.Fatal("legacy helper returned failed custody")
			}
			if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("explicit/legacy close did not release lock", err)
			}
		})
	}
}

func TestActivationAbsenceRetainingFailurePreAcquisitionRefusal(t *testing.T) {
	for _, failure := range []string{"cancelled", "busy"} {
		t.Run(failure, func(t *testing.T) {
			policy, store, _ := activationApprovalFixture(t)
			contender, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer contender.Close()
			ctx := t.Context()
			if failure == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			} else if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			owner, err := policy.holdActivationAbsentRetainingFailureAt(ctx, store)
			if err == nil || owner != nil {
				_ = owner.Close()
				t.Fatal("pre-acquisition refusal transferred custody")
			}
			if failure == "busy" {
				other, err := os.Open(policy.root)
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("failed acquisition disturbed the foreign owner", err)
				}
			}
		})
	}
}

func TestActivationAbsenceRetainingFailureSuccessfulCapture(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	owner, err := policy.holdActivationAbsentRetainingFailureAt(t.Context(), store)
	if err != nil || owner == nil {
		t.Errorf("expected an activation owner, got owner present=%t, err=%v", owner != nil, err)
		return
	}
	defer owner.Close()
	if owner.failed || owner.SHA256() == "" {
		t.Fatal("successful concrete owner is unavailable")
	}
	if err := owner.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.approveAt(t.Context(), store, request, func() error { return nil }); err == nil {
		t.Fatal("publication bypassed actual retained custody")
	}
	contender, err := os.Open(policy.root)
	if err != nil {
		t.Fatal(err)
	}
	defer contender.Close()
	if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("successful capture lacks the actual exclusive lease", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if owner.SHA256() != "" || owner.Revalidate(t.Context()) == nil {
		t.Fatal("closed owner retained eligibility")
	}
	if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}
