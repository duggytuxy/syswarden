//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These signed synthetic engine fixtures exercise actual local descriptors,
// flocks and durable bytes. They do not construct a genuine original process
// family or claim successful admission through RetainOriginalArchive.
func apkArchivalProducerFixture(t *testing.T) (*apkRemovalStore, string, *apkRemovalDormantPreparation) {
	t.Helper()
	host, record, snapshot, originalHost, original := apkDormantServicesFixture(t, "syswarden-base", func(host string) {
		installAPKManagerFixture(t, host)
	})
	dormant, record := apkDormantServicesCapture(t, host, record, originalHost)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	hostRaw, err := apkExecutionJSON(originalHost)
	if err != nil {
		t.Fatal(err)
	}
	dormantRaw, err := apkExecutionJSON(dormant)
	if err != nil {
		t.Fatal(err)
	}
	store, receiptPath, err := claimAPKRemovalManagerAttempt(t.Context(), host, apkTransitionDigest(raw))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := acquireAPKRemovalManagerCustodyRetained(t.Context(), host, record, dormant, originalHost, receiptPath, raw)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	source := &apkRemovalDormantPreparation{host: host, roles: &apkRemovalKeeperRecovery{host: host, snapshot: snapshot}, archive: original.file, manifest: original.manifest, signature: original.signature, keys: original.keys, recordRaw: raw, hostRaw: hostRaw, dormantRaw: dormantRaw, recordSHA256: apkTransitionDigest(raw), manager: manager, attempted: true}
	t.Cleanup(func() { _ = manager.Close(); _ = store.Close() })
	return store, receiptPath, source
}

func TestAPKRemovalArchivalProducerRetainsOriginalBytesAndReceiptPrefix(t *testing.T) {
	store, receiptPath, source := apkArchivalProducerFixture(t)
	original := bytes.Clone(source.recordRaw)
	host := bytes.Clone(source.hostRaw)
	dormant := bytes.Clone(source.dormantRaw)
	prefix := source.manager.ReceiptBinding()
	producer, err := beginAPKRemovalArchivalProducer(t.Context(), store, receiptPath, source.recordRaw, source.manager)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	if len(producer.metadata.leaves) != 1 || producer.metadata.leaves["intent.json"].sha256 != producer.binding.IntentSHA256 || producer.original != nil {
		t.Fatal("intent did not precede original retention")
	}
	if err := producer.retainOriginal(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	if err := producer.recordPrepared(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := producer.check(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string][]byte{"original.json": original, apkRemovalHostLeaf: host, apkRemovalDormantServicesLeaf: dormant} {
		raw, err := readSystemTestFileAt(producer.original.path, name)
		if err != nil || !bytes.Equal(raw, expected) {
			t.Fatal("retention changed original bytes", name, err)
		}
	}
	if !bytes.Equal(original, source.recordRaw) || !bytes.Equal(dormant, source.dormantRaw) || !reflect.DeepEqual(prefix, source.manager.ReceiptBinding()) {
		t.Fatal("archival publication rewrote original evidence or manager prefix")
	}
	if !producer.binding.CleanupRequired || producer.binding.RecoveryAuthorized || producer.binding.ConsumerExclusion || producer.binding.HookAcknowledgmentAuthorized || !validSHA256(producer.binding.PreparedSHA256) {
		t.Fatal("archive gained authority or lost debt")
	}
	var receipt apkRemovalArchivalProducerPrepared
	raw, err := os.ReadFile(filepath.Join(producer.metadata.path, "prepared.json"))
	if err != nil || decodeAPKTransitionJSON(raw, &receipt) != nil || len(receipt.OriginalLeaves) != 8 || receipt.IntentSHA256 != producer.binding.IntentSHA256 {
		t.Fatal("prepared receipt lacks exact archival leaves", err)
	}
	if err := producer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkAPKRemovalProducerStoreLock(t.Context(), store); err != nil {
		t.Fatal("closing archive released the original store OFD", err)
	}
	if err := source.manager.Revalidate(t.Context()); err != nil {
		t.Fatal("closing archive released manager custody", err)
	}
	if err := producer.check(t.Context(), true); err == nil {
		t.Fatal("closed archive retained live authority")
	}
	if got, err := os.ReadFile(filepath.Join(producer.metadata.path, "prepared.json")); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("close removed durable archival debt", err)
	}
}

func TestAPKRemovalArchivalProducerRequiresActualStoreAndExactAcquiredPrefix(t *testing.T) {
	for _, kind := range []string{"lost-store-flock", "wrong-path", "changed-candidate", "incomplete-prefix", "released-manager", "prior-producer", "foreign-sibling"} {
		t.Run(kind, func(t *testing.T) {
			store, receiptPath, source := apkArchivalProducerFixture(t)
			candidate := bytes.Clone(source.recordRaw)
			switch kind {
			case "lost-store-flock":
				if err := unix.Flock(store.directories[3].fd, unix.LOCK_UN); err != nil {
					t.Fatal(err)
				}
			case "wrong-path":
				receiptPath += "-foreign"
			case "changed-candidate":
				candidate = append(candidate, '\n')
			case "incomplete-prefix":
				source.manager.receipts.binding.Leaves = source.manager.receipts.binding.Leaves[:5]
			case "released-manager":
				if err := source.manager.Close(); err != nil {
					t.Fatal(err)
				}
			case "prior-producer":
				if err := os.Mkdir(filepath.Join(store.paths[3], apkRemovalArchivalProducerPrefix+source.recordSHA256), 0700); err != nil {
					t.Fatal(err)
				}
			case "foreign-sibling":
				if err := os.WriteFile(filepath.Join(store.paths[3], "administrator"), []byte("preserve"), 0400); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadDir(store.paths[3])
			if err != nil {
				t.Fatal(err)
			}
			p, err := beginAPKRemovalArchivalProducer(t.Context(), store, receiptPath, candidate, source.manager)
			if err == nil || p != nil {
				if p != nil {
					_ = p.Close()
				}
				t.Fatal("unowned or altered input reached archival creation", kind, err)
			}
			after, err := os.ReadDir(store.paths[3])
			if err != nil || len(after) != len(before) {
				t.Fatal("refusal altered store inventory", err)
			}
			if kind == "lost-store-flock" {
				other, err := os.Open(store.paths[3])
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal("refusal secretly reacquired the lost store flock", err)
				}
			}
		})
	}
}

func TestAPKRemovalArchivalProducerInterruptionsRetainDebt(t *testing.T) {
	for _, kind := range []string{"cancel-before-original", "partial-original", "pending-prepared", "replaced-intent", "changed-manager", "replaced-producer-directory"} {
		t.Run(kind, func(t *testing.T) {
			store, receiptPath, source := apkArchivalProducerFixture(t)
			p, err := beginAPKRemovalArchivalProducer(t.Context(), store, receiptPath, source.recordRaw, source.manager)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			path := p.metadata.path
			before, err := readSystemTestFileAt(path, "intent.json")
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "cancel-before-original":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if err := p.retainOriginal(ctx, source); err == nil {
					t.Fatal("cancelled archive retained an original")
				}
			case "partial-original":
				if err := os.Mkdir(filepath.Join(path, "original"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "original", ".original.snapshot.pending"), []byte("partial"), 0400); err != nil {
					t.Fatal(err)
				}
				if err := p.retainOriginal(t.Context(), source); err == nil {
					t.Fatal("prior original debt was adopted")
				}
			case "pending-prepared":
				if err := p.retainOriginal(t.Context(), source); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, ".prepared.json.pending"), []byte("partial"), 0400); err != nil {
					t.Fatal(err)
				}
				if err := p.recordPrepared(t.Context()); err == nil {
					t.Fatal("pending prepared state was adopted")
				}
			case "replaced-intent":
				if err := os.Rename(filepath.Join(path, "intent.json"), filepath.Join(path, "saved-intent")); err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(path, "intent.json", before, 0400); err != nil {
					t.Fatal(err)
				}
				if err := p.retainOriginal(t.Context(), source); err == nil {
					t.Fatal("same-byte intent replacement was accepted")
				}
			case "changed-manager":
				name := filepath.Join(source.host, source.manager.Record().Mutexes[0].Path)
				if err := os.WriteFile(name, []byte("administrator"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := p.retainOriginal(t.Context(), source); err == nil {
					t.Fatal("changed manager inode was exempted")
				}
			case "replaced-producer-directory":
				if err := os.Rename(path, path+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := p.retainOriginal(t.Context(), source); err == nil {
					t.Fatal("replacement producer directory was adopted")
				}
				path += "-saved"
			}
			if p.complete {
				t.Fatal("interruption claimed completed archival retention")
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := readSystemTestFileAt(path, "intent.json"); err != nil || !bytes.Equal(got, before) {
				t.Fatal("failure or close discarded original intent debt", err)
			}
			if err := checkAPKRemovalProducerStoreLock(t.Context(), store); err != nil {
				t.Fatal("archival failure released store custody", err)
			}
		})
	}
}

func TestAPKRemovalPretransactionArchivalMethodRefusesCopiesAndReuse(t *testing.T) {
	for _, kind := range []string{"nil", "evidence-only", "no-absence", "closed", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			o := &apkRemovalPretransactionManager{}
			o.producerState = &apkRemovalArchivalProducerState{owner: o}
			ctx := t.Context()
			switch kind {
			case "nil":
				o = nil
			case "evidence-only":
				o.preparation = &apkRemovalDormantPreparation{recordRaw: []byte("{}\n")}
			case "no-absence":
				o.attempted = true
				o.store = &apkRemovalStore{}
				o.preparation = &apkRemovalDormantPreparation{manager: &apkRemovalManagerCustody{}}
			case "closed":
				o.closed = true
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			binding, err := o.RetainOriginalArchive(ctx)
			if err == nil || binding != (apkRemovalArchivalProducerBinding{}) {
				t.Fatal("incomplete owner gained archival binding", err)
			}
			if o != nil {
				if !o.failed || !o.producerState.used || o.producer != nil {
					t.Fatal("failed attempt did not remain consumed")
				}
				_, err = o.RetainOriginalArchive(t.Context())
				if err == nil || !strings.Contains(err.Error(), "one-shot") {
					t.Fatal("failed owner retried archival publication", err)
				}
			}
		})
	}
}

func TestAPKRemovalArchivalProducerStoreDescriptorRetainsOriginalOFD(t *testing.T) {
	store, _, _ := apkArchivalProducerFixture(t)
	duplicate, err := duplicateAPKRemovalProducerDirectory(store.directories[3])
	if err != nil {
		t.Fatal(err)
	}
	if duplicate.fd == store.directories[3].fd {
		t.Fatal("parent descriptor was not independently retained")
	}
	other, err := os.Open(store.paths[3])
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("independent description bypassed actual store lock", err)
	}
	duplicate.close()
	if err := checkAPKRemovalProducerStoreLock(t.Context(), store); err != nil {
		t.Fatal("duplicate close dropped original custody", err)
	}
}

func TestAPKRemovalArchivalProducerCopiesShareOneAttempt(t *testing.T) {
	owner := &apkRemovalPretransactionManager{}
	owner.producerState = &apkRemovalArchivalProducerState{owner: owner}
	copy := &apkRemovalPretransactionManager{producerState: owner.producerState}
	if err := claimAPKRemovalArchivalProducer(copy); err == nil || !strings.Contains(err.Error(), "originating") {
		t.Fatal("copied manager gained producer provenance", err)
	}
	if err := claimAPKRemovalArchivalProducer(owner); err == nil || !strings.Contains(err.Error(), "one-shot") {
		t.Fatal("copied attempt did not consume shared state", err)
	}
}

func TestAPKRemovalProducerCopyUsesHeldDestinationAfterNameReplacement(t *testing.T) {
	root := t.TempDir()
	sourcePath, destinationPath := filepath.Join(root, "source"), filepath.Join(root, "destination")
	for _, path := range []string{sourcePath, destinationPath} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	raw := []byte("original signed runtime member")
	if err := writeSystemTestFileAt(sourcePath, "member", raw, 0640); err != nil {
		t.Fatal(err)
	}
	if err := chmodSystemTestPathAt(sourcePath, "member", 0640); err != nil {
		t.Fatal(err)
	}
	source, err := os.OpenRoot(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	destination, err := os.OpenRoot(destinationPath)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	retained := destinationPath + "-original"
	if err := os.Rename(destinationPath, retained); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(destinationPath, 0700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(destinationPath, "member")
	if err := os.WriteFile(foreign, []byte("administrator bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := copyAPKRemovalProducerFile(t.Context(), source, destination, "member", 0640, apkTransitionDigest(raw)); err != nil {
		t.Fatal(err)
	}
	got, err := readSystemTestFileAt(destinationPath, "member")
	if err != nil || string(got) != "administrator bytes" {
		t.Fatal("copy wrote through a replacement destination path", err)
	}
	after, err := os.Lstat(foreign)
	if err != nil || apkRemovalHostIdentity(before) != apkRemovalHostIdentity(after) {
		t.Fatal("copy changed replacement metadata", err)
	}
	if got, err := readSystemTestFileAt(retained, "member"); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("held destination lost original bytes", err)
	}
}

func TestAPKRemovalArchivalFailureRetainsOwnersUntilOriginalReaping(t *testing.T) {
	// This is a synthetic failed adapter around real filesystem owners and
	// four actual inert children. Genuine producer admission is native-only.
	store, receiptPath, source := apkArchivalProducerFixture(t)
	producer, err := beginAPKRemovalArchivalProducer(t.Context(), store, receiptPath, source.recordRaw, source.manager)
	if err != nil {
		t.Fatal(err)
	}
	o := &apkRemovalPretransactionManager{preparation: source, store: store, receiptPath: receiptPath, attempted: true, failed: true, producer: producer}
	t.Cleanup(func() { _ = o.closeReferences() })
	path := producer.metadata.path
	intent, err := readSystemTestFileAt(path, "intent.json")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var children []*exec.Cmd
	var inputs []io.WriteCloser
	for range 4 {
		child := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperExitHelper$", "-test.timeout=15s") // #nosec G204 -- Exact test executable and fixed inert helper.
		child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
		child.WaitDelay = time.Second
		input, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		fd, err := unix.PidfdOpen(child.Process.Pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		source.roles.handles = append(source.roles.handles, os.NewFile(uintptr(fd), "archival-test-original"))
		children, inputs = append(children, child), append(inputs, input)
	}
	for i, child := range children {
		if err := o.CloseAfterReaping(t.Context()); err == nil || o.closed || producer.closed {
			t.Fatal("live original released archival owner", i, err)
		}
		if err := checkAPKRemovalProducerStoreLock(t.Context(), store); err != nil {
			t.Fatal("failed owner lost store custody", err)
		}
		if err := source.manager.Revalidate(t.Context()); err != nil {
			t.Fatal("failed archival owner released real manager mutexes", err)
		}
		if _, err := producer.metadata.directory.file.Stat(); err != nil {
			t.Fatal("archival directory custody closed before reaping", err)
		}
		if err := errors.Join(inputs[i].Close(), child.Wait()); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := o.CloseAfterReaping(cancelled); !errors.Is(err, context.Canceled) || o.closed {
		t.Fatal("cancelled cleanup released custody", err)
	}
	if err := o.CloseAfterReaping(t.Context()); err != nil || !o.closed || !producer.closed {
		t.Fatal("reaped original cleanup failed", err)
	}
	if raw, err := readSystemTestFileAt(path, "intent.json"); err != nil || !bytes.Equal(raw, intent) {
		t.Fatal("closure erased archival failure debt", err)
	}
	if len(source.manager.ReceiptBinding().Leaves) != 7 {
		t.Fatal("closure lost exact manager release tail")
	}
	for _, mutex := range source.manager.Record().Mutexes {
		other, err := os.OpenFile(filepath.Join(source.host, mutex.Path), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		lockErr := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err := errors.Join(lockErr, other.Close()); err != nil {
			t.Fatal("reaped cleanup retained manager exclusion", err)
		}
	}
}

func TestAPKRemovalArchivalProducerAuthenticatesKernelProofComponents(t *testing.T) {
	store, _, _ := apkArchivalProducerFixture(t)
	raw, err := readAPKRemovalProducerStoreLock(t.Context(), store.directories[3].file)
	if err != nil {
		t.Fatal(err)
	}
	proc, err := os.OpenRoot("/proc/self/fdinfo")
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	parent, err := proc.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	name := strconv.FormatUint(uint64(store.directories[3].file.Fd()), 10)
	leaf, err := proc.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()
	before, err := leaf.Stat()
	if err != nil {
		t.Fatal(err)
	}
	mount, err := openRCWireGuardMutexMount(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAPKRemovalProducerProcEntry(t.Context(), proc, parent, leaf, name, before, mount, false); err != nil {
		t.Fatal("actual retained kernel leaf refused", err)
	}
	t.Run("different-mount", func(t *testing.T) {
		if err := checkAPKRemovalProducerProcEntry(t.Context(), proc, parent, leaf, name, before, mount+1, false); err == nil {
			t.Fatal("different proc mount admitted")
		}
	})
	t.Run("different-held-kernel-leaf", func(t *testing.T) {
		if err := checkAPKRemovalProducerProcEntry(t.Context(), proc, parent, parent, name, before, mount, false); err == nil {
			t.Fatal("different held kernel identity admitted")
		}
	})
	t.Run("same-bytes-regular-replacement", func(t *testing.T) {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, name), raw, 0400); err != nil {
			t.Fatal(err)
		}
		fake, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal(err)
		}
		defer fake.Close()
		fakeParent, err := fake.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer fakeParent.Close()
		fakeLeaf, err := fake.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer fakeLeaf.Close()
		fakeInfo, err := fakeLeaf.Stat()
		if err != nil {
			t.Fatal(err)
		}
		fakeMount, err := openRCWireGuardMutexMount(fakeParent)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkAPKRemovalProducerProcEntry(t.Context(), fake, fakeParent, fakeLeaf, name, fakeInfo, fakeMount, false); err == nil || !strings.Contains(err.Error(), "not kernel procfs") {
			t.Fatal("same bytes from ordinary filesystem supplied kernel proof", err)
		}
		parentInfo, err := fakeParent.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if err := checkAPKRemovalProducerProcEntry(t.Context(), fake, fakeParent, fakeParent, ".", parentInfo, fakeMount, true); err == nil || !strings.Contains(err.Error(), "not kernel procfs") {
			t.Fatal("ordinary parent supplied kernel proof ancestry", err)
		}
	})
	t.Run("cancelled-read-keeps-owner", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if value, err := readAPKRemovalProducerStoreLock(ctx, store.directories[3].file); err == nil || value != nil {
			t.Fatal("cancelled read returned authority bytes", err)
		}
		if err := checkAPKRemovalProducerStoreLock(t.Context(), store); err != nil {
			t.Fatal("failed read changed retained store ownership", err)
		}
	})
}
