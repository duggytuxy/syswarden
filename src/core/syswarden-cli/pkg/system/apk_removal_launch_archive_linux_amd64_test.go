//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Inert signed package fixtures exercise immutable bytes and descriptor custody.
// They do not establish an executing package image, live launch or mutation grant.
func apkLaunchArchiveFixture(t *testing.T) (context.Context, authenticatedAPKCandidate, apkRemovalKeeperEntryPacket, apkNativeProcess, *os.File) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	original, _, _ := apkTransitionFixture(t)
	file, err := sealAPKRemovalLaunchArchiveCopy(ctx, &original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	binding, err := attestAPKRemovalLaunchArchiveFile(file)
	if err != nil {
		t.Fatal(err)
	}
	image := nativeActivationRuntimeFile{SHA256: original.cliSHA256, Identity: apkTransitionIdentity{Size: int64(len("public inert fixture: opt/syswarden/bin/syswarden-cli\n"))}}
	creator := apkNativeProcess{PID: os.Getpid(), Start: 1, Executable: image}
	p := apkRemovalKeeperEntryPacket{Schema: apkRemovalKeeperEntrySchema, Challenge: strings.Repeat("a", 64), Source: image, Selected: apkRemovalNativeIdentity{PackageName: original.target.packageName}, Inputs: []apkRemovalRuntimeBinding{{Path: "/sbin/apk"}}, Version: original.version, Manifest: original.manifest, Signature: original.signature, SealedArchive: &binding}
	return ctx, original, p, creator, file
}

func apkLaunchArchiveOwner(t *testing.T) (context.Context, *apkRemovalLaunchArchive) {
	t.Helper()
	ctx, original, p, creator, file := apkLaunchArchiveFixture(t)
	owner, err := authenticateAPKRemovalLaunchArchive(ctx, p, file, creator, original.keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.close() })
	return ctx, owner
}

func countAPKLaunchArchiveDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		link, _ := os.Readlink("/proc/self/fd/" + entry.Name())
		if strings.HasPrefix(link, "/memfd:syswarden-apk-launch-archive") {
			count++
		}
	}
	return count
}

func TestAPKRemovalLaunchArchiveRetainsImmutableSignedInventory(t *testing.T) {
	ctx, original, p, creator, file := apkLaunchArchiveFixture(t)
	owner, err := authenticateAPKRemovalLaunchArchive(ctx, p, file, creator, original.keys)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.close()
	if owner.file == file || owner.binding != *p.SealedArchive {
		t.Fatal("authentication did not retain its own reference to the same object")
	}
	if _, err := verifyAPKRemovalReleaseDescriptor(ctx, owner.file, original.artifact); err == nil {
		t.Fatal("sealed archive was admitted by the unchanged named-file verifier")
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.check(ctx); err != nil {
		t.Fatal("closing the input reference changed retained immutable custody", err)
	}
	inventory, err := owner.inventoryCopy(ctx)
	if err != nil || len(inventory) == 0 {
		t.Fatal("authenticated inventory unavailable", err)
	}
	inventory[0].SHA256 = strings.Repeat("f", 64)
	if err := owner.check(ctx); err != nil {
		t.Fatal("caller inventory copy mutated retained provenance", err)
	}
	copy := *owner
	if err := copy.check(ctx); err == nil {
		t.Fatal("copied archive owner validated")
	}
	if err := copy.close(); err == nil || owner.closed {
		t.Fatal("copied owner closed original custody")
	}
	if source, err := retainAPKRemovalLaunchSource(ctx, original.file, owner, p.Selected, p.Inputs); err == nil || source != nil {
		t.Fatal("inert signed bytes granted actual executing-source custody")
	}
	if err := owner.close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.check(ctx); err == nil {
		t.Fatal("closed archive owner validated")
	}
	if err := owner.close(); err != nil {
		t.Fatal("original closure was not idempotent", err)
	}
}

func TestAPKRemovalLaunchArchiveRejectsChangedLocalCustody(t *testing.T) {
	for _, kind := range []string{"candidate-copy", "candidate-file", "descriptor", "replaced-fd", "mode", "manifest", "signature", "artifact", "version", "target", "inventory", "closed", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			ctx, owner := apkLaunchArchiveOwner(t)
			switch kind {
			case "candidate-copy":
				copy := *owner.original
				owner.original = &copy
			case "candidate-file", "descriptor", "replaced-fd":
				other, err := os.Open("/dev/null")
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if kind == "candidate-file" {
					owner.original.file = other
				}
				if kind == "descriptor" {
					owner.file = other
				}
				if kind == "replaced-fd" {
					if err := unix.Dup3(int(other.Fd()), int(owner.file.Fd()), unix.O_CLOEXEC); err != nil {
						t.Fatal(err)
					}
				}
			case "mode":
				if err := owner.file.Chmod(0600); err != nil {
					t.Fatal(err)
				}
			case "manifest":
				owner.original.manifest = []byte("changed")
			case "signature":
				owner.original.signature = []byte("changed")
			case "artifact":
				owner.original.artifact.SHA256 = strings.Repeat("b", 64)
			case "version":
				owner.original.version = "v9.00.0"
			case "target":
				owner.original.target.architecture = "arm64"
			case "inventory":
				owner.inventory[0].SHA256 = strings.Repeat("c", 64)
			case "closed":
				if err := owner.close(); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := owner.check(ctx); err == nil {
				t.Fatal("changed original archive custody admitted")
			}
		})
	}
}

func TestAPKRemovalLaunchArchiveRejectsSubstitutedOrUnauthenticatedInput(t *testing.T) {
	for _, kind := range []string{"named", "resealed-identical", "missing-binding", "wrong-binding", "wrong-seals", "wrong-signature", "untrusted-key", "wrong-version", "wrong-cli", "wrong-size", "different-process", "expired", "unbounded"} {
		t.Run(kind, func(t *testing.T) {
			ctx, original, p, creator, file := apkLaunchArchiveFixture(t)
			keys := original.keys
			switch kind {
			case "named":
				file = original.file
			case "resealed-identical":
				other, err := sealAPKRemovalLaunchArchiveCopy(ctx, &original)
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				file = other
			case "missing-binding":
				p.SealedArchive = nil
			case "wrong-binding":
				p.SealedArchive.Identity.Inode++
			case "wrong-seals":
				p.SealedArchive.Seals &^= unix.F_SEAL_WRITE
			case "wrong-signature":
				p.Signature = []byte("different signature")
			case "untrusted-key":
				keys = map[string]ed25519.PublicKey{}
			case "wrong-version":
				p.Version = "v9.00.0"
			case "wrong-cli":
				p.Source.SHA256 = strings.Repeat("d", 64)
				creator.Executable = p.Source
			case "wrong-size":
				p.SealedArchive.Identity.Size++
			case "different-process":
				creator.PID++
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "unbounded":
				ctx = context.Background()
			}
			before := countAPKLaunchArchiveDescriptors(t)
			owner, err := authenticateAPKRemovalLaunchArchive(ctx, p, file, creator, keys)
			if err == nil || owner != nil {
				t.Fatal("substituted or unauthenticated archive admitted")
			}
			if after := countAPKLaunchArchiveDescriptors(t); after != before {
				t.Fatal("refused authentication leaked archive descriptors", before, after)
			}
			if _, err := file.Stat(); err != nil {
				t.Fatal("refused admission closed caller input", err)
			}
		})
	}
}

func TestAPKRemovalLaunchArchiveProductionKeepsCompiledTrustAndNamedPhase(t *testing.T) {
	ctx, original, p, creator, file := apkLaunchArchiveFixture(t)
	before := countAPKLaunchArchiveDescriptors(t)
	if owner, err := retainAPKRemovalSealedLaunchArchive(ctx, p, file, creator); err == nil || owner != nil {
		t.Fatal("production accepted a test-only signing key")
	}
	if _, err := apkRemovalKeeperEntryCandidate(ctx, p, original.file); err == nil {
		t.Fatal("named phase accepted sealed-entry binding")
	}
	packet, current := sourceExecPacketFixture()
	packet.Entry.SealedArchive = p.SealedArchive
	if err := validateAPKRemovalSourceExecPacket(packet, current); err == nil {
		t.Fatal("source exec accepted premature sealed-entry binding")
	}
	p.SealedArchive = nil
	if owner, err := createAPKRemovalLaunchArchive(ctx, p, &original, creator); err == nil || owner != nil {
		t.Fatal("original outside constructor accepted a test-only signing key")
	}
	if after := countAPKLaunchArchiveDescriptors(t); after != before {
		t.Fatal("failed production constructors leaked sealed references", before, after)
	}
	if _, err := original.file.Stat(); err != nil {
		t.Fatal("failed constructor closed original named input", err)
	}
}

func TestAPKRemovalLaunchArchiveRejectsSignedInvalidNativeContent(t *testing.T) {
	for _, kind := range []string{"wrong-native-name", "wrong-native-architecture", "duplicate-member", "wrong-member-mode", "altered-after-signing"} {
		t.Run(kind, func(t *testing.T) {
			ctx, original, p, creator, _ := apkLaunchArchiveFixture(t)
			members, controls := apkTransitionFixtureMembers(), apkTransitionFixtureControls()
			switch kind {
			case "wrong-native-name", "wrong-native-architecture":
				for i := range controls {
					if controls[i].header.Name != ".PKGINFO" {
						continue
					}
					old, replacement := []byte("pkgname = syswarden"), []byte("pkgname = unrelated")
					if kind == "wrong-native-architecture" {
						old, replacement = []byte("arch = x86_64"), []byte("arch = unsupported")
					}
					changed := bytes.ReplaceAll(controls[i].content, old, replacement)
					if bytes.Equal(changed, controls[i].content) {
						t.Fatal("invalid native metadata fixture did not change")
					}
					controls[i].content, controls[i].header.Size = changed, int64(len(changed))
				}
			case "duplicate-member":
				members = append(members, members[0])
			case "wrong-member-mode":
				members[0].header.Mode = 0777
			}
			data := apkTransitionFixtureArchiveWithControls(t, members, controls, true)
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			manifest := testUpdateManifest(t, original.version, data)
			original.manifest = testMarshalManifest(t, manifest)
			original.signature = testSignManifest(private, original.manifest)
			original.keys = map[string]ed25519.PublicKey{testReleaseKeyID: public}
			original.artifact, err = manifest.artifactFor(original.target)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "altered-after-signing" {
				data[len(data)/2] ^= 1
			}
			if err := original.file.Truncate(0); err != nil {
				t.Fatal(err)
			}
			if _, err := original.file.WriteAt(data, 0); err != nil {
				t.Fatal(err)
			}
			// The copy helper verifies bytes against its input digest, while the
			// following admission independently requires the actual signed digest.
			original.artifact.SHA256 = apkTransitionDigest(data)
			file, err := sealAPKRemovalLaunchArchiveCopy(ctx, &original)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			binding, err := attestAPKRemovalLaunchArchiveFile(file)
			if err != nil {
				t.Fatal(err)
			}
			p.SealedArchive, p.Manifest, p.Signature = &binding, original.manifest, original.signature
			before := countAPKLaunchArchiveDescriptors(t)
			if owner, err := authenticateAPKRemovalLaunchArchive(ctx, p, file, creator, original.keys); err == nil || owner != nil {
				t.Fatal("invalid signed native content admitted", kind)
			}
			if after := countAPKLaunchArchiveDescriptors(t); after != before {
				t.Fatal("failed parser/digest admission leaked a descriptor")
			}
		})
	}
}

func apkLaunchRawMemfd(t *testing.T, seals int, noexec bool) (*os.File, *os.File) {
	t.Helper()
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	if noexec {
		flags |= unix.MFD_NOEXEC_SEAL
	}
	fd, err := unix.MemfdCreate("apk-launch-inert-hostile", flags)
	if err != nil {
		t.Fatal(err)
	}
	writable := os.NewFile(uintptr(fd), "apk-launch-inert-hostile")
	t.Cleanup(func() { _ = writable.Close() })
	if _, err := writable.Write([]byte("inert sealed content")); err != nil {
		t.Fatal(err)
	}
	if err := writable.Chmod(0400); err != nil {
		t.Fatal(err)
	}
	if seals != 0 {
		if _, err := unix.FcntlInt(writable.Fd(), unix.F_ADD_SEALS, seals); err != nil {
			t.Fatal(err)
		}
	}
	read, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", writable.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = read.Close() })
	return writable, read
}

func TestAPKRemovalLaunchArchiveRequiresEverySealAndReadOnlyDescriptor(t *testing.T) {
	for _, omitted := range []int{unix.F_SEAL_WRITE, unix.F_SEAL_GROW, unix.F_SEAL_SHRINK, unix.F_SEAL_SEAL, unix.F_SEAL_EXEC} {
		t.Run(fmt.Sprintf("missing-%d", omitted), func(t *testing.T) {
			seals := apkRemovalLaunchArchiveSeals &^ omitted
			_, read := apkLaunchRawMemfd(t, seals, omitted != unix.F_SEAL_EXEC)
			if _, err := attestAPKRemovalLaunchArchiveFile(read); err == nil {
				t.Fatal("incompletely sealed archive admitted")
			}
		})
	}
	t.Run("future-write-is-insufficient", func(t *testing.T) {
		_, read := apkLaunchRawMemfd(t, apkRemovalLaunchArchiveSeals&^unix.F_SEAL_WRITE|unix.F_SEAL_FUTURE_WRITE, true)
		if _, err := attestAPKRemovalLaunchArchiveFile(read); err == nil {
			t.Fatal("FUTURE_WRITE replaced WRITE")
		}
	})
	t.Run("writable-descriptor", func(t *testing.T) {
		write, read := apkLaunchRawMemfd(t, apkRemovalLaunchArchiveSeals, true)
		if _, err := attestAPKRemovalLaunchArchiveFile(read); err != nil {
			t.Fatal(err)
		}
		if _, err := attestAPKRemovalLaunchArchiveFile(write); err == nil {
			t.Fatal("construction descriptor admitted")
		}
	})
	t.Run("cloexec-required", func(t *testing.T) {
		_, read := apkLaunchRawMemfd(t, apkRemovalLaunchArchiveSeals, true)
		if _, err := unix.FcntlInt(read.Fd(), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
		defer unix.CloseOnExec(int(read.Fd()))
		if _, err := attestAPKRemovalLaunchArchiveFile(read); err == nil {
			t.Fatal("inheritable retained descriptor admitted")
		}
	})
}

func TestAPKRemovalLaunchArchiveSealsBlockWritesAndExistingSharedMapping(t *testing.T) {
	t.Run("sealed-write-and-resize", func(t *testing.T) {
		write, read := apkLaunchRawMemfd(t, apkRemovalLaunchArchiveSeals, true)
		before, err := io.ReadAll(io.NewSectionReader(read, 0, 64))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := write.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
			t.Fatal("sealed write did not refuse", err)
		}
		for _, size := range []int64{1, 1024} {
			if err := write.Truncate(size); !errors.Is(err, unix.EPERM) {
				t.Fatal("sealed resize did not refuse", err)
			}
		}
		after, err := io.ReadAll(io.NewSectionReader(read, 0, 64))
		if err != nil || string(before) != string(after) {
			t.Fatal("failed write altered sealed bytes", err)
		}
		// Failed writes may change shmem timestamps. This object is not reused by
		// the independent clean positive identity or transfer tests.
	})
	t.Run("shared-writable-map", func(t *testing.T) {
		write, _ := apkLaunchRawMemfd(t, 0, true)
		if err := write.Truncate(4096); err != nil {
			t.Fatal(err)
		}
		mapped, err := unix.Mmap(int(write.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		_, sealErr := unix.FcntlInt(write.Fd(), unix.F_ADD_SEALS, apkRemovalLaunchArchiveSeals)
		if err := unix.Munmap(mapped); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(sealErr, unix.EBUSY) {
			t.Fatal("WRITE seal admitted existing writable mapping", sealErr)
		}
		if _, err := unix.FcntlInt(write.Fd(), unix.F_ADD_SEALS, apkRemovalLaunchArchiveSeals); err != nil {
			t.Fatal("unmapped file could not be sealed", err)
		}
	})
}

func TestAPKRemovalLaunchArchiveCopyRefusesInvalidBoundsAndContext(t *testing.T) {
	for _, kind := range []string{"nil", "unbounded", "expired", "short", "extra", "digest", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			ctx, original, _, _, _ := apkLaunchArchiveFixture(t)
			switch kind {
			case "nil":
				ctx = nil
			case "unbounded":
				ctx = context.Background()
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "short":
				original.artifact.Size++
			case "extra":
				original.artifact.Size--
			case "digest":
				original.artifact.SHA256 = strings.Repeat("f", 64)
			case "oversized":
				original.artifact.Size = maxPackageBytes + 1
			}
			before := countAPKLaunchArchiveDescriptors(t)
			if file, err := sealAPKRemovalLaunchArchiveCopy(ctx, &original); err == nil || file != nil {
				t.Fatal("invalid archive copy admitted")
			}
			if after := countAPKLaunchArchiveDescriptors(t); after != before {
				t.Fatal("invalid copy leaked descriptors")
			}
		})
	}
}

func TestAPKRemovalLaunchArchiveExtraFilesProcessHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_SEALED_ARCHIVE_FD6") != "1" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	parent, err := observeAPKNativeProcess(ctx, os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(parent.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := os.NewFile(uintptr(fd), "apk-test-original-parent")
	defer handle.Close()
	socket, archive := os.NewFile(4, "apk-test-bootstrap"), os.NewFile(6, "apk-test-inherited-archive")
	defer socket.Close()
	defer archive.Close()
	unix.CloseOnExec(4)
	unix.CloseOnExec(6)
	packet, err := receiveAPKRemovalDispatchPacket(ctx, socket, parent, handle, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	var expected struct {
		Binding apkRemovalLaunchArchiveBinding
		Digest  string
	}
	if err := json.Unmarshal(packet.raw, &expected); err != nil {
		t.Fatal(err)
	}
	actual, err := attestAPKRemovalLaunchArchiveFile(archive)
	if err != nil || actual != expected.Binding {
		t.Fatal("inherited fd6 is not original sealed object", err)
	}
	digest, err := hashAPKRemovalLaunchArchive(ctx, archive, actual.Identity.Size)
	if err != nil || digest != expected.Digest {
		t.Fatal("inherited bytes differ", err)
	}
}

func TestAPKRemovalLaunchArchiveExtraFilesPreservesOriginalObject(t *testing.T) {
	ctx, original, p, _, file := apkLaunchArchiveFixture(t)
	for _, kind := range []string{"original", "resealed-identical", "named"} {
		t.Run(kind, func(t *testing.T) {
			inherited := file
			if kind == "resealed-identical" {
				var err error
				inherited, err = sealAPKRemovalLaunchArchiveCopy(ctx, &original)
				if err != nil {
					t.Fatal(err)
				}
				defer inherited.Close()
			}
			if kind == "named" {
				inherited = original.file
			}
			left, right, err := newAPKRemovalDispatchSocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			defer right.Close()
			raw, err := apkExecutionJSON(struct {
				Binding apkRemovalLaunchArchiveBinding
				Digest  string
			}{*p.SealedArchive, original.artifact.SHA256})
			if err != nil {
				t.Fatal(err)
			}
			if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
				t.Fatal(err)
			}
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalLaunchArchiveExtraFilesProcessHelper$") // #nosec G204 -- Fixed inert test role only observes inherited fd6.
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_SEALED_ARCHIVE_FD6=1")
			command.ExtraFiles = []*os.File{nil, right, nil, inherited}
			output, err := command.CombinedOutput()
			if kind == "original" && err != nil {
				t.Fatalf("original handoff refused: %v %s", err, output)
			}
			if kind != "original" {
				var refused *exec.ExitError
				if !errors.As(err, &refused) || refused.ExitCode() != 1 || ctx.Err() != nil || !strings.Contains(string(output), "inherited fd6 is not original sealed object") {
					t.Fatalf("substituted fd6 lacked its intended live-context refusal: kind=%s error=%v context=%v output=%s", kind, err, ctx.Err(), output)
				}
				t.Logf("rejected %s at original sealed-object comparison; child_exit=%d; parent_context_live=true", kind, refused.ExitCode())
			}
			if actual, err := attestAPKRemovalLaunchArchiveFile(file); err != nil || actual != *p.SealedArchive {
				t.Fatal("child closure changed original descriptor", err)
			}
		})
	}
}
