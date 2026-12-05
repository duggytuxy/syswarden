//go:build linux

package system

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func apkTestHandle(inode uint32) []byte {
	return binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, inode), 7)
}

func apkTestCreate(fsid []byte, actor, parent, target uint32, name string) []byte {
	packet := make([]byte, 24)
	packet[4] = 3
	binary.LittleEndian.PutUint16(packet[6:], 24)
	binary.LittleEndian.PutUint64(packet[8:], unix.FAN_CREATE|unix.FAN_ONDIR)
	binary.LittleEndian.PutUint32(packet[16:], 0xffffffff)
	binary.LittleEndian.PutUint32(packet[20:], actor)
	for _, part := range []struct {
		kind  byte
		inode uint32
		name  string
	}{
		{unix.FAN_EVENT_INFO_TYPE_DFID_NAME, parent, name}, {unix.FAN_EVENT_INFO_TYPE_FID, target, ""},
	} {
		size := 28
		if part.name != "" {
			size += (len(part.name) + 4) &^ 3
		}
		frame := make([]byte, size)
		frame[0] = part.kind
		binary.LittleEndian.PutUint16(frame[2:], uint16(size)) // #nosec G115 -- fixed test path components are at most nine bytes.
		copy(frame[4:12], fsid)
		binary.LittleEndian.PutUint32(frame[12:], 8)
		binary.LittleEndian.PutUint32(frame[16:], 1)
		copy(frame[20:28], apkTestHandle(part.inode))
		copy(frame[28:], part.name)
		packet = append(packet, frame...)
	}
	binary.LittleEndian.PutUint32(packet, uint32(len(packet))) // #nosec G115 -- two bounded test frames.
	return packet
}

func apkTestDirectoryWitness(t *testing.T) (apkSignedKernelWitness, apkDirectoryHistory, apkWitnessReferences) {
	t.Helper()
	r := apkWitnessReferences{FSID: []byte{1, 2, 3, 4, 0, 0, 0, 0}, APKBIN: 31, BusyBox: 32}
	var h apkDirectoryHistory
	status := "enabled 1\npid 8\nlost 0\n"
	w := apkSignedKernelWitness{
		ArchivePath: "/root/test.apk", LoginUID: "99", StatusBefore: status, StatusAfter: status,
		AuditRules: "-a always,exit -F arch=b64 -S clone,fork,vfork,execve,mkdir,mkdirat,execveat,clone3 -F auid=99 -F key=apk_source_history\n",
	}
	op := apkWitnessScriptOpen{TID: 11, Mask: unix.FAN_OPEN, Device: unix.Mkdev(8, 1), Inode: 33, Path: "/" + apkPreInstallPath, SHA256: apkDirectorySourceScript, Type: 1, Handle: apkTestHandle(33)}
	w.Script = append(w.Script, op)
	op.TID = 12
	op.Mask |= unix.FAN_OPEN_EXEC
	w.Script = append(w.Script, op)
	serial := 0
	record := func(kind, fields string) {
		w.Audit = append(w.Audit, fmt.Sprintf("type=%s msg=audit(100.000:%d): %s", kind, serial, fields))
	}
	call := func(number int, pid, ppid uint32, result int, exe string) {
		serial++
		record("SYSCALL", fmt.Sprintf("arch=c000003e auid=99 key=\"apk_source_history\" syscall=%d success=yes exit=%d pid=%d ppid=%d uid=0 euid=0 exe=%q", number, result, pid, ppid, exe))
	}
	argv := func(args ...string) {
		s := fmt.Sprintf("argc=%d", len(args))
		for i, a := range args {
			s += fmt.Sprintf(" a%d=%q", i, a)
		}
		record("EXECVE", s)
		record("CWD", "cwd=\"/\"")
	}
	path := func(role, n, mode string, inode uint64) {
		record("PATH", fmt.Sprintf("name=%q dev=08:01 nametype=%s inode=%d mode=%s ouid=0 ogid=0", n, role, inode, mode))
	}
	call(59, 11, 7, 0, "/sbin/apk")
	argv("/sbin/apk", "--no-network", "add", w.ArchivePath)
	path("NORMAL", "/sbin/apk", "0100755", r.APKBIN)
	call(57, 11, 7, 12, "/sbin/apk")
	call(59, 12, 11, 0, "/bin/busybox")
	argv("/bin/sh", apkPreInstallPath, "4.10.4")
	path("NORMAL", apkPreInstallPath, "0100755", 33)
	path("NORMAL", "/bin/sh", "0100755", r.BusyBox)
	for i, worker := range [...]uint32{21, 22, 23} {
		name := apkHistoryDirectoryNames[i]
		par := uint32(50)
		mode := "040750"
		if i == 2 {
			par = 51
			mode = "040755"
		}
		inode := worker + 40
		r.ParentInodes[i] = uint64(par)
		r.ParentHandles[i], _, _ = apkKernelHandle(apkTestHandle(par))
		h.Directories[i].Inode = uint64(inode)
		h.Directories[i].Generation.HandleSHA256, _, _ = apkKernelHandle(apkTestHandle(inode))
		w.Create = append(w.Create, apkTestCreate(r.FSID, worker, par, inode, filepath.Base(name)))
		call(57, 12, 11, int(worker), "/bin/busybox")
		call(59, worker, 12, 0, "/bin/busybox")
		argv("mkdir", "-p", name)
		path("NORMAL", "/bin/mkdir", "0100755", r.BusyBox)
		call(83, worker, 12, 0, "/bin/busybox")
		record("CWD", "cwd=\"/\"")
		path("PARENT", filepath.Dir(name)+"/", mode, uint64(par))
		path("CREATE", name, "040750", uint64(inode))
		record("PROCTITLE", fmt.Sprintf("proctitle=%x", "mkdir\x00-p\x00"+name))
	}
	return w, h, r
}

func TestAPKDirectoryHistoryRequiresOriginalCreatorForEveryDirectory(t *testing.T) {
	w, h, refs := apkTestDirectoryWitness(t)
	proof, err := verifyAPKDirectoryKernelEvents(w, h, refs)
	if err != nil || proof.SourceScriptTID != 12 || proof.Creators != [3]int64{21, 22, 23} || proof.Serials != [3]uint64{6, 9, 12} {
		t.Fatalf("incorrect native creation proof: %+v, %v", proof, err)
	}
	for _, tc := range []struct {
		name  string
		alter func(*apkSignedKernelWitness)
	}{
		{"another administrator creates the first directory", func(w *apkSignedKernelWitness) { binary.LittleEndian.PutUint32(w.Create[0][20:], 77) }},
		{"unrelated process successfully calls mkdir", func(w *apkSignedKernelWitness) {
			for i, l := range w.Audit {
				if strings.Contains(l, "syscall=83") {
					w.Audit[i] = strings.Replace(l, " ppid=12 ", " ppid=77 ", 1)
					break
				}
			}
		}},
		{"recreated inode generation", func(w *apkSignedKernelWitness) { f := w.Create[0]; f[len(f)-1] ^= 1 }},
		{"different original filesystem", func(w *apkSignedKernelWitness) { w.Create[0][28] ^= 1 }},
		{"missing creation notification", func(w *apkSignedKernelWitness) { w.Create = w.Create[1:] }},
		{"multiple creations", func(w *apkSignedKernelWitness) { w.Create = append(w.Create, w.Create[0]) }},
		{"unmeasured script", func(w *apkSignedKernelWitness) { w.Script = w.Script[:1] }},
		{"installer opened another generation", func(w *apkSignedKernelWitness) { w.Script[0].Handle = apkTestHandle(90) }},
		{"incomplete observation", func(w *apkSignedKernelWitness) { w.StatusAfter = "enabled 1\npid 8\nlost 1\n" }},
		{"one unsuccessful mkdir", func(w *apkSignedKernelWitness) {
			for i, l := range w.Audit {
				if strings.Contains(l, "syscall=83") {
					w.Audit[i] = strings.Replace(l, "success=yes", "success=no", 1)
					break
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, h, r := apkTestDirectoryWitness(t)
			tc.alter(&w)
			if _, err := verifyAPKDirectoryKernelEvents(w, h, r); err == nil {
				t.Fatal("ambiguous creation was accepted")
			}
		})
	}
}
