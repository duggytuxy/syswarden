//go:build linux

package system

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const apkPreInstallPath = "lib/apk/exec/syswarden-4.10.4.pre-install"

type apkAuditEvent struct {
	serial                    uint64
	tag                       string
	syscall, exec, cwd, title map[string]string
	paths                     []map[string]string
}

func apkAuditFields(line string) (map[string]string, error) {
	fields := make(map[string]string)
	for _, token := range strings.Fields(line) {
		name, value, ok := strings.Cut(token, "=")
		if !ok || name == "" {
			return nil, errors.New("invalid kernel audit field")
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, errors.New("duplicate kernel audit field")
		}
		fields[name] = value
	}
	return fields, nil
}
func apkAuditEvents(lines []string, uid string) ([]apkAuditEvent, error) {
	var events []apkAuditEvent
	for _, line := range lines {
		if len(line) > 8192 || strings.ContainsAny(line, "\r\n\x00") {
			return nil, errors.New("invalid original kernel audit line")
		}
		kind, rest, ok := strings.Cut(line, " msg=audit(")
		if !ok {
			return nil, errors.New("invalid kernel audit event header")
		}
		tag, fields, ok := strings.Cut(rest, "): ")
		if !ok {
			return nil, errors.New("invalid kernel audit event header")
		}
		epoch, serial, ok := strings.Cut(tag, ":")
		id, e := strconv.ParseUint(serial, 10, 64)
		if !ok || e != nil || id == 0 || epoch == "" {
			return nil, errors.New("invalid kernel audit serial")
		}
		values, e := apkAuditFields(fields)
		if e != nil {
			return nil, e
		}
		if kind == "type=SYSCALL" {
			if len(events) > 0 && events[len(events)-1].serial >= id || values["arch"] != "c000003e" || values["auid"] != uid || values["key"] != "\"apk_source_history\"" {
				return nil, errors.New("kernel audit stream changed architecture, subject or order")
			}
			events = append(events, apkAuditEvent{serial: id, tag: tag, syscall: values})
			continue
		}
		if len(events) == 0 || events[len(events)-1].tag != tag {
			return nil, errors.New("kernel audit records do not share their original syscall")
		}
		event := &events[len(events)-1]
		switch kind {
		case "type=PATH":
			if len(event.paths) >= 32 {
				return nil, errors.New("too many kernel audit path records")
			}
			event.paths = append(event.paths, values)
		case "type=EXECVE":
			if event.exec != nil {
				return nil, errors.New("duplicate kernel exec observation")
			}
			event.exec = values
		case "type=CWD":
			if event.cwd != nil {
				return nil, errors.New("duplicate kernel work directory")
			}
			event.cwd = values
		case "type=PROCTITLE":
			if event.title != nil {
				return nil, errors.New("duplicate kernel process title")
			}
			event.title = values
		default:
			return nil, errors.New("unsupported kernel audit evidence record")
		}
	}
	return events, nil
}
func apkAuditInt(f map[string]string, key string) int64 {
	s := f[key]
	n, e := strconv.ParseInt(s, 10, 32)
	if e != nil || strconv.FormatInt(n, 10) != s {
		return -1
	}
	return n
}
func apkAuditArgv(e apkAuditEvent, args ...string) bool {
	if apkAuditInt(e.exec, "argc") != int64(len(args)) || len(e.exec) != len(args)+1 {
		return false
	}
	for i, s := range args {
		if e.exec["a"+strconv.Itoa(i)] != strconv.Quote(s) {
			return false
		}
	}
	return true
}
func apkAuditPath(e apkAuditEvent, kind, name, dev, mode string, inode uint64) bool {
	found := false
	for _, p := range e.paths {
		if p["name"] != strconv.Quote(name) {
			continue
		}
		if found || p["dev"] != dev || p["nametype"] != kind || p["inode"] != strconv.FormatUint(inode, 10) || p["mode"] != mode || p["ouid"] != "0" || p["ogid"] != "0" {
			return false
		}
		found = true
	}
	return found
}
func apkAuditStatus(s string) (int64, bool) {
	fields := make(map[string]string)
	for l := range strings.Lines(s) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if _, ok := fields[f[0]]; ok {
			return 0, false
		}
		fields[f[0]] = f[1]
	}
	pid := apkAuditInt(fields, "pid")
	return pid, pid > 0 && fields["enabled"] == "1" && fields["lost"] == "0"
}

func apkWitnessExecutable(w apkSignedKernelWitness) (out apkWitnessScriptOpen, result error) {
	for _, s := range w.Script {
		if s.Mask&unix.FAN_OPEN_EXEC == 0 {
			continue
		}
		if out.TID != 0 || s.TID <= 0 || s.TID > 1<<30 || s.Inode == 0 || s.Type != 1 || len(s.Handle) != 8 || uint64(binary.LittleEndian.Uint32(s.Handle)) != s.Inode || s.Path != "/"+apkPreInstallPath || s.SHA256 != apkDirectorySourceScript || s.Mask&^(uint64(unix.FAN_OPEN_EXEC|unix.FAN_OPEN)) != 0 {
			return out, errors.New("original pre-install executable measurement is ambiguous")
		}
		out = s
	}
	if out.TID == 0 {
		return out, errors.New("signed pre-install was not measured at kernel execution")
	}
	return out, nil
}

// The native installer must have opened the same measured object that its
// child executed. A measurement of an unrelated copy cannot supply ancestry.
func apkInstallerOpenedScript(w apkSignedKernelWitness, installer int64, executable apkWitnessScriptOpen) bool {
	for _, opened := range w.Script {
		if opened.Mask&unix.FAN_OPEN_EXEC != 0 {
			break
		}
		if opened.TID == installer && opened.Mask == unix.FAN_OPEN && opened.Inode == executable.Inode &&
			opened.Device == executable.Device && opened.Type == executable.Type && opened.Path == executable.Path &&
			opened.SHA256 == executable.SHA256 && bytes.Equal(opened.Handle, executable.Handle) {
			return true
		}
	}
	return false
}

type apkAuditActor struct {
	role   string
	parent int64
	target int
}

func verifyAPKDirectoryKernelEvents(w apkSignedKernelWitness, h apkDirectoryHistory, refs apkWitnessReferences) (out apkSourceWitnessResult, result error) {
	before, ok := apkAuditStatus(w.StatusBefore)
	after, end := apkAuditStatus(w.StatusAfter)
	id, e := strconv.ParseUint(w.LoginUID, 10, 32)
	const calls = "-a always,exit -F arch=b64 -S clone,fork,vfork,execve,mkdir,mkdirat,execveat,clone3 -F auid="
	if !ok || !end || before != after || e != nil || id == 0 || id == 0xffffffff || strconv.FormatUint(id, 10) != w.LoginUID || w.AuditRules != calls+w.LoginUID+" -F key=apk_source_history\n" {
		return out, errors.New("independent installation lacks its complete dedicated kernel audit interval")
	}
	opened, err := apkWitnessExecutable(w)
	if err != nil {
		return out, err
	}
	targets, err := apkWitnessTargets(w, h, refs)
	if err != nil {
		return out, err
	}
	events, err := apkAuditEvents(w.Audit, w.LoginUID)
	if err != nil {
		return out, err
	}
	dev := fmt.Sprintf("%02x:%02x", unix.Major(opened.Device), unix.Minor(opened.Device))
	actors := make(map[int64]apkAuditActor)
	born := make(map[int64]bool)
	var pkg, script int64
	for _, event := range events {
		sc := event.syscall
		pid := apkAuditInt(sc, "pid")
		parent := apkAuditInt(sc, "ppid")
		if pid <= 0 || parent <= 0 {
			return out, errors.New("invalid original audit process identity")
		}
		if sc["success"] != "yes" {
			continue
		}
		actor := actors[pid]
		switch sc["syscall"] {
		case "56", "57", "58", "435":
			child := apkAuditInt(sc, "exit")
			if child <= 0 || born[child] {
				return out, errors.New("ambiguous or reused original audit process identity")
			}
			born[child] = true
			delete(actors, child)
			if (actor.role == "apk" || actor.role == "script") && sc["uid"] == "0" && sc["euid"] == "0" {
				actors[child] = apkAuditActor{role: actor.role + "-child", parent: pid}
			}
		case "59", "322":
			delete(actors, pid)
			if sc["exit"] != "0" || sc["uid"] != "0" || sc["euid"] != "0" || event.cwd["cwd"] != strconv.Quote("/") {
				continue
			}
			switch {
			case apkAuditArgv(event, "/sbin/apk", "--no-network", "add", w.ArchivePath):
				if pkg != 0 || sc["exe"] != strconv.Quote("/sbin/apk") || !apkAuditPath(event, "NORMAL", "/sbin/apk", dev, "0100755", refs.APKBIN) {
					return out, errors.New("independent audit did not execute the original native APK installer")
				}
				pkg = pid
				actors[pid] = apkAuditActor{role: "apk", parent: parent}
			case apkAuditArgv(event, "/bin/sh", apkPreInstallPath, "4.10.4"):
				if script != 0 || pid != opened.TID || pkg == 0 || parent != pkg || actors[pkg].role != "apk" || !apkInstallerOpenedScript(w, pkg, opened) || actor.role != "apk-child" || actor.parent != pkg || sc["exe"] != strconv.Quote("/bin/busybox") || !apkAuditPath(event, "NORMAL", apkPreInstallPath, dev, "0100755", opened.Inode) || !apkAuditPath(event, "NORMAL", "/bin/sh", dev, "0100755", refs.BusyBox) {
					return out, errors.New("kernel execution is not the measured signed pre-install child of APK")
				}
				script = pid
				actors[pid] = apkAuditActor{role: "script", parent: parent}
			default:
				if actors[pkg].role != "apk" || actors[script].role != "script" || actor.role != "script-child" || actor.parent != script || parent != script || sc["exe"] != strconv.Quote("/bin/busybox") {
					continue
				}
				for i, path := range apkHistoryDirectoryNames {
					if apkAuditArgv(event, "mkdir", "-p", path) && apkAuditPath(event, "NORMAL", "/bin/mkdir", dev, "0100755", refs.BusyBox) {
						actors[pid] = apkAuditActor{role: "mkdir", parent: parent, target: i}
					}
				}
			}
		case "83", "258":
			if actor.role != "mkdir" {
				continue
			}
			i := actor.target
			path := apkHistoryDirectoryNames[i]
			target := targets[i]
			if actors[pkg].role != "apk" || actors[script].role != "script" || sc["exit"] != "0" || pid != target.actor || parent != script || actor.parent != script || sc["uid"] != "0" || sc["euid"] != "0" || sc["exe"] != strconv.Quote("/bin/busybox") || event.cwd["cwd"] != strconv.Quote("/") || len(event.paths) != 2 || !apkAuditPath(event, "CREATE", path, dev, "040750", target.inode) {
				return out, errors.New("successful directory syscall and independent kernel object generation have different actors or objects")
			}
			mode := "040750"
			if i == 2 {
				mode = "040755"
			}
			if !apkAuditPath(event, "PARENT", filepath.Dir(path)+"/", dev, mode, refs.ParentInodes[i]) {
				return out, errors.New("kernel directory creation parent differs from original after backup")
			}
			title, err := hex.DecodeString(event.title["proctitle"])
			if err != nil || string(title) != "mkdir\x00-p\x00"+path || out.Creators[i] != 0 {
				return out, errors.New("original native mkdir arguments or generation are ambiguous")
			}
			out.Creators[i], out.Serials[i] = pid, event.serial
		}
	}
	if pkg == 0 || script == 0 || slices.Contains(out.Creators[:], 0) {
		return out, errors.New("every source directory requires its own successful syscall from the measured original installer")
	}
	out.SourceScriptTID = script
	return out, nil
}
