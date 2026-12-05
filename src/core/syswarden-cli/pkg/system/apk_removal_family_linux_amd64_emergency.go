//go:build linux && amd64

package system

import (
	"errors"
	"golang.org/x/sys/unix"
)

// Emergency custody uses at most one additional descriptor at a time. A ptrace
// stop is not resumed unless an actual SIGKILL was queued on the original group.
type apkRemovalFamilyEmergency struct {
	Task         apkRemovalFamilyStatus `json:"task"`
	Group        apkRemovalFamilyStatus `json:"group"`
	PidfdInfo    string                 `json:"pidfd_info"`
	SignalQueued bool                   `json:"signal_queued"`
}

func killAPKRemovalFamilyStoppedGroup(value apkRemovalFamilyStatus, tracer int) (receipt apkRemovalFamilyEmergency, err error) {
	receipt.Task = value
	if value.Tracer != tracer || value.State != "t" || value.TGID <= 1 {
		return receipt, errors.New("emergency task is not in an owned trace stop")
	}
	group, e := readAPKRemovalFamilyTask(value.TGID)
	if e != nil || group.TGID != value.TGID || group.Tracer != tracer {
		return receipt, errors.Join(errors.New("emergency group identity unavailable"), e)
	}
	receipt.Group = group
	fd, e := unix.PidfdOpen(value.TGID, 0)
	if e != nil {
		return receipt, e
	}
	defer unix.Close(fd)
	pid, raw, e := apkRemovalFamilyPidfdTarget(fd)
	if e != nil || pid != value.TGID {
		return receipt, errors.Join(errors.New("emergency pidfd target differs"), e)
	}
	receipt.PidfdInfo = raw
	current, e := readAPKRemovalFamilyTask(value.TID)
	if e != nil || current.Start != value.Start || current.TGID != value.TGID || current.Tracer != tracer || current.State != "t" {
		return receipt, errors.Join(errors.New("emergency task custody changed"), e)
	}
	again, e := readAPKRemovalFamilyTask(value.TGID)
	if e != nil || again.Start != group.Start || again.TGID != group.TGID || again.Tracer != tracer {
		return receipt, errors.Join(errors.New("emergency original group changed"), e)
	}
	if e = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); e != nil {
		return receipt, e
	}
	receipt.SignalQueued = true
	return receipt, nil
}
