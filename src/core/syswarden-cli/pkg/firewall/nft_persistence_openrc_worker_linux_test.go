//go:build linux

package firewall

import "testing"

func TestNFTOpenRCProcessesAllowWorkqueueDescriptionsToChange(t *testing.T) {
	// proc_task_name uses wq_worker_comm: the work description and its active
	// marker can change while the same kernel worker remains alive.
	for _, next := range []string{"kworker/0:1+events", "kworker/0:1-mm_percpu_wq", "kworker/0:1"} {
		t.Run(next, func(t *testing.T) {
			host, proc := fixtureNFTOpenRCProcesses(t)
			writeNFTOpenRCProcessFixture(t, host, "43", "kworker/0:1-events", "I", 0x00200020, 300, nil)
			reads := 0
			host.afterRead = func() {
				reads++
				if reads == 3 {
					writeNFTOpenRCProcessFixture(t, host, "43", next, "R", 0x00200020, 300, nil)
				}
			}
			proof, err := captureNFTOpenRCProcessesAt(host, proc)
			if err != nil || string(proof.content) != "init\n" || proof.identity == nil {
				t.Fatal("live kernel workqueue description invalidated stable process identity", err)
			}
		})
	}
}

func TestNFTOpenRCProcessesWorkqueueDescriptionDoesNotHideIdentityChanges(t *testing.T) {
	cases := map[string]struct {
		firstFlags, nextFlags uint64
		firstName, nextName   string
		nextState             string
		nextStart             uint64
		args                  []string
	}{
		"ordinary kernel rename": {0x00200000, 0x00200000, "kernel-thread", "renamed", "R", 300, nil},
		"userspace rename":       {0, 0, "worker", "renamed", "S", 300, []string{"/usr/bin/worker"}},
		"workqueue flag alone":   {0x20, 0x20, "worker", "renamed", "S", 300, []string{"/usr/bin/worker"}},
		"unexpected arguments":   {0x00200020, 0x00200020, "kworker/0:1-events", "kworker/0:1+events", "R", 300, []string{"/usr/bin/worker"}},
		"different start":        {0x00200020, 0x00200020, "kworker/0:1-events", "kworker/0:1+events", "R", 999, nil},
		"worker exited":          {0x00200020, 0x00200020, "kworker/0:1-events", "kworker/0:1+events", "Z", 300, nil},
		"lost kernel flag":       {0x00200020, 0x20, "kworker/0:1-events", "kworker/0:1-events", "R", 300, nil},
		"lost workqueue flag":    {0x00200020, 0x00200000, "kworker/0:1-events", "kworker/0:1-events", "R", 300, nil},
		"gained workqueue flag":  {0x00200000, 0x00200020, "kworker/0:1-events", "kworker/0:1-events", "R", 300, nil},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			host, proc := fixtureNFTOpenRCProcesses(t)
			writeNFTOpenRCProcessFixture(t, host, "43", test.firstName, "S", test.firstFlags, 300, test.args)
			reads := 0
			host.afterRead = func() {
				reads++
				if reads == 3 {
					writeNFTOpenRCProcessFixture(t, host, "43", test.nextName, test.nextState, test.nextFlags, test.nextStart, test.args)
				}
			}
			if _, err := captureNFTOpenRCProcessesAt(host, proc); err == nil {
				t.Fatal("workqueue description exception hid changed or non-workqueue process evidence")
			}
		})
	}
}
