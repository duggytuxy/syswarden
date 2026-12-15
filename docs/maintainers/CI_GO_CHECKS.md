# Go checks on one CI runner

The [Security Audit workflow](../../.github/workflows/security-audit.yml)
keeps the existing Code Hygiene job, required verdict and downstream
publication dependencies. The schedule changes only inside that job.
A completed build or a warm cache cannot replace a fresh test.

## CLI scheduling

[The CLI runner](../../scripts/ci/cli_go_checks.py) enumerates packages
independently for regular and race builds. Build constraints can change
the two inventories. Each must include the module root and the SSH policy
package. An invalid or duplicate entry stops execution.

With at least three available CPUs, one worker runs the complete SSH policy
package in regular and race modes. The other workers run the rest of the
CLI in the same two modes. Each package stays intact. The scheduler waits
for both groups and runs vet over the full CLI module. A failing command
in either group or vet fails the step. The ordinary and race time limits
remain 20 and 40 minutes per test binary.

On smaller runners and under Act the CLI uses the original serial module
commands. The scheduler considers CPU count, Linux affinity, cgroup v2
quotas and an explicit GOMAXPROCS limit. The Go -p flag limits concurrent
build and test programs. It does not impose a CPU or memory quota on a test
process.

The frozen and current CLI comparison retains distinct source directories,
snapshot checks and binaries. The comparison step uses the existing Go
compilation cache with user Go configuration and external cache programs
disabled. Each snapshot probe still runs with -count=1.

## Fuzzing and failure handling

[The fuzz runner](../../scripts/ci/fuzz_campaigns.py) checks all 41
declarations before invoking Go. Each target has a fixed budget of 100,000
executions and two workers. On four or more CPUs, independent packages can
run in two groups. Targets from the same package always run in sequence.
Act and smaller workers keep the original sequence.

Each invocation must succeed and produce the named target and package
completion events. The final execution count must meet the budget. Parallel
workers can overshoot it. A skip, missing event, unsupported report or
short run fails the check. Review the event format when changing toolchains.
Keep diagnostics and any reproducer private.

When changing the inventory, review the exact module, package, target and
budget together. Update the independent test inventory and the SHA-256
of the ordered, unindented declaration lines with their final LF. Never
regenerate the expected hash automatically in CI.

## Verification

Run the scheduling and failure simulations from the repository root.

```sh
python3 -B -m unittest discover -s scripts/ci -p 'cli_go_checks_test.py'
python3 -B -m unittest discover -s scripts/ci -p 'fuzz_campaigns_test.py'
python3 -B -m unittest discover -s scripts/ci -p 'security_gate_test.py'
```

Compare elapsed audit time and aggregate job time on comparable Linux
AMD64 revisions. Record cold builds and retries separately. Confirm
the package inventory for both modes, the mandatory isolated probes, the
fuzz target count and the final integrity check. Keep installed lifecycle
tests and protected release evidence separate from these component results.
