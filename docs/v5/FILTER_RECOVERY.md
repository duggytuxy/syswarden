# Verify detection of firewall loss and replay

These component tests run the [native reader](NATIVE_ENFORCEMENT.md) against
synthetic kernel rules on Linux AMD64. They answer three different questions.

* Did a fresh observation detect a change?
* Did a known operation on a missing table fail?
* Did packets on a controlled route see the expected behavior again after
  the test reloaded its exact initial rules?

An observation alone cannot answer the last two questions. The test owns its
fixtures. It cannot authorize rewriting rules on an installed system.

## Run the checks

Use a disposable Linux AMD64 test environment with the repository Go
toolchain, `ip`, `nft` and `unshare`. Run from the repository root as an
ordinary user. Both kernel tests require new user and network namespaces.
If the environment cannot create them, retain the failure. Do not retry
against the host network.

```sh
SYSWARDEN_REQUIRE_IPV6_KERNEL=1 SYSWARDEN_REQUIRE_FORWARD_KERNEL=1 \
  GOMAXPROCS=2 go test -count=1 -p=1 -v \
  -run '^(TestIPv6ControlPlaneKernel|TestStrictAllowForwardKernel_SW_GEO_001|TestEnforcementKernelTranscript)$' \
  ./src/core/syswarden-cli/pkg/firewall

GOMAXPROCS=2 go test -count=1 -p=1 -race \
  -run 'Test(AuditForward|AuditCallerDeadline|Enforcement|Topology)' \
  ./src/core/syswarden-cli/pkg/firewall ./src/core/syswarden-cli/cmd
```

Keep the commit and tree IDs, tool versions, exact test names, exit status
and complete results together in private storage. Require both named kernel
tests to pass. Each parent verifies a bounded child transcript with one
matching phase marker and one completed test. An empty selection, skip,
timeout or missing marker is incomplete evidence. These markers identify
test phases only. They are neither signatures nor release receipts.

## What to look for

| Test phase | Required observations |
| --- | --- |
| `input-ingress-replay` | After reload, each generated layout matches. Modifying the control-plane chain changes input alone. An extra forwarding rule changes forwarding independently. Losing ingress and then input leaves both tables absent. A set update fails. Replaying the original fixture restores all three matches and preserves an unrelated table. |
| `forward-packet-replay` | With only the host table loaded, input and forwarding match while ingress is missing. Removing that table changes the visitor result. Replaying the scoped rules restores allowed and refused visitor decisions in both address families. Both independent observation chains remain loaded and internal traffic continues. |
| Idle display | Fake time exercises scheduled refresh, blocked reads, late replies, expiry and recovery with a quiet event stream. A matched local receipt can coexist with a missing [forward chain](FORWARD_OBSERVATION.md). |

The [kernel checks](../../src/core/syswarden-cli/pkg/firewall/enforcement_kernel_linux_test.go)
compare boot, namespace and generation before and after each observation.
The isolated runner selects the test executable for nftables and uses a
temporary lock. This does not exercise installed binary custody or service
privileges. The [forwarding tests](../../src/core/syswarden-cli/pkg/firewall/strict_allow_forward_packets_linux_test.go)
use a private route and synthetic traffic. They do not start a container
runtime or firewalld.

The [reader tests](../../src/core/syswarden-cli/pkg/firewall/enforcement_deadline_linux_test.go)
and [audit tests](../../src/core/syswarden-cli/cmd/audit_deadline_linux_test.go)
use a controlled clock. Check just before the deadline, at the exact
boundary and after expiry. Delaying the cancellation signal must never
extend the read budget. Keep the real timeout regression in the test set.

## Remaining acceptance work

An installed campaign must still exercise the actual ban path, reviewed
reconciliation, administrator rules, independent services, Docker and
firewalld across reload and reboot. Repeat the required lifecycle checks
against the exact signed candidate. Keep missing results open in the
[validation plan](VALIDATION_PLAN.md). No automatic repair or change to
the [portable receipt](ENFORCEMENT_HEALTH.md) follows from these checks.
