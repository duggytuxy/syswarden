# Review a Barracuda WAF export offline

[Issue #587](https://github.com/duggytuxy/syswarden/issues/587) targets a
single L3 decision for the first confirmed client IP lock. This candidate
only counts observations. It starts no Syslog listener, writes no journal
and changes no firewall rule. It cannot confirm that a client was banned.

## Review a finite sample

Review the [integration settings](CONFIGURATION_LIFECYCLE.md#barracuda-observation)
in `modules/40-integrations.toml`. Leave the default disabled unless a local
review is needed. Opt in with `enabled = true` and `mode = "observe"` in the
same table. Validate and review the change through the usual configuration
process. The core requires activation approval bound to the executable and
the effective configuration before it reads any input.

Use a finite file from one account. Supply just the payload, without Syslog
framing. This proposed Firewall Logs format still needs comparison with a
private export from the selected account.

```text
swb1|%t|%lt|%appid|%uid|%ci|%at|%fa|%aid
```

With the approved candidate, this synthetic example reports one unique
request denial, one duplicate delivery and zero reported locks.

```sh
syswarden-core --v5-barracuda-observe <<'SAMPLE'
swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1
swb1|2026-01-15 12:00:00.000 +0000|WF|demo|r1|192.0.2.1|DENY|None|a1
SAMPLE
```

Each line needs a final LF. Limit a payload to 1024 bytes and an export
to 256 lines and 64 KiB including all deliveries. Use a numeric UTC offset
or `Z`, a fractional second and a canonical IPv4 or IPv6 client address.
A truncated sample, an unknown shape or different payloads for the same
application and log ID reject the entire batch. The JSON summary omits
client addresses and raw records. Deduplication ends with this invocation.

## Interpret the counts

A denied request does not prove a client IP lock. Neither a reported lock
nor repeated requests establish the lock target, its duration or a right
to act on the host. A fingerprint lock may cover a different subject. The
origin typically sees the reverse proxy on the web path. A client IP rule
can affect direct connections only when that source reaches the host.
Never substitute a relay or an HTTP header for the network source.

The separate offline tests compare scoped observations with an independent
client IP lock record and a complete policy snapshot. They bind the account,
application, endpoint, payload digest, log ID, attack, address and event time.
The tests preserve an exact digest of the original deliveries in addition to
checking the order and bytes of recovered journal frames. They grant no
writer authority.

The preview takes the earlier of the external expiry and the original lock
time plus the local cap. The default cap is 2592000 seconds (30 days).
A ten-minute lock reviewed after four minutes has at most six minutes left.
Replaying it cannot renew the clock. An unknown expiry cannot supply a
deadline. The preview rejects incomplete coverage and protected targets.
A covering prefix or interval already accounts for the address.

## Before live use

Keep enforcement unavailable until a private integration test verifies
authenticated delivery, client IP scope, expiry and early unlock. Verify
durable replay protection, one authorized writer, kernel readback and
recovery after interruption. Preserve independent BunkerWeb, feed and
administrator protection when a claim expires or is withdrawn. Test the
direct and proxied paths separately and record their actual outcomes.
