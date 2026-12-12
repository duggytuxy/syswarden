# Go Release Toolchain Security

Applies to: current development builds and active CI/release workflows.
The published v4.10.4 release remains bound to its original Go 1.26.9 compiler
and [publication record](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/releases/v4.10.4/README.md). This policy update does
not republish that release or establish v5.00.0 acceptance.

Current builds and active release workflows require Go 1.26.12. The
[December 8, 2026 patch](https://go.dev/doc/devel/release#go1.26.12)
includes three HTTP security fixes.

- [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049) fixes `net/http` connection
  reuse that could expose an HTTPS request to an HTTPS proxy after an HTTP
  request to the same host.
- [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) limits CPU use when
  `net/http` converts oversized Unicode hostname labels to ASCII.
- [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) fixes inefficient
  trailer deduplication when a backend sends many response trailers to
  `httputil.ReverseProxy`.

Core also requires `golang.org/x/net` v0.64.0 for the corresponding fixes in
`idna` (GO-2026-7051) and `http2` (GO-2026-7052). The CLI update to
`golang.org/x/crypto` v0.60.0 is a separate dependency change. Rebuild and
scan the candidate against the [Go vulnerability database](https://vuln.go.dev/).

## Official compiler identity

The official Linux AMD64 archive is `go1.26.12.linux-amd64.tar.gz`.

- Size: 67,114,759 bytes.
- SHA-256: `625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f`.
- Version output: `go version go1.26.12 linux/amd64`.

Verify the archive against the [official download metadata](https://go.dev/dl/?mode=json)
before local execution. The build scripts refuse an implicit toolchain
download. Hosted workflows request the exact compiler version, and the package
provenance gate rejects binaries built by a different compiler.

## Validation and release boundary

The security update changes the compiled product even when application source
is unchanged. Rebuild all native package variants, repeat the local pre-push
gate, require successful checks on the reviewed merge, and regenerate native
signatures and the candidate updater manifest when preparing a release.
The [release validation policy](../maintainers/RELEASE_VALIDATION_POLICY.md) requires protected IVV on the exact signed artifacts for every release, including v5.00.0.

Keep original failed logs and earlier artifact digests. Do not relabel old
packages as corrected, replace a published asset, suppress the vulnerability
scan or reuse a previous candidate's native acceptance as proof of the rebuilt
product.

## Historical evidence

Go 1.26.11 addressed [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859)
(CVE-2026-97054) in `net/http`. Go 1.26.10 addressed the compromised
intermediate certificate issue in `crypto/x509` reported in
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809).

The [Go 1.27 evaluation](GO_1_27_EVALUATION_AND_ROLLBACK.md), its rollback helper,
and v4.10.0 allocation evidence retain their original Go 1.26.6 identities.
They describe historical measurements. They cannot authorize current builds
or a downgrade of the security update. Their original signatures, hashes and
test inputs must remain unchanged.

The published v4.10.4 records retain their Go 1.26.9 identities, including the
October 8 security correction and original artifact digests. Do not modify
historical evidence to make it appear built with the current compiler.
