# pqq

A post-quantum readiness checker for TLS listeners, for the terminal.

Point `pqq` at a host and it reports whether the HTTPS listener can negotiate a post-quantum key exchange, which groups it supports, and which one a modern client gets.

> [!NOTE]
> pqq is at the scaffolding stage: the repository, CI and release pipeline exist, the scanner does not yet. The only command today is `pqq version`.

## Why key exchange first

A TLS session recorded today can be decrypted later by whoever holds a quantum computer, unless the key exchange was post-quantum. Signatures are different: forging one needs the quantum computer at the time of the connection. pqq therefore grades a listener on its key exchange and reports the certificate and signature algorithms as information.

## Planned verdicts

| Verdict | Meaning |
|---|---|
| ready | A post-quantum or hybrid group is negotiated when the client offers one |
| capable, not preferred | The server supports a post-quantum group but picks a classical one when both are offered |
| not ready | TLS 1.3 without any post-quantum group |
| blocked | TLS 1.2 at most: post-quantum key exchange needs a protocol upgrade first |

## Install

Download a binary for Linux, macOS or Windows (amd64 and arm64) from the [releases page](https://github.com/jfagoagas/pqq/releases), or install with Go 1.21 or later:

```sh
go install github.com/jfagoagas/pqq@latest
```

pqq needs Go 1.26 to build. Older Go versions (1.21+) download that toolchain automatically and print a "switching" message.

### Verify a release

Every archive in a release has a signed [SLSA build provenance](https://slsa.dev/) attestation, an SPDX SBOM attestation and an [OpenVEX](https://openvex.dev/) attestation, all created by the release workflow. To check that a download was built from the release tag by that workflow:

```sh
gh attestation verify pqq_<version>_linux_amd64.tar.gz --repo jfagoagas/pqq \
  --signer-workflow jfagoagas/pqq/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

`--repo` alone accepts an attestation signed by any workflow in the repository. `--signer-workflow` and `--source-ref` narrow that to the release workflow running on that tag.

Add `--predicate-type https://spdx.dev/Document/v2.3` to verify the SBOM attestation instead, or `--predicate-type https://openvex.dev/ns/v0.2.0` for the VEX attestation.

Those commands check the archive. They don't check the `*.sbom.json` and `*.openvex.json` files attached to the release next to it. `checksums.txt` lists every file in the release and has its own provenance attestation, so verify it and then check the files you downloaded against it:

```sh
gh attestation verify checksums.txt --repo jfagoagas/pqq \
  --signer-workflow jfagoagas/pqq/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
sha256sum --check --ignore-missing checksums.txt   # macOS: shasum -a 256 --check --ignore-missing checksums.txt
```

Each file you downloaded must show up as `OK` in the output. A file that `checksums.txt` doesn't list is skipped without an error.

With the SBOM verified, you can scan a release for known vulnerabilities without running it:

```sh
grype sbom:pqq_<version>_linux_amd64.tar.gz.sbom.json
```

A scanner flags every vulnerable module, including the ones whose vulnerable code pqq never calls. Each archive also has a VEX document (`*.openvex.json`) that lists the known vulnerabilities pqq can't reach on that platform, as worked out by [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) when the release was built. Pass it to grype to leave those out (check it against `checksums.txt` first, as above: a VEX document hides findings):

```sh
grype sbom:pqq_<version>_linux_amd64.tar.gz.sbom.json --vex pqq_<version>_linux_amd64.tar.gz.openvex.json
```

The VEX document only describes pqq: its statements are about each module as pqq uses it, so don't apply it to another program. It covers the vulnerabilities known on release day. One disclosed later has no statement and is reported.

Releases are gated on the same scan: nothing is published while a fixable high or critical vulnerability that pqq can reach is known in the Go toolchain or a dependency. The latest release's SBOMs are rescanned every week.

Or from source:

```sh
git clone https://github.com/jfagoagas/pqq
cd pqq
go build .
```

## Development

```sh
go test -race ./...
```

### Lint and secret scanning

CI lints every pull request with [golangci-lint](https://golangci-lint.run/) v2 (config in `.golangci.yml`, including gofmt and goimports) and scans its commits for secrets with [trufflehog](https://github.com/trufflesecurity/trufflehog). To run the same checks locally:

```sh
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run
trufflehog git file://. --since-commit main --results=verified,unknown --fail
```

CI also validates the release config, audits the workflows with [zizmor](https://docs.zizmor.sh/), and scans each platform's binary with [syft](https://github.com/anchore/syft) and [grype](https://github.com/anchore/grype), using a VEX document from govulncheck to drop the findings pqq can't reach. To run the same checks locally:

```sh
goreleaser check
zizmor --persona auditor .github/
grype dir:.   # dependencies only; CI scans the built binary, which adds the Go stdlib
GOOS=linux GOARCH=amd64 .github/scripts/openvex.sh pqq.openvex.json   # the VEX document CI passes to grype --vex
```

To accept a grype finding that govulncheck can't clear and that doesn't apply to pqq, add it to `.grype.yaml` with a reason.

Releases are cut by pushing a `v*` tag; `.github/workflows/release.yml` does the rest.

## License

[MIT](LICENSE)
