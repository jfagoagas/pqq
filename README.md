# pqq

A post-quantum readiness checker for TLS listeners, for the terminal.

![pqq tui scanning four servers: the table fills in with a verdict per target, the details box follows the selection, then a target is added, the table is sorted worst first and filtered by group](docs/screenshots/demo.gif)

Point `pqq` at a host and it reports whether the HTTPS listener can negotiate a post-quantum key exchange, which groups it supports, and which one a modern client gets.

```console
$ pqq scan cloudflare.com github.com
TARGET              VERDICT    TLS      NEGOTIATED      PQ GROUPS SUPPORTED
cloudflare.com:443  ready      TLS 1.3  X25519MLKEM768  X25519MLKEM768
github.com:443      not-ready  TLS 1.3  x25519          -
```

`pqq tui` shows the same scan as an interactive table, with the groups and the certificate chain of the selected target.

## Why key exchange first

A TLS session recorded today can be decrypted later by whoever holds a quantum computer, unless the key exchange was post-quantum. Signatures are different: forging one needs the quantum computer at the time of the connection. pqq therefore grades a listener on its key exchange and reports the certificate and signature algorithms as information.

## Verdicts

| Verdict | Meaning |
|---|---|
| `ready` | A modern client negotiates a post-quantum key exchange |
| `capable` | The server supports a post-quantum group, but a modern client that offers one still gets a classical group |
| `not-ready` | TLS 1.3 without any post-quantum group |
| `blocked` | TLS 1.2 at most: post-quantum key exchange needs a protocol upgrade first |
| `inconclusive` | A classical group was negotiated, and some post-quantum probes got no clear answer |
| `error` | The target could not be scanned |

A post-quantum group is a hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `curveSM2MLKEM768`) or ML-KEM alone (`MLKEM512`, `MLKEM768`, `MLKEM1024`). The two pre-standard Kyber drafts are probed and reported, but they don't count: current clients no longer offer them.

## Usage

```sh
pqq scan example.org                       # port 443
pqq scan example.org:8443 https://example.net/ '[2001:db8::1]:443'
pqq scan -o json example.org | jq .        # one JSON object per target, with every group probed
cat hosts.txt | pqq scan -                 # targets from stdin, one per line; # starts a comment
```

| Flag | Default | Meaning |
|---|---|---|
| `-o` | `table` | Output format: `table` or `json` |
| `-timeout` | `10s` | Time limit for each connection |
| `-c` | `8` | Targets scanned at the same time |

The exit status is 0 when every target was scanned, 1 when a target had an error, 2 for a bad command line, and 130 when interrupted. The verdict does not change the exit status.

## The TUI

```sh
pqq tui cloudflare.com github.com example.org:8443
pqq tui                # opens on the prompt to add targets
```

![The TUI after scanning four servers: two ready, one not-ready and one blocked, with the groups and certificate chain of the selected target in the details box](docs/screenshots/tui.png)

The table fills in as the scans finish. The details box under it shows, for the selected target, the negotiated handshake, every group probed (supported, no clear answer, not supported) and the certificate chain with its key and signature algorithms.

| Key | Action |
|---|---|
| `a` | Add targets, separated by spaces or commas |
| `r` / `R` | Scan the selected target again, or all of them |
| `x` | Remove the selected target |
| `/` | Filter by target, verdict or group; `enter` keeps the filter, `esc` clears it |
| `o` | Sort: order added, verdict (worst first), target |
| `enter` | Show or hide the details |
| `↑` `↓` `j` `k` `pgup` `pgdn` | Move |
| `q` / `ctrl+c` | Quit |

`-timeout` and `-c` work as in `pqq scan`. The mouse is left to the terminal, so text can be selected and copied the usual way. Targets come from the arguments or the prompt; to read them from stdin, use `pqq scan -`.

On a terminal too short for both, the details box gives way to the table.

## How it works

A scan makes two kinds of connection to each target.

The first is one full TLS handshake with Go's `crypto/tls` and its default settings, which offer the three standard hybrid groups first. It shows what a modern client gets: the protocol version, the negotiated group, and the certificate chain.

The second is one probe per group in the table (16 today). Each probe sends a TLS 1.3 ClientHello that lists a single group and no key share for it, which RFC 8446 allows as a way to ask the server to pick a group. A server that supports the group answers with a HelloRetryRequest that names it. A server that doesn't has no group in common with the client and answers with a `handshake_failure` alert. Both answers are in cleartext, so the probe needs no key material, and it works for groups that Go doesn't implement, such as ML-KEM alone. pqq closes the connection after reading the answer.

`capable` comes from comparing the two: a post-quantum group passed its probe, and the full handshake still ended on a classical group.

## Limitations

- HTTPS over TCP only. QUIC (HTTP/3), STARTTLS protocols and SSH are not scanned.
- The certificate is not verified, on purpose: pqq reports how a listener is configured, including one with an expired or private-CA certificate. Don't use its output as proof of who answered.
- Certificates and signature algorithms are reported in the JSON output, not graded. Go has no ML-DSA support yet, so the full handshake fails against a server that only has a post-quantum certificate, and that target is reported as `error`.
- A server that rejects a ClientHello without a key share gives `unknown` for every probe. If it also negotiates a classical group, the verdict is `inconclusive`.
- One scan opens 17 connections to a TLS 1.3 target, four at a time. A rate limiter in front of the target can turn probes into `unknown`.
- A middlebox between you and the target can change the answer. The verdict describes the path from where pqq runs.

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
PQQ_LIVE=1 go test -run TestLive -v ./internal/probe/   # scans a few public servers and logs every probe
```

Unit tests run against local `crypto/tls` servers on the loopback interface; nothing touches the network unless `PQQ_LIVE` is set. `PQQ_LIVE_TARGETS=host1,host2:8443` replaces the default list.

To probe another group, add a row to `Groups` in `internal/probe/groups.go` with its IANA codepoint. The prober needs no code for it.

### Lint and secret scanning

CI lints every pull request with [golangci-lint](https://golangci-lint.run/) v2 (config in `.golangci.yml`, including gofmt and goimports) and scans its commits for secrets with [trufflehog](https://github.com/trufflesecurity/trufflehog). To run the same checks locally:

```sh
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run
trufflehog git file://. --since-commit main --results=verified,unknown --fail
```

The README screenshot and the demo GIF are made with [vhs](https://github.com/charmbracelet/vhs) from the tape in `docs/screenshots/`. It scans real servers, so it needs network access, and the verdicts are whatever those servers do that day:

```sh
vhs docs/screenshots/demo.tape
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
