# Security policy

## Supported versions

Only the latest release gets security fixes. Fixes ship as a new patch release; published releases are immutable and are never replaced.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: [open a private report](https://github.com/jfagoagas/pqq/security/advisories/new). Please don't open a public issue or pull request for a security problem.

Include what you can of:

- the affected version (`pqq version`) and platform
- steps to reproduce, or a proof of concept
- the impact you expect

You'll get an acknowledgement within 7 days. This is a one-person project, so a fix can take longer; you'll get updates in the report as it moves. Once a fix is released, the advisory is published with credit to you, unless you'd rather stay anonymous.

## Scope

In scope:

- the `pqq` code in this repository
- the release pipeline: workflows, build provenance, SBOMs and their attestations

Out of scope, please report these to their owners:

- the servers pqq scans: a weak TLS configuration that pqq reports belongs to the owner of that server
- vulnerabilities in dependencies that don't affect pqq (the weekly grype scan already tracks known ones)

## Verifying releases

Every release archive has a signed SLSA build provenance attestation, an SBOM attestation and a VEX attestation. See [Verify a release](README.md#verify-a-release) for the commands.
