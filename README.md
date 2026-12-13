# DevSecOps Platform

[![CI](https://github.com/shai-ar/devsecops-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/shai-ar/devsecops-platform/actions/workflows/ci.yml)

Executable, Reference implementation for fail-closed release policy. Normalized SAST, SCA and secrets reports must match the candidate SHA-256 digest and contain zero high or critical findings.

## Design
Separate policy evaluation from scanner execution and deployment. The pure evaluator returns a decision and reasons; it does not deploy. Evidence authenticity must be established upstream; digest equality alone is not attestation.

## Run
Python 3.11+: `python -m unittest discover -v`. CI runs tests and Bandit medium/high severity checks. No runtime third-party dependencies.

## Alternatives
OPA/Rego or Cedar for centralized policy, signed in-toto attestations and Sigstore for provenance, CycloneDX/SPDX for SBOM, isolated runners and environment approvals for deployment. These are design alternatives, not implemented integrations.

## Threat model and limits
Missing scans, mismatched artifacts, malformed counts and unresolved findings fail closed. Forged or stale reports remain possible without signature and freshness validation. SCA and secrets evidence are modeled, not actual scanner integrations. No production release or compliance certification claimed.

[Policy](gate.py) | [Tests](test_gate.py) | [CI](.github/workflows/ci.yml)

## Rights and responsible contributions

[Rights notice](NOTICE.md) · [Security policy](SECURITY.md) · [Contribution policy](CONTRIBUTING.md). A separate workflow scans tracked files for potential secrets; it is not integrated into the modeled release gate.
