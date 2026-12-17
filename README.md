# DevSecOps Platform

[![CI](https://github.com/shai-ar/devsecops-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/shai-ar/devsecops-platform/actions/workflows/ci.yml)

Executable reference implementation for fail-closed release policy. Normalized SAST, SCA and secrets reports must match the candidate SHA-256 digest and contain zero high or critical findings.

## Design
Separate policy evaluation from scanner execution and deployment. The pure evaluator returns a decision and reasons; it does not deploy. Evidence authenticity must be established upstream; digest equality alone is not attestation.

## Run
Python 3.11+: `python -m unittest discover -v`. CI runs tests and Bandit medium/high severity checks. No runtime third-party dependencies.

## Synthetic authenticated evidence reference
The optional [adapter](evidence.py) validates scanner-specific HMAC-SHA256 codes and timestamps before delegating to the unchanged release evaluator. Run `python -m unittest discover -v` with Python 3.11+ to execute the baseline and [authentication](test_evidence.py) and [boundary](test_boundary.py) tests through automatic discovery. The 300-second freshness window is inclusive; future timestamps are rejected. Invalid clock configuration raises ValueError and callers must block release.

This lab uses synthetic keys and reports, not actual scanner execution. Shared-key trust, replay within the window, key rotation and cross-language canonicalization remain limitations. Prefer asymmetric attestations for independent verification. The baseline evaluator remains unauthenticated when called directly. Rollback: revert the reference changes without weakening the existing release policy. No deployment occurs. See [issue #3](https://github.com/shai-ar/devsecops-platform/issues/3) for local evidence. For the source revision `65c7f09b3c85c360639bbc33f4308a78b9dd8299`, [regression and security](https://github.com/shai-ar/devsecops-platform/actions/runs/49129332275) and [secret audit](https://github.com/shai-ar/devsecops-platform/actions/runs/49129332232) succeeded on 13 December 2026. [PR #7](https://github.com/shai-ar/devsecops-platform/pull/7) records 22 passing tests and Bandit coverage of both policy and authentication modules. These are historical revision-specific results; subsequent revisions require fresh CI and maintainer review.

## Control evidence
The artifact binding, scanner authentication and negative tests provide limited technical evidence relevant to SOC 2 CC8.1 (change management), ISO 27001 A.8.29 (security testing) and A.8.32 (change management), and NIST AI RMF MEASURE/MANAGE when applied to AI delivery. ISO 42001 operational risk controls and EU AI Act applicability require system-specific assessment; this lab does not establish conformity. Related agent authorization reference: [LLM Security Platform](https://github.com/shai-ar/llm-security-platform).

## Alternatives
OPA/Rego or Cedar for centralized policy, signed in-toto attestations and Sigstore for provenance, CycloneDX/SPDX for SBOM, isolated runners and environment approvals for deployment. These are design alternatives, not implemented integrations.

## Threat model and limits
Missing scans, mismatched artifacts, malformed counts and unresolved findings fail closed. Forged or stale reports remain possible without signature and freshness validation. SCA and secrets evidence are modeled, not actual scanner integrations. No production release or compliance certification claimed.

[Policy](gate.py) | [Tests](test_gate.py) | [CI](.github/workflows/ci.yml)

## Rights and responsible contributions

[Rights notice](NOTICE.md) · [Security policy](SECURITY.md) · [Contribution policy](CONTRIBUTING.md). A separate workflow scans tracked files for potential secrets; it is not integrated into the modeled release gate.

## Credential management

See the [vault-first credential policy](docs/credential-management.md). This policy does not establish that a vault or federation has been provisioned.

## Release input contract

The normalized evaluator accepts plain dictionaries for the report container and individual scanner reports. Malformed containers return a structured denial; invalid candidate digests still raise `ValueError` and callers must block release. This avoids exceptions from malformed report containers without changing authentication or deployment behavior. Run `python -m unittest test_gate -v` and the full discovery suite. A typed schema validator is an alternative for larger interfaces; this dependency-free reference deliberately keeps the contract small. Rollback: revert this increment; callers must continue to deny on exceptions. No production deployment.

## Independent scanner contract lab (experimental)

Install `bandit==1.8.6` in an isolated virtual environment, then run `python -m labs.bandit_contract ./bandit-lab-output` with a new output directory. The lab scans synthetic source strings without executing them, retains original JSON, stderr, exit codes and fixture digests, and checks severity totals and expected findings. The existing regression workflow now executes the lab after its security checks. The [15 December 2026 run](https://github.com/shai-ar/devsecops-platform/actions/runs/49552604648/job/152570593815) succeeded at revision `ad0696fa6ca0cb521ba1f230d8386f6a3b6ecc6c`, including the scanner-contract step. CI now configures a seven-day artifact retention period for synthetic reports, stderr and metadata, using a commit-pinned upload action. Find the artifact named `bandit-contract-<workflow SHA>-<run attempt>` on the workflow summary; the [15 December retention run](https://github.com/shai-ar/devsecops-platform/actions/runs/49579704641) at head `7aff4f3b6757ffee346ad01ff8d06df06fb975b4` passed. The recorded independent validation of artifact 16899712212 verified its archive digest, twelve files and four fixture digests; standalone adapter tests accepted clean/low and denied medium/high reports with synthetic authentication. The artifact name identifies the workflow revision, not necessarily the PR head. The repository normalization adapter and authenticated policy integration passed [hosted regression and security validation](https://github.com/shai-ar/devsecops-platform/actions/runs/49629726362) and [secret audit](https://github.com/shai-ar/devsecops-platform/actions/runs/49629726474) at revision `95600562c693b0da0c85ed24bcedb0f301421a49` on 15 December 2026. Artifact 16921073876 was independently downloaded: archive SHA-256 `455bff21e849299eaeedaa49ecd3606f96984e20938c3315130a2646e25a7f09` matched GitHub metadata; all twelve files, four fixture digests, severity metrics and exit statuses were verified. Maintainer review remains outstanding. Missing output fails the upload step. The lab uses actual SAST reports with ephemeral synthetic HMAC keys and modeled SCA and secrets evidence; it checks expected decisions, missing evidence and tampered authentication. Run `python -m unittest discover -v` for regression tests. Track remaining validation in issue #3. Do not treat these reports as authenticated release evidence. Use a disposable environment without credentials; subprocess output is not resource-bounded. Version pinning is not a dependency integrity guarantee. Rollback: revert the lab, its additive CI step and this section; preserve the original CI checks and release policy.

### Scanner acceptance follow-up

[PR #15](https://github.com/shai-ar/devsecops-platform/pull/15) adds an opt-in actual scanner regression on top of [PR #13](https://github.com/shai-ar/devsecops-platform/pull/13). In a disposable Python 3.11+ virtual environment, install `bandit==1.8.6` and run `python -m unittest labs.actual_scanner_acceptance -v` from the repository root. This checks normalization and candidate digest mismatch, not authenticated execution provenance. The additive reference modules [bounded execution](bounded.py), [trusted scanner](trusted_scan.py), [authenticated binding](binding.py) and [combined release predicate](combined.py) are published. Run `python -m unittest test_bounded test_binding test_combined_integration -v` for their published regression cases. The integration regression uses synthetic scanner output; actual scanner-to-policy execution and final-revision hosted acceptance remain pending. The legacy evaluator remains callable directly; universal enforcement is not established. The bounded runner limits direct-child output and duration, not process-tree resources. Shared-key authentication does not establish independent workload identity or replay protection. Historical final-revision artifact evidence is recorded in [issue #3](https://github.com/shai-ar/devsecops-platform/issues/3#issuecomment-7765173033); it does not validate this follow-up. Rollback: revert the additive test and documentation; retain existing checks.
