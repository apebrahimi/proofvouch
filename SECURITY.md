# Security Policy

## Supported Versions

Security fixes and SMT soundness patches are provided for the latest minor release:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for soundness bypasses (such as false `PROVED` verdicts on vulnerable RLS/IAM/RBAC policies, solver framing escapes, SHA-256 wheel verification bypasses, or prompt-injection escapes in hook output).

Instead, report vulnerabilities privately via GitHub Private Vulnerability Reporting:

- **Direct Advisory Form:** https://github.com/apebrahimi/proofvouch/security/advisories/new

Please include:
- `proofvouch --version`, `z3 --version`, and OS/architecture
- Minimal SQL, IAM JSON, RBAC YAML, TypeScript, or Python fixture reproducing the soundness or fail-closed bypass
- Expected verdict and exit code vs observed output

## Disclosure and Response Timeline

We follow **Coordinated Vulnerability Disclosure (CVD)**:

- **Acknowledgement:** Within 72 hours of report submission.
- **Triage & Fix Target:** Critical soundness or fail-closed bypasses are targeted for remediation within 7 days, accompanied by regression tests in `tests/differential_conformance.rs` and `tests/adversarial_fault_injection.rs`.
- **Public Disclosure:** Coordinated with the reporter upon release of a patched version, or within 90 days of the initial report.
