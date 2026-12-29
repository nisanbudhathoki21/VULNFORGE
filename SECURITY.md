# Security policy

> **Publication status: NOT READY.** A dedicated security contact has not been approved. Do not publish this file
> until the maintainer approves a contact and the placeholder below is replaced with it. No address has been invented
> for this policy. No reporting channel has been verified for this repository. GitHub private vulnerability reporting
> is named below as the preferred channel, but it has not been checked against the repository settings.

VULNFORGE is a security assessment tool. It sends real HTTP requests to targets, stores evidence, and renders
results in a dashboard. This policy covers two things: how to report a vulnerability **in VULNFORGE itself**, and
the rules that apply when you use VULNFORGE against a system.

For the implemented controls and their limits, read [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

## Reporting a vulnerability in VULNFORGE

Do not open a public issue or pull request for a suspected vulnerability in VULNFORGE.

Report it privately:

- **Preferred:** GitHub private vulnerability reporting on this repository (Security tab → Report a vulnerability),
  if it is enabled for the repository.
- **Otherwise:** contact the maintainer through the channel listed on their GitHub profile.
  <!-- MAINTAINER: replace this line with a dedicated security contact address before publishing. -->

Include:

1. The affected version or commit, and your platform (OS, Python version).
2. Steps to reproduce, with the smallest input that triggers the problem.
3. The impact you observed. Describe what you verified, not what you suspect.
4. Whether the issue involves unauthorized request generation, scope bypass, secret exposure in stored evidence or
   the dashboard, or evidence-integrity failure (a record that verifies when it should not, or the reverse).

Do not include real credentials, session tokens, personal data, or evidence from a third-party system in a report.
Redact them first. If a report needs them to be reproduced, say so and we will arrange a private channel.

### What to expect

- We aim to acknowledge a report within 7 days and to give an initial assessment within 14 days. These are targets,
  not guarantees; VULNFORGE is maintained on a best-effort basis.
- We will confirm whether the issue is reproducible, assign a severity, and agree a disclosure timeline with you.
- Fixes land on the default branch with a regression test that fails before the fix. Credit is given on request.

## Scope of supported security properties

VULNFORGE is designed to enforce the following. A report that shows any of these being bypassed is in scope:

- **Authorized targets only.** Active testing requires explicit authorization and a scope policy. Requests to hosts
  outside the scope are refused before any socket is opened. Redirects are re-checked against scope.
- **Budgets and rate limits.** Request budgets and rate caps are enforced at the transport layer, after the
  limiter, so a waiting request is re-checked before it is sent.
- **Approval gates.** Active checks, repeated state-changing requests, and out-of-profile modules do not run without
  the explicit confirmation the code requires.
- **Safe execution.** Injection and XSS-style probes run only against local labs or with controlled canary values.
  The product does not perform destructive testing, credential theft, persistence, exfiltration, or safeguard
  bypass. Reports of a feature that does any of these are in scope.
- **Secrets are not stored or displayed.** Authorization headers, cookies, API keys, and session values are redacted
  before they are persisted or rendered. The dashboard must not expose them.
- **Evidence integrity.** Sealed records are HMAC-verified against a keyring kept outside the database. Tampering,
  missing keys, and unsealed records are reported as distinct outcomes, never as success.
- **Dashboard access.** The dashboard accepts only loopback Host names unless an operator configures otherwise, and
  it requires the configured bearer token on API routes when one is set.
- **Labs bind to loopback.** The synthetic training targets in `labs/` listen only on `127.0.0.1`.

Not in scope, because they are documented limitations rather than defects: production readiness claims, detection
completeness, and findings on targets you were not authorized to test.

## Responsible use

- Test only systems you own or have written authorization to test. Keep the authorization record with the
  assessment.
- Keep scope files and any live-target credentials out of version control (see `.gitignore`).
- Do not run VULNFORGE against third-party production systems without agreement on rate limits and stop conditions.
- Treat stored evidence as sensitive. Keep the keyring file (`evidence_keyring.json`) out of the evidence archive,
  and store it with owner-only permissions. On Windows, the owner-only ACL is not verified by VULNFORGE; check it
  yourself.

## Security issue handling (maintainers)

1. **Triage** within the target window. Reproduce on a clean checkout, with a regression test where feasible.
2. **Contain.** If the issue allows out-of-scope requests, secret exposure, or silent evidence forgery, treat it as
   high severity. Prefer a fix that fails closed.
3. **Fix** in a small, reviewable change. Do not weaken an existing assertion to make a fix pass. Do not rewrite
   published history.
4. **Verify** on the supported Python versions and on Windows, and confirm the existing security tests still run
   (they must not be skipped to get a green build).
5. **Disclose.** Publish an advisory that states what was verified, the affected versions, and the fixed version.
   Do not describe impact that was not demonstrated.
6. **Record** the decision and the test that prevents regression.

## Supported versions

Only the default branch receives security fixes until a versioned release policy exists.
