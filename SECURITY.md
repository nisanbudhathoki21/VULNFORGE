# Security Policy

## Scope
VulnForge is an authorized assessment tool. Only use it against assets for which you have written permission and a clearly defined scope.

## Reporting a vulnerability in VulnForge
Please do not open a public issue containing exploit details, credentials, private data, or unredacted scan evidence. Use GitHub's private vulnerability reporting feature if enabled for this repository, or contact the repository maintainer through a private channel.

Include:
- affected commit/version and component;
- a concise impact statement;
- safe reproduction steps using a local fixture or synthetic data;
- relevant redacted logs and test output.

Do not include live target credentials, customer data, access tokens, or unredacted HTTP bodies.

## Safe testing expectations
- Scope and authorization must be explicit and time-bounded.
- All active requests must pass through the central authorization, rate-limit, budget, and emergency-stop controls.
- Destructive tests, persistence, credential theft, data exfiltration, and tests against real users are out of scope.
- Use synthetic accounts and objects for access-control validation.
