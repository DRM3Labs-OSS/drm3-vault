# Security Policy

## Supported Versions

Only the latest release on `main` receives security fixes.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** on this repository).

Please include:
- A clear description of the vulnerability and affected file(s) or command(s).
- Steps to reproduce or a minimal proof of concept using synthetic test values (`SYNTH_*`).
- Your assessment of the impact relative to [`docs/architecture/threat-model.md`](docs/architecture/threat-model.md).

We will acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with you.

## Scope & Known Design Limits

Before reporting, please review [`docs/architecture/threat-model.md`](docs/architecture/threat-model.md) and [`docs/architecture/overview.md`](docs/architecture/overview.md) (section 8, *Where the trust ends*), which document the exact threat boundaries — including that caller policy guards requests made through `vk` rather than sandboxing the OS user account.
