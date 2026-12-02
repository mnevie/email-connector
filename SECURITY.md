# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Report security vulnerabilities privately via GitHub Private Vulnerability Reporting:
- https://github.com/mnevie/email-connector/security/advisories/new

## Triage SLA

Mnevie Core Engineering acknowledges and triages security reports within **2 business days**.

## Supported Versions

Security fixes are released for the latest `main` branch and current `0.x` releases.

## Zero-PII Reporting Rule

Never include personal or sensitive data in vulnerability reports, crash dumps, or diagnostics attachments:
- No Resend API keys, Svix webhook secrets, OIDC assertions, or 1-hour installation tokens
- No raw RFC 5322 MIME payloads, email bodies, subject lines, or attachments
- No email addresses, forwarding tokens, or user identifiers

## Architectural Security Posture

`mnevie/email-connector` operates as a stateless hosted inbound email connector under a strict least-privilege model against the Mnevie Universal Ingestion API (`https://ingest.mnevie.com/v1`):
- Inbound Resend webhooks are cryptographically verified via Svix HMAC-SHA256 (`svix-id`, `svix-timestamp`, `svix-signature`) before parsing JSON payloads.
- Inbound forwarded mail must pass both cryptographic authentication (SPF/DKIM alignment or valid `ARC-Seal`) and exact case-insensitive verified-mailbox matching (`D16`). Foreign senders, aliases, and spoofs are quarantined without entering canonical evidence or memory.
- Service-to-service calls authenticate using Google Cloud Workload Identity OIDC tokens and short-lived (1-hour) installation tokens (`T13`).
- Zero core database credentials, private `@mnevie/*` packages, or LLM provider keys exist in this repository.
