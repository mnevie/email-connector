# Contributing to Mnevie Email Connector

Thank you for contributing to `mnevie/email-connector`! All contributions are licensed under the [Apache License, Version 2.0](LICENSE).

## Developer Certificate of Origin (DCO)

Every commit in this repository **must** include a DCO `Signed-off-by` trailer certifying your right to submit the contribution under the [Developer Certificate of Origin v1.1](https://developercertificate.org/):

```bash
git commit -s -m "feat: add inbound filter rule"
```

This adds a line of the form:

```text
Signed-off-by: Your Name <you@example.com>
```

## Architectural & OSS Boundaries

1. **Stateless & zero core DB / LLM keys:** `mnevie/email-connector` has zero direct database connections (`pg`, `drizzle-orm`, SQLite) and zero LLM SDKs (`openai`, `@google/genai`, etc.). Pre-filtering (`T10`) is strictly rule-based.
2. **Zero private Mnevie core imports:** Only public `Apache-2.0` Mnevie SDKs (`@mnevie/ingestion-protocol`, `@mnevie/ingestion-client`) are permitted (`check:boundaries` enforces this).
3. **Zero WhatsApp / Baileys / Desktop code:** Never add WhatsApp transport libraries, legacy JID literals, or Electron dependencies.
4. **Zero secrets, internal URLs, or PII:** Never commit tokens, GCP project IDs, internal cluster addresses, or real user emails/message payloads.

## Local Verification

Before opening a pull request, run:

```bash
pnpm install --frozen-lockfile
pnpm run lint
pnpm run typecheck
pnpm run check:boundaries
pnpm run test
```
