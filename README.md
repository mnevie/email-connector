> **DECOMMISSIONED & ARCHIVED:** `mnevie/email-connector` has been decommissioned following the cutover to Desktop Personal Brain (`desktop_primary`). Email ingestion is superseded by Mnevie Desktop ([`mnevie/messaging-connector`](https://github.com/mnevie/messaging-connector)) and Cloud Organizer email forwarding.

# Mnevie Email Connector

Hosted stateless inbound email connector for [Mnevie](https://mnevie.com), licensed under the Apache License, Version 2.0.

## Overview

`mnevie/email-connector` receives Resend Inbound webhooks (`email.received`), verifies webhook signatures using Svix HMAC-SHA256 before parsing payloads, fetches raw RFC 5322 MIME from the Resend Receiving API, enforces Mnevie's strict verified-mailbox and cryptographic provenance gate (`D16`), captures provider forwarding confirmation codes, applies a deterministic rule-based security and newsletter pre-filter (`T10`, zero LLM calls), extracts `userNote` preambles, strips quoted reply history, preserves `References`/`In-Reply-To` threading, uploads PDF/image/`.ics` attachments via two-phase GCS signed URLs, enforces the 150 processed emails/day cap (`D23`), and submits canonical `schemaVersion: "2.0"` events to the Mnevie Universal Ingestion API (`https://ingest.mnevie.com/v1`).

## Architecture & Security Invariants

- **Stateless:** Zero local database, zero core Postgres access, and zero LLM provider keys.
- **Workload Identity (`T13`):** Authenticates to Mnevie's Ingestion API control plane using Google Cloud Metadata Server OIDC tokens (`INGESTION_WORKLOAD_AUDIENCE`) and mints 1-hour installation access tokens per user installation.
- **Strict `D16` Quarantine:** Requires both cryptographic authentication pass (SPF/DKIM alignment or valid `ARC-Seal`) and an exact case-insensitive match against the user's verified Mnevie account email. Foreign senders, mailbox aliases, and spoofs are quarantined via the control plane and never ingested into evidence or memory.
- **Pre-parse Svix HMAC Verification:** `POST /webhooks/resend` verifies `svix-id`, `svix-timestamp`, and `svix-signature` against raw bytes prior to JSON parsing.

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | No | `3007` | HTTP server port |
| `HOST` | No | `0.0.0.0` | HTTP bind host |
| `RESEND_WEBHOOK_SECRET` | At webhook runtime | — | Svix signing secret (`whsec_...`); `/webhooks/resend` fails closed with `503` if unset while `/health` remains `200` |
| `RESEND_API_KEY` | At webhook runtime | — | Resend API key for `GET /emails/receiving/{id}` |
| `RESEND_API_BASE_URL` | No | `https://api.resend.com` | Resend API base URL |
| `INGESTION_API_BASE_URL` | No | `https://ingest.mnevie.com/v1` | Mnevie Universal Ingestion API base URL |
| `INGESTION_WORKLOAD_AUDIENCE` | No | `INGESTION_API_BASE_URL` | OIDC audience for Google Workload Identity assertions |
| `FORWARDING_DOMAIN` | No | `in.mnevie.com` | Inbound forwarding domain for `inbox+<token>@<domain>` |

## Local Development & Verification

```bash
pnpm install --frozen-lockfile
pnpm run lint
pnpm run typecheck
pnpm run check:boundaries
pnpm run test
```
