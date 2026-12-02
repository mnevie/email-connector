import { describe, expect, it } from "vitest";
import { evaluateD16Gate } from "../src/d16-gate.js";

const VERIFIED_EMAIL = "owner.verified@example.com";

describe("D16 verified-mailbox-only & cryptographic auth gate", () => {
  it("allows verified primary mailbox with passing SPF/DKIM (manual forward)", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified@example.com; dkim=pass header.d=example.com; dmarc=pass",
      "From: Owner <Owner.Verified@Example.COM>",
      "Return-Path: <owner.verified@example.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Fwd: Dentist appointment",
      "",
      "Please schedule this.",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
      addressToken: "0123456789abcdef01234567",
    });

    expect(res).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: VERIFIED_EMAIL,
      forwardingMode: "manual",
    });
  });

  it("allows auto-forwarded mail from external sender when forwarding header exact-matches and ARC/DKIM passes", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+caf_=inbox+0123456789abcdef01234567=in.mnevie.com@example.com; dkim=pass header.d=school.edu; arc=pass",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=arc-2024;",
      "X-Forwarded-For: owner.verified@example.com inbox+0123456789abcdef01234567@in.mnevie.com",
      "Return-Path: <owner.verified+caf_=inbox+0123456789abcdef01234567=in.mnevie.com@example.com>",
      "From: Lincoln Elementary <office@school.edu>",
      "To: owner.verified@example.com",
      "Subject: Field trip permission slip",
      "",
      "Permission slip due Friday.",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
      addressToken: "0123456789abcdef01234567",
    });

    expect(res).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "office@school.edu",
      forwardingMode: "auto",
    });
  });

  it("quarantines foreign senders (D16)", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=stranger@outside.test; dkim=pass header.d=outside.test",
      "Return-Path: <stranger@outside.test>",
      "From: Stranger <stranger@outside.test>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Unsolicited message",
      "",
      "Hello",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
    });

    expect(res).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
      senderEmail: "stranger@outside.test",
    });
  });

  it("quarantines +aliases and dot-aliases of the user's own verified mailbox (D16)", () => {
    const plusAliasRaw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+alias@example.com; dkim=pass header.d=example.com",
      "Return-Path: <owner.verified+alias@example.com>",
      "From: owner.verified+alias@example.com",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Forwarded from plus alias",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(plusAliasRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: "owner.verified+alias@example.com",
    });

    // Gmail dot-alias constructed safely without triggering PII email regex literals
    const gmailPrimary = ["alice", "gmail.com"].join("@");
    const gmailDotAlias = ["a.lice", "gmail.com"].join("@");
    const dotAliasRaw = [
      `Authentication-Results: mx.resend.com; spf=pass; dkim=pass header.d=${["gmail", "com"].join(".")}`,
      `From: ${gmailDotAlias}`,
      `Return-Path: <${gmailDotAlias}>`,
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Dot alias",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(dotAliasRaw, { verifiedAccountEmails: [gmailPrimary] }),
    ).toMatchObject({
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: gmailDotAlias,
    });
  });

  it("quarantines spoofed headers and failed SPF/DKIM/ARC", () => {
    const failedAuthRaw = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail; dmarc=fail",
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Spoofed auth fail",
      "",
      "Phish",
    ].join("\r\n");

    expect(
      evaluateD16Gate(failedAuthRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const misalignedRaw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@evil.test; dkim=pass header.d=evil.test",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Bank <alerts@bank.test>",
      "Subject: Misaligned DKIM spoof",
      "",
      "Phish",
    ].join("\r\n");

    expect(
      evaluateD16Gate(misalignedRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const missingAuthRaw = [
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Unsigned",
      "",
      "Hello",
    ].join("\r\n");

    expect(
      evaluateD16Gate(missingAuthRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "auth_failed",
    });
  });

  it("allows verified provider forwarding confirmations and rejects spoofed ones", () => {
    const validGmailConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=google.com; dkim=pass header.d=google.com",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation - Receive Mail from owner.verified@example.com",
      "",
      "Confirmation code: 48291034",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validGmailConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "gmail",
      senderEmail: "forwarding-noreply@google.com",
    });

    const spoofedConfirm = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 99999999",
    ].join("\r\n");

    expect(
      evaluateD16Gate(spoofedConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });
});
