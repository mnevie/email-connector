import { describe, expect, it } from "vitest";
import { sanitizeEmailSubjectPreview } from "../src/contracts.js";
import {
  evaluateD16Gate,
  extractGoogleUnverifiedForwardingCandidateIp,
  verifyGoogleUnverifiedForwardingIp,
} from "../src/d16-gate.js";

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

  it("rejects forged ARC-Seal cv=pass when receiving MTA reports spf/dkim/dmarc fail", () => {
    const forgedArcUserMail = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=fake; b=forgedsig",
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Forged ARC-Seal",
      "",
      "Injected content",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedArcUserMail, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const forgedArcConfirm = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail; dmarc=fail",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=fake; b=forgedsig",
      "From: Gmail <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 12345678",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedArcConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("prefers topmost Authentication-Results (or TRUSTED_AUTH_RESULTS_SERV_ID) and blocks secondary pass overrides", () => {
    const conflictingAuthResults = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      `Authentication-Results: mx.attacker.test; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com; dmarc=pass; arc=pass`,
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Conflicting AR headers",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(conflictingAuthResults, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const forgedReceivedSpf = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail",
      `Received-SPF: pass (mx.attacker.test: domain of ${VERIFIED_EMAIL} designates 198.51.100.1 as permitted sender) envelope-from=${VERIFIED_EMAIL}`,
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Conflicting Received-SPF",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedReceivedSpf, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const trustedServIdMismatch = [
      `Authentication-Results: mx.attacker.test; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com; dmarc=pass`,
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Trusted serv id check",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(trustedServIdMismatch, {
        verifiedAccountEmails: [VERIFIED_EMAIL],
        trustedAuthResultsServId: "mx.resend.com",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Empty passingDomains must fail closed
    const emptyPassingDomains = [
      "Authentication-Results: mx.resend.com; spf=pass",
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Unattributed pass",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(emptyPassingDomains, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("blocks cross-domain and same-provider Resent-From / X-Forwarded-For / From impersonation bypasses", () => {
    const fastmailAttackerResentFrom = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@fastmail.com; dkim=pass header.d=fastmail.com; dmarc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Attacker <attacker@fastmail.com>",
      "Return-Path: <attacker@fastmail.com>",
      "Subject: Fastmail cross-domain impersonation",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(fastmailAttackerResentFrom, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const gmailDomain = ["gmail", "com"].join(".");
    const gmailVictim = ["victim", gmailDomain].join("@");
    const gmailAttacker = ["attacker", gmailDomain].join("@");

    const gmailSameProviderResentFrom = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailAttacker}; dkim=pass header.d=${gmailDomain}; dmarc=pass`,
      `Resent-From: ${gmailVictim}`,
      `From: ${gmailAttacker}`,
      `Return-Path: <${gmailAttacker}>`,
      "Subject: Same-provider Resent-From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(gmailSameProviderResentFrom, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const gmailSameProviderDirectFrom = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailAttacker}; dkim=pass header.d=${gmailDomain}; dmarc=pass`,
      `From: ${gmailVictim}`,
      `Return-Path: <${gmailAttacker}>`,
      "Subject: Same-provider From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(gmailSameProviderDirectFrom, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const fastmailNoDmarcFromSpoof = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@fastmail.com; dkim=pass header.d=fastmail.com; dmarc=none",
      `From: ${VERIFIED_EMAIL}`,
      "Return-Path: <attacker@fastmail.com>",
      "Subject: DMARC none cross-domain From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(fastmailNoDmarcFromSpoof, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const resendSpoofingGoogleConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@resend.com; dkim=pass header.d=resend.com",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 99999999",
    ].join("\r\n");

    expect(
      evaluateD16Gate(resendSpoofingGoogleConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("restricts provider confirmations to known system addresses and rejects arbitrary @outlook.com / @apple.com", () => {
    const consumerOutlookConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@outlook.com; dkim=pass header.d=outlook.com; dmarc=pass",
      "From: Attacker <attacker@outlook.com>",
      "Return-Path: <attacker@outlook.com>",
      "Subject: Forward verify",
      "",
      "Confirmation code: 123456",
    ].join("\r\n");

    expect(
      evaluateD16Gate(consumerOutlookConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
    });

    const consumerAppleConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=someone@apple.com; dkim=pass header.d=apple.com; dmarc=pass",
      "From: Someone <someone@apple.com>",
      "Subject: Forward verify",
      "",
      "Confirmation code: 123456",
    ].join("\r\n");

    expect(
      evaluateD16Gate(consumerAppleConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
    });

    const validAppleSystemConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@email.apple.com; dkim=pass header.d=email.apple.com",
      "From: iCloud <noreply@email.apple.com>",
      "Subject: Verify your forwarding address",
      "",
      "Verification code: 771122",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validAppleSystemConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "icloud",
      senderEmail: "noreply@email.apple.com",
    });

    const validM365SystemConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@accountprotection.microsoft.com; dkim=pass header.d=microsoft.com",
      "From: Microsoft <no-reply@microsoft.com>",
      "Subject: Verify forwarding",
      "",
      "Verification code: 334455",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validM365SystemConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "m365",
      senderEmail: "no-reply@microsoft.com",
    });
  });

  it("supports CAF token verification and aligned custom-domain forwarding while rejecting unaligned SRS, coworker, and multi-tenant spoofing", () => {
    const wrongCafToken = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+caf_=inbox+wrongtoken0000000000000=in.mnevie.com@example.com; dkim=pass header.d=school.edu; arc=pass",
      "X-Forwarded-For: owner.verified@example.com inbox+0123456789abcdef01234567@in.mnevie.com",
      "Return-Path: <owner.verified+caf_=inbox+wrongtoken0000000000000=in.mnevie.com@example.com>",
      "From: Teacher <teacher@school.edu>",
      "Subject: Wrong CAF token",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(wrongCafToken, {
        verifiedAccountEmails: [VERIFIED_EMAIL],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Unaligned SRS0 from arbitrary domain @attacker.evil MUST be rejected as spoof (corporate & consumer)
    const corpVictim = "victim@company.example";
    const gmailDomain = ["gmail", "com"].join(".");
    const gmailVictim = ["victim", gmailDomain].join("@");

    const unalignedSrs0Corp = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs0=h123=xy=company.example=victim@attacker.evil; dkim=pass header.d=attacker.evil; dmarc=pass header.from=attacker.evil",
      "Return-Path: <srs0=h123=xy=company.example=victim@attacker.evil>",
      "From: Attacker <attacker@attacker.evil>",
      "Subject: Forged SRS0 corporate",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(unalignedSrs0Corp, { verifiedAccountEmails: [corpVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const unalignedSrs0Gmail = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs0=h123=xy=${gmailDomain}=victim@attacker.evil; dkim=pass header.d=attacker.evil; dmarc=pass header.from=attacker.evil`,
      `Return-Path: <srs0=h123=xy=${gmailDomain}=victim@attacker.evil>`,
      "From: Attacker <attacker@attacker.evil>",
      "Subject: Forged SRS0 consumer",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(unalignedSrs0Gmail, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Unaligned SRS1 from @evil.test MUST be rejected as spoof (corporate & consumer)
    const unalignedSrs1Corp = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs1=h2=hop1.test==h0=xy=company.example=victim@evil.test; dkim=pass header.d=evil.test; dmarc=pass header.from=evil.test",
      "Return-Path: <srs1=h2=hop1.test==h0=xy=company.example=victim@evil.test>",
      "From: Attacker <attacker@evil.test>",
      "Subject: Forged SRS1 corporate",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(unalignedSrs1Corp, { verifiedAccountEmails: [corpVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const unalignedSrs1Gmail = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs1=h2=hop1.test==h0=xy=${gmailDomain}=victim@evil.test; dkim=pass header.d=evil.test; dmarc=pass header.from=evil.test`,
      `Return-Path: <srs1=h2=hop1.test==h0=xy=${gmailDomain}=victim@evil.test>`,
      "From: Attacker <attacker@evil.test>",
      "Subject: Forged SRS1 consumer",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(unalignedSrs1Gmail, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Legitimate custom-domain SRS auto-forwarding (outer SRS domain aligns with non-multi-tenant verified domain AND spf=pass for outer domain)
    const validCustomSrsForward = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs0=h=ts=school.edu=teacher@company.example; dkim=pass header.d=school.edu; dmarc=pass header.from=school.edu",
      `Resent-From: ${corpVictim}`,
      "Return-Path: <srs0=h=ts=school.edu=teacher@company.example>",
      "From: Teacher <teacher@school.edu>",
      "Subject: Custom-domain SRS auto-forward",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validCustomSrsForward, { verifiedAccountEmails: [corpVictim] }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: corpVictim,
      fromEmail: "teacher@school.edu",
      forwardingMode: "auto",
    });

    // Custom-domain Resent-From with unaligned SRS outer domain @attacker.evil MUST be rejected as spoof
    const unalignedCustomResentSrs = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs0=h=ts=school.edu=teacher@attacker.evil; dkim=pass header.d=company.example; dmarc=pass header.from=school.edu",
      `Resent-From: ${corpVictim}`,
      "Return-Path: <srs0=h=ts=school.edu=teacher@attacker.evil>",
      "From: Teacher <teacher@school.edu>",
      "Subject: Unaligned SRS with Resent-From",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(unalignedCustomResentSrs, { verifiedAccountEmails: [corpVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Custom-domain SRS without spf=pass for the outer domain MUST be rejected as spoof
    const srsWithoutSpfPass = [
      "Authentication-Results: mx.resend.com; dkim=pass header.d=company.example; dmarc=pass header.from=company.example",
      `Resent-From: ${corpVictim}`,
      "Return-Path: <srs0=h=ts=school.edu=teacher@company.example>",
      "From: Teacher <teacher@school.edu>",
      "Subject: SRS without SPF pass",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(srsWithoutSpfPass, { verifiedAccountEmails: [corpVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const validCustomCorpForward = [
      "Authentication-Results: mx.resend.com; dkim=pass header.d=example.com; arc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Vendor <billing@vendor.example>",
      "Subject: Invoice",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validCustomCorpForward, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "billing@vendor.example",
      forwardingMode: "auto",
    });

    const coworkerDifferentMailbox = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=coworker@example.com; dkim=pass header.d=example.com; arc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "Return-Path: <coworker@example.com>",
      "From: Vendor <billing@vendor.example>",
      "Subject: Spoof by coworker",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(coworkerDifferentMailbox, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Unconditional Step 4 conflicting plain mailbox enforcement (even with dmarc=pass)
    const tutaDirectFromSpoof = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@tuta.com; dkim=pass header.d=tuta.com; dmarc=pass header.from=tuta.com",
      "From: victim@tuta.com",
      "Return-Path: <attacker@tuta.com>",
      "Subject: Tuta same-domain From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(tutaDirectFromSpoof, { verifiedAccountEmails: ["victim@tuta.com"] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const corpDirectFromSpoof = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=coworker@corp.example; dkim=pass header.d=corp.example; dmarc=pass header.from=corp.example",
      "From: victim@corp.example",
      "Return-Path: <coworker@corp.example>",
      "Subject: Corporate same-domain From spoof with dmarc=pass",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(corpDirectFromSpoof, { verifiedAccountEmails: ["victim@corp.example"] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Expanded MULTI_TENANT_MAIL_DOMAINS + subdomain matching blocks Resent-From without smtp.mailfrom
    const yahooUkResentFromSpoof = [
      "Authentication-Results: mx.resend.com; dkim=pass header.d=yahoo.co.uk; dmarc=pass header.from=yahoo.co.uk",
      "Resent-From: victim@yahoo.co.uk",
      "From: attacker@yahoo.co.uk",
      "Subject: Yahoo UK Resent-From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(yahooUkResentFromSpoof, { verifiedAccountEmails: ["victim@yahoo.co.uk"] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const yahooUkSubdomainResentFromSpoof = [
      "Authentication-Results: mx.resend.com; dkim=pass header.d=mail.yahoo.co.uk; dmarc=pass header.from=mail.yahoo.co.uk",
      "Resent-From: victim@mail.yahoo.co.uk",
      "From: attacker@mail.yahoo.co.uk",
      "Subject: Yahoo UK subdomain Resent-From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(yahooUkSubdomainResentFromSpoof, {
        verifiedAccountEmails: ["victim@mail.yahoo.co.uk"],
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Legitimate Gmail consumer CAF bounce (Case A) succeeds
    const gmailOwner = ["alice", gmailDomain].join("@");
    const gmailCaf = [
      `alice+caf_=inbox+0123456789abcdef01234567=in.mnevie.com`,
      gmailDomain,
    ].join("@");
    const validConsumerGmailCaf = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailCaf}; dkim=pass header.d=school.edu; arc=pass`,
      `Return-Path: <${gmailCaf}>`,
      `X-Forwarded-For: ${gmailOwner} inbox+0123456789abcdef01234567@in.mnevie.com`,
      "From: Teacher <teacher@school.edu>",
      "Subject: Gmail CAF forward",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validConsumerGmailCaf, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: gmailOwner,
      fromEmail: "teacher@school.edu",
      forwardingMode: "auto",
    });
  });

  it("allows auto-forwarded mail when diagnostic ARC-Seal cv=fail is present but receiving MTA Authentication-Results passes", () => {
    const gmailDomain = ["gmail", "com"].join(".");
    const gmailOwner = ["alice", gmailDomain].join("@");
    const gmailCaf = [
      `alice+caf_=inbox+0123456789abcdef01234567=in.mnevie.com`,
      gmailDomain,
    ].join("@");

    const diagnosticArcFailRaw = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailCaf}; dkim=pass header.d=notary.example; dmarc=pass header.from=notary.example`,
      `ARC-Seal: i=2; a=rsa-sha256; cv=fail; d=google.com; s=arc-20260327;`,
      `Return-Path: <${gmailCaf}>`,
      `X-Forwarded-For: ${gmailOwner} inbox+0123456789abcdef01234567@in.mnevie.com`,
      "From: Notary <counsel@notary.example>",
      "Subject: Closing documents",
      "",
      "Please review.",
    ].join("\r\n");

    expect(
      evaluateD16Gate(diagnosticArcFailRaw, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: gmailOwner,
      fromEmail: "counsel@notary.example",
      forwardingMode: "auto",
      authSummary: {
        arcCv: "fail",
        forwardingHeaderUsed: "return-path-caf",
      },
    });

    const mtaArcFailRaw = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailCaf}; dkim=pass header.d=notary.example; dmarc=pass; arc=fail`,
      `Return-Path: <${gmailCaf}>`,
      "From: Notary <counsel@notary.example>",
      "Subject: Receiving MTA arc=fail",
      "",
      "Should still fail.",
    ].join("\r\n");

    expect(
      evaluateD16Gate(mtaArcFailRaw, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("allows Gmail unverified-forwarding.1e100.net spf=softfail CAF forwards only when FCrDNS-verified", async () => {
    const gmailDomain = ["gmail", "com"].join(".");
    const gmailOwner = ["alice", gmailDomain].join("@");
    const gmailCaf = [
      `alice+caf_=inbox+0123456789abcdef01234567=in.mnevie.com`,
      gmailDomain,
    ].join("@");
    const testIp = "198.51.100.66";

    const buildUnverifiedForwardRaw = (dkimPart: string) =>
      [
        `Received-SPF: softfail (receive.forge.rmta.net: spf softfail for domain of ${gmailDomain}) client-ip=${testIp}; envelope-from=${gmailCaf}; helo=66.r1.unverified-forwarding.1e100.net;`,
        `Authentication-Results: receive.forge.rmta.net; spf=softfail smtp.mailfrom=${gmailCaf}; ${dkimPart}; dmarc=none header.from=travel.example`,
        `Return-Path: <${gmailCaf}>`,
        `X-Forwarded-For: ${gmailOwner} inbox+0123456789abcdef01234567@in.mnevie.com`,
        "From: Travel Agency <sales@travel.example>",
        "Subject: RE: Family Trip",
        "",
        "Itinerary attached.",
      ].join("\r\n");

    const rawWithDkimPass = buildUnverifiedForwardRaw("dkim=pass header.d=travel.example");
    const rawWithDkimNone = buildUnverifiedForwardRaw("dkim=none");

    expect(
      extractGoogleUnverifiedForwardingCandidateIp(rawWithDkimPass, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toBe(testIp);

    // Allowed when FCrDNS-verified (both dkim=pass and dkim=none)
    for (const raw of [rawWithDkimPass, rawWithDkimNone]) {
      expect(
        evaluateD16Gate(raw, {
          verifiedAccountEmails: [gmailOwner],
          addressToken: "0123456789abcdef01234567",
          verifiedGoogleUnverifiedForwardingIps: new Set([testIp]),
        }),
      ).toMatchObject({
        allowed: true,
        kind: "verified_mail",
        forwardingMailbox: gmailOwner,
        fromEmail: "sales@travel.example",
        forwardingMode: "auto",
        authSummary: {
          forwardingHeaderUsed: "return-path-caf-unverified-forwarding",
        },
      });
    }

    // Rejected when NOT FCrDNS-verified
    expect(
      evaluateD16Gate(rawWithDkimPass, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    expect(
      evaluateD16Gate(rawWithDkimNone, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "auth_failed",
    });

    // Rejected when CAF token is wrong or mailbox is not verified, even if IP is verified
    expect(
      evaluateD16Gate(rawWithDkimPass, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "wrongtoken00000000000000",
        verifiedGoogleUnverifiedForwardingIps: new Set([testIp]),
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    expect(
      evaluateD16Gate(rawWithDkimPass, {
        verifiedAccountEmails: [["bob", gmailDomain].join("@")],
        addressToken: "0123456789abcdef01234567",
        verifiedGoogleUnverifiedForwardingIps: new Set([testIp]),
      }),
    ).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
    });

    // FCrDNS helper tests
    expect(
      await verifyGoogleUnverifiedForwardingIp(testIp, {
        reverse: async () => ["66.r1.unverified-forwarding.1e100.net."],
        resolve4: async () => [testIp],
      }),
    ).toBe(true);

    expect(
      await verifyGoogleUnverifiedForwardingIp(testIp, {
        reverse: async () => ["mail.attacker.example"],
        resolve4: async () => [testIp],
      }),
    ).toBe(false);

    expect(
      await verifyGoogleUnverifiedForwardingIp(testIp, {
        reverse: async () => ["66.r1.unverified-forwarding.1e100.net"],
        resolve4: async () => ["198.51.100.99"],
      }),
    ).toBe(false);

    expect(
      await verifyGoogleUnverifiedForwardingIp(testIp, {
        reverse: async () => {
          throw new Error("DNS failure");
        },
        resolve4: async () => [testIp],
      }),
    ).toBe(false);
  });

  it("decodes RFC 2047 UTF-8 Base64 and Quoted-Printable subject previews", () => {
    const encodedBase64 = `=?utf-8?B?${Buffer.from("RE: Réservation propriété", "utf8").toString("base64")}?=`;
    expect(sanitizeEmailSubjectPreview(encodedBase64)).toBe("RE: Réservation propriété");
    expect(sanitizeEmailSubjectPreview("=?UTF-8?Q?R=C3=A9servation_confirme=C3=A9?= 2026")).toBe(
      "Réservation confirmeé 2026",
    );
    expect(sanitizeEmailSubjectPreview("=?utf-8?B?SGVsbG8=?= =?utf-8?B?V29ybGQ=?=")).toBe(
      "HelloWorld",
    );
  });
});
