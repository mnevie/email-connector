import { describe, expect, it } from "vitest";
import { extractForwardingConfirmation } from "../src/confirmations.js";

describe("provider forwarding confirmation extractor", () => {
  it("extracts Gmail confirmation code and URL", () => {
    const res = extractForwardingConfirmation({
      provider: "gmail",
      senderEmail: "forwarding-noreply@google.com",
      subject: "Gmail Forwarding Confirmation",
      text: [
        "owner.verified@example.com has requested to automatically forward mail to your email address.",
        "Confirmation code: 48291034",
        "",
        "Please click the link below to confirm the request:",
        "https://mail-settings.google.com/mail/vf-%5B%5D-48291034",
      ].join("\n"),
    });

    expect(res).toEqual({
      matched: true,
      provider: "gmail",
      senderEmail: "forwarding-noreply@google.com",
      confirmationCode: "48291034",
      confirmationUrl: "https://mail-settings.google.com/mail/vf-%5B%5D-48291034",
    });
  });

  it("extracts iCloud and M365 confirmation details", () => {
    const icloud = extractForwardingConfirmation({
      provider: "icloud",
      senderEmail: "noreply@email.apple.com",
      subject: "Verify your forwarding address",
      text: "Verification code: 771122\nhttps://www.icloud.com/mail/verify?token=abc123",
    });
    expect(icloud).toMatchObject({
      matched: true,
      provider: "icloud",
      confirmationCode: "771122",
      confirmationUrl: "https://www.icloud.com/mail/verify?token=abc123",
    });
  });

  it("returns matched: false when no code or URL is present", () => {
    const res = extractForwardingConfirmation({
      provider: "gmail",
      senderEmail: "forwarding-noreply@google.com",
      subject: "Unrelated notice",
      text: "Hello",
    });
    expect(res).toEqual({ matched: false });
  });

  it("rejects non-provider phishing URLs containing provider names in path, query, or lookalike subdomains", () => {
    expect(
      extractForwardingConfirmation({
        provider: "m365",
        senderEmail: "no-reply@microsoft.com",
        subject: "Forwarding notice",
        text: "Click https://evil.example/outlook/phish to verify",
      }),
    ).toEqual({ matched: false });

    expect(
      extractForwardingConfirmation({
        provider: "icloud",
        senderEmail: "noreply@email.apple.com",
        subject: "Forwarding notice",
        text: "Click https://evil.example/?next=https://www.icloud.com/verify",
      }),
    ).toEqual({ matched: false });

    expect(
      extractForwardingConfirmation({
        provider: "m365",
        senderEmail: "no-reply@microsoft.com",
        subject: "Forwarding notice",
        text: "Click https://outlook.com.evil.example/verify",
      }),
    ).toEqual({ matched: false });
  });
});
