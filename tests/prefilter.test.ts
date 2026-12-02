import { describe, expect, it } from "vitest";
import { parseRawRfc5322Headers } from "../src/d16-gate.js";
import { evaluateEmailPrefilter } from "../src/prefilter.js";

describe("T10 rule-based security, excluded sender, and newsletter pre-filter", () => {
  it("drops 2FA, OTP, password reset, and login security alerts as skipped_security", () => {
    const headers = parseRawRfc5322Headers("From: security@bank.example\r\n\r\n");

    expect(
      evaluateEmailPrefilter({
        headers,
        fromEmail: "security@bank.example",
        subject: "Your verification code is 492811",
        text: "Enter this code to sign in.",
        excludedSenders: [],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_security" });

    expect(
      evaluateEmailPrefilter({
        headers,
        fromEmail: "noreply@service.example",
        subject: "Reset your password",
        text: "Click here to reset your password.",
        excludedSenders: [],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_security" });

    expect(
      evaluateEmailPrefilter({
        headers,
        fromEmail: "alerts@service.example",
        subject: "Security alert: New sign-in from Tokyo",
        text: "Someone just signed in to your account.",
        excludedSenders: [],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_security" });
  });

  it("skips user-excluded senders and domains as skipped_excluded", () => {
    const headers = parseRawRfc5322Headers("From: digest@substack.example\r\n\r\n");
    expect(
      evaluateEmailPrefilter({
        headers,
        fromEmail: "digest@substack.example",
        subject: "Weekly digest",
        text: "Stories this week",
        excludedSenders: ["digest@substack.example"],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_excluded" });

    expect(
      evaluateEmailPrefilter({
        headers,
        fromEmail: "deals@promo.example",
        subject: "Sale!",
        text: "50% off",
        excludedSenders: ["promo.example"],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_excluded" });
  });

  it("skips bulk newsletters via List-Unsubscribe / Precedence / ESP headers", () => {
    const unsubHeaders = parseRawRfc5322Headers(
      "List-Unsubscribe: <mailto:unsub@news.example>\r\n\r\n",
    );
    expect(
      evaluateEmailPrefilter({
        headers: unsubHeaders,
        fromEmail: "editor@news.example",
        subject: "Morning Briefing",
        text: "Today's top stories",
        excludedSenders: [],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_newsletter" });

    const bulkHeaders = parseRawRfc5322Headers("Precedence: bulk\r\n\r\n");
    expect(
      evaluateEmailPrefilter({
        headers: bulkHeaders,
        fromEmail: "updates@vendor.example",
        subject: "Product newsletter",
        text: "New features",
        excludedSenders: [],
      }),
    ).toMatchObject({ decision: "skip", disposition: "skipped_newsletter" });
  });

  it("keeps personal, transactional, and .ics calendar invite emails", () => {
    const cleanHeaders = parseRawRfc5322Headers("From: doctor@clinic.example\r\n\r\n");
    expect(
      evaluateEmailPrefilter({
        headers: cleanHeaders,
        fromEmail: "doctor@clinic.example",
        subject: "Appointment confirmed for Dec 10 at 2:00 PM",
        text: "Door code for suite B is 4321. Please bring your ID.",
        excludedSenders: [],
      }),
    ).toEqual({ decision: "keep", listUnsubscribe: false });

    const icsHeaders = parseRawRfc5322Headers(
      "Auto-Submitted: auto-generated\r\nList-Unsubscribe: <https://cal.example/unsub>\r\n\r\n",
    );
    expect(
      evaluateEmailPrefilter({
        headers: icsHeaders,
        fromEmail: "calendar-notification@google.com",
        subject: "Invitation: Team Sync",
        text: "You have been invited.",
        excludedSenders: [],
        hasCalendarAttachment: true,
      }),
    ).toEqual({ decision: "keep", listUnsubscribe: true });
  });
});
