import {
  extractBareEmailAddress,
  type EmailForwardingProvider,
  type EmailQuarantineReason,
} from "./contracts.js";

export interface ParsedRawHeaders {
  all: Map<string, string[]>;
  getFirst(name: string): string | undefined;
  getAll(name: string): string[];
}

export function parseRawRfc5322Headers(rawMime: Buffer | string): ParsedRawHeaders {
  const text = Buffer.isBuffer(rawMime) ? rawMime.toString("latin1") : rawMime;
  const separatorMatch = /\r?\n\r?\n/.exec(text);
  const headerBlock = separatorMatch ? text.slice(0, separatorMatch.index) : text;
  const rawLines = headerBlock.split(/\r?\n/);

  const unfolded: string[] = [];
  for (const line of rawLines) {
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] = `${unfolded[unfolded.length - 1]} ${line.trim()}`;
    } else if (line.trim().length > 0) {
      unfolded.push(line);
    }
  }

  const all = new Map<string, string[]>();
  for (const line of unfolded) {
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    const existing = all.get(name);
    if (existing) {
      existing.push(value);
    } else {
      all.set(name, [value]);
    }
  }

  return {
    all,
    getFirst(name: string): string | undefined {
      return all.get(name.toLowerCase())?.[0];
    },
    getAll(name: string): string[] {
      return all.get(name.toLowerCase()) ?? [];
    },
  };
}

export interface EmailAuthSummary extends Record<string, unknown> {
  spf: string;
  dkim: string;
  dmarc: string;
  arc: string;
  arcCv: string;
  dkimDomains: string[];
  spfDomains: string[];
  arcDomains: string[];
  forwardingHeaderUsed: string | null;
}

const TRUSTED_FORWARDING_INFRA_DOMAINS = new Set([
  "google.com",
  "bounces.google.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "apple.com",
  "email.apple.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "microsoft.com",
  "protection.outlook.com",
  "proton.me",
  "protonmail.com",
  "fastmail.com",
  "yahoo.com",
  "resend.com",
]);

function extractAuthTagValue(header: string, key: string): string | undefined {
  const regex = new RegExp(`(?:^|[;\\s])${key}\\s*=\\s*([a-z0-9_-]+)`, "i");
  return regex.exec(header)?.[1]?.toLowerCase();
}

function extractDomainsMatching(header: string, pattern: RegExp): string[] {
  const results: string[] = [];
  for (const match of header.matchAll(pattern)) {
    const val = match[1]?.trim().toLowerCase();
    if (val) {
      const atIdx = val.lastIndexOf("@");
      results.push(atIdx >= 0 ? val.slice(atIdx + 1) : val);
    }
  }
  return results;
}

function domainsAlign(candidateDomain: string, authDomain: string): boolean {
  const c = candidateDomain.toLowerCase();
  const a = authDomain.toLowerCase();
  return c === a || c.endsWith(`.${a}`) || a.endsWith(`.${c}`);
}

function isTrustedForwardingDomain(authDomain: string): boolean {
  const a = authDomain.toLowerCase();
  for (const trusted of TRUSTED_FORWARDING_INFRA_DOMAINS) {
    if (a === trusted || a.endsWith(`.${trusted}`)) {
      return true;
    }
  }
  return false;
}

export function evaluateAuthSummary(headers: ParsedRawHeaders): {
  summary: EmailAuthSummary;
  cryptoPassed: boolean;
  explicitFailure: boolean;
  passingDomains: string[];
} {
  const authResults = [
    ...headers.getAll("authentication-results"),
    ...headers.getAll("arc-authentication-results"),
  ];
  const arcSeals = headers.getAll("arc-seal");
  const dkimSigs = headers.getAll("dkim-signature");
  const receivedSpf = headers.getAll("received-spf");

  let spf = "none";
  let dkim = "none";
  let dmarc = "none";
  let arc = "none";
  let arcCv = "none";

  const dkimDomains = new Set<string>();
  const spfDomains = new Set<string>();
  const arcDomains = new Set<string>();
  const passingDomains = new Set<string>();

  for (const header of authResults) {
    const spfVal = extractAuthTagValue(header, "spf");
    if (spfVal) {
      if (spfVal === "pass" || spf === "none") spf = spfVal;
      for (const dom of extractDomainsMatching(
        header,
        /\bsmtp\.(?:mailfrom|helo)\s*=\s*([^\s;]+)/gi,
      )) {
        spfDomains.add(dom);
        if (spfVal === "pass") passingDomains.add(dom);
      }
    }

    const dkimVal = extractAuthTagValue(header, "dkim");
    if (dkimVal) {
      if (dkimVal === "pass" || dkim === "none") dkim = dkimVal;
      for (const dom of extractDomainsMatching(header, /\bheader\.d\s*=\s*([^\s;]+)/gi)) {
        dkimDomains.add(dom);
        if (dkimVal === "pass") passingDomains.add(dom);
      }
    }

    const dmarcVal = extractAuthTagValue(header, "dmarc");
    if (dmarcVal && (dmarcVal === "pass" || dmarc === "none")) {
      dmarc = dmarcVal;
    }

    const arcVal = extractAuthTagValue(header, "arc");
    if (arcVal && (arcVal === "pass" || arc === "none")) {
      arc = arcVal;
    }
  }

  for (const spfHeader of receivedSpf) {
    const firstWord = /^([a-z]+)/i.exec(spfHeader.trim())?.[1]?.toLowerCase();
    if (firstWord && (firstWord === "pass" || spf === "none")) {
      spf = firstWord;
    }
    for (const dom of extractDomainsMatching(
      spfHeader,
      /\b(?:envelope-from|identity)\s*=\s*<?([^\s;>]+)>?/gi,
    )) {
      spfDomains.add(dom);
      if (firstWord === "pass") passingDomains.add(dom);
    }
  }

  for (const dkimHeader of dkimSigs) {
    for (const dom of extractDomainsMatching(dkimHeader, /(?:^|[;\s])d\s*=\s*([^\s;]+)/gi)) {
      dkimDomains.add(dom);
    }
  }

  for (const seal of arcSeals) {
    const cv = extractAuthTagValue(seal, "cv");
    if (cv) {
      if (cv === "pass" || arcCv === "none") arcCv = cv;
      if (cv === "fail") arcCv = "fail";
    }
    for (const dom of extractDomainsMatching(seal, /(?:^|[;\s])d\s*=\s*([^\s;]+)/gi)) {
      arcDomains.add(dom);
      if (cv === "pass") passingDomains.add(dom);
    }
  }

  const hasArcPass = arcCv === "pass" || arc === "pass";
  const hasExplicitFail =
    arcCv === "fail" ||
    arc === "fail" ||
    ((spf === "fail" || dkim === "fail" || dmarc === "fail") && !hasArcPass);

  const cryptoPassed =
    !hasExplicitFail &&
    (dkim === "pass" || spf === "pass" || hasArcPass);

  return {
    summary: {
      spf,
      dkim,
      dmarc,
      arc,
      arcCv,
      dkimDomains: [...dkimDomains],
      spfDomains: [...spfDomains],
      arcDomains: [...arcDomains],
      forwardingHeaderUsed: null,
    },
    cryptoPassed,
    explicitFailure: hasExplicitFail,
    passingDomains: [...passingDomains],
  };
}

function stripPlusSubaddress(localPart: string): string {
  const plusIdx = localPart.indexOf("+");
  return plusIdx >= 0 ? localPart.slice(0, plusIdx) : localPart;
}

function isGmailDomain(domain: string): boolean {
  return domain === "gmail.com" || domain === "googlemail.com";
}

function isAliasOfVerifiedEmail(candidateEmail: string, verifiedEmails: readonly string[]): boolean {
  const atIdx = candidateEmail.indexOf("@");
  if (atIdx <= 0) return false;
  const cLocal = candidateEmail.slice(0, atIdx).toLowerCase();
  const cDomain = candidateEmail.slice(atIdx + 1).toLowerCase();
  const cBaseLocal = stripPlusSubaddress(cLocal);

  for (const rawVerified of verifiedEmails) {
    const verified = rawVerified.toLowerCase();
    if (candidateEmail === verified) continue;

    const vAtIdx = verified.indexOf("@");
    if (vAtIdx <= 0) continue;
    const vLocal = verified.slice(0, vAtIdx);
    const vDomain = verified.slice(vAtIdx + 1);
    const vBaseLocal = stripPlusSubaddress(vLocal);

    // Same domain with +alias
    if (cDomain === vDomain && cBaseLocal === vBaseLocal) {
      return true;
    }

    // Gmail/Googlemail dot or domain alias
    if (
      isGmailDomain(cDomain) &&
      isGmailDomain(vDomain) &&
      cBaseLocal.replaceAll(".", "") === vBaseLocal.replaceAll(".", "")
    ) {
      return true;
    }
  }

  return false;
}

function normalizeCafReturnPath(
  rawReturnPath: string,
  forwardingDomain: string,
  addressToken?: string,
): { email: string; isCafMatch: boolean } | null {
  const email = extractBareEmailAddress(rawReturnPath);
  if (!email) return null;
  const atIdx = email.indexOf("@");
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);

  const cafPrefix = "+caf_=";
  const cafIdx = local.indexOf(cafPrefix);
  if (cafIdx > 0) {
    const baseLocal = local.slice(0, cafIdx);
    const encodedTarget = local.slice(cafIdx + cafPrefix.length);
    const expectedPrefix = addressToken
      ? `inbox+${addressToken.toLowerCase()}=${forwardingDomain.toLowerCase()}`
      : `=${forwardingDomain.toLowerCase()}`;
    if (
      addressToken
        ? encodedTarget === expectedPrefix
        : encodedTarget.endsWith(expectedPrefix)
    ) {
      return { email: `${baseLocal}@${domain}`, isCafMatch: true };
    }
  }

  return { email, isCafMatch: false };
}

function detectProviderConfirmationSender(
  fromEmail: string | null,
  subject: string | undefined,
): EmailForwardingProvider | null {
  if (!fromEmail) return null;
  const lower = fromEmail.toLowerCase();
  if (lower === "forwarding-noreply@google.com") {
    return "gmail";
  }
  if (
    (lower.endsWith("@email.apple.com") || lower.endsWith("@apple.com")) &&
    subject &&
    /forward/i.test(subject)
  ) {
    return "icloud";
  }
  if (
    (lower.endsWith("@microsoft.com") || lower.endsWith("@outlook.com")) &&
    subject &&
    /forward/i.test(subject)
  ) {
    return "m365";
  }
  return null;
}

export type D16GateResult =
  | {
      allowed: true;
      kind: "verified_mail";
      forwardingMailbox: string;
      fromEmail: string;
      forwardingMode: "auto" | "manual";
      authSummary: EmailAuthSummary;
    }
  | {
      allowed: true;
      kind: "provider_confirmation";
      provider: EmailForwardingProvider;
      senderEmail: string;
      authSummary: EmailAuthSummary;
    }
  | {
      allowed: false;
      reason: EmailQuarantineReason;
      senderEmail: string;
      authSummary: EmailAuthSummary;
    };

export function evaluateD16Gate(
  rawMime: Buffer | string,
  options: {
    verifiedAccountEmails: readonly string[];
    forwardingDomain?: string;
    addressToken?: string;
  },
): D16GateResult {
  const headers = parseRawRfc5322Headers(rawMime);
  const forwardingDomain = (options.forwardingDomain ?? "in.mnevie.com").toLowerCase();
  const verifiedSet = new Set(options.verifiedAccountEmails.map((e) => e.trim().toLowerCase()));
  const verifiedList = [...verifiedSet];

  const fromEmail = extractBareEmailAddress(headers.getFirst("from") ?? "");
  const subject = headers.getFirst("subject");

  const authEval = evaluateAuthSummary(headers);
  const summary: EmailAuthSummary = { ...authEval.summary };

  // 1. Cryptographic authentication must pass before trusting any sender or confirmation header
  if (!authEval.cryptoPassed) {
    return {
      allowed: false,
      reason: authEval.explicitFailure ? "spoof" : "auth_failed",
      senderEmail: fromEmail ?? "unknown@invalid.local",
      authSummary: summary,
    };
  }

  // 2. Legitimate provider forwarding confirmations (Gmail / iCloud / M365) with aligned crypto auth
  const confirmationProvider = detectProviderConfirmationSender(fromEmail, subject);
  if (confirmationProvider && fromEmail) {
    const providerDomain = fromEmail.slice(fromEmail.indexOf("@") + 1);
    const domainCheckOk =
      authEval.passingDomains.length === 0 ||
      authEval.passingDomains.some(
        (d) => domainsAlign(providerDomain, d) || isTrustedForwardingDomain(d),
      );
    if (!domainCheckOk) {
      return {
        allowed: false,
        reason: "spoof",
        senderEmail: fromEmail,
        authSummary: summary,
      };
    }
    summary.forwardingHeaderUsed = "from:provider_confirmation";
    return {
      allowed: true,
      kind: "provider_confirmation",
      provider: confirmationProvider,
      senderEmail: fromEmail,
      authSummary: summary,
    };
  }

  // 3. Identify forwarding mailbox (Resent-From / X-Forwarded-For / X-Google-Original-From / Return-Path / From)
  const candidates: Array<{ source: string; email: string; isAutoHeader: boolean }> = [];

  for (const raw of headers.getAll("resent-from")) {
    const email = extractBareEmailAddress(raw);
    if (email) candidates.push({ source: "resent-from", email, isAutoHeader: true });
  }

  for (const raw of headers.getAll("x-forwarded-for")) {
    for (const part of raw.split(/[\s,]+/)) {
      const email = extractBareEmailAddress(part);
      if (email && !email.endsWith(`@${forwardingDomain}`)) {
        candidates.push({ source: "x-forwarded-for", email, isAutoHeader: true });
      }
    }
  }

  for (const raw of headers.getAll("x-google-original-from")) {
    const email = extractBareEmailAddress(raw);
    if (email) candidates.push({ source: "x-google-original-from", email, isAutoHeader: true });
  }

  const returnPathRaw = headers.getFirst("return-path");
  if (returnPathRaw) {
    const parsedRp = normalizeCafReturnPath(
      returnPathRaw,
      forwardingDomain,
      options.addressToken,
    );
    if (parsedRp) {
      candidates.push({
        source: parsedRp.isCafMatch ? "return-path-caf" : "return-path",
        email: parsedRp.email,
        isAutoHeader: parsedRp.isCafMatch,
      });
    }
  }

  if (fromEmail) {
    candidates.push({ source: "from", email: fromEmail, isAutoHeader: false });
  }

  if (candidates.length === 0) {
    return {
      allowed: false,
      reason: "auth_failed",
      senderEmail: "unknown@invalid.local",
      authSummary: summary,
    };
  }

  // Priority: explicit forwarding hop headers first, then Return-Path, then From
  const explicitForwarding = candidates.filter(
    (c) =>
      c.source === "resent-from" ||
      c.source === "x-forwarded-for" ||
      c.source === "x-google-original-from" ||
      c.source === "return-path-caf",
  );

  let chosen: { source: string; email: string; isAutoHeader: boolean };
  if (explicitForwarding.length > 0) {
    chosen =
      explicitForwarding.find((c) => verifiedSet.has(c.email)) ??
      explicitForwarding[0]!;
  } else {
    // No auto-forward header present: check Return-Path vs From
    const rp = candidates.find((c) => c.source === "return-path");
    const fr = candidates.find((c) => c.source === "from");
    if (rp && fr) {
      if (verifiedSet.has(fr.email) && verifiedSet.has(rp.email)) {
        chosen = fr;
      } else if (isAliasOfVerifiedEmail(rp.email, verifiedList)) {
        chosen = rp;
      } else if (isAliasOfVerifiedEmail(fr.email, verifiedList)) {
        chosen = fr;
      } else if (verifiedSet.has(rp.email)) {
        chosen = rp;
      } else if (verifiedSet.has(fr.email) && authEval.summary.dmarc === "pass") {
        chosen = fr;
      } else {
        chosen = fr;
      }
    } else {
      chosen = fr ?? rp ?? candidates[0]!;
    }
  }

  summary.forwardingHeaderUsed = chosen.source;

  // 4. Reject aliases and foreign senders strictly (D16)
  if (!verifiedSet.has(chosen.email)) {
    const reason: EmailQuarantineReason = isAliasOfVerifiedEmail(
      chosen.email,
      verifiedList,
    )
      ? "alias_mismatch"
      : "foreign_sender";
    return {
      allowed: false,
      reason,
      senderEmail: chosen.email,
      authSummary: summary,
    };
  }

  // 5. Verify cryptographic domain alignment with forwarding mailbox or trusted forwarding provider
  const verifiedDomain = chosen.email.slice(chosen.email.indexOf("@") + 1);
  if (authEval.passingDomains.length > 0) {
    const aligned = authEval.passingDomains.some(
      (d) => domainsAlign(verifiedDomain, d) || isTrustedForwardingDomain(d),
    );
    if (!aligned) {
      return {
        allowed: false,
        reason: "spoof",
        senderEmail: fromEmail ?? chosen.email,
        authSummary: summary,
      };
    }
  }

  const isAutoForwarded =
    chosen.isAutoHeader ||
    (fromEmail !== null && fromEmail !== chosen.email);

  return {
    allowed: true,
    kind: "verified_mail",
    forwardingMailbox: chosen.email,
    fromEmail: fromEmail ?? chosen.email,
    forwardingMode: isAutoForwarded ? "auto" : "manual",
    authSummary: summary,
  };
}
