import {
  reverse as dnsReverse,
  resolve4 as dnsResolve4,
  resolve6 as dnsResolve6,
} from "node:dns/promises";
import { isIP } from "node:net";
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

const MULTI_TENANT_MAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "outlook.com",
  "outlook.co.uk",
  "hotmail.com",
  "hotmail.co.uk",
  "live.com",
  "live.co.uk",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "fastmail.com",
  "fastmail.fm",
  "proton.me",
  "protonmail.com",
  "proton.ch",
  "pm.me",
  "tuta.com",
  "tutanota.com",
  "tuta.io",
  "hey.com",
  "yahoo.com",
  "yahoo.co.uk",
  "yahoo.fr",
  "yahoo.de",
  "yahoo.co.jp",
  "ymail.com",
  "aol.com",
  "yandex.com",
  "yandex.ru",
  "gmx.com",
  "gmx.de",
  "gmx.net",
  "web.de",
  "mailbox.org",
  "migadu.com",
  "runbox.com",
  "startmail.com",
  "zoho.com",
  "zohomail.com",
  "duck.com",
  "comcast.net",
  "verizon.net",
  "att.net",
  "sbcglobal.net",
  "cox.net",
  "btinternet.com",
  "qq.com",
  "163.com",
  "mail.ru",
  "naver.com",
  "mail.com",
  "resend.com",
  "sendgrid.net",
  "amazonses.com",
  "mailgun.org",
  "postmarkapp.com",
]);

const PROVIDER_CONFIRMATION_SENDERS: ReadonlyMap<
  string,
  { provider: EmailForwardingProvider; requireForwardSubject: boolean }
> = new Map([
  ["forwarding-noreply@google.com", { provider: "gmail", requireForwardSubject: false }],
  ["noreply@email.apple.com", { provider: "icloud", requireForwardSubject: true }],
  ["no-reply@email.apple.com", { provider: "icloud", requireForwardSubject: true }],
  ["no_reply@email.apple.com", { provider: "icloud", requireForwardSubject: true }],
  ["no-reply@microsoft.com", { provider: "m365", requireForwardSubject: true }],
  ["noreply@microsoft.com", { provider: "m365", requireForwardSubject: true }],
  [
    "account-security-noreply@accountprotection.microsoft.com",
    { provider: "m365", requireForwardSubject: true },
  ],
]);

function isMultiTenantMailDomain(domain: string): boolean {
  const lower = domain.trim().replace(/\.+$/, "").toLowerCase();
  if (!lower) return false;
  for (const tenantDomain of MULTI_TENANT_MAIL_DOMAINS) {
    if (lower === tenantDomain || lower.endsWith(`.${tenantDomain}`)) {
      return true;
    }
  }
  return false;
}

function extractAuthTagValue(header: string, key: string): string | undefined {
  const regex = new RegExp(`(?:^|[;\\s])${key}\\s*=\\s*([a-z0-9_-]+)`, "i");
  return regex.exec(header)?.[1]?.toLowerCase();
}

function extractLeadingMethodResult(
  clause: string,
  method: "spf" | "dkim" | "dmarc" | "arc",
): string | undefined {
  const regex = new RegExp(`^${method}\\s*=\\s*([a-z0-9_-]+)`, "i");
  return regex.exec(clause.trim())?.[1]?.toLowerCase();
}

function extractRawTagTokens(clause: string, pattern: RegExp): string[] {
  const results: string[] = [];
  for (const match of clause.matchAll(pattern)) {
    const val = match[1]?.trim().toLowerCase();
    if (val) {
      results.push(val);
    }
  }
  return results;
}

function tokenToDomain(token: string): string {
  const atIdx = token.lastIndexOf("@");
  return atIdx >= 0 ? token.slice(atIdx + 1) : token;
}

function domainsAlign(candidateDomain: string, authDomain: string): boolean {
  const c = candidateDomain.toLowerCase();
  const a = authDomain.toLowerCase();
  return c === a || c.endsWith(`.${a}`) || a.endsWith(`.${c}`);
}

function extractAuthServId(header: string): string | undefined {
  const semiIdx = header.indexOf(";");
  const prefix = (semiIdx >= 0 ? header.slice(0, semiIdx) : header).trim();
  if (!prefix) return undefined;
  const firstToken = prefix.split(/\s+/)[0]?.toLowerCase();
  if (!firstToken || firstToken.includes("=")) return undefined;
  return firstToken;
}

function mergeMethodVerdict(current: string, nextVal: string): string {
  if (nextVal === "fail") return "fail";
  if (current === "fail") return "fail";
  if (current === "none") return nextVal;
  return current;
}

export function evaluateAuthSummary(
  headers: ParsedRawHeaders,
  options?: { trustedAuthResultsServId?: string },
): {
  summary: EmailAuthSummary;
  cryptoPassed: boolean;
  explicitFailure: boolean;
  passingDomains: string[];
  passingDkimDomains: string[];
  passingSpfDomains: string[];
  passingDkimOrDmarcDomains: string[];
  passingSpfMailfroms: string[];
  allSpfMailfroms: string[];
} {
  // Prefer ONLY the topmost Authentication-Results header from the receiving MTA
  // (never ARC-Authentication-Results or secondary/forged headers).
  const allAuthResults = headers.getAll("authentication-results");
  const trustedServId = options?.trustedAuthResultsServId?.trim().toLowerCase();
  const selectedAuthResult = trustedServId
    ? allAuthResults.find((h) => extractAuthServId(h) === trustedServId)
    : allAuthResults[0];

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
  const passingDkimDomains = new Set<string>();
  const passingSpfDomains = new Set<string>();
  const passingDmarcHeaderFromDomains = new Set<string>();
  const passingDkimOrDmarcDomains = new Set<string>();
  const passingSpfMailfroms = new Set<string>();
  const allSpfMailfroms = new Set<string>();

  if (selectedAuthResult) {
    const clauses = selectedAuthResult.split(";");
    const startIdx = clauses[0]?.includes("=") ? 0 : 1;

    for (let i = startIdx; i < clauses.length; i += 1) {
      const clause = (clauses[i] ?? "").trim();
      if (!clause) continue;

      const spfVal = extractLeadingMethodResult(clause, "spf");
      if (spfVal) {
        spf = mergeMethodVerdict(spf, spfVal);

        for (const tok of extractRawTagTokens(
          clause,
          /\bsmtp\.mailfrom\s*=\s*"?<?([^\s;"<>]+)>?"?/gi,
        )) {
          const dom = tokenToDomain(tok);
          spfDomains.add(dom);
          const bare = tok.includes("@") ? extractBareEmailAddress(tok) : null;
          if (bare) allSpfMailfroms.add(bare);
          if (spfVal === "pass") {
            passingDomains.add(dom);
            passingSpfDomains.add(dom);
            if (bare) passingSpfMailfroms.add(bare);
          }
        }

        for (const tok of extractRawTagTokens(
          clause,
          /\bsmtp\.helo\s*=\s*"?([^\s;"]+)"?/gi,
        )) {
          const dom = tokenToDomain(tok);
          spfDomains.add(dom);
          if (spfVal === "pass") {
            passingDomains.add(dom);
            passingSpfDomains.add(dom);
          }
        }
        continue;
      }

      const dkimVal = extractLeadingMethodResult(clause, "dkim");
      if (dkimVal) {
        dkim = mergeMethodVerdict(dkim, dkimVal);
        for (const tok of extractRawTagTokens(
          clause,
          /\bheader\.d\s*=\s*"?([^\s;"]+)"?/gi,
        )) {
          const dom = tokenToDomain(tok);
          dkimDomains.add(dom);
          if (dkimVal === "pass") {
            passingDomains.add(dom);
            passingDkimDomains.add(dom);
            passingDkimOrDmarcDomains.add(dom);
          }
        }
        continue;
      }

      const dmarcVal = extractLeadingMethodResult(clause, "dmarc");
      if (dmarcVal) {
        dmarc = mergeMethodVerdict(dmarc, dmarcVal);
        for (const tok of extractRawTagTokens(
          clause,
          /\bheader\.from\s*=\s*"?([^\s;"]+)"?/gi,
        )) {
          const dom = tokenToDomain(tok);
          if (dmarcVal === "pass") {
            passingDmarcHeaderFromDomains.add(dom);
          }
        }
        continue;
      }

      const arcVal = extractLeadingMethodResult(clause, "arc");
      if (arcVal) {
        arc = mergeMethodVerdict(arc, arcVal);
      }
    }
  } else if (allAuthResults.length === 0 && !trustedServId && receivedSpf.length > 0) {
    // Only consider topmost Received-SPF when no Authentication-Results header exists
    const spfHeader = receivedSpf[0]!;
    const firstWord = /^([a-z]+)/i.exec(spfHeader.trim())?.[1]?.toLowerCase();
    if (firstWord) {
      spf = mergeMethodVerdict(spf, firstWord);
    }
    for (const tok of extractRawTagTokens(
      spfHeader,
      /\b(?:envelope-from|identity)\s*=\s*"?<?([^\s;>"]+)>?"?/gi,
    )) {
      const dom = tokenToDomain(tok);
      spfDomains.add(dom);
      const bare = tok.includes("@") ? extractBareEmailAddress(tok) : null;
      if (bare) allSpfMailfroms.add(bare);
      if (firstWord === "pass") {
        passingDomains.add(dom);
        passingSpfDomains.add(dom);
        if (bare) passingSpfMailfroms.add(bare);
      }
    }
  }

  if (dmarc === "pass" && (spf === "pass" || dkim === "pass")) {
    for (const dom of passingDmarcHeaderFromDomains) {
      passingDomains.add(dom);
      passingDkimOrDmarcDomains.add(dom);
    }
  }

  for (const dkimHeader of dkimSigs) {
    for (const tok of extractRawTagTokens(dkimHeader, /(?:^|[;\s])d\s*=\s*([^\s;]+)/gi)) {
      dkimDomains.add(tokenToDomain(tok));
    }
  }

  // Record ARC-Seal metadata for diagnostics ONLY; NEVER trust raw ARC-Seal cv=pass
  // as cryptographic proof or add ARC-Seal domains to passingDomains.
  for (const seal of arcSeals) {
    const cv = extractAuthTagValue(seal, "cv");
    if (cv) {
      if (cv === "fail") arcCv = "fail";
      else if (arcCv === "none") arcCv = cv;
    }
    for (const tok of extractRawTagTokens(seal, /(?:^|[;\s])d\s*=\s*([^\s;]+)/gi)) {
      arcDomains.add(tokenToDomain(tok));
    }
  }

  // Only arc=pass asserted by the receiving MTA's topmost Authentication-Results counts.
  // Diagnostic raw ARC-Seal cv=fail headers must not override passing receiving-MTA checks.
  const hasArcPass = arc === "pass";
  const hasExplicitFail =
    arc === "fail" ||
    ((spf === "fail" || dkim === "fail" || dmarc === "fail") && !hasArcPass);

  const cryptoPassed =
    !hasExplicitFail &&
    (dkim === "pass" || spf === "pass" || hasArcPass) &&
    passingDomains.size > 0;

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
    passingDkimDomains: [...passingDkimDomains],
    passingSpfDomains: [...passingSpfDomains],
    passingDkimOrDmarcDomains: [...passingDkimOrDmarcDomains],
    passingSpfMailfroms: [...passingSpfMailfroms],
    allSpfMailfroms: [...allSpfMailfroms],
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

function parseCafBounceEmail(
  rawAddress: string,
  forwardingDomain: string,
  addressToken?: string,
): { baseEmail: string; isExactTokenMatch: boolean } | null {
  const email = extractBareEmailAddress(rawAddress);
  if (!email) return null;
  const atIdx = email.indexOf("@");
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);

  const cafPrefix = "+caf_=";
  const cafIdx = local.indexOf(cafPrefix);
  if (cafIdx <= 0) return null;

  const baseLocal = local.slice(0, cafIdx);
  const encodedTarget = local.slice(cafIdx + cafPrefix.length);
  const expectedDomainSuffix = `=${forwardingDomain.toLowerCase()}`;
  const isExactTokenMatch = addressToken
    ? encodedTarget === `inbox+${addressToken.toLowerCase()}${expectedDomainSuffix}`
    : encodedTarget.startsWith("inbox+") && encodedTarget.endsWith(expectedDomainSuffix);

  return {
    baseEmail: `${baseLocal}@${domain}`,
    isExactTokenMatch,
  };
}

function parseSrsBounceEmail(rawAddress: string): { outerDomain: string; origEmail: string } | null {
  const email = extractBareEmailAddress(rawAddress);
  if (!email) return null;
  const atIdx = email.indexOf("@");
  const local = email.slice(0, atIdx).toLowerCase();
  const outerDomain = email.slice(atIdx + 1).toLowerCase();

  if (local.startsWith("srs0=")) {
    const parts = local.slice(5).split("=");
    if (parts.length < 4) return null;
    const [hash, timestamp, origDomain, ...origLocalParts] = parts;
    const origLocal = origLocalParts.join("=");
    if (!hash || !timestamp || !origDomain || !origDomain.includes(".") || !origLocal) {
      return null;
    }
    const candidate = extractBareEmailAddress(`${origLocal}@${origDomain}`);
    return candidate ? { outerDomain, origEmail: candidate } : null;
  }

  if (local.startsWith("srs1=")) {
    const rest = local.slice(5);
    const srs0Idx = rest.indexOf("=srs0=");
    const payload =
      srs0Idx >= 0
        ? rest.slice(srs0Idx + 6)
        : rest.includes("==")
          ? rest.slice(rest.indexOf("==") + 2)
          : "";
    if (!payload) return null;
    const innerParts = payload.split("=");
    if (innerParts.length < 4) return null;
    const [hash0, ts0, origDomain, ...origLocalParts] = innerParts;
    const origLocal = origLocalParts.join("=");
    if (!hash0 || !ts0 || !origDomain || !origDomain.includes(".") || !origLocal) {
      return null;
    }
    const candidate = extractBareEmailAddress(`${origLocal}@${origDomain}`);
    return candidate ? { outerDomain, origEmail: candidate } : null;
  }

  return null;
}

function detectProviderConfirmationSender(
  fromEmail: string | null,
  subject: string | undefined,
): EmailForwardingProvider | null {
  if (!fromEmail) return null;
  const entry = PROVIDER_CONFIRMATION_SENDERS.get(fromEmail.toLowerCase());
  if (!entry) return null;
  if (entry.requireForwardSubject && (!subject || !/forward/i.test(subject))) {
    return null;
  }
  return entry.provider;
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

const GOOGLE_UNVERIFIED_FORWARDING_SUFFIX = ".unverified-forwarding.1e100.net";
const DEFAULT_FCRDNS_TIMEOUT_MS = 2000;

function normalizeDnsHostname(host: string): string {
  return host.trim().replace(/\.+$/, "").toLowerCase();
}

function isGoogleUnverifiedForwardingHostname(host: string): boolean {
  const normalized = normalizeDnsHostname(host);
  return (
    normalized.endsWith(GOOGLE_UNVERIFIED_FORWARDING_SUFFIX) &&
    normalized.length > GOOGLE_UNVERIFIED_FORWARDING_SUFFIX.length
  );
}

function isParsedRawHeaders(
  value: Buffer | string | ParsedRawHeaders,
): value is ParsedRawHeaders {
  return (
    typeof value === "object" &&
    value !== null &&
    !Buffer.isBuffer(value) &&
    "getFirst" in value &&
    "getAll" in value
  );
}

export function extractGoogleUnverifiedForwardingCandidateIp(
  rawMimeOrHeaders: Buffer | string | ParsedRawHeaders,
  options: {
    verifiedAccountEmails: readonly string[];
    forwardingDomain?: string;
    addressToken?: string;
    trustedAuthResultsServId?: string;
  },
): string | null {
  const headers = isParsedRawHeaders(rawMimeOrHeaders)
    ? rawMimeOrHeaders
    : parseRawRfc5322Headers(rawMimeOrHeaders);

  const authEval = evaluateAuthSummary(headers, {
    trustedAuthResultsServId: options.trustedAuthResultsServId,
  });

  if (authEval.summary.spf !== "softfail" || authEval.explicitFailure) {
    return null;
  }

  const returnPathRaw = headers.getFirst("return-path");
  const returnPathEmail = returnPathRaw ? extractBareEmailAddress(returnPathRaw) : null;
  if (!returnPathEmail || !authEval.allSpfMailfroms.includes(returnPathEmail)) {
    return null;
  }

  const forwardingDomain = (options.forwardingDomain ?? "in.mnevie.com").toLowerCase();
  const caf = parseCafBounceEmail(returnPathEmail, forwardingDomain, options.addressToken);
  if (!caf || !caf.isExactTokenMatch) {
    return null;
  }

  const verifiedSet = new Set(options.verifiedAccountEmails.map((e) => e.trim().toLowerCase()));
  const verifiedList = [...verifiedSet];
  if (!verifiedSet.has(caf.baseEmail) && !isAliasOfVerifiedEmail(caf.baseEmail, verifiedList)) {
    return null;
  }

  // Inspect ONLY the topmost Received-SPF header from the receiving MTA.
  const topmostReceivedSpf = headers.getFirst("received-spf");
  if (!topmostReceivedSpf || !/^softfail\b/i.test(topmostReceivedSpf.trim())) {
    return null;
  }

  const envelopeFromTokens = extractRawTagTokens(
    topmostReceivedSpf,
    /\benvelope-from\s*=\s*"?<?([^\s;>"]+)>?"?/gi,
  );
  const envelopeFromEmail = envelopeFromTokens[0]
    ? extractBareEmailAddress(envelopeFromTokens[0])
    : null;
  if (envelopeFromEmail !== returnPathEmail) {
    return null;
  }

  const heloTokens = extractRawTagTokens(
    topmostReceivedSpf,
    /\bhelo\s*=\s*"?([^\s;"]+)"?/gi,
  );
  const heloHost = heloTokens[0];
  if (!heloHost || !isGoogleUnverifiedForwardingHostname(heloHost)) {
    return null;
  }

  const clientIpTokens = extractRawTagTokens(
    topmostReceivedSpf,
    /\bclient-ip\s*=\s*"?([^\s;"]+)"?/gi,
  );
  const clientIp = clientIpTokens[0]?.trim().toLowerCase();
  if (!clientIp || isIP(clientIp) === 0) {
    return null;
  }

  return clientIp;
}

export async function verifyGoogleUnverifiedForwardingIp(
  ip: string,
  deps?: {
    reverse?: (ip: string) => Promise<string[]>;
    resolve4?: (host: string) => Promise<string[]>;
    resolve6?: (host: string) => Promise<string[]>;
    timeoutMs?: number;
  },
): Promise<boolean> {
  const normalizedIp = ip.trim().toLowerCase();
  const ipVersion = isIP(normalizedIp);
  if (ipVersion === 0) {
    return false;
  }

  const reverseFn = deps?.reverse ?? dnsReverse;
  const resolveFn =
    ipVersion === 4 ? (deps?.resolve4 ?? dnsResolve4) : (deps?.resolve6 ?? dnsResolve6);
  const timeoutMs = deps?.timeoutMs ?? DEFAULT_FCRDNS_TIMEOUT_MS;

  const verifyPromise = (async (): Promise<boolean> => {
    const ptrHosts = await reverseFn(normalizedIp);
    const matchingHosts = ptrHosts
      .map(normalizeDnsHostname)
      .filter(isGoogleUnverifiedForwardingHostname);
    for (const host of matchingHosts) {
      const addresses = await resolveFn(host);
      if (addresses.some((addr) => addr.trim().toLowerCase() === normalizedIp)) {
        return true;
      }
    }
    return false;
  })();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), timeoutMs);
  });

  try {
    return await Promise.race([verifyPromise.catch(() => false), timeoutPromise]);
  } catch {
    return false;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export function evaluateD16Gate(
  rawMime: Buffer | string,
  options: {
    verifiedAccountEmails: readonly string[];
    forwardingDomain?: string;
    addressToken?: string;
    trustedAuthResultsServId?: string;
    verifiedGoogleUnverifiedForwardingIps?: ReadonlySet<string>;
  },
): D16GateResult {
  const headers = parseRawRfc5322Headers(rawMime);
  const forwardingDomain = (options.forwardingDomain ?? "in.mnevie.com").toLowerCase();
  const verifiedSet = new Set(options.verifiedAccountEmails.map((e) => e.trim().toLowerCase()));
  const verifiedList = [...verifiedSet];

  const fromEmail = extractBareEmailAddress(headers.getFirst("from") ?? "");
  const subject = headers.getFirst("subject");

  const authEval = evaluateAuthSummary(headers, {
    trustedAuthResultsServId: options.trustedAuthResultsServId,
  });
  const summary: EmailAuthSummary = { ...authEval.summary };

  const candidateUnverifiedIp = extractGoogleUnverifiedForwardingCandidateIp(headers, options);
  const isVerifiedGoogleUnverifiedForwarding =
    candidateUnverifiedIp !== null &&
    options.verifiedGoogleUnverifiedForwardingIps?.has(candidateUnverifiedIp) === true;

  // 1. Cryptographic authentication (including non-empty passingDomains) must pass before trusting any header
  if (!authEval.cryptoPassed && !(!authEval.explicitFailure && isVerifiedGoogleUnverifiedForwarding)) {
    const hadUnattributedPass =
      !authEval.explicitFailure &&
      (authEval.summary.dkim === "pass" ||
        authEval.summary.spf === "pass" ||
        authEval.summary.arc === "pass") &&
      authEval.passingDomains.length === 0;
    return {
      allowed: false,
      reason: authEval.explicitFailure || hadUnattributedPass ? "spoof" : "auth_failed",
      senderEmail: fromEmail ?? "unknown@invalid.local",
      authSummary: summary,
    };
  }

  // 2. Legitimate provider forwarding confirmations (Gmail / iCloud / M365) with aligned dkim/dmarc auth
  const confirmationProvider = detectProviderConfirmationSender(fromEmail, subject);
  if (confirmationProvider && fromEmail) {
    const providerDomain = fromEmail.slice(fromEmail.indexOf("@") + 1);
    const dkimOrDmarcAligned =
      (authEval.summary.dkim === "pass" || authEval.summary.dmarc === "pass") &&
      authEval.passingDkimOrDmarcDomains.some((d) => domainsAlign(providerDomain, d));
    if (!dkimOrDmarcAligned) {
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

  const returnPathRaw = headers.getFirst("return-path");
  const returnPathEmail = returnPathRaw ? extractBareEmailAddress(returnPathRaw) : null;
  const passingSpfMailfrom = authEval.passingSpfMailfroms[0] ?? null;

  const isAllowedMailboxForVerified = (
    mailboxEmail: string,
    targetVerifiedEmail: string,
  ): boolean => {
    if (mailboxEmail === targetVerifiedEmail) return true;
    const caf = parseCafBounceEmail(mailboxEmail, forwardingDomain, options.addressToken);
    if (caf && caf.isExactTokenMatch && caf.baseEmail === targetVerifiedEmail) {
      return true;
    }
    return false;
  };

  const isAlignedCustomDomainSrs = (
    srs: { outerDomain: string; origEmail: string },
    verifiedDomain: string,
    mailbox: string,
  ): boolean => {
    return (
      !isMultiTenantMailDomain(verifiedDomain) &&
      domainsAlign(verifiedDomain, srs.outerDomain) &&
      authEval.summary.spf === "pass" &&
      authEval.passingSpfDomains.some((d) => domainsAlign(srs.outerDomain, d)) &&
      (authEval.allSpfMailfroms.length === 0 || authEval.passingSpfMailfroms.includes(mailbox))
    );
  };

  const hasConflictingPlainMailbox = (targetVerifiedEmail: string): boolean => {
    const verifiedDomain = targetVerifiedEmail
      .slice(targetVerifiedEmail.indexOf("@") + 1)
      .toLowerCase();
    const envelopeEmails = new Set<string>(authEval.allSpfMailfroms);
    if (returnPathEmail) {
      envelopeEmails.add(returnPathEmail);
    }
    if (envelopeEmails.size === 0) {
      return false;
    }

    for (const mailbox of envelopeEmails) {
      if (isAllowedMailboxForVerified(mailbox, targetVerifiedEmail)) {
        continue;
      }
      const srs = parseSrsBounceEmail(mailbox);
      if (srs && isAlignedCustomDomainSrs(srs, verifiedDomain, mailbox)) {
        continue;
      }
      return true;
    }
    return false;
  };

  const explicitForwardingHeaders: Array<{ source: string; email: string }> = [];
  for (const raw of headers.getAll("resent-from")) {
    const email = extractBareEmailAddress(raw);
    if (email) explicitForwardingHeaders.push({ source: "resent-from", email });
  }
  for (const raw of headers.getAll("x-forwarded-for")) {
    for (const part of raw.split(/[\s,]+/)) {
      const email = extractBareEmailAddress(part);
      if (email && !email.endsWith(`@${forwardingDomain}`)) {
        explicitForwardingHeaders.push({ source: "x-forwarded-for", email });
      }
    }
  }
  for (const raw of headers.getAll("x-google-original-from")) {
    const email = extractBareEmailAddress(raw);
    if (email) explicitForwardingHeaders.push({ source: "x-google-original-from", email });
  }

  // 3A. Auto-forward Case A: Gmail/Workspace CAF bounce (Return-Path AND spf=pass smtp.mailfrom exact match,
  // or FCrDNS-verified *.unverified-forwarding.1e100.net Gmail relay with matching CAF Return-Path)
  const cafBounceMailbox =
    authEval.summary.spf === "pass" &&
    returnPathEmail !== null &&
    passingSpfMailfrom !== null &&
    returnPathEmail === passingSpfMailfrom
      ? passingSpfMailfrom
      : isVerifiedGoogleUnverifiedForwarding && returnPathEmail !== null
        ? returnPathEmail
        : null;
  const cafForwardingHeader =
    authEval.summary.spf === "pass"
      ? "return-path-caf"
      : "return-path-caf-unverified-forwarding";

  if (cafBounceMailbox !== null) {
    const caf = parseCafBounceEmail(
      cafBounceMailbox,
      forwardingDomain,
      options.addressToken,
    );
    if (caf && caf.isExactTokenMatch) {
      if (verifiedSet.has(caf.baseEmail)) {
        summary.forwardingHeaderUsed = cafForwardingHeader;
        return {
          allowed: true,
          kind: "verified_mail",
          forwardingMailbox: caf.baseEmail,
          fromEmail: fromEmail ?? caf.baseEmail,
          forwardingMode: "auto",
          authSummary: summary,
        };
      }
      if (isAliasOfVerifiedEmail(caf.baseEmail, verifiedList)) {
        summary.forwardingHeaderUsed = cafForwardingHeader;
        return {
          allowed: false,
          reason: "alias_mismatch",
          senderEmail: caf.baseEmail,
          authSummary: summary,
        };
      }
    }
  }

  // Reject unaligned SRS bounces claiming a verified (or alias) mailbox — NEVER trust
  // srs0=/srs1= from an arbitrary outer domain as proof of verifiedAccountEmails ownership.
  const srsEnvelopeCandidates = new Set<string>(authEval.allSpfMailfroms);
  if (returnPathEmail) {
    srsEnvelopeCandidates.add(returnPathEmail);
  }
  for (const envelopeCandidate of srsEnvelopeCandidates) {
    const srs = parseSrsBounceEmail(envelopeCandidate);
    if (!srs) continue;
    if (verifiedSet.has(srs.origEmail) || isAliasOfVerifiedEmail(srs.origEmail, verifiedList)) {
      const srsOrigDomain = srs.origEmail.slice(srs.origEmail.indexOf("@") + 1).toLowerCase();
      if (!isAlignedCustomDomainSrs(srs, srsOrigDomain, envelopeCandidate)) {
        return {
          allowed: false,
          reason: "spoof",
          senderEmail: fromEmail ?? srs.origEmail,
          authSummary: summary,
        };
      }
    }
  }

  // 3B. Direct envelope match: spf=pass smtp.mailfrom === verifiedEmail (and Return-Path matches if present)
  if (
    authEval.summary.spf === "pass" &&
    passingSpfMailfrom !== null &&
    (returnPathEmail === null || returnPathEmail === passingSpfMailfrom) &&
    verifiedSet.has(passingSpfMailfrom) &&
    !hasConflictingPlainMailbox(passingSpfMailfrom)
  ) {
    const hasAutoHeaderForMailbox = explicitForwardingHeaders.some(
      (h) => h.email === passingSpfMailfrom,
    );
    const isAutoForwarded =
      hasAutoHeaderForMailbox ||
      (fromEmail !== null && fromEmail !== passingSpfMailfrom);
    summary.forwardingHeaderUsed = isAutoForwarded ? "smtp-mailfrom" : "from";
    return {
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: passingSpfMailfrom,
      fromEmail: fromEmail ?? passingSpfMailfrom,
      forwardingMode: isAutoForwarded ? "auto" : "manual",
      authSummary: summary,
    };
  }

  // 3D. Auto-forward Case B3: Custom/corporate domains only (NEVER free multi-tenant domains)
  if (explicitForwardingHeaders.length > 0) {
    const chosen =
      explicitForwardingHeaders.find((c) => verifiedSet.has(c.email)) ??
      explicitForwardingHeaders[0]!;
    summary.forwardingHeaderUsed = chosen.source;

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

    const verifiedDomain = chosen.email.slice(chosen.email.indexOf("@") + 1);
    const alignedWithVerifiedDomain = authEval.passingDomains.some((d) =>
      domainsAlign(verifiedDomain, d),
    );
    if (
      isMultiTenantMailDomain(verifiedDomain) ||
      !alignedWithVerifiedDomain ||
      hasConflictingPlainMailbox(chosen.email)
    ) {
      return {
        allowed: false,
        reason: "spoof",
        senderEmail: fromEmail ?? chosen.email,
        authSummary: summary,
      };
    }

    return {
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: chosen.email,
      fromEmail: fromEmail ?? chosen.email,
      forwardingMode: "auto",
      authSummary: summary,
    };
  }

  // 4. Manual forward / direct mail (no auto-forward proof)
  if (returnPathEmail && isAliasOfVerifiedEmail(returnPathEmail, verifiedList)) {
    summary.forwardingHeaderUsed = "return-path";
    return {
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: returnPathEmail,
      authSummary: summary,
    };
  }
  if (passingSpfMailfrom && isAliasOfVerifiedEmail(passingSpfMailfrom, verifiedList)) {
    summary.forwardingHeaderUsed = "smtp-mailfrom";
    return {
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: passingSpfMailfrom,
      authSummary: summary,
    };
  }
  if (fromEmail && isAliasOfVerifiedEmail(fromEmail, verifiedList)) {
    summary.forwardingHeaderUsed = "from";
    return {
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: fromEmail,
      authSummary: summary,
    };
  }

  if (!fromEmail) {
    return {
      allowed: false,
      reason: "auth_failed",
      senderEmail: returnPathEmail ?? "unknown@invalid.local",
      authSummary: summary,
    };
  }

  summary.forwardingHeaderUsed = "from";

  if (!verifiedSet.has(fromEmail)) {
    return {
      allowed: false,
      reason: "foreign_sender",
      senderEmail: fromEmail,
      authSummary: summary,
    };
  }

  const verifiedDomain = fromEmail.slice(fromEmail.indexOf("@") + 1);
  const dmarcAligned =
    authEval.summary.dmarc === "pass" &&
    authEval.passingDomains.some((d) => domainsAlign(verifiedDomain, d));
  const dkimAligned =
    authEval.summary.dkim === "pass" &&
    authEval.passingDkimDomains.some((d) => domainsAlign(verifiedDomain, d));
  const spfAligned =
    authEval.summary.spf === "pass" &&
    authEval.passingSpfDomains.some((d) => domainsAlign(verifiedDomain, d));

  if (!(dmarcAligned || dkimAligned || spfAligned)) {
    return {
      allowed: false,
      reason: "spoof",
      senderEmail: fromEmail,
      authSummary: summary,
    };
  }

  if (hasConflictingPlainMailbox(fromEmail)) {
    return {
      allowed: false,
      reason: "spoof",
      senderEmail: fromEmail,
      authSummary: summary,
    };
  }

  return {
    allowed: true,
    kind: "verified_mail",
    forwardingMailbox: fromEmail,
    fromEmail,
    forwardingMode: "manual",
    authSummary: summary,
  };
}
