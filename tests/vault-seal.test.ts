import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  GCM_NONCE_BYTES,
  GCM_TAG_BYTES,
  HKDF_INFO_ATTACHMENT,
  HKDF_INFO_PAYLOAD,
  computePublicKeyFingerprint,
  sealAttachmentWithRandomDek,
  sealPendingInboxPayload,
  VaultSealError,
} from "../src/vault-seal.js";

function unsealPayloadWithPrivateKey(params: {
  ciphertextB64: string;
  wrappedDek: string;
  ephemeralPublicKey?: string | null;
  nonce: string;
  encryptionAlgorithm: string;
  recipientPrivateKeyPem: string;
}): Record<string, unknown> {
  const privKey = crypto.createPrivateKey(params.recipientPrivateKeyPem);
  let dek: Buffer;
  if (params.encryptionAlgorithm.startsWith("rsa-oaep-256")) {
    dek = crypto.privateDecrypt(
      {
        key: privKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      Buffer.from(params.wrappedDek, "base64"),
    );
  } else {
    const parsed = JSON.parse(Buffer.from(params.wrappedDek, "base64").toString("utf8")) as {
      epk?: string;
      iv: string;
      ct: string;
    };
    const ephPem = params.ephemeralPublicKey ?? parsed.epk;
    if (!ephPem) throw new Error("Missing ephemeral key");
    const shared = crypto.diffieHellman({
      privateKey: privKey,
      publicKey: crypto.createPublicKey(ephPem),
    });
    const kek = Buffer.from(
      crypto.hkdfSync("sha256", shared, Buffer.alloc(0), HKDF_INFO_PAYLOAD, 32),
    );
    const ctWithTag = Buffer.from(parsed.ct, "base64");
    const ct = ctWithTag.subarray(0, ctWithTag.length - GCM_TAG_BYTES);
    const tag = ctWithTag.subarray(ctWithTag.length - GCM_TAG_BYTES);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      kek,
      Buffer.from(parsed.iv, "base64"),
    );
    decipher.setAuthTag(tag);
    dek = Buffer.concat([decipher.update(ct), decipher.final()]);
  }

  const combined = Buffer.from(params.ciphertextB64, "base64");
  const ct = combined.subarray(0, combined.length - GCM_TAG_BYTES);
  const tag = combined.subarray(combined.length - GCM_TAG_BYTES);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    dek,
    Buffer.from(params.nonce, "base64"),
  );
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8")) as Record<
    string,
    unknown
  >;
}

function unsealAttachmentWithPrivateKey(params: {
  ciphertext: Buffer;
  nonce: string;
  wrappedObjectKey: string;
  keyWrapAlgorithm: string;
  recipientPrivateKeyPem: string;
}): Buffer {
  const privKey = crypto.createPrivateKey(params.recipientPrivateKeyPem);
  let dek: Buffer;
  if (params.keyWrapAlgorithm.startsWith("rsa-oaep-256")) {
    dek = crypto.privateDecrypt(
      {
        key: privKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      Buffer.from(params.wrappedObjectKey, "base64"),
    );
  } else {
    const parsed = JSON.parse(
      Buffer.from(params.wrappedObjectKey, "base64").toString("utf8"),
    ) as { epk: string; iv: string; ct: string };
    const shared = crypto.diffieHellman({
      privateKey: privKey,
      publicKey: crypto.createPublicKey(parsed.epk),
    });
    const kek = Buffer.from(
      crypto.hkdfSync("sha256", shared, Buffer.alloc(0), HKDF_INFO_ATTACHMENT, 32),
    );
    const ctWithTag = Buffer.from(parsed.ct, "base64");
    const ct = ctWithTag.subarray(0, ctWithTag.length - GCM_TAG_BYTES);
    const tag = ctWithTag.subarray(ctWithTag.length - GCM_TAG_BYTES);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      kek,
      Buffer.from(parsed.iv, "base64"),
    );
    decipher.setAuthTag(tag);
    dek = Buffer.concat([decipher.update(ct), decipher.final()]);
  }

  const ct = params.ciphertext.subarray(0, params.ciphertext.length - GCM_TAG_BYTES);
  const tag = params.ciphertext.subarray(params.ciphertext.length - GCM_TAG_BYTES);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    dek,
    Buffer.from(params.nonce, "base64"),
  );
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

describe("vault-seal seal_v1 compatibility (MNE-673)", () => {
  it("seals and unseals payload & .ics/PDF attachments for X25519 (PEM, base64-PEM, and base64-SPKI-DER)", () => {
    const kp = crypto.generateKeyPairSync("x25519");
    const pubPem = kp.publicKey.export({ type: "spki", format: "pem" }).toString();
    const pubDerB64 = kp.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const pubPemB64 = Buffer.from(pubPem, "utf8").toString("base64");
    const privPem = kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const expectedFp = computePublicKeyFingerprint(pubPem);
    expect(computePublicKeyFingerprint(pubDerB64)).toBe(expectedFp);
    expect(computePublicKeyFingerprint(pubPemB64)).toBe(expectedFp);

    const payload = {
      subject: "Dentist Appointment",
      textBody: "Thursday at 2pm",
      headers: { from: ["clinic@example.org"] },
    };
    const sealed = sealPendingInboxPayload({
      payload,
      recipientPublicKey: pubDerB64,
    });

    expect(sealed.encryptionAlgorithm).toBe("x25519-hkdf-sha256-aes-256-gcm");
    expect(sealed.recipientKeyFingerprint).toBe(expectedFp);
    expect(Buffer.from(sealed.nonce, "base64")).toHaveLength(GCM_NONCE_BYTES);
    expect(
      crypto
        .createHash("sha256")
        .update(Buffer.from(sealed.ciphertextB64, "base64"))
        .digest("hex"),
    ).toBe(sealed.payloadSha256);

    const wrappedObj = JSON.parse(
      Buffer.from(sealed.wrappedDek, "base64").toString("utf8"),
    ) as { epk: string; iv: string; ct: string };
    expect(wrappedObj.epk).toBe(sealed.ephemeralPublicKey);
    expect(Buffer.from(wrappedObj.iv, "base64")).toHaveLength(GCM_NONCE_BYTES);

    const unsealed = unsealPayloadWithPrivateKey({
      ...sealed,
      recipientPrivateKeyPem: privPem,
    });
    expect(unsealed).toEqual(payload);

    const icsBytes = Buffer.from(
      "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Dentist\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
      "utf8",
    );
    const sealedAtt = sealAttachmentWithRandomDek({
      plaintext: icsBytes,
      mimeType: "text/calendar",
      recipientPublicKey: pubPemB64,
    });
    expect(sealedAtt.keyWrapAlgorithm).toBe("x25519-hkdf-sha256-aes-256-gcm");
    expect(sealedAtt.byteLength).toBe(icsBytes.byteLength + GCM_TAG_BYTES);

    const unsealedAtt = unsealAttachmentWithPrivateKey({
      ciphertext: sealedAtt.ciphertext,
      nonce: sealedAtt.nonce,
      wrappedObjectKey: sealedAtt.wrappedObjectKey,
      keyWrapAlgorithm: sealedAtt.keyWrapAlgorithm,
      recipientPrivateKeyPem: privPem,
    });
    expect(unsealedAtt.equals(icsBytes)).toBe(true);
  });

  it("supports EC P-256 and RSA-OAEP-256 vault inbox public keys and rejects malformed keys", () => {
    const ecKp = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const ecPub = ecKp.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const ecPriv = ecKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const sealedEc = sealPendingInboxPayload({
      payload: { msg: "p256-test" },
      recipientPublicKey: ecPub,
    });
    expect(sealedEc.encryptionAlgorithm).toBe("ecdh-p256-hkdf-sha256-aes-256-gcm");
    expect(
      unsealPayloadWithPrivateKey({ ...sealedEc, recipientPrivateKeyPem: ecPriv }),
    ).toEqual({ msg: "p256-test" });

    const rsaKp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPub = rsaKp.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const rsaPriv = rsaKp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const sealedRsa = sealPendingInboxPayload({
      payload: { msg: "rsa-test" },
      recipientPublicKey: rsaPub,
    });
    expect(sealedRsa.encryptionAlgorithm).toBe("rsa-oaep-256-aes-256-gcm");
    expect(sealedRsa.ephemeralPublicKey).toBeNull();
    expect(
      unsealPayloadWithPrivateKey({ ...sealedRsa, recipientPrivateKeyPem: rsaPriv }),
    ).toEqual({ msg: "rsa-test" });

    const sealedRsaAtt = sealAttachmentWithRandomDek({
      plaintext: Buffer.from("pdf-bytes"),
      mimeType: "application/pdf",
      recipientPublicKey: rsaPub,
    });
    expect(
      unsealAttachmentWithPrivateKey({
        ciphertext: sealedRsaAtt.ciphertext,
        nonce: sealedRsaAtt.nonce,
        wrappedObjectKey: sealedRsaAtt.wrappedObjectKey,
        keyWrapAlgorithm: sealedRsaAtt.keyWrapAlgorithm,
        recipientPrivateKeyPem: rsaPriv,
      }).toString("utf8"),
    ).toBe("pdf-bytes");

    expect(() =>
      sealPendingInboxPayload({ payload: { x: 1 }, recipientPublicKey: "not-a-valid-key" }),
    ).toThrowError(VaultSealError);
  });
});
