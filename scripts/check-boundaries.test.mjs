import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { checkBoundaries, ROOT } from "./check-boundaries.mjs";

function makeTempRepo() {
  const dir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-email-boundary-"));
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify(
      {
        name: "@mnevie/email-connector",
        version: "0.1.0",
        type: "module",
        dependencies: {
          "@mnevie/ingestion-protocol": "0.2.0",
          "@mnevie/ingestion-client": "0.2.0",
        },
      },
      null,
      2,
    ),
  );
  fs.writeFileSync(
    path.join(dir, "src/index.ts"),
    'import { INGESTION_SCHEMA_VERSION } from "@mnevie/ingestion-protocol";\nexport const v = INGESTION_SCHEMA_VERSION;\n',
  );
  return dir;
}

test("clean repository passes boundary checks", () => {
  const result = checkBoundaries(ROOT);
  assert.ok(result.packageFilesChecked >= 1);
  assert.ok(result.sourceFilesChecked >= 1);
});

test("rejects Baileys, desktop, DB, and LLM packages", (t) => {
  const dir = makeTempRepo();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const badTransportPkg = ["@whiskeysockets", "baileys"].join("/");
  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify(
      {
        name: "@mnevie/email-connector",
        version: "0.1.0",
        dependencies: { [badTransportPkg]: "7.0.0-rc14" },
      },
      null,
      2,
    ),
  );
  assert.throws(() => checkBoundaries(dir), /Forbidden WhatsApp\/Baileys dependency/);

  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "@mnevie/email-connector", version: "0.1.0", dependencies: { pg: "8.13.0" } }, null, 2),
  );
  assert.throws(() => checkBoundaries(dir), /Forbidden desktop\/DB\/LLM dependency/);

  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "@mnevie/email-connector", version: "0.1.0" }, null, 2),
  );
  fs.writeFileSync(
    path.join(dir, "src/bad.ts"),
    ["import OpenAI from \"", "openai", "\";\nexport const o = OpenAI;\n"].join(""),
  );
  assert.throws(() => checkBoundaries(dir), /Forbidden desktop\/DB\/LLM dependency/);
});

test("rejects private @mnevie imports, internal hosts, GCP IDs, secrets, and PII while allowing GCP metadata endpoint", (t) => {
  const dir = makeTempRepo();
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  fs.writeFileSync(
    path.join(dir, "src/meta.ts"),
    'export const META_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";\n',
  );
  assert.doesNotThrow(() => checkBoundaries(dir));
  fs.unlinkSync(path.join(dir, "src/meta.ts"));

  const privatePkg = ["@mnevie", "db"].join("/");
  fs.writeFileSync(
    path.join(dir, "src/private.ts"),
    `import { db } from "${privatePkg}";\nexport const x = db;\n`,
  );
  assert.throws(() => checkBoundaries(dir), /Forbidden private @mnevie package/);
  fs.unlinkSync(path.join(dir, "src/private.ts"));

  fs.writeFileSync(
    path.join(dir, "src/internal.ts"),
    `export const url = "http://api.${["mnevie", "internal"].join(".")}";\n`,
  );
  assert.throws(() => checkBoundaries(dir), /internal mnevie host/);
  fs.unlinkSync(path.join(dir, "src/internal.ts"));

  fs.writeFileSync(
    path.join(dir, "src/gcp.ts"),
    `export const proj = "${["mnevie-prod", "d9e7"].join("-")}";\n`,
  );
  assert.throws(() => checkBoundaries(dir), /hardcoded GCP project ID/);
  fs.unlinkSync(path.join(dir, "src/gcp.ts"));

  fs.writeFileSync(
    path.join(dir, "src/secret.ts"),
    `export const s = "${["whsec", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].join("_")}";\n`,
  );
  assert.throws(() => checkBoundaries(dir), /provider token secret/);
  fs.unlinkSync(path.join(dir, "src/secret.ts"));

  fs.writeFileSync(
    path.join(dir, "src/pii.ts"),
    `export const email = "alice@${["gmail", "com"].join(".")}";\n`,
  );
  assert.throws(() => checkBoundaries(dir), /personal email PII/);
});
