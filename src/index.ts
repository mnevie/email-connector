import { fileURLToPath } from "node:url";
import { loadConfig } from "./config.js";
import { createEmailConnectorServer, getHealthStatus } from "./server.js";

export { getHealthStatus };
export { loadConfig } from "./config.js";
export { createEmailConnectorServer, createEmailConnectorHttpHandler } from "./server.js";
export { processInboundResendEmail } from "./pipeline.js";
export { evaluateD16Gate, parseRawRfc5322Headers } from "./d16-gate.js";
export { extractForwardingConfirmation } from "./confirmations.js";
export { evaluateEmailPrefilter } from "./prefilter.js";
export {
  buildEmailIngestEvent,
  parseEmailMime,
  extractManualForwardUserNote,
  stripQuotedReplyHistory,
  computeThreadExternalId,
  htmlToPlainText,
} from "./mime-processor.js";
export { verifySvixWebhookSignature, signSvixWebhook } from "./svix.js";
export { ResendReceivingClient } from "./resend-client.js";
export { ControlPlaneClient } from "./control-plane.js";
export {
  VaultSealError,
  buildSealedEmailPendingInboxItem,
  computePublicKeyFingerprint,
  parseInboxPublicKey,
  sealAttachmentWithRandomDek,
  sealPendingInboxPayload,
} from "./vault-seal.js";

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const config = loadConfig();
  const server = createEmailConnectorServer({ config });
  server.listen(config.port, config.host, () => {
    console.log(
      JSON.stringify({
        event: "email_connector.listening",
        service: "mnevie-email-connector",
        host: config.host,
        port: config.port,
        forwardingDomain: config.forwardingDomain,
        webhookSecretConfigured: Boolean(config.resendWebhookSecret),
        resendApiKeyConfigured: Boolean(config.resendApiKey),
      }),
    );
  });

  const shutdown = (signal: string) => {
    console.log(JSON.stringify({ event: "email_connector.shutdown", signal }));
    server.close(() => {
      process.exit(0);
    });
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}
