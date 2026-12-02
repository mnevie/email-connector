export const SERVICE_NAME = "mnevie-email-connector";

export function getHealthStatus() {
  return { ok: true, status: "ok", service: SERVICE_NAME };
}
