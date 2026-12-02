import { describe, expect, it } from "vitest";
import { getHealthStatus } from "../src/index.js";

describe("bootstrap smoke", () => {
  it("reports service health metadata", () => {
    expect(getHealthStatus()).toEqual({
      ok: true,
      status: "ok",
      service: "mnevie-email-connector",
    });
  });
});
