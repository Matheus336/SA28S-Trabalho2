import { describe, expect, test } from "bun:test";
import {
  createDemoEnvironment,
  createEnvelope,
  MessageValidationError,
  receiveEnvelope
} from "../src/crypto.ts";

describe("secure message exchange", () => {
  test("encrypts, signs, verifies and decrypts a message", () => {
    const environment = createDemoEnvironment();
    const envelope = createEnvelope(environment, "Alice", "Bob", "Olá, Bob! 👋");

    expect(envelope.ciphertext).not.toContain("Olá, Bob!");
    expect(receiveEnvelope(environment, envelope)).toMatchObject({
      message: "Olá, Bob! 👋",
      sender: "Alice",
      recipient: "Bob"
    });
  });

  test("rejects a changed signature", () => {
    const environment = createDemoEnvironment();
    const envelope = createEnvelope(environment, "Alice", "Bob", "Mensagem confidencial");
    envelope.signature = `${envelope.signature[0] === "A" ? "B" : "A"}${envelope.signature.slice(1)}`;

    expect(() => receiveEnvelope(environment, envelope)).toThrow(
      expect.objectContaining({
        code: "SIGNATURE_INVALID",
        verification: expect.objectContaining({
          certificate: "valid",
          signature: "rejected",
          integrity: "not_checked"
        })
      })
    );
  });

  test("rejects a tampered certificate", () => {
    const environment = createDemoEnvironment();
    const envelope = createEnvelope(environment, "Alice", "Bob", "Mensagem confidencial");
    envelope.certificate.subject = "Bob";

    expect(() => receiveEnvelope(environment, envelope)).toThrow(
      expect.objectContaining({
        code: "CERTIFICATE_INVALID",
        verification: expect.objectContaining({
          certificate: "rejected",
          signature: "not_checked",
          integrity: "not_checked"
        })
      })
    );
  });

  test("rejects a changed encrypted payload", () => {
    const environment = createDemoEnvironment();
    const envelope = createEnvelope(environment, "Alice", "Bob", "Mensagem confidencial");
    envelope.ciphertext = `${envelope.ciphertext[0] === "A" ? "B" : "A"}${envelope.ciphertext.slice(1)}`;

    expect(() => receiveEnvelope(environment, envelope)).toThrow(
      expect.objectContaining({
        code: "SIGNATURE_INVALID",
        verification: expect.objectContaining({
          certificate: "valid",
          signature: "rejected",
          integrity: "not_checked"
        })
      })
    );
  });

  test("rejects sending to the same identity", () => {
    const environment = createDemoEnvironment();

    expect(() => createEnvelope(environment, "Alice", "Alice", "Oi")).toThrow(
      MessageValidationError
    );
  });
});
