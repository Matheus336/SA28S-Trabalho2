import { Elysia, t } from "elysia";
import {
  createDemoEnvironment,
  createEnvelope,
  MessageValidationError,
  receiveEnvelope
} from "./crypto.ts";

const environment = createDemoEnvironment();
const port = Number(Bun.env.PORT ?? 3000);

const app = new Elysia()
  .onError(({ code, error, set }) => {
    if (error instanceof MessageValidationError) {
      set.status = 400;
      return {
        error: error.message,
        code: error.code,
        ...(error.verification ? { verification: error.verification } : {})
      };
    }
    if (code === "VALIDATION") {
      set.status = 400;
      return { error: "Os dados enviados são inválidos.", code: "VALIDATION" };
    }
    if (code === "NOT_FOUND") {
      set.status = 404;
      return { error: "Rota não encontrada.", code: "NOT_FOUND" };
    }
    console.error(error);
    set.status = 500;
    return { error: "Ocorreu um erro interno ao processar a solicitação.", code: "INTERNAL_ERROR" };
  })
  .get("/api/health", () => ({
    status: "ok",
    identities: ["Alice", "Bob"],
    cryptography: ["AES-256-GCM", "RSA-OAEP-SHA256", "RSA-PSS-SHA256", "SHA-256"]
  }))
  .post(
    "/api/messages",
    ({ body }) => ({
      envelope: createEnvelope(environment, body.from, body.to, body.message)
    }),
    {
      body: t.Object({
        from: t.Union([t.Literal("Alice"), t.Literal("Bob")]),
        to: t.Union([t.Literal("Alice"), t.Literal("Bob")]),
        message: t.String({ minLength: 1, maxLength: 4000 })
      })
    }
  )
  .post(
    "/api/messages/verify",
    ({ body }) => ({ receipt: receiveEnvelope(environment, body) }),
    { body: t.Unknown() }
  )
  .listen(port);

console.log(`Mensageria Segura disponível em http://localhost:${app.server?.port}`);
