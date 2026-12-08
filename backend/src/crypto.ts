import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  createSign,
  createVerify,
  generateKeyPairSync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  timingSafeEqual
} from "node:crypto";

export type Certificate = {
  version: 1;
  subject: string;
  publicKeyPem: string;
  issuer: string;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  signature: string;
};

export type MessageEnvelope = {
  version: 1;
  id: string;
  from: string;
  to: string;
  createdAt: string;
  certificate: Certificate;
  encryptedKey: string;
  iv: string;
  ciphertext: string;
  authTag: string;
  digest: string;
  signature: string;
};

type Identity = {
  name: "Alice" | "Bob";
  privateKeyPem: string;
  publicKeyPem: string;
  certificate: Certificate;
};

type Authority = {
  privateKeyPem: string;
  publicKeyPem: string;
};

export type DemoEnvironment = {
  identities: Record<"Alice" | "Bob", Identity>;
  authority: Authority;
};

export type VerificationCheck = "valid" | "rejected" | "not_checked";
export type VerificationReport = {
  certificate: VerificationCheck;
  signature: VerificationCheck;
  integrity: VerificationCheck;
};

export class MessageValidationError extends Error {
  readonly code: string;
  readonly verification?: VerificationReport;

  constructor(
    code: string,
    message: string,
    verification?: VerificationReport
  ) {
    super(message);
    this.code = code;
    this.verification = verification;
    this.name = "MessageValidationError";
  }
}

function stableCertificateFields(certificate: Omit<Certificate, "signature">): string {
  return JSON.stringify({
    version: certificate.version,
    subject: certificate.subject,
    publicKeyPem: certificate.publicKeyPem,
    issuer: certificate.issuer,
    serialNumber: certificate.serialNumber,
    notBefore: certificate.notBefore,
    notAfter: certificate.notAfter
  });
}

function stableEnvelopeFields(envelope: Omit<MessageEnvelope, "signature">): string {
  return JSON.stringify({
    version: envelope.version,
    id: envelope.id,
    from: envelope.from,
    to: envelope.to,
    createdAt: envelope.createdAt,
    certificate: envelope.certificate,
    encryptedKey: envelope.encryptedKey,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    authTag: envelope.authTag,
    digest: envelope.digest
  });
}

function issueCertificate(
  subject: string,
  publicKeyPem: string,
  authority: Authority
): Certificate {
  const now = new Date();
  const unsigned = {
    version: 1 as const,
    subject,
    publicKeyPem,
    issuer: "Autoridade Certificadora da demonstração",
    serialNumber: randomBytes(12).toString("hex"),
    notBefore: now.toISOString(),
    notAfter: new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString()
  };
  const signer = createSign("SHA256");
  signer.update(stableCertificateFields(unsigned));
  signer.end();
  return {
    ...unsigned,
    signature: signer.sign(authority.privateKeyPem, "base64")
  };
}

export function createDemoEnvironment(): DemoEnvironment {
  const authorityKeys = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  const authority = {
    privateKeyPem: authorityKeys.privateKey,
    publicKeyPem: authorityKeys.publicKey
  };

  const makeIdentity = (name: "Alice" | "Bob"): Identity => {
    const keys = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" }
    });
    return {
      name,
      privateKeyPem: keys.privateKey,
      publicKeyPem: keys.publicKey,
      certificate: issueCertificate(name, keys.publicKey, authority)
    };
  };

  return {
    identities: { Alice: makeIdentity("Alice"), Bob: makeIdentity("Bob") },
    authority
  };
}

function verifyCertificate(certificate: Certificate, environment: DemoEnvironment): void {
  if (
    certificate.version !== 1 ||
    certificate.issuer !== "Autoridade Certificadora da demonstração" ||
    !["Alice", "Bob"].includes(certificate.subject)
  ) {
    throw new MessageValidationError("CERTIFICATE_INVALID", "O certificado digital é inválido ou foi adulterado.");
  }

  const now = Date.now();
  if (
    !Number.isFinite(Date.parse(certificate.notBefore)) ||
    !Number.isFinite(Date.parse(certificate.notAfter)) ||
    now < Date.parse(certificate.notBefore) ||
    now > Date.parse(certificate.notAfter)
  ) {
    throw new MessageValidationError("CERTIFICATE_EXPIRED", "O certificado digital está fora do período de validade.");
  }

  try {
    createPublicKey(certificate.publicKeyPem);
    const verifier = createVerify("SHA256");
    verifier.update(stableCertificateFields(certificate));
    verifier.end();
    if (!verifier.verify(environment.authority.publicKeyPem, certificate.signature, "base64")) {
      throw new MessageValidationError("CERTIFICATE_INVALID", "O certificado digital é inválido ou foi adulterado.");
    }
  } catch (error) {
    if (error instanceof MessageValidationError) {
      throw error;
    }
    throw new MessageValidationError("CERTIFICATE_INVALID", "O certificado digital contém dados inválidos.");
  }
}

export function createEnvelope(
  environment: DemoEnvironment,
  from: "Alice" | "Bob",
  to: "Alice" | "Bob",
  message: string
): MessageEnvelope {
  if (from === to) {
    throw new MessageValidationError("INVALID_RECIPIENT", "Escolha um destinatário diferente do remetente.");
  }
  if (message.trim().length === 0 || message.length > 4000) {
    throw new MessageValidationError("INVALID_MESSAGE", "A mensagem deve ter entre 1 e 4000 caracteres.");
  }

  const sender = environment.identities[from];
  const recipient = environment.identities[to];
  const symmetricKey = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", symmetricKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(message, "utf8"),
    cipher.final()
  ]);
  const digest = createHash("sha256").update(message, "utf8").digest("hex");
  const unsigned: Omit<MessageEnvelope, "signature"> = {
    version: 1,
    id: randomBytes(12).toString("hex"),
    from,
    to,
    createdAt: new Date().toISOString(),
    certificate: sender.certificate,
    encryptedKey: publicEncrypt(
      {
        key: recipient.publicKeyPem,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256"
      },
      symmetricKey
    ).toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
    digest
  };
  const signer = createSign("SHA256");
  signer.update(stableEnvelopeFields(unsigned));
  signer.end();
  return {
    ...unsigned,
    signature: signer.sign(
      {
        key: createPrivateKey(sender.privateKeyPem),
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32
      },
      "base64"
    )
  };
}

function isCertificate(value: unknown): value is Certificate {
  if (typeof value !== "object" || value === null) return false;
  const item = value as Record<string, unknown>;
  return (
    item.version === 1 &&
    typeof item.subject === "string" &&
    typeof item.publicKeyPem === "string" &&
    typeof item.issuer === "string" &&
    typeof item.serialNumber === "string" &&
    typeof item.notBefore === "string" &&
    typeof item.notAfter === "string" &&
    typeof item.signature === "string"
  );
}

function isEnvelope(value: unknown): value is MessageEnvelope {
  if (typeof value !== "object" || value === null) return false;
  const item = value as Record<string, unknown>;
  return (
    item.version === 1 &&
    typeof item.id === "string" &&
    typeof item.from === "string" &&
    typeof item.to === "string" &&
    typeof item.createdAt === "string" &&
    isCertificate(item.certificate) &&
    typeof item.encryptedKey === "string" &&
    typeof item.iv === "string" &&
    typeof item.ciphertext === "string" &&
    typeof item.authTag === "string" &&
    typeof item.digest === "string" &&
    typeof item.signature === "string"
  );
}

function decodeBase64(value: string, field: string): Buffer {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new MessageValidationError("PACKAGE_INVALID", `O campo ${field} não contém Base64 válido.`);
  }
  return Buffer.from(value, "base64");
}

export function receiveEnvelope(
  environment: DemoEnvironment,
  input: unknown
): { message: string; digest: string; sender: string; recipient: string } {
  if (!isEnvelope(input)) {
    throw new MessageValidationError("PACKAGE_INVALID", "O pacote recebido está incompleto ou malformado.");
  }
  const envelope = input;
  if (
    (envelope.from !== "Alice" && envelope.from !== "Bob") ||
    (envelope.to !== "Alice" && envelope.to !== "Bob") ||
    envelope.from === envelope.to
  ) {
    throw new MessageValidationError("PACKAGE_INVALID", "O remetente ou destinatário do pacote é inválido.");
  }

  const verification: VerificationReport = {
    certificate: "not_checked",
    signature: "not_checked",
    integrity: "not_checked"
  };
  try {
    verifyCertificate(envelope.certificate, environment);
  } catch (error) {
    if (error instanceof MessageValidationError) {
      throw new MessageValidationError(error.code, error.message, {
        ...verification,
        certificate: "rejected"
      });
    }
    throw error;
  }
  verification.certificate = "valid";

  if (envelope.certificate.subject !== envelope.from) {
    throw new MessageValidationError(
      "CERTIFICATE_INVALID",
      "A identidade do certificado não corresponde ao remetente.",
      { ...verification, certificate: "rejected" }
    );
  }

  let signatureValid = false;
  try {
    const verifier = createVerify("SHA256");
    verifier.update(stableEnvelopeFields(envelope));
    verifier.end();
    signatureValid = verifier.verify(
      {
        key: envelope.certificate.publicKeyPem,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32
      },
      decodeBase64(envelope.signature, "assinatura")
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    throw new MessageValidationError(
      "SIGNATURE_INVALID",
      "A assinatura digital não corresponde ao pacote.",
      { ...verification, signature: "rejected" }
    );
  }
  verification.signature = "valid";

  try {
    const recipient = environment.identities[envelope.to];
    const symmetricKey = privateDecrypt(
      {
        key: recipient.privateKeyPem,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256"
      },
      decodeBase64(envelope.encryptedKey, "chave criptografada")
    );
    if (symmetricKey.length !== 32) {
      throw new Error("Invalid AES key length");
    }
    const decipher = createDecipheriv(
      "aes-256-gcm",
      symmetricKey,
      decodeBase64(envelope.iv, "vetor de inicialização")
    );
    decipher.setAuthTag(decodeBase64(envelope.authTag, "tag de autenticação"));
    const plaintext = Buffer.concat([
      decipher.update(decodeBase64(envelope.ciphertext, "conteúdo criptografado")),
      decipher.final()
    ]).toString("utf8");

    const actualDigest = createHash("sha256").update(plaintext, "utf8").digest();
    const expectedDigest = Buffer.from(envelope.digest, "hex");
    if (
      expectedDigest.length !== actualDigest.length ||
      !timingSafeEqual(actualDigest, expectedDigest)
    ) {
      throw new MessageValidationError("INTEGRITY_INVALID", "O hash SHA-256 não corresponde à mensagem.");
    }
    verification.integrity = "valid";
    return {
      message: plaintext,
      digest: actualDigest.toString("hex"),
      sender: envelope.from,
      recipient: envelope.to
    };
  } catch (error) {
    const failedVerification = { ...verification, integrity: "rejected" as const };
    if (error instanceof MessageValidationError) {
      throw new MessageValidationError(error.code, error.message, failedVerification);
    }
    throw new MessageValidationError(
      "DECRYPTION_FAILED",
      "Não foi possível descriptografar a mensagem: o conteúdo pode ter sido adulterado.",
      failedVerification
    );
  }
}
