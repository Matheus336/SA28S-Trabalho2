import { useEffect, useRef, useState, type KeyboardEvent } from "react";

type Person = "Alice" | "Bob";
type MessageEnvelope = {
  version: 1;
  id: string;
  from: Person;
  to: Person;
  createdAt: string;
  certificate: {
    version: 1;
    subject: string;
    publicKeyPem: string;
    issuer: string;
    serialNumber: string;
    notBefore: string;
    notAfter: string;
    signature: string;
  };
  encryptedKey: string;
  iv: string;
  ciphertext: string;
  authTag: string;
  digest: string;
  signature: string;
};

type Receipt = {
  message: string;
  digest: string;
  sender: Person;
  recipient: Person;
};

type ResultState = "idle" | "success" | "error" | "pending";
type VerificationName = "certificate" | "signature" | "integrity";
type VerificationCheck = "valid" | "rejected" | "not_checked";
type VerificationStatus = VerificationCheck | "idle" | "pending";
type VerificationChecks = Record<VerificationName, VerificationStatus>;
type Result = {
  state: ResultState;
  verification: VerificationChecks;
  title: string;
  detail: string;
};
type ApiExchange = {
  method: string;
  path: string;
  request: string;
  response: string;
  status: number | null;
};
type TamperMode = "signature" | "certificate" | "ciphertext";
type TamperOptions = Record<TamperMode, boolean>;

const tamperOptions: Array<{
  mode: TamperMode;
  title: string;
  description: string;
}> = [
  {
    mode: "signature",
    title: "Alterar assinatura",
    description: "A assinatura não corresponderá ao pacote.",
  },
  {
    mode: "certificate",
    title: "Adulterar certificado",
    description: "A identidade do remetente será inválida.",
  },
  {
    mode: "ciphertext",
    title: "Alterar conteúdo",
    description: "O conteúdo cifrado será modificado.",
  },
];

const verificationLabels: Record<VerificationStatus, string> = {
  idle: "—",
  pending: "verificando",
  valid: "válido",
  rejected: "rejeitado",
  not_checked: "não verificado",
};

const verificationMarkers: Record<VerificationStatus, string> = {
  idle: "·",
  pending: "…",
  valid: "✓",
  rejected: "×",
  not_checked: "·",
};

function createVerificationChecks(
  status: VerificationStatus,
): VerificationChecks {
  return { certificate: status, signature: status, integrity: status };
}

function isVerificationChecks(
  value: unknown,
): value is Record<VerificationName, VerificationCheck> {
  if (typeof value !== "object" || value === null) return false;
  const checks = value as Record<string, unknown>;
  const isCheck = (check: unknown) =>
    check === "valid" || check === "rejected" || check === "not_checked";
  return (
    isCheck(checks.certificate) &&
    isCheck(checks.signature) &&
    isCheck(checks.integrity)
  );
}

class ApiRequestError extends Error {
  constructor(
    message: string,
    readonly code?: string,
    readonly verification?: Record<VerificationName, VerificationCheck>,
  ) {
    super(message);
    this.name = "ApiRequestError";
  }
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  onExchange?: (exchange: ApiExchange) => void,
): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const request = typeof init?.body === "string" ? init.body : "";
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: { "content-type": "application/json", ...init?.headers },
    });
  } catch (error) {
    onExchange?.({
      method,
      path,
      request,
      response: JSON.stringify(
        {
          error:
            error instanceof Error
              ? error.message
              : "Falha de conexão com a API.",
        },
        null,
        2,
      ),
      status: null,
    });
    throw error;
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch (error) {
    onExchange?.({
      method,
      path,
      request,
      response: JSON.stringify(
        {
          error:
            error instanceof Error
              ? error.message
              : "A API retornou uma resposta inválida.",
        },
        null,
        2,
      ),
      status: response.status,
    });
    throw error;
  }

  onExchange?.({
    method,
    path,
    request,
    response: JSON.stringify(payload, null, 2),
    status: response.status,
  });

  if (!response.ok) {
    const error = payload as {
      error?: string;
      code?: string;
      verification?: unknown;
    };
    throw new ApiRequestError(
      error.error ?? "Não foi possível processar a solicitação.",
      error.code,
      isVerificationChecks(error.verification) ? error.verification : undefined,
    );
  }
  return payload as T;
}

function App() {
  const [sender, setSender] = useState<Person>("Alice");
  const [recipient, setRecipient] = useState<Person>("Bob");
  const [message, setMessage] = useState("");
  const [envelope, setEnvelope] = useState<MessageEnvelope | null>(null);
  const [apiExchanges, setApiExchanges] = useState<ApiExchange[]>([]);
  const [sending, setSending] = useState(false);
  const [copied, setCopied] = useState(false);
  const [tampering, setTampering] = useState<TamperOptions>({
    signature: false,
    certificate: false,
    ciphertext: false,
  });
  const [result, setResult] = useState<Result>({
    state: "idle",
    verification: createVerificationChecks("idle"),
    title: "Aguardando mensagem",
    detail: "Envie uma mensagem para iniciar a verificação de segurança.",
  });

  const updateResult = (
    state: Exclude<ResultState, "idle">,
    title: string,
    detail: string,
    verification: VerificationChecks = result.verification,
  ) => {
    setResult({ state, verification, title, detail });
  };

  const sendMessage = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSending(true);
    setEnvelope(null);
    setApiExchanges([]);
    updateResult(
      "pending",
      "Protegendo e transmitindo",
      "Gerando e validando o pacote criptográfico.",
      createVerificationChecks("pending"),
    );

    try {
      const response = await requestJson<{ envelope: MessageEnvelope }>(
        "/api/messages",
        {
          method: "POST",
          body: JSON.stringify(
            { from: sender, to: recipient, message },
            null,
            2,
          ),
        },
        (exchange) => setApiExchanges((current) => [...current, exchange]),
      );
      const transmittedEnvelope = applyTampering(response.envelope, tampering);
      setEnvelope(transmittedEnvelope);

      await verifyEnvelope(transmittedEnvelope);
    } catch (error) {
      updateResult(
        "error",
        "Não foi possível enviar",
        error instanceof Error ? error.message : "Erro inesperado.",
        createVerificationChecks("idle"),
      );
    } finally {
      setSending(false);
    }
  };

  const verifyEnvelope = async (candidate: MessageEnvelope) => {
    updateResult(
      "pending",
      "Validando pacote",
      "Conferindo certificado, assinatura, descriptografia e hash.",
      createVerificationChecks("pending"),
    );
    try {
      const response = await requestJson<{ receipt: Receipt }>(
        "/api/messages/verify",
        {
          method: "POST",
          body: JSON.stringify(candidate, null, 2),
        },
        (exchange) => setApiExchanges((current) => [...current, exchange]),
      );
      updateResult(
        "success",
        `Mensagem entregue a ${response.receipt.recipient}`,
        `Mensagem recuperada por ${response.receipt.recipient}: “${response.receipt.message}”`,
        createVerificationChecks("valid"),
      );
    } catch (error) {
      const verification =
        error instanceof ApiRequestError && error.verification
          ? error.verification
          : createVerificationChecks("not_checked");
      updateResult(
        "error",
        "Envio adulterado: validação recusada",
        error instanceof Error ? error.message : "Erro inesperado.",
        verification,
      );
    }
  };

  const copyPacket = async () => {
    if (!envelope) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(envelope, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      updateResult(
        "error",
        "Falha ao copiar",
        "A área de transferência não está disponível neste navegador.",
      );
    }
  };

  const renderCheck = (name: VerificationName, label: string) => {
    const status = result.verification[name];
    return (
      <div key={name}>
        <span className={`check-mark check-${status}`}>
          {verificationMarkers[status]}
        </span>{" "}
        {label}{" "}
        <b className={`check-status check-status-${status}`}>
          {verificationLabels[status]}
        </b>
      </div>
    );
  };

  return (
    <div className="page-shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="Mensageria Segura início">
          <span className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none">
              <path
                d="M5 3.5h14A1.5 1.5 0 0 1 20.5 5v14a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 19V5A1.5 1.5 0 0 1 5 3.5Z"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinejoin="round"
              />
              <path
                d="M7 6.5h10v11H7z"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinejoin="round"
              />
              <circle
                cx="12"
                cy="12"
                r="2.2"
                stroke="currentColor"
                strokeWidth="1.5"
              />
              <path
                d="M12 8.5v1.3m3.5 2.2h-1.3M12 15.5v-1.3m-3.5-2.2h1.3"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
              />
            </svg>
          </span>
          <span>
            Sealed<span className="brand-light">Box Simulator</span>
          </span>
        </a>
        <div className="topbar-meta">
          <span className="live-dot" /> DEMONSTRAÇÃO LOCAL
        </div>
      </header>

      <main>
        <section className="intro">
          <h1>
            Simulador de troca de mensagens com
            <br />
            <span>criptografia.</span>
          </h1>
          <p>
            Confira a simulação de como Alice e Bob trocam mensagens com
            confidencialidade, integridade e autenticidade.
          </p>
        </section>

        <section className="workspace-grid">
          <article className="card compose-card">
            <div className="card-heading">
              <div>
                <div className="section-kicker">NOVA TRANSMISSÃO</div>
                <h2>Compor mensagem</h2>
              </div>
              <span className="secure-pill">
                <LockIcon /> Criptografia ativa
              </span>
            </div>

            <form onSubmit={sendMessage}>
              <div className="people-row">
                <div className="field-label person-field">
                  <span>REMETENTE</span>
                  <PersonPicker
                    id="sender-picker"
                    label="Remetente"
                    value={sender}
                    onChange={(nextSender) => {
                      setSender(nextSender);
                      setRecipient(nextSender === "Alice" ? "Bob" : "Alice");
                    }}
                  />
                </div>
                <div className="transfer-arrow" aria-hidden="true">
                  →
                </div>
                <div className="field-label person-field">
                  <span>DESTINATÁRIO</span>
                  <PersonPicker
                    id="recipient-picker"
                    label="Destinatário"
                    value={recipient}
                    onChange={setRecipient}
                  />
                </div>
              </div>

              <label className="field-label message-label" htmlFor="message">
                SUA MENSAGEM
              </label>
              <div className="textarea-wrap">
                <textarea
                  id="message"
                  name="message"
                  maxLength={4000}
                  placeholder="Escreva uma mensagem para a transmissão simulada..."
                  required
                  value={message}
                  onChange={(event) => setMessage(event.target.value)}
                />
                <span className="textarea-lock">
                  <LockIcon /> canal simulado
                </span>
              </div>
              <div className="form-footer">
                <span>Máximo de 4.000 caracteres</span>
              </div>
              <fieldset className="tamper-options" disabled={sending}>
                <legend>TESTAR ADULTERAÇÃO NO ENVIO</legend>
                {tamperOptions.map(({ mode, title, description }) => (
                  <label
                    className={`tamper-option${tampering[mode] ? " is-enabled" : ""}`}
                    key={mode}
                  >
                    <span className="tamper-option-copy">
                      <strong>{title}</strong>
                      <small>{description}</small>
                    </span>
                    <input
                      className="tamper-switch-input"
                      type="checkbox"
                      role="switch"
                      checked={tampering[mode]}
                      onChange={(event) =>
                        setTampering((current) => ({
                          ...current,
                          [mode]: event.target.checked,
                        }))
                      }
                    />
                    <span className="toggle-switch" aria-hidden="true" />
                  </label>
                ))}
              </fieldset>
              <button
                id="send-button"
                className="primary-button"
                type="submit"
                disabled={sending}
              >
                <SendIcon />{" "}
                {sending ? "Criptografando..." : "Criptografar e enviar"}{" "}
                <span className="button-arrow">↗</span>
              </button>
            </form>
          </article>

          <article className="card result-card">
            <div className="card-heading">
              <div>
                <div className="section-kicker">
                  CAIXA DE ENTRADA DE {recipient.toUpperCase()}
                </div>
                <h2>Recepção segura</h2>
              </div>
              <span className="inbox-icon">
                <InboxIcon />
              </span>
            </div>

            <div
              className="receipt-state"
              data-state={result.state}
              role="status"
              aria-live="polite"
            >
              <span className="receipt-icon">
                <ShieldIcon />
              </span>
              <div className="result-title">{result.title}</div>
              <p className="result-detail">{result.detail}</p>
              <div className="checks">
                {renderCheck("certificate", "Certificado do remetente")}
                {renderCheck("signature", "Assinatura digital")}
                {renderCheck("integrity", "Integridade SHA-256")}
              </div>
            </div>

            <div className="identity-note">
              <span className="identity-shield">✓</span>
              <span>
                <strong>Identidades verificadas</strong>
                <small>
                  Certificados simulados e assinados por uma AC local.
                </small>
              </span>
              <span className="verified-label">CONFIÁVEL</span>
            </div>
          </article>
        </section>

        <section className="packet-section">
          <div className="packet-grid">
            <div className="packet-column">
              <div className="packet-heading">
                <div>
                  <div className="section-kicker">O QUE VIAJA PELA REDE</div>
                  <h2>Pacote criptografado</h2>
                </div>
                <button
                  id="copy-packet"
                  className="copy-button"
                  type="button"
                  disabled={!envelope}
                  onClick={() => void copyPacket()}
                >
                  <CopyIcon /> {copied ? "Copiado" : "Copiar JSON"}
                </button>
              </div>
              <div className="packet-panel">
                <div className="code-topline">
                  <span>
                    <i />
                    <i />
                    <i />
                  </span>
                  <span>message-envelope.json</span>
                  <span className="encrypted-label">CONTEÚDO CIFRADO</span>
                </div>
                <pre>
                  {envelope
                    ? JSON.stringify(envelope, null, 2)
                    : "Envie uma mensagem para gerar o pacote criptográfico."}
                </pre>
              </div>
            </div>
            <div className="api-column">
              <div className="packet-heading">
                <div>
                  <div className="section-kicker">LOG DE REQUISIÇÕES</div>
                  <h2>Tráfego da API</h2>
                </div>
              </div>
              <div className="api-panel">
                <div className="code-topline">
                  <span>
                    <i />
                    <i />
                    <i />
                  </span>
                  <span>api-requests.log</span>
                  <span className="encrypted-label">
                    {apiExchanges.length}{" "}
                    {apiExchanges.length === 1 ? "CHAMADA" : "CHAMADAS"}
                  </span>
                </div>
                {apiExchanges.length === 0 ? (
                  <p className="api-empty">
                    As requisições e respostas da API aparecerão aqui após o
                    envio.
                  </p>
                ) : (
                  <div className="api-exchanges">
                    {apiExchanges.map((exchange, index) => (
                      <article
                        className="api-exchange"
                        key={`${exchange.method}-${exchange.path}-${index}`}
                      >
                        <div className="api-exchange-heading">
                          <strong>
                            {exchange.method} {exchange.path}
                          </strong>
                          <span
                            className={`api-status${exchange.status !== null && exchange.status < 400 ? " is-success" : " is-error"}`}
                          >
                            {exchange.status ?? "SEM RESPOSTA"}
                          </span>
                        </div>
                        <div className="api-pair">
                          <div>
                            <h3>REQUISIÇÃO</h3>
                            <pre>{exchange.request || "Sem corpo"}</pre>
                          </div>
                          <div>
                            <h3>RESPOSTA</h3>
                            <pre>{exchange.response}</pre>
                          </div>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}

function applyTampering(
  envelope: MessageEnvelope,
  options: TamperOptions,
): MessageEnvelope {
  const altered = structuredClone(envelope);

  if (options.signature) {
    altered.signature = `${altered.signature[0] === "A" ? "B" : "A"}${altered.signature.slice(1)}`;
  }
  if (options.certificate) {
    altered.certificate.subject =
      altered.certificate.subject === "Alice" ? "Bob" : "Alice";
  }
  if (options.ciphertext) {
    altered.ciphertext = `${altered.ciphertext[0] === "A" ? "B" : "A"}${altered.ciphertext.slice(1)}`;
  }
  return altered;
}

function PersonPicker({
  id,
  label,
  value,
  onChange,
}: {
  id: string;
  label: string;
  value: Person;
  onChange: (person: Person) => void;
}) {
  const [open, setOpen] = useState(false);
  const pickerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const people: Person[] = ["Alice", "Bob"];

  useEffect(() => {
    if (open) {
      optionRefs.current[people.indexOf(value)]?.focus();
    }
  }, [open, value]);

  useEffect(() => {
    if (!open) return;
    const closeOnOutsideClick = (event: PointerEvent) => {
      if (!pickerRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const closeOnEscape = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("pointerdown", closeOnOutsideClick);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOnOutsideClick);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  const handleOptionKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number,
  ) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const direction = event.key === "ArrowDown" ? 1 : -1;
      const nextIndex = (index + direction + people.length) % people.length;
      optionRefs.current[nextIndex]?.focus();
    } else if (event.key === "Tab") {
      setOpen(false);
    }
  };

  const selectPerson = (person: Person) => {
    onChange(person);
    setOpen(false);
    triggerRef.current?.focus();
  };

  return (
    <div className={`person-picker${open ? " is-open" : ""}`} ref={pickerRef}>
      <button
        aria-controls={`${id}-options`}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-label={`${label}: ${value}`}
        className="person-picker-trigger"
        id={id}
        onClick={() => setOpen((current) => !current)}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            setOpen(true);
          }
        }}
        ref={triggerRef}
        type="button"
      >
        <PersonAvatar person={value} />
        <span className="person-picker-value">{value}</span>
        <SelectChevron />
      </button>
      {open && (
        <div
          aria-label={label}
          className="person-picker-menu"
          id={`${id}-options`}
          role="listbox"
        >
          {people.map((person, index) => (
            <button
              aria-selected={person === value}
              className={`person-picker-option${person === value ? " is-selected" : ""}`}
              key={person}
              onClick={() => selectPerson(person)}
              onKeyDown={(event) => handleOptionKeyDown(event, index)}
              ref={(element) => {
                optionRefs.current[index] = element;
              }}
              role="option"
              tabIndex={person === value ? 0 : -1}
              type="button"
            >
              <PersonAvatar person={person} />
              <span>{person}</span>
              {person === value && (
                <span className="person-picker-check" aria-hidden="true">
                  ✓
                </span>
              )}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function PersonAvatar({ person }: { person: Person }) {
  return (
    <span
      aria-hidden="true"
      className={`avatar ${person === "Alice" ? "avatar-alice" : "avatar-bob"}`}
    >
      {person[0]}
    </span>
  );
}

function LockIcon() {
  return (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d="M4.5 7V5a3.5 3.5 0 0 1 7 0v2m-8 0h9v6h-9V7Z"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function SendIcon() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path
        d="M17 3 9 11m8-8-5 14-3-6-6-3 14-5Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function InboxIcon() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path
        d="M3 4.5h14v11H3v-11Zm0 7h4l1.5 2h3l1.5-2h4M6 7.5h8"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 3 4.5 6v5.5c0 4.3 3.2 7.8 7.5 9.5 4.3-1.7 7.5-5.2 7.5-9.5V6L12 3Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="m9 12 2 2 4-4"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function CopyIcon() {
  return (
    <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <rect
        x="5"
        y="5"
        width="8"
        height="9"
        rx="1.5"
        stroke="currentColor"
        strokeWidth="1.3"
      />
      <path
        d="M10.5 5V3.5A1.5 1.5 0 0 0 9 2H4.5A1.5 1.5 0 0 0 3 3.5v7A1.5 1.5 0 0 0 4.5 12H5"
        stroke="currentColor"
        strokeWidth="1.3"
      />
    </svg>
  );
}

function SelectChevron() {
  return (
    <span className="select-chevron" aria-hidden="true">
      <svg viewBox="0 0 16 16" fill="none">
        <path
          d="m4 6 4 4 4-4"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

export default App;
