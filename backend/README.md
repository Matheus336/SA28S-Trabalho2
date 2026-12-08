# Mensageria Segura

## Desenvolvimento

Use dois terminais, ambos iniciados na pasta `SA28S`.

Terminal 1 — backend:

```bash
cd backend
bun install
bun run dev
```

Terminal 2 — frontend:

```bash
cd frontend
bun install
bun run dev
```

Abra http://localhost:5173. O Vite encaminha as chamadas `/api` ao Elysia em http://localhost:3000.
No formulário, ative uma ou mais opções de adulteração acima do botão de envio para testar a rejeição da assinatura, do certificado ou do conteúdo.

## Build do frontend

O build do React fica somente em `frontend/dist/`, sem ser copiado para o backend:

```bash
cd frontend
bun run build
bun run preview
```

O backend continua sendo executado separadamente na porta 3000 e expõe apenas a API.

## Validação

Na pasta `backend`, execute `bun run typecheck` e `bun test`.
Na pasta `frontend`, execute `bun run typecheck`.

O frontend React está em `frontend/`; a API, a implementação criptográfica e os testes estão em `backend/`. O Elysia não serve nem contém arquivos do frontend.
