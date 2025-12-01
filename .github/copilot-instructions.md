<!--
Guidance for AI coding agents working on this repository.
Keep this file concise (20–50 lines). Update when project structure changes.
-->

# Copilot instructions — opendevbot-kick

Purpose: Help AI agents be immediately productive editing this TypeScript Kick chatbot.

- Project entry points:
  - `package.json` defines scripts. Key scripts:
    - `npm run dev` → runs `ts-node src/index.ts` for iterative development.
    - `npm run build` → compiles TypeScript with `tsc` to produce `dist/index.js` (see `main`).
    - `npm run start` → runs the compiled app (`node .` / `dist/index.js`).
    - `npm run lint` → runs `eslint . --ext .ts`.

- First steps for exploration:
  - Open `package.json` (root) to verify scripts and `main` (already set to `dist/index.js`).
  - Inspect `src/index.ts` (convention used by `dev` script) and follow imports to discover modules.
  - Look for a `dist/` output and any `tsconfig.json` or ESLint configs to confirm compile/lint options.

- Architecture hints (discoverable from repo conventions):
  - This is a small TypeScript service that compiles to `dist/` and runs via `node .`.
  - The description indicates it integrates with the Kick API — search `src/` for HTTP clients, API keys, or web socket usage to locate integration points.

- Code-editing conventions for agents:
  - Prefer edits in `src/*.ts`; run `npm run dev` to test changes live via `ts-node`.
  - Required environment variables for local dev: see `.env.example` (`CLIENT_ID`, `CLIENT_SECRET`, `REDIRECT_URI`, `AUTHORIZE_URL`, `TOKEN_URL`, `PORT`). Example redirect URI used in this project: `http://localhost:3000/api/v1/oauth/callback`.
  - OAuth helpers are in `src/oauth.ts` and the example server is `src/index.ts` (callback route: `GET /api/v1/oauth/callback`). Note: the Kick OAuth host is `https://id.kick.com`; the default endpoints used in the example are `https://id.kick.com/oauth/authorize` and `https://id.kick.com/oauth/token`.
  - OAuth scopes: default scopes used by the example server are `user:read`, `channel:read`, `channel:write`, `chat:write`, `events:subscribe`, `moderation:ban`, `kicks:read`. You can override them with the `OAUTH_SCOPES` env var (space- or comma-separated).
  - Before changing top-level behavior, run `npm run build` and `npm run start` to validate the compiled output matches development runtime.
  - Run `npm run lint` after edits; match existing ESLint rules rather than reformatting code arbitrarily.

- Tests and CI:
  - There is no test harness configured (`test` script prints an error). Do not add test assumptions — if adding tests, also add a `test` script and a minimal runner.

- Pull request guidance for agents drafting changes:
  - Keep changes focused and small; update `package.json` scripts only when necessary.
  - When adding runtime secrets or keys, reference environment variable conventions (look for `.env` usage in `src/`) and do NOT hardcode secrets.

- Where to look for more context:
  - `src/` — primary TypeScript sources (look for `index.ts`).
  - `package.json` — build/dev/lint scripts (already authoritative).
  - Project root for `tsconfig.json`, `.eslintrc.*`, or `.env` files if present.

If any of the referenced files are missing or you want me to merge these instructions into an existing agent doc, tell me which files to prefer and I'll update accordingly.
