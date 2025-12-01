# opendevbot-kick

### NOTE: This Project has been stopped and is no longer maintained as i do not have a public accessible url for webhooks

Small TypeScript service demonstrating Kick OAuth (authorization code + PKCE), token persistence per Kick user, webhook subscribe/receive/verify helpers, and local development tooling.

## Quick overview

- Contains an Express server in `src/index.ts` and OAuth helpers in `src/oauth.ts`.
- Tokens are saved to `src/auth/tokens/{userId}.token.json` after successful OAuth exchange.
- A debug proxy (`POST /debug/proxy`) forwards arbitrary requests to Kick with the saved token for diagnostics and returns the actual headers sent.
- Webhook callback verification uses HMAC-SHA256 and the `WEBHOOK_SECRET` env var.

## Prerequisites

- Node.js (16+ recommended)
- npm
- A public tunnel for local development (localtunnel, ngrok, etc.) to expose `http://localhost:3000` as a public callback URL.

## Environment

Create a `.env` or set environment variables in your shell. Important variables used by the app:

- `CLIENT_ID` — Kick application client id
- `CLIENT_SECRET` — Kick application client secret
- `REDIRECT_URI` — OAuth redirect URI (example: `http://localhost:3000/api/v1/oauth/callback`)
- `WEBHOOK_SECRET` — Shared secret used to verify inbound webhook signatures
- `AUTHORIZE_URL` / `TOKEN_URL` — (optional) override Kick OAuth endpoints
- `OAUTH_SCOPES` — space- or comma-separated list of scopes (defaults are set in code)
- `PORT` — server port (default `3000`)
- `WEBHOOK_CALLBACK_URL` — optional default callback URL used by subscription helpers
- `LOCALTUNNEL_SUBDOMAIN` or `TUNNEL_SUBDOMAIN` — optional requested subdomain for `localtunnel`

## Install & run (development)

```pwsh
# install
npm install

# run in dev mode (uses ts-node)

```

### Tunnel helpers

This project includes a helper script to run `localtunnel` and keep it open (`scripts/tunnel.js`).

- Start tunnel only:

```pwsh
npm run tunnel
# or request a subdomain (PowerShell):
$env:LOCALTUNNEL_SUBDOMAIN='major-hats-lose'; npm run tunnel
```

- Run both dev server + tunnel together (UNIX/macOS):

```pwsh
npm run dev:all
```

- Windows helper (starts tunnel detached then dev server):

```pwsh
npm run dev:win
```

> Note: `localtunnel` subdomain requests are best-effort — the provider may deny specific names. The script prints the actual public URL when it starts.

## Endpoints (summary)

- `GET /auth` — Start OAuth (PKCE + state redirect to Kick).
- `GET /api/v1/oauth/callback` — OAuth callback; exchanges code for token and saves `src/auth/tokens/{userId}.token.json`.

- `POST /webhooks/subscribe` — Subscribe to specific events using stored token (body: `{ id?, callback?, events? }`).
- `POST /webhooks/subscribe-all` — Convenience: subscribe to a curated full event list and persist returned subscriptions.
- `POST /webhooks/unsubscribe` — Unsubscribe a single subscription id (body: `{ id?, subscription_id }`).
- `POST /webhooks/unsubscribe-all` — Bulk-unsubscribe all persisted subscriptions for a user (body: `{ id? }`).
- `GET /webhooks/subscriptions/:id` — List persisted subscriptions for a user (reads `src/auth/subscriptions/{id}.json`).
- `POST /webhooks/callback` — Inbound webhook receiver (verifies `x-kick-signature` when `WEBHOOK_SECRET` is set).
- `POST /webhooks/test-send` — Send a signed test payload to a public callback URL.
- `POST /debug/proxy` — Forward arbitrary requests to Kick using stored token and return `sentHeaders` + provider response.

## Where tokens and subscriptions are stored

- Tokens: `src/auth/tokens/{userId}.token.json` (contains `access_token`, `refresh_token`, `expires_in`, `scope`, `savedAt`).
- Subscriptions (persisted): `src/auth/subscriptions/{userId}.json` (array of saved subscription objects returned by Kick).

## Common subscribe shape (documented)

Use this body when creating a subscription via the documented endpoint:

```json
{
  "broadcaster_user_id": "<broadcaster id>",
  "events": [{ "name": "chat.message.sent", "version": 1 }],
  "method": "webhook",
  "callback": "https://<your-tunnel>/webhooks/callback"
}
```

Use `POST /debug/proxy` to test the request with the stored token and inspect the headers Kick receives.

## Unsubscribe behavior

- Primary attempt: `DELETE https://api.kick.com/public/v1/events/subscriptions?id=<subscriptionId>`.
- Fallbacks: legacy POST-style endpoints are tried if the documented deletion returns an error. The helper collects provider responses for diagnostics.

## Testing webhooks locally

1. Start the server: `npm run dev` (or `npm run dev:all` to start tunnel + server).
2. Start a public tunnel (example with localtunnel):

```pwsh
npx localtunnel --port 3000
# note the returned public URL (e.g. https://my-tunnel.loca.lt)
```

3.Subscribe using the documented body and set `callback` to `https://<your-tunnel>/webhooks/callback`.
4.Use `POST /webhooks/test-send` to have the app sign and POST a sample payload to your callback.
5.Watch server logs and verify `x-kick-signature` handling in `POST /webhooks/callback`.

## Diagnostics and common issues

- If subscriptions return `404` or `400`, use `POST /debug/proxy` to inspect exact headers and body that were sent to Kick.
- Token refresh can fail with `403 Request blocked by security policy`. If you see provider reference ids in the response, re-authorize the app via `/auth` or contact Kick support with the reference id.
- Ensure your `CLIENT_ID`/`CLIENT_SECRET` match the app that owns the subscriptions — cross-app deletes can be blocked.

## Next steps / optional features

- The project persists subscriptions to `src/auth/subscriptions/{userId}.json`; use the provided endpoints to list and bulk-unsubscribe.
- Consider adding auto-refresh-and-retry logic to transparently refresh tokens on 401 responses.

## Where to look in the code

- `src/index.ts` — Express server, OAuth callback, webhook endpoints, subscription helpers and debug proxy.
- `src/oauth.ts` — PKCE helpers and token exchange/refresh helpers.
- `src/auth/tokens/` — persisted tokens.
- `src/auth/subscriptions/` — persisted subscriptions (created by `POST /webhooks/subscribe-all`).

## Quick recovery and maintenance

- To move subscriptions to a new tunnel: unsubscribe the existing subscription ids (bulk-unsubscribe), then re-subscribe using `POST /webhooks/subscribe-all` with the new `callback` URL.

## Support / contact

- When filing issues with Kick support, include provider response bodies and any `cf-ray` or provider reference ids from response headers to help their investigation.

---

If you want me to, I can:

- run bulk-unsubscribe and re-subscribe once you provide a public callback URL,
- or add extra safety prompts (preview → confirm) around bulk operations.
