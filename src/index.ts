import express from "express";
import dotenv from "dotenv";
import fs from "fs/promises";
import crypto from 'crypto';
import axios from 'axios';
import path from "path";
import { buildAuthorizeUrl, exchangeCodeForToken, refreshAccessToken } from "./oauth";

dotenv.config();

const app = express();
// Capture raw body for webhook signature verification
app.use(express.json({
  verify: (req: any, _res, buf) => {
    req.rawBody = buf;
  },
}));
// Token persistence directory (save under `src/auth/tokens`)
const TOKENS_DIR = path.join(__dirname, "auth", "tokens");
const SUBSCRIPTIONS_DIR = path.join(__dirname, 'auth', 'subscriptions');

// Temporary in-memory store of OAuth `state` values to validate callbacks.
// Key: state string, Value: { ts, codeVerifier }
type PendingState = { ts: number; codeVerifier: string };
const pendingStates = new Map<string, PendingState>();
const STATE_TTL_MS = 1000 * 60 * 10; // 10 minutes

function generateState(): string {
  return crypto.randomBytes(16).toString('hex');
}

function generateCodeVerifier(): string {
  // produce a URL-safe base64 string between 43 and 128 chars
  const b = crypto.randomBytes(48); // 64 base64 -> ~64 chars
  return b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function codeChallengeFromVerifier(verifier: string): string {
  const hash = crypto.createHash('sha256').update(verifier).digest();
  return hash.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function cleanupStates() {
  const now = Date.now();
  for (const [k, v] of pendingStates.entries()) {
    if (now - v.ts > STATE_TTL_MS) pendingStates.delete(k);
  }
}

// Simple in-memory pointer to the latest token id
let latestTokenId: string | null = null;

async function ensureTokensDir() {
  await fs.mkdir(TOKENS_DIR, { recursive: true });
  await fs.mkdir(SUBSCRIPTIONS_DIR, { recursive: true });
}

async function saveSubscriptionsForUser(userId: string, subs: any[]) {
  const file = path.join(SUBSCRIPTIONS_DIR, `${userId}.json`);
  let existing: any[] = [];
  try {
    const raw = await fs.readFile(file, { encoding: 'utf8' });
    existing = JSON.parse(raw);
    if (!Array.isArray(existing)) existing = [];
  } catch {
    existing = [];
  }
  // Merge by subscription id when possible
  const byId = new Map<string, any>();
  for (const e of existing) {
    if (e && e.subscription_id) byId.set(String(e.subscription_id), e);
    else if (e && e.id) byId.set(String(e.id), e);
    else byId.set(JSON.stringify(e), e);
  }
  for (const s of subs) {
    if (!s) continue;
    if (s.subscription_id) byId.set(String(s.subscription_id), s);
    else if (s.id) byId.set(String(s.id), s);
    else byId.set(JSON.stringify(s), s);
  }
  const merged = Array.from(byId.values());
  await fs.writeFile(file, JSON.stringify(merged, null, 2), { encoding: 'utf8' });
  return merged;
}

async function readSubscriptionsForUser(userId: string) {
  const file = path.join(SUBSCRIPTIONS_DIR, `${userId}.json`);
  try {
    const raw = await fs.readFile(file, { encoding: 'utf8' });
    const data = JSON.parse(raw);
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}


// NOTE: OAuth2.1 token responses do not include user id — we fetch it from Kick API below.

async function fetchKickUserIdFromApi(accessToken: string): Promise<string | null> {
  try {
    const res = await axios.get('https://api.kick.com/public/v1/users', {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: '*/*' },
    });
    // Response shape (example): { data: [ { user_id: 123, ... } ], message: 'text' }
    const userId = res.data && Array.isArray(res.data.data) && res.data.data[0] && res.data.data[0].user_id;
    if (userId) return String(userId);
    return null;
  } catch {
    return null;
  }
}

async function fetchChannelsFromApi(accessToken: string) {
  const res = await axios.get('https://api.kick.com/public/v1/channels', {
    headers: { Authorization: `Bearer ${accessToken}`, Accept: '*/*' },
  });
  return res.data;
}

// Webhook helpers: subscribe/unsubscribe via Kick API
async function kickSubscribeEvents(accessToken: string, callbackUrl: string, events: string[] = [], userId?: string) {
  const candidates = ['https://api.kick.com/public/v1/events/subscriptions']

  // Normalize events into the plain shape Kick expects for the documented API: array of { name, version }
  const eventsPlain = (events || []).map((ev) => {
    if (!ev) return null;
    if (typeof ev === 'string') return { name: ev, version: 1 };
    return { name: (ev as any).name, version: (ev as any).version ?? 1 };
  }).filter(Boolean as any);

  // Candidate request body shapes to try against the documented endpoint first.
  // Kick docs show the non-enveloped top-level shape with `method` at top-level.
  const candidateBodies: any[] = [];
  if (userId && !Number.isNaN(Number(userId))) {
    // Primary documented shape (non-enveloped) with numeric broadcaster_user_id
    candidateBodies.push({ broadcaster_user_id: Number(userId), events: eventsPlain, method: 'webhook', callback: callbackUrl });
  }
  // Documented shape without explicit broadcaster_user_id (server may infer from user token)
  candidateBodies.push({ events: eventsPlain, method: 'webhook', callback: callbackUrl });

  // Also support enveloped variants (some examples use an envelope)
  if (userId && !Number.isNaN(Number(userId))) {
    candidateBodies.push({ data: [{ broadcaster_user_id: Number(userId), events: eventsPlain, method: 'webhook', callback: callbackUrl }] });
  }
  candidateBodies.push({ data: [{ events: eventsPlain, method: 'webhook', callback: callbackUrl }] });

  // Finally, try some legacy/alternate key names as fallbacks
  candidateBodies.push(
    { callback: callbackUrl, events: eventsPlain, method: 'webhook' },
    { callback_url: callbackUrl, events: eventsPlain, method: 'webhook' },
    { url: callbackUrl, events: eventsPlain, method: 'webhook' },
    { webhook_url: callbackUrl, events: eventsPlain, method: 'webhook' },
  );

  const errors: any[] = [];

  // First, try documented endpoint with multiple body shapes
  const primary = 'https://api.kick.com/public/v1/events/subscriptions';
  for (const body of candidateBodies) {
    try {
      const baseHeaders: any = { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json', Accept: '*/*' };
      if (process.env.CLIENT_ID) baseHeaders['Client-Id'] = process.env.CLIENT_ID;
      const res = await axios.post(primary, body, {
        headers: baseHeaders,
        validateStatus: () => true,
      });
      if (res.status >= 200 && res.status < 300) return { url: primary, bodyAttempted: body, data: res.data };
      errors.push({ url: primary, bodyAttempted: body, status: res.status, data: res.data });
    } catch (err) {
      const axiosErr = err as any;
      errors.push({ url: primary, bodyAttempted: body, status: axiosErr?.response?.status, data: axiosErr?.response?.data, message: axiosErr?.message });
    }
  }

  // If none worked against primary, try the fallback candidate endpoints with the simple body
  const fallbackBody = { callback: callbackUrl, events };
  for (const url of candidates) {
    if (url === primary) continue;
    try {
      const baseHeaders: any = { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json', Accept: '*/*' };
      if (process.env.CLIENT_ID) baseHeaders['Client-Id'] = process.env.CLIENT_ID;
      const res = await axios.post(url, fallbackBody, {
        headers: baseHeaders,
        validateStatus: () => true,
      });
      if (res.status >= 200 && res.status < 300) return { url, bodyAttempted: fallbackBody, data: res.data };
      errors.push({ url, bodyAttempted: fallbackBody, status: res.status, data: res.data });
    } catch (err) {
      const axiosErr = err as any;
      errors.push({ url, bodyAttempted: fallbackBody, status: axiosErr?.response?.status, data: axiosErr?.response?.data, message: axiosErr?.message });
    }
  }

  // none succeeded
  const e: any = new Error('subscribe failed for all candidate endpoints');
  (e as any).details = errors;
  throw e;
}

async function kickUnsubscribe(accessToken: string, subscriptionId: string) {
  const candidates = [
    process.env.KICK_UNSUBSCRIBE_URL, 'https://api.kick.com/public/v1/events/subscriptions'
  ].filter(Boolean) as string[];

  const body = { subscription_id: subscriptionId };
  const errors: any[] = [];
    // Try documented DELETE with query param: DELETE /public/v1/events/subscriptions?id=ID
    try {
      const base = candidates.find((u) => u.includes('/events/subscriptions')) || 'https://api.kick.com/public/v1/events/subscriptions';
      const deleteUrl = `${base.replace(/\/+$/, '')}?id=${encodeURIComponent(subscriptionId)}`;
      const baseHeaders: any = { Authorization: `Bearer ${accessToken}`, Accept: '*/*' };
      if (process.env.CLIENT_ID) baseHeaders['Client-Id'] = process.env.CLIENT_ID;
      const res = await axios.request({ url: deleteUrl, method: 'DELETE', headers: baseHeaders, validateStatus: () => true });
      if (res.status >= 200 && res.status < 300) return { url: deleteUrl, data: res.data };
      errors.push({ url: deleteUrl, status: res.status, data: res.data });
    } catch (err) {
      const axiosErr = err as any;
      errors.push({ url: 'public/v1/events/subscriptions?id', status: axiosErr?.response?.status, data: axiosErr?.response?.data, message: axiosErr?.message });
    }

    // Fallback: try legacy/unsubscribe endpoints (POST) with body
    for (const url of candidates) {
      if (url.includes('/events/subscriptions')) continue; // already tried
      try {
        const baseHeaders: any = { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json', Accept: '*/*' };
        if (process.env.CLIENT_ID) baseHeaders['Client-Id'] = process.env.CLIENT_ID;
        const res = await axios.post(url, body, { headers: baseHeaders, validateStatus: () => true });
        if (res.status >= 200 && res.status < 300) return { url, data: res.data };
        errors.push({ url, status: res.status, data: res.data });
      } catch (err) {
        const axiosErr = err as any;
        errors.push({ url, status: axiosErr?.response?.status, data: axiosErr?.response?.data, message: axiosErr?.message });
      }
    }

    const e: any = new Error('unsubscribe failed for all candidate endpoints');
    (e as any).details = errors;
    throw e;
}

async function readTokenFileById(id: string) {
  const file = path.join(TOKENS_DIR, `${id}.token.json`);
  const data = await fs.readFile(file, { encoding: "utf8" });
  return JSON.parse(data);
}

async function listTokenIds() {
  try {
    await ensureTokensDir();
    const files = await fs.readdir(TOKENS_DIR);
    return files
      .filter((f) => f.endsWith('.token.json'))
      .map((f) => f.replace('.token.json', ''));
  } catch {
    return [];
  }
}
const PORT = process.env.PORT || 3000;

app.get("/", (req, res) => {
  res.send(`<a href="/auth">Connect with Kick (OAuth)</a>`);
});

app.get("/auth", (req, res) => {
  // Prefer `OAUTH_SCOPES` from env (space- or comma-separated) for user access tokens.
  // If `OAUTH_SCOPES` is not set, `buildAuthorizeUrl()` falls back to the internal defaults.
  cleanupStates();
  const state = generateState();
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = codeChallengeFromVerifier(codeVerifier);
  pendingStates.set(state, { ts: Date.now(), codeVerifier });
  const url = buildAuthorizeUrl(undefined, state, codeChallenge);
  // Debug: log the final authorize URL and state so we can inspect it in the terminal
  console.log('Authorize URL ->', url);
  console.log('OAuth state ->', state);
  res.redirect(url);
});

app.get("/api/v1/oauth/callback", async (req, res) => {
  const code = Array.isArray(req.query.code) ? req.query.code[0] : req.query.code;
  const rawState = Array.isArray(req.query.state) ? req.query.state[0] : req.query.state;
  const state = typeof rawState === 'string' ? rawState : String(rawState ?? '');
  if (!code) return res.status(400).send("Missing code param");
  if (!state) return res.status(400).send("Missing state param");
  // Validate state
  cleanupStates();
  const pending = pendingStates.get(state);
  if (!pending) return res.status(400).send("Invalid or expired state");
  // consume state
  pendingStates.delete(state);

  try {
    // Use the stored PKCE code_verifier when exchanging the code
    const token = await exchangeCodeForToken(code as string, pending.codeVerifier);
    // OAuth2.1 token responses do not include a user id. Use the access token to look up the user.
    if (!token || !token.access_token) {
      return res.status(500).json({ ok: false, error: 'no access_token in token response' });
    }
    const userId = await fetchKickUserIdFromApi(token.access_token);
    if (!userId) {
      return res.status(500).json({ ok: false, error: 'could not fetch user id from Kick API' });
    }
    // Save using the user's id
    await ensureTokensDir();
    const file = path.join(TOKENS_DIR, `${userId}.token.json`);
    const payload = { token, savedAt: new Date().toISOString() };
    await fs.writeFile(file, JSON.stringify(payload, null, 2), { encoding: 'utf8' });
    latestTokenId = userId;
    res.json({ ok: true, id: userId, token });
  } catch (err) {
    const axiosErr = err as any;
    // If helper threw with `.details`, surface that array for debugging
    if (axiosErr?.details) return res.status(502).json({ ok: false, error: axiosErr.message, details: axiosErr.details });
    const detail = axiosErr?.response ? { status: axiosErr.response.status, data: axiosErr.response.data } : axiosErr?.message ?? String(err);
    res.status(500).json({ ok: false, error: detail });
  }
});

// Simple helper endpoints for testing the stored token
// Return latest saved token (by id)
app.get('/token', async (req, res) => {
  if (!latestTokenId) return res.status(404).json({ ok: false, error: 'no token stored' });
  try {
    const data = await readTokenFileById(latestTokenId);
    res.json({ ok: true, id: latestTokenId, ...data });
  } catch (err) {
    const axiosErr = err as any;
    if (axiosErr?.details) return res.status(502).json({ ok: false, error: axiosErr.message, details: axiosErr.details });
    const detail = axiosErr?.response ? { status: axiosErr.response.status, data: axiosErr.response.data } : axiosErr?.message ?? String(err);
    res.status(500).json({ ok: false, error: detail });
  }
});

// Fetch a token by id
app.get('/token/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const data = await readTokenFileById(id);
    res.json({ ok: true, id, ...data });
  } catch {
    res.status(404).json({ ok: false, error: 'token not found' });
  }
});

// Refresh a stored token by id. Reads the file `src/auth/tokens/{id}.token.json`,
// uses its `token.refresh_token` to request new tokens from Kick, updates the file,
// and returns the new token payload.
app.post('/token/:id/refresh', async (req, res) => {
  const id = req.params.id;
  try {
    const data = await readTokenFileById(id);
    const currentRefresh = data.token?.refresh_token;
    if (!currentRefresh) return res.status(400).json({ ok: false, error: 'no refresh_token available' });

    const newToken = await refreshAccessToken(currentRefresh);
    // persist
    await ensureTokensDir();
    const file = path.join(TOKENS_DIR, `${id}.token.json`);
    const payload = { token: newToken, savedAt: new Date().toISOString() };
    await fs.writeFile(file, JSON.stringify(payload, null, 2), { encoding: 'utf8' });
    latestTokenId = id;
    res.json({ ok: true, id, token: newToken });
  } catch (err) {
    const axiosErr = err as any;
    // If provider returned a response, surface its status and body for debugging
    if (axiosErr?.response) {
      const status = axiosErr.response.status;
      const data = axiosErr.response.data;
      console.error('/token/:id/refresh - provider response:', status, data);
      return res.status(status).json({ ok: false, error: 'refresh failed', details: data });
    }
    const msg = axiosErr?.message ?? String(err);
    console.error('/token/:id/refresh error:', msg);
    res.status(500).json({ ok: false, error: msg });
  }
});

// Fetch channels for the latest stored token (convenience)
app.get('/channels', async (req, res) => {
  if (!latestTokenId) return res.status(404).json({ ok: false, error: 'no token stored' });
  try {
    const data = await readTokenFileById(latestTokenId);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });
    const channels = await fetchChannelsFromApi(access);
    res.json({ ok: true, id: latestTokenId, channels });
  } catch (err) {
    const msg = (err as any)?.message ?? String(err);
    res.status(500).json({ ok: false, error: msg });
  }
});

// Fetch channels using token for specific user id
app.get('/channels/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const data = await readTokenFileById(id);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });
    const channels = await fetchChannelsFromApi(access);
    res.json({ ok: true, id, channels });
  } catch {
    res.status(404).json({ ok: false, error: 'token not found' });
  }
});

// Subscribe to Kick webhook events using the stored token for `id` (or latest if id omitted)
app.post('/webhooks/subscribe', async (req, res) => {
  // body: { id?: string, callback?: string, events?: string[] }
  const { id, callback, events } = req.body as { id?: string; callback?: string; events?: string[] };
  const targetId = id === 'me' || !id ? latestTokenId : id;
  if (!targetId) return res.status(400).json({ ok: false, error: 'no token available to call subscribe' });
  try {
    const data = await readTokenFileById(targetId);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });
    const callbackUrl = callback ?? process.env.WEBHOOK_CALLBACK_URL ?? `https://example.com/webhooks/callback`;
    const result = await kickSubscribeEvents(access, callbackUrl, events ?? [], targetId);
    res.json({ ok: true, id: targetId, result });
  } catch (err) {
    const axiosErr = err as any;
    console.error('webhooks/subscribe error:', axiosErr?.message ?? String(err));
    if (axiosErr?.details) return res.status(502).json({ ok: false, error: axiosErr.message, details: axiosErr.details });
    const msg = axiosErr?.message ?? String(err);
    res.status(500).json({ ok: false, error: msg });
  }
});

// Subscribe to a curated list of events for the token owner (convenience)
app.post('/webhooks/subscribe-all', async (req, res) => {
  // body: { id?: string, callback?: string }
  const { id, callback } = req.body as { id?: string; callback?: string };
  const targetId = id === 'me' || !id ? latestTokenId : id;
  if (!targetId) return res.status(400).json({ ok: false, error: 'no token available to call subscribe' });
  try {
    const data = await readTokenFileById(targetId);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });

    const callbackUrl = callback ?? process.env.WEBHOOK_CALLBACK_URL ?? `https://example.com/webhooks/callback`;

    // Events requested by user
    const EVENTS = [
      'chat.message.sent',
      'channel.followed',
      'channel.subscription.renewal',
      'channel.subscription.gifts',
      'channel.subscription.new',
      'livestream.status.updated',
      'livestream.metadata.updated',
      'moderation.banned',
      'kicks.gifted',
    ];

    const result = await kickSubscribeEvents(access, callbackUrl, EVENTS, targetId);

    // Normalize provider response into an array of subscription objects to persist
    const subsToSave: any[] = [];
    try {
      const d = result?.data;
      if (!d) {
        // nothing
      } else if (Array.isArray(d.data)) {
        subsToSave.push(...d.data);
      } else if (Array.isArray(d)) {
        subsToSave.push(...d);
      } else if (d.subscription_id || d.id) {
        subsToSave.push(d);
      } else if (d.data && typeof d.data === 'object') {
        subsToSave.push(d.data);
      } else {
        // fallback: persist whole response
        subsToSave.push(d);
      }
    } catch {
      subsToSave.push(result?.data ?? result);
    }

    // Persist and return saved subscriptions
    const saved = await saveSubscriptionsForUser(targetId, subsToSave);
    res.json({ ok: true, id: targetId, result, saved });
  } catch (err) {
    const axiosErr = err as any;
    console.error('webhooks/subscribe-all error:', axiosErr?.message ?? String(err));
    if (axiosErr?.details) return res.status(502).json({ ok: false, error: axiosErr.message, details: axiosErr.details });
    const msg = axiosErr?.message ?? String(err);
    res.status(500).json({ ok: false, error: msg });
  }
});

// List persisted subscriptions for a user
app.get('/webhooks/subscriptions/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const subs = await readSubscriptionsForUser(id);
    res.json({ ok: true, id, subscriptions: subs });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as any)?.message ?? String(err) });
  }
});

// Unsubscribe all persisted subscriptions for a user (or latest if id omitted)
app.delete('/webhooks/unsubscribe-all', async (req, res) => {
  // body: { id?: string }
  const { id } = req.body as { id?: string };
  const targetId = id === 'me' || !id ? latestTokenId : id;
  if (!targetId) return res.status(400).json({ ok: false, error: 'no token available to call unsubscribe-all' });
  try {
    const tokenFile = await readTokenFileById(targetId);
    const access = tokenFile.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });

    const subs = await readSubscriptionsForUser(targetId);
    if (!Array.isArray(subs) || subs.length === 0) return res.json({ ok: true, id: targetId, message: 'no persisted subscriptions' });

    const successes: any[] = [];
    const failures: any[] = [];
    for (const s of subs) {
      const subId = s?.subscription_id || s?.id || null;
      if (!subId) {
        failures.push({ input: s, error: 'missing subscription id' });
        continue;
      }
      try {
        const r = await kickUnsubscribe(access, String(subId));
        successes.push({ subscription_id: subId, result: r });
      } catch (err) {
        const axiosErr = err as any;
        failures.push({ subscription_id: subId, error: axiosErr?.details ?? axiosErr?.message ?? String(err) });
      }
    }

    // Remove successful ones from persisted list
    const remaining = subs.filter((s: any) => {
      const subId = s?.subscription_id || s?.id || null;
      return !successes.find((x) => String(x.subscription_id) === String(subId));
    });
    await fs.writeFile(path.join(SUBSCRIPTIONS_DIR, `${targetId}.json`), JSON.stringify(remaining, null, 2), { encoding: 'utf8' });

    res.json({ ok: true, id: targetId, successes, failures, remainingCount: remaining.length });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as any)?.message ?? String(err) });
  }
});

// Unsubscribe by subscription id using stored token
app.post('/webhooks/unsubscribe', async (req, res) => {
  // body: { id?: string, subscription_id: string }
  const { id, subscription_id } = req.body as { id?: string; subscription_id?: string };
  if (!subscription_id) return res.status(400).json({ ok: false, error: 'missing subscription_id' });
  const targetId = id === 'me' || !id ? latestTokenId : id;
  if (!targetId) return res.status(400).json({ ok: false, error: 'no token available to call unsubscribe' });
  try {
    const data = await readTokenFileById(targetId);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });
    const result = await kickUnsubscribe(access, subscription_id!);
    res.json({ ok: true, id: targetId, result });
  } catch (err) {
    const axiosErr = err as any;
    console.error('webhooks/unsubscribe error:', axiosErr?.message ?? String(err));
    if (axiosErr?.details) return res.status(502).json({ ok: false, error: axiosErr.message, details: axiosErr.details });
    const msg = axiosErr?.message ?? String(err);
    res.status(500).json({ ok: false, error: msg });
  }
});

// List token ids
app.get('/tokens', async (req, res) => {
  const ids = await listTokenIds();
  res.json({ ok: true, ids });
});

// Webhook receiver — verify signature and acknowledge
app.post('/webhooks/callback', async (req: any, res) => {
  const secret = process.env.WEBHOOK_SECRET;
  const raw = req.rawBody as Buffer | undefined;
  const signatureHeader = (req.headers['x-kick-signature'] || req.headers['x-signature'] || req.headers['x-kick-signature-sha256']) as string | undefined;

  if (!secret) {
    console.warn('WEBHOOK_SECRET not set — skipping signature verification');
  }

  if (secret && signatureHeader && raw) {
    // header might be `sha256=<hex>` or just hex
    const sig = signatureHeader.startsWith('sha256=') ? signatureHeader.slice('sha256='.length) : signatureHeader;
    const h = crypto.createHmac('sha256', secret).update(raw).digest();
    const expected = Buffer.from(sig, 'hex');
    try {
      if (expected.length !== h.length || !crypto.timingSafeEqual(expected, h)) {
        console.warn('Webhook signature mismatch');
        return res.status(401).send('invalid signature');
      }
    } catch {
      return res.status(401).send('invalid signature');
    }
  }

  // Log the event and respond 200
  console.log('Received webhook:', req.body);
  res.json({ ok: true });
});

// Send a signed test webhook to a public callback URL (convenience)
// Body: { callback?: string, payload?: object }
app.post('/webhooks/test-send', async (req, res) => {
  const callbackUrl = req.body?.callback ?? process.env.WEBHOOK_CALLBACK_URL;
  const payload = req.body?.payload ?? { type: 'test.event', data: { msg: 'signed test' } };
  if (!callbackUrl) return res.status(400).json({ ok: false, error: 'missing callback url' });

  const secret = process.env.WEBHOOK_SECRET;
  if (!secret) return res.status(400).json({ ok: false, error: 'WEBHOOK_SECRET not configured' });

  const bodyStr = JSON.stringify(payload);
  const sigHex = crypto.createHmac('sha256', secret).update(bodyStr).digest('hex');
  const sigHeader = `sha256=${sigHex}`;

  try {
    const r = await axios.post(callbackUrl, payload, {
      headers: {
        'Content-Type': 'application/json',
        'x-kick-signature': sigHeader,
      },
      timeout: 10000,
    });
    res.json({ ok: true, callback: callbackUrl, status: r.status, data: r.data });
  } catch (err) {
    const msg = (err as any)?.response?.data ?? (err as any)?.message ?? String(err);
    res.status(500).json({ ok: false, error: msg });
  }
});

// Clear (delete) latest token
app.post('/token/clear', async (req, res) => {
  if (!latestTokenId) return res.json({ ok: true });
  const file = path.join(TOKENS_DIR, `${latestTokenId}.token.json`);
  try {
    await fs.unlink(file);
  } catch {
    // ignore
  }
  latestTokenId = null;
  res.json({ ok: true });
});

// Delete a token by id
app.delete('/token/:id', async (req, res) => {
  const id = req.params.id;
  const file = path.join(TOKENS_DIR, `${id}.token.json`);
  try {
    await fs.unlink(file);
    if (latestTokenId === id) latestTokenId = null;
    res.json({ ok: true });
  } catch {
    res.status(404).json({ ok: false, error: 'token not found' });
  }
});

// Debug proxy: forward an arbitrary request to the given URL using the stored token for `id`.
// Body: { url: string, method?: string, body?: any, id?: string }
app.post('/debug/proxy', async (req, res) => {
  const { url, method = 'GET', body: payload, id } = req.body as { url?: string; method?: string; body?: any; id?: string };
  if (!url) return res.status(400).json({ ok: false, error: 'missing url' });
  const targetId = id === 'me' || !id ? latestTokenId : id;
  if (!targetId) return res.status(400).json({ ok: false, error: 'no token available to proxy request' });
  try {
    const data = await readTokenFileById(targetId);
    const access = data.token?.access_token;
    if (!access) return res.status(400).json({ ok: false, error: 'no access_token available' });

    const baseHeaders: any = { Authorization: `Bearer ${access}`, 'Content-Type': 'application/json' };
    if (process.env.CLIENT_ID) baseHeaders['Client-Id'] = process.env.CLIENT_ID;

    const resp = await axios.request({
      url,
      method: method as any,
      data: payload,
      headers: baseHeaders,
      validateStatus: () => true,
      timeout: 15000,
    });

    res.json({ ok: true, status: resp.status, statusText: resp.statusText, sentHeaders: baseHeaders, headers: resp.headers, data: resp.data });
  } catch (err) {
    const axiosErr = err as any;
    const detail = axiosErr?.response ? { status: axiosErr.response.status, data: axiosErr.response.data, headers: axiosErr.response.headers } : axiosErr?.message ?? String(err);
    console.error('debug/proxy error:', detail);
    res.status(500).json({ ok: false, error: detail, sentHeaders: (axiosErr && axiosErr.config && axiosErr.config.headers) || undefined });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`Open http://localhost:${PORT}/auth to start OAuth flow`);
  console.log(`Ensure your REDIRECT_URI (env) is set to http://localhost:${PORT}/api/v1/oauth/callback`);
});
