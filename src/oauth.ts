import axios from "axios";
import querystring from "querystring";

export function buildAuthorizeUrl(scopes?: string[], state?: string, code_challenge?: string) {
  const CLIENT_ID = process.env.CLIENT_ID;
  const REDIRECT_URI = process.env.REDIRECT_URI;
  let AUTHORIZE_URL = process.env.AUTHORIZE_URL ?? "https://id.kick.com/oauth/authorize";
  // Normalize common mistaken value `https://kick.com/oauth/authorize` -> `https://id.kick.com/oauth/authorize`
  if (AUTHORIZE_URL.includes('kick.com/oauth/authorize') && !AUTHORIZE_URL.includes('id.kick.com')) {
    AUTHORIZE_URL = AUTHORIZE_URL.replace('https://kick.com', 'https://id.kick.com').replace('http://kick.com', 'https://id.kick.com');
  }

  if (!CLIENT_ID) throw new Error("CLIENT_ID not set in env");
  // default scopes required for a full user access token
  const defaultUserScopes = [
    'user:read',
    'channel:read',
    'channel:write',
    'chat:write',
    'events:subscribe',
    'moderation:ban',
    'kicks:read',
  ];
  // allow overriding default scopes via env `OAUTH_SCOPES` (space or comma separated)
  const envScopes = process.env.OAUTH_SCOPES?.split(/[ ,]+/).filter(Boolean);
  const finalScopes = scopes && scopes.length ? scopes : envScopes && envScopes.length ? envScopes : defaultUserScopes;
  const params = {
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    scope: finalScopes.join(" "),
  };
  if (state) (params as any).state = state;
  if (code_challenge) {
    (params as any).code_challenge = code_challenge;
    (params as any).code_challenge_method = 'S256';
  }
  return `${AUTHORIZE_URL}?${querystring.stringify(params)}`;
}

export async function exchangeCodeForToken(code: string, code_verifier?: string) {
  const CLIENT_ID = process.env.CLIENT_ID;
  const CLIENT_SECRET = process.env.CLIENT_SECRET;
  const REDIRECT_URI = process.env.REDIRECT_URI;
  let TOKEN_URL = process.env.TOKEN_URL ?? "https://id.kick.com/oauth/token";
  // Normalize common mistaken value `https://kick.com/oauth/token` -> `https://id.kick.com/oauth/token`
  if (TOKEN_URL.includes('kick.com/oauth/token') && !TOKEN_URL.includes('id.kick.com')) {
    TOKEN_URL = TOKEN_URL.replace('https://kick.com', 'https://id.kick.com').replace('http://kick.com', 'https://id.kick.com');
  }

  if (!CLIENT_ID || !CLIENT_SECRET || !REDIRECT_URI) throw new Error("Missing OAuth env vars");

  const body = querystring.stringify({
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    ...(code_verifier ? { code_verifier } : {}),
  });

  const res = await axios.post(TOKEN_URL, body, {
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  });

  return res.data;
}

export async function refreshAccessToken(refresh_token: string) {
  const CLIENT_ID = process.env.CLIENT_ID;
  const CLIENT_SECRET = process.env.CLIENT_SECRET;
  const TOKEN_URL = process.env.TOKEN_URL ?? "https://id.kick.com/oauth/token";

  if (!CLIENT_ID || !CLIENT_SECRET) throw new Error("Missing OAuth env vars for refresh");

  const body = querystring.stringify({
    grant_type: 'refresh_token',
    refresh_token,
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
  });

  const res = await axios.post(TOKEN_URL, body, {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  });

  return res.data;
}
