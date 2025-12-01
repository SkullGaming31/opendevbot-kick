import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';

vi.mock('axios', () => ({ default: { post: vi.fn() } }));
import querystring from 'querystring';

describe('oauth helpers', () => {
  beforeEach(() => {
    vi.resetModules();
    process.env.CLIENT_ID = 'test-client-id';
    process.env.CLIENT_SECRET = 'test-secret';
    process.env.REDIRECT_URI = 'http://localhost:3000/api/v1/oauth/callback';
    process.env.AUTHORIZE_URL = 'https://kick.com/oauth/authorize';
    process.env.TOKEN_URL = 'https://kick.com/oauth/token';
  });

  it('buildAuthorizeUrl includes required params and scopes', async () => {
    const { buildAuthorizeUrl } = await import('../oauth');
    const url = buildAuthorizeUrl(['a', 'b']);
    expect(url).toContain('client_id=test-client-id');
    expect(url).toContain('redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fapi%2Fv1%2Foauth%2Fcallback');
    expect(url).toContain('scope=a%20b');
  });

  it('exchangeCodeForToken posts expected body and returns data', async () => {
    const axios = (await import('axios')).default as unknown as { post: Mock };
    axios.post.mockResolvedValue({ data: { access_token: 'ok' } });

    const { exchangeCodeForToken } = await import('../oauth');
    const code = 'abc123';
    const res = await exchangeCodeForToken(code);

    expect(res).toEqual({ access_token: 'ok' });

    const expectedBody = querystring.stringify({
      grant_type: 'authorization_code',
      code,
      redirect_uri: process.env.REDIRECT_URI,
      client_id: process.env.CLIENT_ID,
      client_secret: process.env.CLIENT_SECRET,
    });

    expect(axios.post).toHaveBeenCalledWith(process.env.TOKEN_URL, expectedBody, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
  });

  it('throws when CLIENT_ID is missing for buildAuthorizeUrl', async () => {
    vi.resetModules();
    // remove CLIENT_ID to simulate missing env at import-time
    delete process.env.CLIENT_ID;
    process.env.AUTHORIZE_URL = 'https://kick.com/oauth/authorize';

    const { buildAuthorizeUrl } = await import('../oauth');
    expect(() => buildAuthorizeUrl()).toThrow('CLIENT_ID not set in env');
  });

  it('exchangeCodeForToken throws when required env vars are missing', async () => {
    vi.resetModules();
    process.env.CLIENT_ID = 'test-client-id';
    // remove secret to trigger missing env error
    delete process.env.CLIENT_SECRET;
    process.env.REDIRECT_URI = 'http://localhost:3000/api/v1/oauth/callback';

    const { exchangeCodeForToken } = await import('../oauth');
    await expect(exchangeCodeForToken('code')).rejects.toThrow('Missing OAuth env vars');
  });
});
