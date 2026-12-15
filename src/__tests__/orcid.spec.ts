import { afterEach, describe, expect, it, jest } from '@jest/globals';
import { OrcidApiError, OrcidService } from '../orcid.js';
import type { OrcidConfig } from "../types.js";

const config: OrcidConfig = {
  baseIdUrl: 'https://sandbox.orcid.org',
  authUrl: 'https://sandbox.orcid.org/oauth/authorize',
  tokenUrl: 'https://sandbox.orcid.org/oauth/token',
  callbackUrl: 'https://auth.example.test/orcid/callback',
  baseApiUrl: 'https://api.sandbox.orcid.org/v3.0',
  clientId: 'client-id',
  clientSecret: 'client-secret',
};
const orcid = '0000-0002-1825-0097';
const tokens = {
  access_token: 'access-token',
  refresh_token: 'refresh-token',
  token_type: 'bearer',
  expires_in: 3600,
  scope: '/read-limited /activities/update',
  orcid,
};

afterEach(() => {
  jest.restoreAllMocks();
});

describe('OrcidService', () => {
  it('requires HTTPS endpoints and rejects URL credentials', () => {
    expect(() => new OrcidService({ ...config, tokenUrl: 'http://example.test/token' })).toThrow(OrcidApiError);
    expect(() => new OrcidService({ ...config, baseApiUrl: 'https://user:pass@example.test/' })).toThrow(OrcidApiError);
  });

  it('builds a three-legged OAuth authorization URL with the requested scopes and state', () => {
    const client = new OrcidService(config);
    const url = new URL(client.authorizationUrl('random-state'));
    expect(url.origin + url.pathname).toBe(config.authUrl);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      client_id: config.clientId,
      response_type: 'code',
      redirect_uri: `${config.callbackUrl}/random-state`,
      scope: '/read-limited /activities/update',
    });
    expect(() => client.authorizationUrl('')).toThrow('state is required');
  });

  it('exchanges a code server-side and returns token metadata', async () => {
    const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ ...tokens, name: 'Not retained' }), { status: 200 }),
    );
    const client = new OrcidService(config);
    await expect(client.exchangeCode('state', 'auth-code')).resolves.toEqual(tokens);
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe(config.tokenUrl);
    expect(options).toMatchObject({
      method: 'POST',
      redirect: 'error',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    expect(Object.fromEntries(options?.body as URLSearchParams)).toEqual({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      grant_type: 'authorization_code',
      code: 'auth-code',
      redirect_uri: `${config.callbackUrl}/state`,
    });
    await expect(client.exchangeCode('test-state', '')).rejects.toThrow('code is required');
  });

  it('exchanges refresh tokens without revoking the old token', async () => {
    const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(tokens)));
    const client = new OrcidService(config);
    await expect(client.refreshTokens('old-refresh')).resolves.toEqual(tokens);
    expect(Object.fromEntries(fetchMock.mock.calls[0][1]?.body as URLSearchParams)).toEqual({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      grant_type: 'refresh_token',
      refresh_token: 'old-refresh',
    });
    await expect(client.refreshTokens('')).rejects.toThrow('refresh token is required');
  });

  it('reads an ORCID record with a bearer token', async () => {
    const record = { 'orcid-identifier': { path: orcid }, activities: {} };
    const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(record)));
    await expect(new OrcidService(config).readRecord(orcid, 'access-token')).resolves.toEqual(record);
    expect(fetchMock).toHaveBeenCalledWith(`${config.baseApiUrl}/${orcid}/record`, {
      method: 'GET',
      headers: { Accept: 'application/vnd.orcid+json', Authorization: 'Bearer access-token' },
      redirect: 'error',
    });
  });

  it('refreshes a stale token before reading an ORCID record', async () => {
    const record = { 'orcid-identifier': { path: orcid }, activities: {} };
    const onRefresh = jest.fn(async () => undefined);
    const fetchMock = jest.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(JSON.stringify(tokens), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(record), { status: 200 }));

    const expiresAt = new Date(Date.now() - 60_000);
    const client = new OrcidService(config);
    await expect(client.readRecord(orcid, 'stale-token', {
      refreshToken: 'refresh-token',
      expiresAt,
      onRefresh,
    })).resolves.toEqual(record);

    expect(fetchMock).toHaveBeenNthCalledWith(1, config.tokenUrl, expect.objectContaining({ method: 'POST' }));
    expect(fetchMock).toHaveBeenNthCalledWith(2, `${config.baseApiUrl}/${orcid}/record`, {
      method: 'GET',
      headers: { Accept: 'application/vnd.orcid+json', Authorization: 'Bearer access-token' },
      redirect: 'error',
    });
    expect(onRefresh).toHaveBeenCalledWith(tokens);
  });

  it('rejects invalid identifiers and missing access tokens before sending requests', async () => {
    const fetchMock = jest.spyOn(globalThis, 'fetch');
    const client = new OrcidService(config);
    await expect(client.readRecord('../record', 'token')).rejects.toThrow('Invalid ORCID iD');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sanitizes network failures and rejects invalid JSON', async () => {
    const fetchMock = jest.spyOn(globalThis, 'fetch')
      .mockRejectedValueOnce(new Error('sensitive network error'))
      .mockResolvedValueOnce(new Response('not json'));
    const client = new OrcidService(config);
    await expect(client.exchangeCode('test-state', 'code')).rejects.toThrow('ORCID request could not be completed');
    await expect(client.readRecord(orcid, 'token')).rejects.toThrow('ORCID returned invalid JSON');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each([
    null,
    { ...tokens, access_token: '' },
    { ...tokens, refresh_token: '' },
    { ...tokens, token_type: 'other' },
    { ...tokens, expires_in: 0 },
    { ...tokens, scope: '' },
    { ...tokens, orcid: 'invalid' },
  ])('rejects invalid token responses', async (value) => {
    jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(value)));
    await expect(new OrcidService(config).exchangeCode('test-state', 'code')).rejects.toThrow('invalid token response');
  });
});
