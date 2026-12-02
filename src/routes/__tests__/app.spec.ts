import request from 'supertest';
import { beforeEach, describe, expect, it } from '@jest/globals';
import { buildApp, resetTestState, shibbolethProxyHeaders, safeReturnTo } from './helpers.js';
describe('app-level routes', () => {
  beforeEach(() => resetTestState());

  it('returns expected errors for health, credential, refresh, and SSO edge cases', async () => {
    const { app, cache } = await buildApp();
    const agent = request.agent(app);

    await agent.get('/healthz').expect(200, { status: 'ok' });
    expect(cache.get).toHaveBeenCalledWith('healthcheck');

    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({})
      .expect(401, { success: false, message: 'Invalid credentials' });

    const refreshCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/refresh-token')
      .set('X-CSRF-Token', refreshCsrf.headers['x-csrf-token'] as string)
      .expect(401, { success: false, message: 'No refresh token available' });

    await request(app).get('/sso').query({ email: 'invalid', entityId: 'https://idp.example.test' })
      .expect(400, { success: false, message: 'Invalid email address' });
    await request(app).get('/sso').query({ email: 'alice@example.test' })
      .expect(400, { success: false, message: 'entityId is required' });
    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .expect(400, { success: false, message: 'Missing Shibboleth identity headers' });
  });

  it('handles JWKS redirects, tokenless sign-out, and POST SSO passthrough', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);

    await request(app).get('/jwks.json').expect(302).expect('Location', '/.well-known/jwks.json');
    await request(app).get('/.well-known/jwks')
      .expect('Content-Type', /application\/jwk-set\+json/)
      .expect(200)
      .expect((response) => {
        expect(response.body).toEqual(expect.objectContaining({
          keys: [expect.objectContaining({ kid: expect.any(String) })],
        }));
      });

    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .expect(200, {});

    const passthrough = await request(app).post('/sso/passthru')
      .send({ email: 'alice@example.test', entityId: 'https://idp.example.test' })
      .expect(302);
    expect(passthrough.headers.location).toContain('entityID=https%3A%2F%2Fidp.example.test');
  });
});

describe('safeReturnTo', () => {
  it('keeps paths on this site, including their query string and hash', () => {
    expect(safeReturnTo('/email/confirm-email/abc')).toBe('/email/confirm-email/abc');
    expect(safeReturnTo('/plans?page=2#top')).toBe('/plans?page=2#top');
    expect(safeReturnTo('/a/../b')).toBe('/b');
    // A double slash after the start of the path stays on this site
    expect(safeReturnTo('/a//b')).toBe('/a//b');
  });

  it('rejects dot segments that would collapse the path into a link to another site', () => {
    for (const value of [
      '/..//evil.example', '/.//evil.example', '/%2e%2e//evil.example', '/%2e//evil.example', '/a/..//evil.example',
    ]) {
      expect(safeReturnTo(value)).toBeUndefined();
    }
  });

  it('rejects values that are missing, too long or not a path on this site', () => {
    for (const value of [
      undefined, null, 42, ['/a'], '', 'plans', 'https://evil.example', 'javascript:alert(1)',
      '//evil.example', '/\\evil.example', '/\tfoo', '/a\nb', `/${'a'.repeat(2048)}`,
    ]) {
      expect(safeReturnTo(value)).toBeUndefined();
    }
  });
});
