import request from 'supertest';
import { beforeEach, describe, expect, it } from '@jest/globals';
import { buildApp, database, resetTestState, cookie, setCookies } from './helpers.js';
describe('CSRF routes', () => {
  beforeEach(() => resetTestState());

  it('reports whether CSRF tokens are valid without consuming them', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const issued = await agent.get('/csrf').expect(200);
    const token = issued.headers['x-csrf-token'] as string;

    await request(app).post('/csrf/verify')
      .set('X-CSRF-Token', token)
      .expect(200, { valid: true, message: 'valid CSRF token' });
    await request(app).post('/csrf/verify').expect(200, { valid: false, message: 'Invalid CSRF toke' });
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', token)
      .send({ email: 'nobody@example.test', password: 'Passw0rd!' })
      .expect(401, { success: false, message: 'Invalid credentials' });
  });

  it.each(['put', 'delete'] as const)(
    'requires and consumes a CSRF token for %s on an OAuth client',
    async (method) => {
      const { app } = await buildApp();
      const path = '/oauth-clients/client-123';
      await request(app)[method](path).expect(403, { message: 'Invalid CSRF token' });

      const issued = await request(app).get('/csrf').expect(200);
      const token = issued.headers['x-csrf-token'] as string;
      await request(app)[method](path).set('X-CSRF-Token', token)
        .expect(401, { error: 'Unauthorized' });
      await request(app)[method](path).set('X-CSRF-Token', token)
        .expect(403, { message: 'Invalid CSRF token' });
    },
  );

  it.each(['/oauth-clients', '/oauth-clients/', '/OAUTH-CLIENTS'])(
    'protects OAuth registration at %s',
    async (path) => {
      const { app } = await buildApp();
      await request(app).post(path).send({}).expect(403, { message: 'Invalid CSRF token' });
      const token = (await request(app).get('/csrf').expect(200)).headers['x-csrf-token'] as string;
      await request(app).post(path).set('X-CSRF-Token', token).send({})
        .expect(401, { error: 'Unauthorized' });
      await request(app).post(path).set('X-CSRF-Token', token).send({})
        .expect(403, { message: 'Invalid CSRF token' });
    },
  );

  it('enforces CSRF and validation while rotating and revoking authentication tokens', async () => {
    const { app, cache } = await buildApp();
    const agent = request.agent(app);
    const validSignup = {
      email: 'alice@example.test',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: 'https://ror.org/example',
      acceptedTerms: 'true',
    };

    await agent.post('/sign-up')
      .send(validSignup)
      .expect(403, { message: 'Invalid CSRF token' });

    const csrf = await agent.get('/csrf').expect(200, 'ok');
    const csrfToken = csrf.headers['x-csrf-token'] as string;
    expect(csrfToken).toMatch(/^[a-f0-9]{32}$/);
    await expect(cache.get(`auth:csrf:${csrfToken}`)).resolves.toBe('1');

    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrfToken)
      .send({ ...validSignup, email: undefined })
      .expect(400, { success: false, message: 'email, password, givenName, and surName are required' });
    const invalidPasswordCsrf = (await agent.get('/csrf').expect(200)).headers['x-csrf-token'] as string;
    expect(invalidPasswordCsrf).toMatch(/^[a-f0-9]{32}$/);

    await agent.post('/sign-up')
      .set('X-CSRF-Token', invalidPasswordCsrf)
      .send({ ...validSignup, password: 'Passw0rd()' })
      .expect(400, { success: false, message: 'Unable to create your account.', errors: { password: 'Invalid password format' } });
    const signupCsrf = (await agent.get('/csrf').expect(200)).headers['x-csrf-token'] as string;

    const signup = await agent.post('/sign-up')
      .set('X-CSRF-Token', signupCsrf)
      .send(validSignup)
      .expect(201, { success: true, message: 'ok' });
    expect(database.findUserByEmail(validSignup.email)).toMatchObject({
      email: validSignup.email,
      role: 'RESEARCHER',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: validSignup.affiliationId,
      acceptedTerms: true,
      languageId: 'en-US',
      tokenVersion: 0,
    });
    const signupAccessCookie = cookie(signup, 'test_access');
    const signupRefreshCookie = cookie(signup, 'test_refresh');
    expect(signupAccessCookie).toBeDefined();
    expect(signupRefreshCookie).toBeDefined();
    await expect(cache.get(`auth:refresh:${signupRefreshCookie}`)).resolves.toBeDefined();
    const signoutCsrf = (await agent.get('/csrf').expect(200)).headers['x-csrf-token'] as string;

    const signout = await agent.post('/sign-out')
      .set('X-CSRF-Token', signoutCsrf)
      .expect(200, {});
    expect(setCookies(signout).join(';')).toContain('test_access=;');
    expect(setCookies(signout).join(';')).toContain('test_refresh=;');
    await expect(cache.get(`auth:refresh:${signupRefreshCookie}`)).resolves.toBeUndefined();

    const signinCsrf = await agent.get('/csrf').expect(200);
    const signin = await agent.post('/sign-in')
      .set('X-CSRF-Token', signinCsrf.headers['x-csrf-token'] as string)
      .send({ email: validSignup.email, password: validSignup.password })
      .expect(200, { success: true, message: 'ok' });
    const signinAccessCookie = cookie(signin, 'test_access');
    const signinRefreshCookie = cookie(signin, 'test_refresh');
    expect(signinAccessCookie).toBeDefined();
    expect(signinRefreshCookie).toBeDefined();

    const refreshCsrf = await agent.get('/csrf').expect(200);
    const refresh = await agent.post('/refresh-token')
      .set('X-CSRF-Token', refreshCsrf.headers['x-csrf-token'] as string)
      .expect(200, { success: true, message: 'ok' });
    const refreshedAccessCookie = cookie(refresh, 'test_access');
    const refreshedRefreshCookie = cookie(refresh, 'test_refresh');
    expect(refreshedAccessCookie).not.toBe(signinAccessCookie);
    expect(refreshedRefreshCookie).not.toBe(signinRefreshCookie);
    await expect(cache.get(`auth:refresh:${signinRefreshCookie}`)).resolves.toBeUndefined();
    await expect(cache.get(`auth:refresh:${refreshedRefreshCookie}`)).resolves.toBeDefined();

    const revokeCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', revokeCsrf.headers['x-csrf-token'] as string)
      .expect(200, {});
    await expect(cache.get(`auth:refresh:${refreshedRefreshCookie}`)).resolves.toBeUndefined();

    const expiredRefreshCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/refresh-token')
      .set('X-CSRF-Token', expiredRefreshCsrf.headers['x-csrf-token'] as string)
      .set('Cookie', `test_refresh=${refreshedRefreshCookie}`)
      .expect(401, { success: false, message: 'Refresh token has expired' });
  });
});
