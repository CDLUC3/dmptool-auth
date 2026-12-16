import request from 'supertest';
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { decodeJwt } from 'jose';
import { buildApp, queryTable, resetTestState, sendMail, setCookies, shibbolethProxyHeaders } from './helpers.js';
describe('authentication routes', () => {
  beforeEach(() => resetTestState());

  it('handles sign-in validation, authentication errors, and failed user creation', async () => {
    const { app, users } = await buildApp();

    const missingEmailCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', missingEmailCsrf.headers['x-csrf-token'] as string)
      .send({ password: 'Passw0rd!' })
      .expect(401, { success: false, message: 'Invalid credentials' });

    const missingPasswordCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', missingPasswordCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test' })
      .expect(401, { success: false, message: 'Invalid credentials' });

    jest.spyOn(users, 'authenticate').mockRejectedValueOnce(new Error('Database unavailable'));
    const authenticationErrorCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', authenticationErrorCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'Passw0rd!' })
      .expect(500, { success: false, message: 'Internal server error' });

    jest.spyOn(users, 'create').mockResolvedValueOnce(undefined as never);
    const failedSignupCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-up')
      .set('X-CSRF-Token', failedSignupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
      })
      .expect(500, { success: false, message: 'Internal server error' });

    const missingPasswordFieldsCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/change-password')
      .set('X-CSRF-Token', missingPasswordFieldsCsrf.headers['x-csrf-token'] as string)
      .send({})
      .expect(400, {
        success: false,
        message: 'currentPassword, newPassword, and newPasswordConfirmation are required',
      });
  });

  it('supports the csrf, signup, sign-in, refresh, and sign-out workflow', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const csrf = await agent.get('/csrf').expect(200);
    const csrfToken = csrf.headers['x-csrf-token'] as string;
    await request(app).post('/csrf/verify')
      .set('X-CSRF-Token', csrfToken)
      .expect(200, { valid: true, message: 'valid CSRF token' });

    const signup = await agent.post('/sign-up')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: 'https://ror.org/example',
        acceptedTerms: 'true',
      })
      .expect(201);
    expect(signup.body).toEqual({ success: true, message: 'ok' });
    expect(setCookies(signup).join(';')).toContain('test_access=');
    const accessCookie = setCookies(signup).find((value) => value.startsWith('test_access='));
    expect(decodeJwt(accessCookie!.split(';')[0].slice('test_access='.length)).role).toBe('RESEARCHER');

    const refreshCsrf = await agent.get('/csrf').expect(200);
    const refresh = await agent.post('/refresh-token')
      .set('X-CSRF-Token', refreshCsrf.headers['x-csrf-token'] as string)
      .expect(200);
    expect(refresh.body.success).toBe(true);
    const refreshedAccessCookie = setCookies(refresh).find((value) => value.startsWith('test_access='));
    const refreshedJti = decodeJwt(refreshedAccessCookie!.split(';')[0].slice('test_access='.length)).jti as string;
    await request(app).get(`/revocations/${refreshedJti}`).expect(200, { revoked: false });

    const signoutCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', signoutCsrf.headers['x-csrf-token'] as string)
      .expect(200);
    await request(app).get(`/revocations/${refreshedJti}`).expect(200, { revoked: true });

    const signinCsrf = await agent.get('/csrf').expect(200);
    const signin = await agent.post('/sign-in')
      .set('X-CSRF-Token', signinCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'Passw0rd!' })
      .expect(200);
    expect(signin.body).toEqual({ success: true, message: 'ok' });
  });

  it('resets failed password attempts and permits a later valid sign-in', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const signupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', signupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'locked@example.test',
        password: 'Passw0rd!',
        givenName: 'Locked',
        surName: 'Account',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    for (const _ of [1, 2]) {
      const csrf = await agent.get('/csrf').expect(200);
      await agent.post('/sign-in')
        .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
        .send({ email: 'locked@example.test', password: 'wrong' })
        .expect(401, { success: false, message: 'Invalid credentials' });
    }

    const validLoginCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', validLoginCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'locked@example.test', password: 'Passw0rd!' })
      .expect(200, { success: true, message: 'ok' });
  });

  it('issues one-time password reset tokens and rejects invalid reset attempts', async () => {
    const { app, cache } = await buildApp();
    const agent = request.agent(app);
    const signupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', signupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    const resetCsrf = await request(app).get('/csrf').expect(200);
    const issued = await request(app).post('/password-reset/token')
      .set('X-CSRF-Token', resetCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test' })
      .expect(201);
    expect(issued.body).toEqual({ success: true, message: 'ok' });
    const html = sendMail.mock.calls[0]?.[0]?.html ?? '';
    const token = new URL(html.match(/href="([^"]+)"/)?.[1] ?? '').searchParams.get('token');
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(cache.set).toHaveBeenCalledWith(`auth:password-reset:${token}`, '1', 123);

    await request(app).post('/password-reset/verify')
      .send({ token })
      .expect(200, { valid: true });
    await expect(cache.get(`auth:password-reset:${token}`)).resolves.toBe('1');
    await request(app).post('/password-reset/verify')
      .send({ token: 'expired-token' })
      .expect(400, { valid: false, message: 'Invalid or expired password reset token' });
    await request(app).post('/password-reset/verify')
      .expect(400, { valid: false, message: 'Invalid or expired password reset token' });

    await request(app).post('/password-reset').send({
      token,
      password: 'Passw0rd!',
      passwordConfirmation: 'Different1!',
    }).expect(400, { success: false, message: 'Passwords do not match' });

    await request(app).post('/password-reset').send({
      token: 'expired-token',
      password: 'NewPassw0rd!',
      passwordConfirmation: 'NewPassw0rd!',
    }).expect(400, { success: false, message: 'Invalid or expired password reset token' });

    await request(app).post('/password-reset').send({
      token,
      password: 'weak',
      passwordConfirmation: 'weak',
    }).expect(400, { success: false, message: 'Invalid password format' });

    await request(app).post('/password-reset').send({
      token,
      password: 'NewPassw0rd!',
      passwordConfirmation: 'NewPassw0rd!',
    }).expect(200, { success: true, message: 'ok' });
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('tokenVersion = tokenVersion + 1'),
      [expect.any(String), '1'],
    );
    await expect(cache.get(`auth:password-reset:${token}`)).resolves.toBeUndefined();

    await request(app).post('/password-reset/verify')
      .send({ token })
      .expect(400, { valid: false, message: 'Invalid or expired password reset token' });
    await request(app).post('/password-reset').send({
      token,
      password: 'Another1!',
      passwordConfirmation: 'Another1!',
    }).expect(400, { success: false, message: 'Invalid or expired password reset token' });

    const signinCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', signinCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'NewPassw0rd!' })
      .expect(200, { success: true, message: 'ok' });
  });

  it('requires an email address for unauthenticated password reset requests', async () => {
    const { app } = await buildApp();
    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/password-reset/token')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .expect(400, { success: false, message: 'Email is required' });
  });

  it('does not issue a reset token for an unknown email address', async () => {
    const { app, cache } = await buildApp();
    const csrf = await request(app).get('/csrf').expect(200);

    await request(app).post('/password-reset/token')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({ email: 'nobody@example.test' })
      .expect(404, { success: false, message: 'User not found' });
    expect(cache.set).not.toHaveBeenCalledWith(expect.stringMatching(/^auth:password-reset:/), expect.anything(), expect.anything());
  });

  it('removes the reset token when the email cannot be delivered', async () => {
    sendMail.mockRejectedValueOnce(new Error('SMTP unavailable'));
    const { app, cache } = await buildApp();
    const signupCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-up')
      .set('X-CSRF-Token', signupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    const resetCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/password-reset/token')
      .set('X-CSRF-Token', resetCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test' })
      .expect(502, { success: false, message: 'Unable to send password reset email' });
    expect(cache.del).toHaveBeenCalledWith([expect.stringMatching(/^auth:password-reset:/)]);
  });

  it('changes an authenticated user password after validating the current password', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const signupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', signupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    await agent.post('/change-password').send({
      currentPassword: 'Passw0rd!',
      newPassword: 'NewPassw0rd!',
      newPasswordConfirmation: 'NewPassw0rd!',
    }).expect(403, { message: 'Invalid CSRF token' });

    const missingAccessTokenCsrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/change-password')
      .set('X-CSRF-Token', missingAccessTokenCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'Passw0rd!',
        newPassword: 'NewPassw0rd!',
        newPasswordConfirmation: 'NewPassw0rd!',
      })
      .expect(401, { success: false, message: 'Invalid access token' });

    const changeCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/change-password')
      .set('X-CSRF-Token', changeCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'WrongPass1!',
        newPassword: 'NewPassw0rd!',
        newPasswordConfirmation: 'NewPassw0rd!',
      })
      .expect(401, { success: false, message: 'Invalid current password' });

    const mismatchedConfirmationCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/change-password')
      .set('X-CSRF-Token', mismatchedConfirmationCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'Passw0rd!',
        newPassword: 'NewPassw0rd!',
        newPasswordConfirmation: 'Different1!',
      })
      .expect(400, { success: false, message: 'Passwords do not match' });

    const invalidPasswordCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/change-password')
      .set('X-CSRF-Token', invalidPasswordCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'Passw0rd!',
        newPassword: 'weak',
        newPasswordConfirmation: 'weak',
      })
      .expect(400, { success: false, message: 'Invalid password format' });

    const successfulChangeCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/change-password')
      .set('X-CSRF-Token', successfulChangeCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'Passw0rd!',
        newPassword: 'NewPassw0rd!',
        newPasswordConfirmation: 'NewPassw0rd!',
      })
      .expect(200, { success: true, message: 'ok' });

    const signinCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', signinCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'Passw0rd!' })
      .expect(401, { success: false, message: 'Invalid credentials' });

    const newPasswordSigninCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', newPasswordSigninCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'NewPassw0rd!' })
      .expect(200, { success: true, message: 'ok' });

    // Signing out revokes only that session's access token, so a fresh sign-in can change the password again
    const signoutCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', signoutCsrf.headers['x-csrf-token'] as string)
      .expect(200);

    const resigninCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', resigninCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'NewPassw0rd!' })
      .expect(200, { success: true, message: 'ok' });

    const secondChangeCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/change-password')
      .set('X-CSRF-Token', secondChangeCsrf.headers['x-csrf-token'] as string)
      .send({
        currentPassword: 'NewPassw0rd!',
        newPassword: 'NewerPassw0rd!',
        newPasswordConfirmation: 'NewerPassw0rd!',
      })
      .expect(200, { success: true, message: 'ok' });
  });

  it('validates password reset payloads and forwards unexpected reset errors', async () => {
    const { app, cache, users } = await buildApp();

    await request(app).post('/password-reset').send({
      token: 'reset-token',
      password: 'NewPassw0rd!',
    }).expect(400, { success: false, message: 'token, password, and passwordConfirmation are required' });

    await cache.set('auth:password-reset:reset-token', '1', 123);
    jest.spyOn(users, 'resetPassword').mockRejectedValueOnce(new Error('Database unavailable'));
    await request(app).post('/password-reset').send({
      token: 'reset-token',
      password: 'NewPassw0rd!',
      passwordConfirmation: 'NewPassw0rd!',
    }).expect(500, { success: false, message: 'Internal server error' });
  });

  it('rejects invalid credentials and invalid csrf requests, and exposes provider discovery', async () => {
    const { app } = await buildApp();
    await request(app).post('/sign-in')
      .send({ email: 'nobody@example.test', password: 'Passw0rd!' })
      .expect(403, { message: 'Invalid CSRF token' });
    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({ email: 'nobody@example.test', password: 'Passw0rd!' })
      .expect(401, { success: false, message: 'Invalid credentials' });
    const discovery = await request(app).get('/.well-known/openid-configuration').expect(200);
    expect(discovery.body.issuer).toBe('http://auth.example.test');
  });

  it('rejects duplicate signups with a conflict response', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const user = {
      email: 'alice@example.test',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: 'https://ror.org/example',
      acceptedTerms: 'true',
    };
    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send(user)
      .expect(201);

    const duplicateSignupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', duplicateSignupCsrf.headers['x-csrf-token'] as string)
      .send(user)
      .expect(409, { success: false, message: 'A user with this email already exists', errors: { general: 'A user with this email already exists' } });
  });

  it('rejects malformed trusted-proxy secrets and reports invalid access cookies during sign-out', async () => {
    const { app } = await buildApp();

    await request(app).get('/sso/callback')
      .set('x-shib-proxy-secret', 'wrong-secret')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .expect(401, { success: false, message: 'Untrusted Shibboleth proxy' });

    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-out')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .set('Cookie', 'test_access=not-a-jwt')
      .expect(500, { success: false, message: 'Internal server error' });
  });

  it('sends an account-lock notification after the locking sign-in attempt', async () => {
    const { app, users } = await buildApp();
    jest.spyOn(users, 'authenticate').mockResolvedValueOnce({
      id: 'locked-user',
      email: 'alice@example.test',
      locked: true,
      wasJustLocked: true,
    } as never);

    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-in')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({ email: 'alice@example.test', password: 'Passw0rd!' })
      .expect(401, { success: false, message: 'Invalid credentials' });

    expect(sendMail).toHaveBeenCalledTimes(1);
  });

  it('handles remaining signup, SSO, sign-out, and interaction error paths', async () => {
    const { app, provider, users } = await buildApp();
    const agent = request.agent(app);

    jest.spyOn(users, 'create')
      .mockResolvedValueOnce({ signupFailed: true, errors: {} } as never)
      .mockResolvedValueOnce({ signupFailed: true, errors: { general: 'User store unavailable' } } as never);

    const incompleteSignupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', incompleteSignupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
      })
      .expect(400, { success: false, message: 'Unable to create your account.', errors: {} });

    const failedSignupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', failedSignupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
      })
      .expect(500, { success: false, message: 'User store unavailable', errors: { general: 'User store unavailable' } });

    const noIdAccessToken = 'eyJhbGciOiJub25lIn0.eyJyb2xlIjoiUkVTRUFSQ0hFUiJ9.c2ln';
    const signoutCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', signoutCsrf.headers['x-csrf-token'] as string)
      .set('Cookie', `test_access=${noIdAccessToken}`)
      .expect(200, {});

    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'new@example.test')
      .set('x-shib-mail', 'new@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'new-session')
      .expect(302)
      .expect('Location', '/signup');

    jest.spyOn(users, 'findBySsoId').mockResolvedValueOnce({ id: 'locked-user', email: 'locked@example.test', locked: true } as never);
    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'locked@example.test')
      .set('x-shib-mail', 'locked@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'locked-session')
      .expect(302)
      .expect('Location', '/');

    jest.spyOn(provider, 'interactionDetails').mockRejectedValueOnce(new Error('Interaction unavailable'));
    await request(app).get('/interaction/failed').expect(500, { success: false, message: 'Internal server error' });

    jest.spyOn(provider, 'interactionDetails').mockResolvedValueOnce({
      uid: 'unsupported',
      prompt: { name: 'select_account', details: {} },
      params: {},
    } as never);
    await request(app).post('/interaction/unsupported')
      .expect(400, { error: 'unsupported_interaction' });
  });
});
