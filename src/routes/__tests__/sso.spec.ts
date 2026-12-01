import request from 'supertest';
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { decodeJwt } from 'jose';
import crypto from 'node:crypto';
import { buildApp, database, resetTestState, cookie, setCookies, shibbolethProxyHeaders } from './helpers.js';
describe('SSO routes', () => {
  beforeEach(() => resetTestState());

  it('redirects a Shibboleth assertion for an unknown account to registration', async () => {
    const { app } = await buildApp();
    database.setSsoEntityIdForEmailDomain('example.test', 'https://idp.example.test');

    const result = await request(app).get('/sso/callback/sso-session')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'sso-session')
      .expect(302);

    expect(result.headers.location).toBe('/signup');
    const pendingToken = cookie(result, 'test_sso_pending');
    expect(pendingToken).toBeDefined();
    expect(decodeJwt(pendingToken!)).toMatchObject({
      email: 'alice@example.test',
      signupId: expect.any(String),
    });
  });

  it('auto-links a Shibboleth assertion to a matching email account', async () => {
    const { app } = await buildApp();
    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
      email: 'alice@example.test',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: '',
      ssoId: 'alice@example.test',
      acceptedTerms: 'true',
    }).expect(201);
    const result = await request(app).get('/sso/callback/sso-session')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'sso-session')
      .expect(302);
    expect(result.headers.location).toBe('/');
    expect(setCookies(result).join(';')).toContain('test_access=');
  });

  it('returns a user who signed in with SSO to the page they started from', async () => {
    const { app } = await buildApp();
    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: '',
        ssoId: 'alice@example.test',
        acceptedTerms: 'true',
      }).expect(201);

    // The passthru carries returnTo to the callback through the SSO provider
    const passthru = await request(app).get('/sso/passthru')
      .query({ email: 'alice@example.test', entityId: 'https://idp.example.test', returnTo: '/email/confirm-email/abc' })
      .expect(302);
    const shibbolethLogin = new URL(passthru.headers.location, 'http://auth.example.test');
    const target = new URL(shibbolethLogin.searchParams.get('target')!);
    expect(target.pathname).toBe('/sso/callback');
    expect(target.searchParams.get('returnTo')).toBe('/email/confirm-email/abc');

    const callback = await request(app).get(`${target.pathname}${target.search}`)
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'sso-session')
      .expect(302);
    expect(callback.headers.location).toBe('/email/confirm-email/abc');
    expect(setCookies(callback).join(';')).toContain('test_access=');
  });

  it('ignores a returnTo that would send an SSO user to another site', async () => {
    const { app } = await buildApp();
    const csrf = await request(app).get('/csrf').expect(200);
    await request(app).post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: '',
        ssoId: 'alice@example.test',
        acceptedTerms: 'true',
      }).expect(201);

    const passthru = await request(app).post('/sso/passthru')
      .send({ email: 'alice@example.test', entityId: 'https://idp.example.test', returnTo: 'https://evil.example' })
      .expect(302);
    const shibbolethLogin = new URL(passthru.headers.location, 'http://auth.example.test');
    expect(new URL(shibbolethLogin.searchParams.get('target')!).search).toBe('');

    // Someone could also edit the callback URL directly, so the callback checks returnTo too
    const callback = await request(app).get('/sso/callback')
      .query({ returnTo: '//evil.example/path' })
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'sso-session')
      .expect(302);
    expect(callback.headers.location).toBe('/');

    // "/..//evil.example" starts with a single "/", but resolves to "//evil.example", which browsers read as another site
    const dotSegments = await request(app).get('/sso/callback')
      .query({ returnTo: '/..//evil.example/path' })
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-session-id', 'sso-session')
      .expect(302);
    expect(dotSegments.headers.location).toBe('/');
  });

  it('rejects an invalid Shibboleth callback payload', async () => {
    const { app } = await buildApp();

    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .expect(400, { success: false, message: 'Missing Shibboleth identity headers' });
  });

  it('checks SSO support and uses the returned entity ID to start the SSO workflow', async () => {
    const { app, users } = await buildApp();
    const findSsoEntityIdByURI = jest.spyOn(users, 'findSsoEntityIdByURI');
    jest.spyOn(users, 'findAffiliationByEmail')
      .mockResolvedValue({
        affiliationId: 'https://ror.org/example',
        displayName: 'Example University',
        ssoEntityId: 'https://idp.example.test',
      });

    const ssoCheck = await request(app).get('/sso-check')
      .query({ email: 'alice@example.test' })
      .expect(200, {
        success: true,
        email: 'alice@example.test',
        entityId: 'https://idp.example.test',
        affiliationId: 'https://ror.org/example',
        displayName: 'Example University',
      });
    expect(ssoCheck.headers['cache-control']).toContain('no-store');

    jest.spyOn(users, 'findByEmail').mockResolvedValue({
      id: 'sso-linked-user',
      email: 'linked@personal.test',
      givenName: 'Linked',
      surName: 'User',
      role: 'RESEARCHER',
      affiliationId: 'https://ror.org/private-affiliation',
      languageId: 'en',
      ssoId: 'mock:linked@personal.test',
    } as never);
    jest.spyOn(users, 'findAffiliationByEmail').mockResolvedValue({
      affiliationId: 'https://ror.org/domain-affiliation',
      displayName: 'Domain University',
      ssoEntityId: 'https://idp.domain.test',
    });
    const accountIndependentCheck = await request(app).get('/sso-check')
      .query({ email: 'linked@personal.test' })
      .expect(200, {
        success: true,
        email: 'linked@personal.test',
        entityId: 'https://idp.domain.test',
        affiliationId: 'https://ror.org/domain-affiliation',
        displayName: 'Domain University',
      });
    expect(accountIndependentCheck.headers['cache-control']).toContain('no-store');
    expect(findSsoEntityIdByURI).not.toHaveBeenCalled();

    jest.spyOn(users, 'findAffiliationByEmail').mockResolvedValue({
      affiliationId: 'https://ror.org/domain-affiliation',
      displayName: 'Domain University',
    });
    const noEntityId = await request(app).get('/sso-check')
        .query({ email: 'linked@personal.test' })
        .expect(200, {
          success: true,
          email: 'linked@personal.test',
          affiliationId: 'https://ror.org/domain-affiliation',
          displayName: 'Domain University',
        });
    expect(noEntityId.headers['cache-control']).toContain('no-store');
    expect(findSsoEntityIdByURI).not.toHaveBeenCalled();

    const passthrough = await request(app).post('/sso')
      .send({ email: ssoCheck.body.email, entityId: ssoCheck.body.entityId })
      .expect(302);
    expect(passthrough.headers.location).toContain('entityID=https%3A%2F%2Fidp.example.test');

    jest.spyOn(users, 'findAffiliationByEmail')
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined);
    await request(app).post('/sso-check')
      .send({ email: 'nobody@missing.test' })
      .expect(404, { success: false, message: 'No affiliation found for this email' });
    await request(app).get('/sso-check')
      .query({ email: 'invalid' })
      .expect(400, { success: false, message: 'Invalid email address' });
  });

  it('rejects Shibboleth headers not authenticated by the trusted proxy', async () => {
    const { app } = await buildApp();

    await request(app).get('/sso/callback')
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-mail', 'alice@example.test')
      .expect(401, { success: false, message: 'Untrusted Shibboleth proxy' });
  });

  it('rejects Shibboleth headers missing an entityId', async () => {
    const { app } = await buildApp();

    await request(app).get('/sso/callback')
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-mail', 'alice@example.test')
      .expect(401, { success: false, message: 'Untrusted Shibboleth proxy' });
  });

  it('rejects Shibboleth headers missing an Shibboleth sessionId', async () => {
    const { app } = await buildApp();

    await request(app).get('/sso/callback')
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-mail', 'alice@example.test')
      .expect(401, { success: false, message: 'Untrusted Shibboleth proxy' });
  });

  it('registers an unknown Shibboleth user from the pending SSO assertion', async () => {
    const { app, cache } = await buildApp();
    const agent = request.agent(app);

    const passthru = await agent.get('/sso/passthru')
      .query({ email: 'alice@example.test', entityId: 'https://idp.example.test' })
      .expect(302);
    const shibbolethLogin = new URL(passthru.headers.location, 'http://auth.example.test');
    expect(shibbolethLogin.pathname).toBe('/Shibboleth.sso/Login');
    expect(shibbolethLogin.searchParams.get('entityID')).toBe('https://idp.example.test');
    const target = new URL(shibbolethLogin.searchParams.get('target')!);
    expect(target.origin).toBe('http://auth.example.test');
    expect(target.pathname).toBe('/sso/callback');
    expect(target.search).toBe('');

    const callback = await agent.get('/sso/callback/sso-session')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-givenname', 'Alice')
      .set('x-shib-sn', 'Example')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(302);
    expect(callback.headers.location).toBe('/signup');
    const pendingToken = cookie(callback, 'test_sso_pending');
    expect(pendingToken).toBeDefined();
    const pendingSignup = decodeJwt(pendingToken!);
    const signupId = pendingSignup.signupId as string;
    expect(pendingSignup).toMatchObject({
      email: 'alice@example.test',
      givenName: '',
      surName: 'Example',
      affiliation: 'Example University',
      affiliationId: 'https://ror.org/example',
    });
    await expect(cache.get(`auth:sso-pending:${signupId}`)).resolves.toEqual(expect.stringContaining('alice@example.test'));
    expect(cookie(callback, 'test_access')).toBeUndefined();
    expect(cookie(callback, 'test_refresh')).toBeUndefined();

    const csrf = await agent.get('/csrf').expect(200);
    const signup = await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        givenName: 'Alice',
        surName: 'Example',
        acceptedTerms: 'true',
      })
      .expect(201, { success: true, message: 'ok' });
    expect(database.findUserByEmail('alice@example.test')).toMatchObject({
      email: 'alice@example.test',
      role: 'RESEARCHER',
    });
    const createdUser = database.findUserByEmail('alice@example.test');
    const pepperedSsoId = crypto
      .createHmac('sha256', 'test-pepper-secret')
      .update('alice@example.test')
      .digest('hex');
    expect(pepperedSsoId).toEqual(createdUser!.ssoId!);
    expect(cookie(signup, 'test_access')).toBeDefined();
    expect(cookie(signup, 'test_refresh')).toBeDefined();
    expect(setCookies(signup).join(';')).toContain('test_sso_pending=;');
    await expect(cache.get(`auth:sso-pending:${signupId}`)).resolves.toBeUndefined();
  });

  it('does not issue tokens for an unlinked Shibboleth assertion', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const csrf = await agent.get('/csrf').expect(200);

    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'alice@example.test',
        password: 'Passw0rd!',
        givenName: 'Alice',
        surName: 'Example',
        affiliationId: 'https://ror.org/example',
        acceptedTerms: 'true',
      })
      .expect(201);

    const callback = await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .set('x-shib-mail', 'unknown@example.test')
      .expect(302);
    expect(callback.headers.location).toBe('/signup');
    expect(cookie(callback, 'test_access')).toBeUndefined();
    expect(cookie(callback, 'test_refresh')).toBeUndefined();
  });

  it('links an SSO identity when an authenticated account completes the callback', async () => {
    const { app, users } = await buildApp();
    const agent = request.agent(app);
    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'jdoe@example.test',
        password: 'Passw0rd!',
        givenName: 'John',
        surName: 'Doe',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    const linkSsoId = jest.spyOn(users, 'linkSsoId');
    const callback = await agent.get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:john.doe@example.test')
      .set('x-shib-mail', 'john.doe@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(302);

    expect(linkSsoId).toHaveBeenCalledWith('1', 'mock:john.doe@example.test');
    expect(callback.headers.location).toBe('/account/connections?linked=true');
  });

  it('rejects linking a second SSO identity to an authenticated account', async () => {
    const { app, users } = await buildApp();
    const agent = request.agent(app);
    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'jdoe@example.test',
        password: 'Passw0rd!',
        givenName: 'John',
        surName: 'Doe',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    await agent.get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:john.doe@example.test')
      .set('x-shib-mail', 'john.doe@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(302);

    jest.spyOn(users, 'findById').mockResolvedValueOnce({
      id: '1',
      email: 'jdoe@example.test',
      hasSSO: true,
    } as never);

    await agent.get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:john.doe@other.example.test')
      .set('x-shib-mail', 'john.doe@other.example.test')
      .set('x-shib-session-id', 'another-sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(409, { success: false, message: 'Account is already linked to an SSO identity' });
  });

  it('does not link a pending SSO identity during password sign-in', async () => {
    const { app, cache, users } = await buildApp();
    const agent = request.agent(app);
    const signupCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', signupCsrf.headers['x-csrf-token'] as string)
      .send({
        email: 'jdoe@example.test',
        password: 'Passw0rd!',
        givenName: 'John',
        surName: 'Doe',
        affiliationId: '',
        acceptedTerms: 'true',
      })
      .expect(201);

    const signoutCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-out')
      .set('X-CSRF-Token', signoutCsrf.headers['x-csrf-token'] as string)
      .expect(200);

    const callback = await agent.get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:john.doe@example.test')
      .set('x-shib-mail', 'john.doe@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(302);
    const pendingToken = cookie(callback, 'test_sso_pending');
    const signupId = decodeJwt(pendingToken!).signupId as string;

    const linkSsoId = jest.spyOn(users, 'linkSsoId');
    const signInCsrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-in')
      .set('X-CSRF-Token', signInCsrf.headers['x-csrf-token'] as string)
      .send({ email: 'jdoe@example.test', password: 'Passw0rd!' })
      .expect(200, { success: true, message: 'ok' });

    expect(linkSsoId).not.toHaveBeenCalled();
    await expect(cache.get(`auth:sso-pending:${signupId}`)).resolves.toBeDefined();
  });

  it('does not claim invitations for a pending SSO signup with a different email', async () => {
    const { app, users } = await buildApp();
    const agent = request.agent(app);

    await agent.get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(302);

    const create = jest.spyOn(users, 'create');
    const csrf = await agent.get('/csrf').expect(200);
    await agent.post('/sign-up')
      .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
      .send({
        email: 'invited@example.test',
        givenName: 'Alice',
        surName: 'Example',
        acceptedTerms: 'true',
      })
      .expect(201);

    expect(create).toHaveBeenCalledWith(expect.objectContaining({
      claimOpenInvitations: false,
    }));
  });

  it('rejects SSO assertions from an unconfigured identity provider', async () => {
    const { app, users } = await buildApp();
    jest.spyOn(users, 'findSsoEntityIdById').mockResolvedValueOnce(undefined);

    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://unknown-idp.example.test')
      .expect(400, { success: false, message: 'No SSO entity info found for this entityId' });
  });

  it('does not link a locked account from an SSO assertion', async () => {
    const { app, users } = await buildApp();
    jest.spyOn(users, 'findByEmail').mockResolvedValueOnce({
      id: 'locked-user',
      email: 'alice@example.test',
      givenName: 'Alice',
      surName: 'Example',
      role: 'RESEARCHER',
      affiliationId: '',
      languageId: '',
      acceptedTerms: true,
      locked: true,
      remainingSignInAttempts: 0,
      tokenVersion: 0,
    } as never);
    const linkSsoId = jest.spyOn(users, 'linkSsoId');

    await request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:alice@example.test')
      .set('x-shib-mail', 'alice@example.test')
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test')
      .expect(401, { success: false, message: 'Account is locked' });

    expect(linkSsoId).not.toHaveBeenCalled();
  });
});
