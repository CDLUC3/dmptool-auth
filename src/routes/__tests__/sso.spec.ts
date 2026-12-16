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
      affiliationId: 'https://ror.org/example',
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
        affiliationId: 'https://ror.org/example',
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
        affiliationId: 'https://ror.org/example',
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
        affiliationId: 'https://ror.org/example',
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

  describe('affiliation checks when linking', () => {
    const signUp = async (agent: ReturnType<typeof request.agent>, affiliationId: string): Promise<void> => {
      const csrf = await agent.get('/csrf').expect(200);
      await agent.post('/sign-up')
        .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
        .send({
          email: 'jdoe@example.test',
          password: 'Passw0rd!',
          givenName: 'John',
          surName: 'Doe',
          affiliationId,
          acceptedTerms: 'true',
        })
        .expect(201);
    };

    it('does not link an authenticated account from another affiliation and tells the user why', async () => {
      const { app, users } = await buildApp();
      const agent = request.agent(app);
      await signUp(agent, 'https://ror.org/other');
      const linkSsoId = jest.spyOn(users, 'linkSsoId');

      const callback = await agent.get('/sso/callback')
        .set(shibbolethProxyHeaders)
        .set('x-shib-eppn', 'mock:john.doe@example.test')
        .set('x-shib-mail', 'john.doe@example.test')
        .set('x-shib-session-id', 'sso-session')
        .set('x-shib-identity-provider', 'https://idp.example.test')
        .expect(302);

      expect(callback.headers.location).toBe('/account/connections?error=sso-affiliation-mismatch');
      expect(linkSsoId).not.toHaveBeenCalled();
      expect(cookie(callback, 'test_access')).toBeUndefined();
      expect(database.findUserByEmail('jdoe@example.test')?.ssoId).toBeNull();
    });

    it('returns a conflict instead of auto-linking an email match from another affiliation', async () => {
      const { app, users } = await buildApp();
      await signUp(request.agent(app), 'https://ror.org/other');
      const linkSsoId = jest.spyOn(users, 'linkSsoId');

      const callback = await request(app).get('/sso/callback')
        .set(shibbolethProxyHeaders)
        .set('x-shib-eppn', 'mock:jdoe@example.test')
        .set('x-shib-mail', 'jdoe@example.test')
        .set('x-shib-session-id', 'sso-session')
        .set('x-shib-identity-provider', 'https://idp.example.test')
        .expect(409, {
          success: false,
          message: "Your account's affiliation does not match the organization you signed in with",
        });

      expect(linkSsoId).not.toHaveBeenCalled();
      expect(cookie(callback, 'test_access')).toBeUndefined();
    });

    describe('when several affiliations share the identity provider', () => {
      // The lookup by entity ID returns a sibling affiliation, not the account's own one
      const withSharedIdentityProvider = async () => {
        const built = await buildApp();
        jest.spyOn(built.users, 'findSsoEntityIdById').mockResolvedValue({
          affiliationId: 'https://ror.org/sibling',
          displayName: 'Sibling Campus',
          ssoEntityId: 'https://idp.example.test',
        });
        return built;
      };

      it('auto-links an email match from any affiliation that uses the identity provider', async () => {
        const { app, users } = await withSharedIdentityProvider();
        await signUp(request.agent(app), 'https://ror.org/example');
        const linkSsoId = jest.spyOn(users, 'linkSsoId');

        const callback = await request(app).get('/sso/callback')
          .set(shibbolethProxyHeaders)
          .set('x-shib-eppn', 'mock:jdoe@example.test')
          .set('x-shib-mail', 'jdoe@example.test')
          .set('x-shib-session-id', 'sso-session')
          .set('x-shib-identity-provider', 'https://idp.example.test')
          .expect(302);

        expect(callback.headers.location).toBe('/');
        expect(linkSsoId).toHaveBeenCalledWith('1', 'mock:jdoe@example.test');
      });

      it('links a signed-in account from any affiliation that uses the identity provider', async () => {
        const { app, users } = await withSharedIdentityProvider();
        const agent = request.agent(app);
        await signUp(agent, 'https://ror.org/example');
        const linkSsoId = jest.spyOn(users, 'linkSsoId');

        const callback = await agent.get('/sso/callback')
          .set(shibbolethProxyHeaders)
          .set('x-shib-eppn', 'mock:john.doe@example.test')
          .set('x-shib-mail', 'john.doe@example.test')
          .set('x-shib-session-id', 'sso-session')
          .set('x-shib-identity-provider', 'https://idp.example.test')
          .expect(302);

        expect(callback.headers.location).toBe('/account/connections?linked=true');
        expect(linkSsoId).toHaveBeenCalledWith('1', 'mock:john.doe@example.test');
      });

      it('adds the asserted email for an account from any affiliation that uses the identity provider', async () => {
        const { app, users } = await withSharedIdentityProvider();
        await signUp(request.agent(app), 'https://ror.org/example');
        jest.spyOn(users, 'findBySsoId').mockResolvedValue(await users.findById('1'));
        const addSsoEmail = jest.spyOn(users, 'addSsoEmail').mockResolvedValue('confirmed');

        await request(app).get('/sso/callback')
          .set(shibbolethProxyHeaders)
          .set('x-shib-eppn', 'mock:jdoe@example.test')
          .set('x-shib-mail', 'john.doe@example.test')
          .set('x-shib-session-id', 'sso-session')
          .set('x-shib-identity-provider', 'https://idp.example.test')
          .expect(302);

        expect(addSsoEmail).toHaveBeenCalledWith('1', 'john.doe@example.test');
      });
    });

    it('does not link an account without an affiliation', async () => {
      const { app, users } = await buildApp();
      await signUp(request.agent(app), '');
      const linkSsoId = jest.spyOn(users, 'linkSsoId');

      await request(app).get('/sso/callback')
        .set(shibbolethProxyHeaders)
        .set('x-shib-eppn', 'mock:jdoe@example.test')
        .set('x-shib-mail', 'jdoe@example.test')
        .set('x-shib-session-id', 'sso-session')
        .set('x-shib-identity-provider', 'https://idp.example.test')
        .expect(409);

      expect(linkSsoId).not.toHaveBeenCalled();
    });

    it('still signs in a user already linked by SSO identity after they change affiliation', async () => {
      const { app, users } = await buildApp();
      await signUp(request.agent(app), 'https://ror.org/example');
      const callbackFor = () => request(app).get('/sso/callback')
        .set(shibbolethProxyHeaders)
        .set('x-shib-eppn', 'mock:jdoe@example.test')
        .set('x-shib-mail', 'jdoe@example.test')
        .set('x-shib-session-id', 'sso-session')
        .set('x-shib-identity-provider', 'https://idp.example.test');
      await callbackFor().expect(302);

      jest.spyOn(users, 'findBySsoId').mockImplementationOnce(async (ssoId: string) => {
        const user = await users.findByEmail('jdoe@example.test');
        return user && ssoId ? { ...user, affiliationId: 'https://ror.org/other' } : undefined;
      });
      const callback = await callbackFor().expect(302);
      expect(callback.headers.location).toBe('/');
      expect(cookie(callback, 'test_access')).toBeDefined();
    });
  });

  describe('adding the asserted email', () => {
    // Create an account whose SSO identity is already linked. The mock database does not store the SSO ID,
    // so the lookup by SSO identity is stubbed to return the account.
    const linkedApp = async () => {
      const built = await buildApp();
      const csrf = await request(built.app).get('/csrf').expect(200);
      await request(built.app).post('/sign-up')
        .set('X-CSRF-Token', csrf.headers['x-csrf-token'] as string)
        .send({
          email: 'jdoe@example.test',
          password: 'Passw0rd!',
          givenName: 'John',
          surName: 'Doe',
          affiliationId: 'https://ror.org/example',
          acceptedTerms: 'true',
        })
        .expect(201);
      const linkedUser = await built.users.findById('1');
      const findBySsoId = jest.spyOn(built.users, 'findBySsoId').mockResolvedValue(linkedUser);
      const addSsoEmail = jest.spyOn(built.users, 'addSsoEmail').mockResolvedValue('confirmed');
      return { ...built, addSsoEmail, findBySsoId };
    };
    const callback = (app: Parameters<typeof request>[0], email: string) => request(app).get('/sso/callback')
      .set(shibbolethProxyHeaders)
      .set('x-shib-eppn', 'mock:jdoe@example.test')
      .set('x-shib-mail', email)
      .set('x-shib-session-id', 'sso-session')
      .set('x-shib-identity-provider', 'https://idp.example.test');

    it('does not add the email when the user was matched by it or it is already their primary email', async () => {
      const { app, addSsoEmail, findBySsoId } = await linkedApp();

      // Matched by email: the SSO identity is not linked yet
      findBySsoId.mockResolvedValueOnce(undefined);
      await callback(app, 'jdoe@example.test').expect(302);
      expect(addSsoEmail).not.toHaveBeenCalled();

      await callback(app, ' JDoe@Example.test').expect(302);
      expect(addSsoEmail).not.toHaveBeenCalled();
    });

    it('adds the asserted email to a user matched by their SSO identity', async () => {
      const { app, addSsoEmail } = await linkedApp();

      const result = await callback(app, 'John.Doe@Example.test').expect(302);

      expect(addSsoEmail).toHaveBeenCalledWith('1', 'John.Doe@Example.test');
      expect(result.headers.location).toBe('/');
      expect(cookie(result, 'test_access')).toBeDefined();
    });

    it('does not add the email when the identity provider is not the one for the account affiliation', async () => {
      const { app, users, addSsoEmail, findBySsoId } = await linkedApp();
      // The same subject linked through another affiliation's identity provider
      const linkedUser = await users.findById('1');
      findBySsoId.mockResolvedValue({ ...linkedUser!, affiliationId: 'https://ror.org/other' });

      const result = await callback(app, 'jdoe.other@example.test').expect(302);

      expect(addSsoEmail).not.toHaveBeenCalled();
      expect(result.headers.location).toBe('/');
      expect(cookie(result, 'test_access')).toBeDefined();
    });

    it('still signs the user in when the email belongs to another account or cannot be added', async () => {
      const { app, addSsoEmail } = await linkedApp();

      addSsoEmail.mockResolvedValueOnce('claimedByOther');
      const claimed = await callback(app, 'someone.else@example.test').expect(302);
      expect(cookie(claimed, 'test_access')).toBeDefined();

      addSsoEmail.mockRejectedValueOnce(new Error('database unavailable'));
      const failed = await callback(app, 'someone.else@example.test').expect(302);
      expect(cookie(failed, 'test_access')).toBeDefined();
      expect(addSsoEmail).toHaveBeenCalledTimes(2);
    });

    it('still signs the user in when the identity provider asserts a malformed email', async () => {
      const { app, users, addSsoEmail } = await linkedApp();
      // Use the real method, which rejects the value before touching the database
      addSsoEmail.mockRestore();
      const realAddSsoEmail = jest.spyOn(users, 'addSsoEmail');

      const result = await callback(app, 'not-an-email').expect(302);

      await expect(realAddSsoEmail.mock.results[0]?.value).resolves.toBe('invalid');
      expect(result.headers.location).toBe('/');
      expect(cookie(result, 'test_access')).toBeDefined();
    });
  });
});
