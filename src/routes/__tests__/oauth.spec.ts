import request from 'supertest';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { Provider } from 'oidc-provider';
import { buildApp, database, resetTestState, interactionUid } from './helpers.js';
const { oAuthRoutes } = await import('../oAuth.js');
const { OauthClientStore } = await import('../../models/oauthClientStore.js');
const { OrcidService } = await import('../../orcid.js');
const { ExternalOAuthConnection } = await import('../../models/externalOauthConnectionStore.js');

const mockToken = {
  id: "user-1",
  email: "user@example.test",
  givenName: "Test",
  surName: "User",
  role: "RESEARCHER",
  affiliationId: "",
  languageId: "en-US",
  jti: "token-id",
  tokenVersion: 0,
};

const createRouteHarness = (promptName = 'login') => {
  const details: {
    uid: string;
    prompt: { name: string; details: Record<string, unknown> };
    params: { client_id: unknown };
    session: { accountId?: string } | undefined;
    grantId: string | undefined;
  } = {
    uid: 'interaction-1',
    prompt: { name: promptName, details: {} as Record<string, unknown> },
    params: { client_id: 'client-1' as unknown },
    session: { accountId: 'user-1' },
    grantId: undefined as string | undefined,
  };
  const interactionDetails = jest.fn<() => Promise<unknown>>().mockResolvedValue(details);
  const interactionFinished = jest.fn<(
    request: Request,
    response: Response,
    result: unknown,
    options?: { mergeWithLastSubmission?: boolean },
  ) => Promise<void>>(async (_request, response) => {
    response.status(204).end();
  });
  const callbackHandler = async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    if (request.path === '/callback') {
      response.status(204).end();
    } else {
      next();
    }
  };
  const callback = jest.fn(() => callbackHandler);
  const createdGrant = {
    addOIDCScope: jest.fn(),
    addOIDCClaims: jest.fn(),
    addResourceScope: jest.fn(),
    save: jest.fn<() => Promise<string>>().mockResolvedValue('grant-1'),
    destroy: jest.fn(),
  };
  class GrantMock {
    addOIDCScope = createdGrant.addOIDCScope;
    addOIDCClaims = createdGrant.addOIDCClaims;
    addResourceScope = createdGrant.addResourceScope;
    save = createdGrant.save;
  }
  const findGrant = jest.fn<(grantId: string) => Promise<typeof createdGrant | undefined>>();
  const provider = {
    interactionDetails,
    interactionFinished,
    callback,
    Grant: Object.assign(GrantMock, {
      find: findGrant,
    }),
  } as unknown as Provider;
  const authenticate = jest.fn();
  const findById = jest.fn().mockResolvedValue({ id: 'user-1' });
  const setOrcid = jest.fn().mockResolvedValue(true);
  const users = { authenticate, findById, setOrcid };
  const verifyAccessToken = jest.fn().mockResolvedValue(mockToken as never);
  const tokens = { verifyAccessToken };
  const logger = { debug: jest.fn(), error: jest.fn() };
  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  oAuthRoutes({
    logger,
    tokens: { access: 'access' },
    orcid: {
      baseIdUrl: 'https://orcid.org',
      authUrl: 'https://sandbox.orcid.org/oauth/authorize',
      tokenUrl: 'https://sandbox.orcid.org/oauth/token',
      callbackUrl: 'https://auth.example.test/orcid/callback',
      baseApiUrl: 'https://api.sandbox.orcid.org/v3.0',
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
    },
  } as never, app, provider, tokens as never, users as never);
  app.use((error: Error, _request: Request, response: Response, next: (error?: Error) => void) => {
    void next;
    response.status(500).json({ message: error.message });
  });

  return {
    app,
    details,
    interactionDetails,
    interactionFinished,
    callback,
    createdGrant,
    findGrant,
    authenticate,
    findById,
    setOrcid,
    verifyAccessToken,
    logger,
  };
};

const ownedClient = {
  userId: 'user-1',
  client_id: 'client-1',
  client_secret: 'secret',
  client_name: 'Client',
  application_type: 'web',
  token_endpoint_auth_method: 'client_secret_basic',
  grant_types: ['client_credentials'],
  response_types: [],
  pkce: false,
  extraClientMetadata: { contactName: 'Owner', contactEmail: 'owner@example.test' },
  redirect_uris: ['https://client.example.test/callback'],
};

type RouteHandler = (request: Request, response: Response, next: NextFunction) => Promise<void> | void;
type RouteStackLayer = { method?: string; handle: RouteHandler };
type ExpressRouteLayer = { route?: { path: string; methods: Record<string, boolean>; stack: RouteStackLayer[] } };

const registeredHandler = (app: express.Express, method: string, path: string): RouteHandler => {
  const router = (app as unknown as { router: { stack: ExpressRouteLayer[] } }).router;
  const route = router.stack.find((layer) => layer.route?.path === path && layer.route.methods[method])?.route;
  const handler = [...(route?.stack ?? [])].reverse().find((layer) => layer.method === method)?.handle;
  if (!handler) throw new Error(`No ${method.toUpperCase()} handler registered for ${path}`);
  return handler;
};

const directResponse = (): {
  response: Response;
  status: jest.Mock;
  json: jest.Mock;
} => {
  const status = jest.fn().mockReturnThis();
  const json = jest.fn().mockReturnThis();
  return {
    response: { status, json } as unknown as Response,
    status,
    json,
  };
};

describe('OAuth routes', () => {
  beforeEach(() => resetTestState());
  afterEach(async () => jest.restoreAllMocks());

  it('returns interaction details and forwards lookup errors', async () => {
    const harness = createRouteHarness();
    await request(harness.app).get('/interaction/interaction-1').expect(200, {
      uid: 'interaction-1',
      prompt: 'login',
      clientId: 'client-1',
      params: { client_id: 'client-1' },
    });

    harness.interactionDetails.mockRejectedValueOnce(new Error('interaction lookup failed'));
    await request(harness.app).get('/interaction/interaction-1').expect(500, {
      message: 'interaction lookup failed',
    });
    expect(harness.logger.error).toHaveBeenCalledTimes(1);
  });

  it('handles failed and successful login interactions', async () => {
    const harness = createRouteHarness();
    harness.authenticate.mockResolvedValueOnce({ id: '', locked: false } as never);
    await request(harness.app).post('/interaction/interaction-1')
      .send({ email: 'user@example.test', password: 'bad-password' })
      .expect(401, { success: false, message: 'Invalid credentials' });

    harness.authenticate.mockResolvedValueOnce({ id: "user-1", locked: false } as never);
    await request(harness.app).post('/interaction/interaction-1')
      .send({ email: 'user@example.test', password: 'good-password' })
      .expect(204);
    expect(harness.interactionFinished.mock.calls[0]?.[2]).toMatchObject({
      login: { accountId: 'user-1', acr: 'pwd', amr: ['pwd'], remember: true },
    });
  });

  it('adds missing scopes, claims, and resource scopes to a new consent grant', async () => {
    const harness = createRouteHarness('consent');
    harness.details.prompt.details = {
      missingOIDCScope: ['openid', 'profile'],
      missingOIDCClaims: ['email'],
      missingResourceScopes: {
        'https://api.example.test': ['read', 'write'],
        'https://empty.example.test': [],
      },
    };

    await request(harness.app).post('/interaction/interaction-1').send({}).expect(204);

    expect(harness.createdGrant.addOIDCScope).toHaveBeenCalledWith('openid profile');
    expect(harness.createdGrant.addOIDCClaims).toHaveBeenCalledWith(['email']);
    expect(harness.createdGrant.addResourceScope).toHaveBeenCalledWith(
      'https://api.example.test',
      'read write',
    );
    expect(harness.createdGrant.save).toHaveBeenCalled();
    expect(harness.interactionFinished.mock.calls[0]?.[2]).toEqual({ consent: { grantId: 'grant-1' } });
    expect(harness.interactionFinished.mock.calls[0]?.[3]).toEqual({ mergeWithLastSubmission: true });
  });

  it('reuses an existing consent grant when no additional scopes or claims are needed', async () => {
    const harness = createRouteHarness('consent');
    const existingGrant = {
      ...harness.createdGrant,
      addOIDCScope: jest.fn(),
      addOIDCClaims: jest.fn(),
      addResourceScope: jest.fn(),
    };
    harness.details.grantId = 'existing-grant';
    harness.details.prompt.details = {
      missingOIDCScope: 'invalid',
      missingOIDCClaims: [],
    };
    harness.findGrant.mockResolvedValueOnce(existingGrant);

    await request(harness.app).post('/interaction/interaction-1').send({}).expect(204);

    expect(harness.findGrant).toHaveBeenCalledWith('existing-grant');
    expect(existingGrant.addOIDCScope).not.toHaveBeenCalled();
    expect(existingGrant.addOIDCClaims).not.toHaveBeenCalled();
    expect(existingGrant.addResourceScope).not.toHaveBeenCalled();
    expect(existingGrant.save).toHaveBeenCalled();
  });

  it('rejects invalid consent context, missing grants, and unsupported prompts', async () => {
    const harness = createRouteHarness('consent');
    harness.details.session = undefined;
    await request(harness.app).post('/interaction/interaction-1').send({})
      .expect(500, { message: 'Consent interaction is missing an account or client ID' });

    harness.details.session = { accountId: 'user-1' };
    harness.details.params.client_id = undefined;
    await request(harness.app).post('/interaction/interaction-1').send({})
      .expect(500, { message: 'Consent interaction is missing an account or client ID' });

    harness.details.params.client_id = 'client-1';
    harness.details.grantId = 'missing-grant';
    harness.findGrant.mockResolvedValueOnce(undefined);
    await request(harness.app).post('/interaction/interaction-1').send({})
      .expect(500, { message: 'Unable to load grant: missing-grant' });

    harness.details.prompt.name = 'select_account';
    await request(harness.app).post('/interaction/interaction-1').send({})
      .expect(400, { error: 'unsupported_interaction' });
  });

  it('forwards errors during interaction completion and delegates the provider callback', async () => {
    const harness = createRouteHarness();
    harness.authenticate.mockResolvedValueOnce({ id: "user-1", locked: false } as never);
    harness.interactionFinished.mockRejectedValueOnce(new Error('interaction completion failed'));
    await request(harness.app).post('/interaction/interaction-1')
      .send({ email: 'user@example.test', password: 'password' })
      .expect(500, { message: 'interaction completion failed' });

    await request(harness.app).get('/callback').expect(204);
    expect(harness.callback).toHaveBeenCalledTimes(1);
  });

  it('returns active OAuth grants only to authorized callers', async () => {
    const harness = createRouteHarness();
    const findGrants = jest.spyOn(OauthClientStore.prototype, 'findActiveGrantsByUserId');

    await request(harness.app).get('/oauth-grants/user-1').expect(401, { error: 'Unauthorized' });
    expect(findGrants).not.toHaveBeenCalled();

    findGrants.mockResolvedValueOnce([]);
    await request(harness.app).get('/oauth-grants/user-1').set('Cookie', 'access=valid')
      .expect(200, { success: true, grants: [] });

    const grants = [{ id: 'grant-1', userId: 'user-1', clientId: 'client-1' }];
    findGrants.mockResolvedValueOnce(grants as never);
    await request(harness.app).get('/oauth-grants/user-1').set('Cookie', 'access=valid')
      .expect(200, { success: true, grants });
    expect(findGrants).toHaveBeenLastCalledWith(expect.anything(), 'user-1');

    findGrants.mockRejectedValueOnce(new Error('grant lookup failed'));
    await request(harness.app).get('/oauth-grants/user-1').set('Cookie', 'access=valid')
      .expect(500, { message: 'grant lookup failed' });
    expect(harness.logger.error).toHaveBeenCalledWith(
      { error: expect.any(Error) },
      'OIDC grants - error retrieving grants',
    );

    // Non-super-admin users cannot view grants for other users
    harness.verifyAccessToken.mockResolvedValue({ ...mockToken, id: "user-2" } as never);
    await request(harness.app).get("/oauth-grants/user-1").set("Cookie", "access=valid")
      .expect(401, { error: "Unauthorized" });

    // Super admin can view grants for any user
    harness.verifyAccessToken.mockResolvedValue({ ...mockToken, id: "user-2", role: "SUPERADMIN" } as never);
    findGrants.mockResolvedValueOnce(grants as never);
    await request(harness.app).get("/oauth-grants/user-1").set("Cookie", "access=valid")
      .expect(200, { success: true, grants });
    expect(findGrants).toHaveBeenLastCalledWith(expect.anything(), "user-1");
  });

  it('authorizes OAuth grant revocation and handles missing grants and failures', async () => {
    const harness = createRouteHarness();
    const grant = { accountId: "user-1", jti: "test-jti", destroy: harness.createdGrant.destroy };

    await request(harness.app).delete("/oauth-grants/grant-1").expect(401, { error: "Unauthorized" });

    harness.findGrant.mockResolvedValueOnce(undefined);
    await request(harness.app).delete("/oauth-grants/missing").set("Cookie", "access=valid")
      .expect(404, { error: "Grant not found" });

    harness.findGrant.mockResolvedValueOnce({ accountId: "other-user" } as never);
    await request(harness.app).delete("/oauth-grants/grant-1").set("Cookie", "access=valid")
      .expect(404, { error: "Grant not found" });
    expect(harness.createdGrant.destroy).not.toHaveBeenCalled();

    harness.findGrant.mockResolvedValueOnce(grant as never);
    await request(harness.app).delete("/oauth-grants/grant-1").set("Cookie", "access=valid").expect(204);
    expect(harness.createdGrant.destroy).toHaveBeenCalledTimes(1);

    harness.findGrant.mockRejectedValueOnce(new Error("grant lookup failed"));
    await request(harness.app).delete("/oauth-grants/grant-2").set("Cookie", "access=valid")
      .expect(500, { error: "Unable to revoke grant at this time." });

    harness.findGrant.mockResolvedValueOnce(grant as never);
    harness.createdGrant.destroy.mockRejectedValueOnce(new Error("revoke failed"));
    await request(harness.app).delete("/oauth-grants/grant-3").set("Cookie", "access=valid")
      .expect(500, { error: "Unable to revoke grant at this time." });

    // Non-super-admin users cannot view grants for other users
    harness.verifyAccessToken.mockResolvedValue({ ...mockToken, id: "user-2" } as never);
    await request(harness.app).delete("/oauth-grants/grant-1").set("Cookie", "access=valid")
      .expect(404, { error: "Grant not found" });

    // Super admin can view grants for any user
    harness.verifyAccessToken.mockResolvedValue({ ...mockToken, id: "user-2", role: "SUPERADMIN" } as never);
    harness.findGrant.mockResolvedValueOnce(grant as never);
    await request(harness.app).delete("/oauth-grants/grant-1").set("Cookie", "access=valid")
      .expect(204);
    expect(harness.createdGrant.destroy).toHaveBeenCalledTimes(3);
  });

  it('returns bad requests when defensive path parameter checks receive missing values', async () => {
    const harness = createRouteHarness();
    const cases = [
      { method: 'get', path: '/oauth-clients/:userId', body: { error: 'User ID is required' } },
      { method: 'put', path: '/oauth-clients/:clientId', body: { error: 'Client ID is required' } },
      { method: 'delete', path: '/oauth-clients/:clientId', body: { error: 'Client ID is required' } },
      { method: 'get', path: '/oauth-grants/:userId', body: { error: 'User ID is required' } },
      { method: 'delete', path: '/oauth-grants/:grantId', body: { error: 'Grant ID is required' } },
    ];

    for (const testCase of cases) {
      const { response, status, json } = directResponse();
      await registeredHandler(harness.app, testCase.method, testCase.path)(
        { params: {} } as Request,
        response,
        jest.fn<NextFunction>() as unknown as NextFunction,
      );
      expect(status).toHaveBeenCalledWith(400);
      expect(json).toHaveBeenCalledWith(testCase.body);
    }
  });

  it('authorizes client lookup and restricts results to the owning user', async () => {
    const harness = createRouteHarness();
    const findActive = jest.spyOn(OauthClientStore.prototype, 'findActiveByUserId');

    const unauthenticated = await request(harness.app).get('/oauth-clients/user-1');
    expect(unauthenticated.body).toEqual({ error: 'Unauthorized' });
    expect(unauthenticated.status).toBe(401);
    expect(findActive).not.toHaveBeenCalled();

    findActive.mockResolvedValueOnce(undefined);
    await request(harness.app).get('/oauth-clients/missing').set('Cookie', 'access=valid')
      .expect(404, { error: 'Client not found' });

    findActive.mockResolvedValueOnce({
      ...ownedClient,
      userId: 'other-user',
    });
    await request(harness.app).get('/oauth-clients/other-user').set('Cookie', 'access=valid')
      .expect(404, { error: 'Client not found' });

    findActive.mockResolvedValueOnce(ownedClient);
    await request(harness.app).get('/oauth-clients/user-1').set('Cookie', 'access=valid')
      .expect(200, { success: true, client: ownedClient });
    expect(findActive).toHaveBeenLastCalledWith(expect.anything(), 'user-1');

    harness.verifyAccessToken.mockRejectedValueOnce(new Error("token verification failed") as never);
    await request(harness.app).get('/oauth-clients/user-1').set('Cookie', 'access=invalid')
      .expect(500, { message: 'token verification failed' });

    findActive.mockRejectedValueOnce(new Error('client lookup failed'));
    await request(harness.app).get('/oauth-clients/user-1').set('Cookie', 'access=valid')
      .expect(500, { message: 'client lookup failed' });
  });

  it('validates and registers OAuth clients for authenticated users', async () => {
    const harness = createRouteHarness();
    const addClient = jest.spyOn(OauthClientStore.prototype, 'addClient');

    await request(harness.app).post('/oauth-clients').send({})
      .expect(401, { error: 'Unauthorized' });
    await request(harness.app).post('/oauth-clients').set('Cookie', 'access=valid').send({})
      .expect(400, { error: 'Contact name and email are required' });

    addClient.mockResolvedValueOnce(undefined);
    await request(harness.app).post('/oauth-clients').set('Cookie', 'access=valid')
      .send({ contactName: 'Owner', contactEmail: 'owner@example.test' })
      .expect(500, { error: 'Failed to register client' });

    addClient.mockResolvedValueOnce(ownedClient);
    await request(harness.app).post('/oauth-clients').set('Cookie', 'access=valid')
      .send({
        contactName: 'Owner',
        contactEmail: 'owner@example.test',
        clientName: 'Client',
        redirectUris: ownedClient.redirect_uris,
      })
      .expect(201, { success: true, client: ownedClient });
    expect(addClient).toHaveBeenLastCalledWith(
      expect.objectContaining({ tokens: expect.anything() }),
      'user-1',
      'Owner',
      'owner@example.test',
      'Client',
      ownedClient.redirect_uris,
    );

    addClient.mockRejectedValueOnce(new Error('database unavailable'));
    await request(harness.app)
      .post("/oauth-clients")
      .set("Cookie", "access=valid")
      .send({ contactName: "Owner", contactEmail: "owner@example.test" })
      .expect(500, { error: "Unable to add new client at this time." });
  });

  it('validates ownership and updates OAuth client contact details', async () => {
    const harness = createRouteHarness();
    const findActive = jest.spyOn(OauthClientStore.prototype, 'findActive');
    const updateClient = jest.spyOn(OauthClientStore.prototype, 'updateClient');

    await request(harness.app).put('/oauth-clients/client-1').send({})
      .expect(401, { error: 'Unauthorized' });

    // No contact information or client secret provided
    await request(harness.app)
      .put("/oauth-clients/client-1")
      .set("Cookie", "access=valid")
      .send({})
      .expect(400, { error: "Contact information or client secret is invalid" });

    // Invalid contact email provided
    await request(harness.app)
      .put("/oauth-clients/client-1")
      .set("Cookie", "access=valid")
      .send({ contactName: 'Owner', contactEmail: 'invalid-email', clientSecret: 'client-secret' })
      .expect(400, { error: "Contact information or client secret is invalid" });

    // Invalid client secret provided
    await request(harness.app)
      .put("/oauth-clients/client-1")
      .set("Cookie", "access=valid")
      .send({ contactName: 'Owner', contactEmail: 'owner@example.test', clientSecret: 'invalid-secret' })
      .expect(400, { error: "Contact information or client secret is invalid" });

    findActive.mockResolvedValueOnce(undefined);
    await request(harness.app).put('/oauth-clients/client-1').set('Cookie', 'access=valid')
      .send({ contactName: 'Owner', contactEmail: 'owner@example.test', clientSecret: 'client-secretzzz-1234567890-0987654321' })
      .expect(404, { error: 'Client not found' });

    findActive.mockResolvedValueOnce({
      ...ownedClient,
      userId: 'other-user',
    });
    await request(harness.app).put('/oauth-clients/client-1').set('Cookie', 'access=valid')
      .send({ contactName: 'Owner', contactEmail: 'owner@example.test', clientSecret: 'client-secretzzz-1234567890-0987654321' })
      .expect(404, { error: 'Client not found' });

    findActive.mockResolvedValueOnce(ownedClient);
    updateClient.mockResolvedValueOnce(ownedClient);
    await request(harness.app)
      .put("/oauth-clients/client-1")
      .set("Cookie", "access=valid")
      .send({
        contactName: "New Owner",
        contactEmail: "new@example.test",
        clientName: "New Client",
        clientSecret: "client-secretzzz-1234567890-0987654321",
      })
      .expect(200, { success: true, client: ownedClient });
    expect(updateClient).toHaveBeenCalledWith(
      expect.objectContaining({ tokens: expect.anything() }),
      'client-1',
      'client-secretzzz-1234567890-0987654321',
      'New Owner',
      'new@example.test',
      'New Client',
      undefined,
    );

    findActive.mockResolvedValueOnce(ownedClient);
    updateClient.mockRejectedValueOnce(new Error('update failed'));
    await request(harness.app)
      .put("/oauth-clients/client-1")
      .set("Cookie", "access=valid")
      .send({ contactName: "Owner", contactEmail: "owner@example.test", clientSecret: "client-secretzzz-1234567890-0987654321" })
      .expect(500, { error: "Unable to update client at this time." });
  });

  it('validates ownership and deactivates OAuth clients', async () => {
    const harness = createRouteHarness();
    const findActive = jest.spyOn(OauthClientStore.prototype, 'findActive');
    const deactivateClient = jest.spyOn(OauthClientStore.prototype, 'deactivateClient');

    await request(harness.app).delete('/oauth-clients/client-1')
      .expect(401, { error: 'Unauthorized' });

    findActive.mockResolvedValueOnce(undefined);
    await request(harness.app).delete('/oauth-clients/missing').set('Cookie', 'access=valid')
      .expect(404, { error: 'Client not found' });

    findActive.mockResolvedValueOnce({ ...ownedClient, userId: 'other-user' });
    await request(harness.app).delete('/oauth-clients/client-1').set('Cookie', 'access=valid')
      .expect(404, { error: 'Client not found' });
    expect(deactivateClient).not.toHaveBeenCalled();

    findActive.mockResolvedValueOnce(ownedClient);
    deactivateClient.mockResolvedValueOnce(undefined);
    await request(harness.app).delete('/oauth-clients/client-1').set('Cookie', 'access=valid')
      .expect(200, { success: true });
    expect(deactivateClient).toHaveBeenCalledWith(
      expect.objectContaining({ tokens: expect.anything() }),
      'client-1',
    );

    findActive.mockResolvedValueOnce(ownedClient);
    deactivateClient.mockRejectedValueOnce(new Error('deactivation failed'));
    await request(harness.app).delete('/oauth-clients/client-1').set('Cookie', 'access=valid')
      .expect(500, { error: "Unable to deactivate client at this time." });
  });

  it('creates, retrieves, updates, and deactivates a client through the application', async () => {
    const { app } = await buildApp();
    const agent = request.agent(app);
    const csrf = async (): Promise<string> =>
      (await agent.get('/csrf').expect(200)).headers['x-csrf-token'] as string;

    await agent.post('/sign-up').set('X-CSRF-Token', await csrf()).send({
      email: 'owner@example.test',
      password: 'Passw0rd!',
      givenName: 'Owner',
      surName: 'Example',
      acceptedTerms: 'true',
    }).expect(201);

    const registered = await agent.post('/oauth-clients').set('X-CSRF-Token', await csrf()).send({
      contactName: 'Owner',
      contactEmail: 'owner@example.test',
      clientName: 'Client',
      redirectUris: ['https://client.example.test/callback'],
    }).expect(201);
    expect(registered.body.client).toMatchObject({
      userId: '1',
      client_id: expect.any(String),
      client_secret: expect.any(String),
      redirect_uris: ['https://client.example.test/callback'],
    });
    const { client_id: clientId, client_secret: clientSecret } = registered.body.client;

    await agent.get('/oauth-clients/1').expect(200).expect((response) => {
      expect(response.body.client).toMatchObject({ client_id: clientId, userId: '1' });
    });

    const otherAgent = request.agent(app);
    const otherCsrf = async (): Promise<string> =>
      (await otherAgent.get('/csrf').expect(200)).headers['x-csrf-token'] as string;
    await otherAgent.post('/sign-up').set('X-CSRF-Token', await otherCsrf()).send({
      email: 'other@example.test',
      password: 'Passw0rd!',
      givenName: 'Other',
      surName: 'Example',
      acceptedTerms: 'true',
    }).expect(201);
    await otherAgent.get('/oauth-clients/1').expect(404, { error: 'Client not found' });
    await otherAgent.put(`/oauth-clients/${clientId}`).set('X-CSRF-Token', await otherCsrf()).send({
      clientSecret,
      contactName: 'Other',
      contactEmail: 'other@example.test',
    }).expect(404, { error: 'Client not found' });
    await otherAgent.delete(`/oauth-clients/${clientId}`).set('X-CSRF-Token', await otherCsrf())
      .expect(404, { error: 'Client not found' });

    await agent.put(`/oauth-clients/${clientId}`).set('X-CSRF-Token', await csrf()).send({
      clientSecret,
      contactName: 'Updated Owner',
      contactEmail: 'updated@example.test',
      clientName: 'Updated Client',
      redirectUris: ['https://updated.example.test/callback'],
    }).expect(200).expect((response) => {
      expect(response.body.client).toMatchObject({
        client_id: clientId,
        client_name: 'Updated Client',
        extraClientMetadata: { contactName: 'Updated Owner', contactEmail: 'updated@example.test' },
        redirect_uris: ['https://updated.example.test/callback'],
      });
    });
    await agent.delete(`/oauth-clients/${clientId}`).set('X-CSRF-Token', await csrf())
      .expect(200, { success: true });
    await agent.get('/oauth-clients/1').expect(404, { error: 'Client not found' });
  });

  it('resolves database OAuth clients after the provider has started', async () => {
    const { app } = await buildApp();
    database.addOauthClient({
      userId: 'user-1',
      client_id: "external",
      client_secret: "secret",
      client_name: "External integration",
      application_type: "web",
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["authorization_code"],
      response_types: ["code"],
      pkce: false,
      extraClientMetadata: {},
      redirect_uris: ["https://external.example.test/callback"],
    });

    const authorization = await request(app).get('/auth')
      .query({
        client_id: 'external',
        response_type: 'code',
        scope: 'openid',
        redirect_uri: 'https://external.example.test/callback',
      })
      .expect(303);
    expect(authorization.headers.location).toMatch(/^\/interaction\//);

    database.setOauthClientActive('external', false);
    await request(app).get('/auth')
      .query({
        client_id: 'external',
        response_type: 'code',
        scope: 'openid',
        redirect_uri: 'https://external.example.test/callback',
      })
      .expect(400);
  });

  it('redirects authorization interactions to the configured external sign-in UI', async () => {
    const previousSignInUrl = process.env.OAUTH2_SIGN_IN_URL;
    process.env.OAUTH2_SIGN_IN_URL = 'https://login.example.test/authorize';
    try {
      const { app } = await buildApp();
      database.addOauthClient({
        userId: 'user-1',
        client_id: "external-ui",
        client_secret: "secret",
        client_name: "External UI integration",
        application_type: "web",
        token_endpoint_auth_method: "client_secret_basic",
        grant_types: ["authorization_code"],
        response_types: ["code"],
        pkce: false,
        extraClientMetadata: {},
        redirect_uris: ["https://external.example.test/callback"],
      });

      const authorization = await request(app).get('/auth')
        .query({
          client_id: 'external-ui',
          response_type: 'code',
          scope: 'openid',
          redirect_uri: 'https://external.example.test/callback',
        })
        .expect(303);
      expect(authorization.headers.location).toMatch(/^https:\/\/login\.example\.test\/authorize\?uid=/);
    } finally {
      if (previousSignInUrl === undefined) delete process.env.OAUTH2_SIGN_IN_URL;
      else process.env.OAUTH2_SIGN_IN_URL = previousSignInUrl;
    }
  });

  it('handles OAuth authorization-code failures and token issuance', async () => {
    const { app, users } = await buildApp();
    const agent = request.agent(app);
    const client = {
      userId: 'user-1',
      client_id: "external",
      client_secret: "secret",
      client_name: "External integration",
      application_type: "web",
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      pkce: false,
      extraClientMetadata: {},
      redirect_uris: ["https://external.example.test/callback"],
    };
    database.addOauthClient(client);
    await users.create({
      email: 'alice@example.test',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: 'https://ror.org/example',
      languageId: 'en-US',
      role: 'RESEARCHER',
      acceptedTerms: true,
      locked: false,
      pkce: false,
      remainingSignInAttempts: 0
    } as never);

    const invalidClient = await request(app).get('/auth')
      .query({
        client_id: 'missing',
        response_type: 'code',
        scope: 'openid',
        redirect_uri: client.redirect_uris[0],
      })
      .expect(400);
    expect(invalidClient.headers['content-type']).toMatch(/^text\/html/);
    expect(invalidClient.text).toContain('Authentication request could not be completed');

    const invalidRequest = await request(app).get('/auth')
      .query({
        client_id: client.client_id,
        response_type: 'code',
        scope: 'openid',
        redirect_uri: 'https://untrusted.example.test/callback',
      })
      .expect(400);
    expect(invalidRequest.headers['content-type']).toMatch(/^text\/html/);
    expect(invalidRequest.text).toContain('Authentication request could not be completed');

    const authorization = await agent.get('/auth')
      .query({
        client_id: client.client_id,
        response_type: 'code',
        scope: 'openid offline_access',
        redirect_uri: client.redirect_uris[0],
        state: 'client-state',
        prompt: 'consent',
      })
      .expect(303);
    const loginUid = interactionUid(authorization);
    expect(authorization.headers.location).toBe(`/interaction/${loginUid}`);
    expect(authorization.headers['set-cookie']).toBeDefined();

    const loginDetails = await agent.get(`/interaction/${loginUid}`).expect(200);
    expect(loginDetails.body).toMatchObject({
      uid: loginUid,
      prompt: 'login',
      clientId: client.client_id,
    });

    const login = await agent.post(`/interaction/${loginUid}`)
      .send({ email: 'alice@example.test', password: 'Passw0rd!' })
      .expect(303);
    expect(login.headers.location).toContain('/auth/');

    const resume = new URL(login.headers.location, 'http://auth.example.test');
    const consent = await agent.get(`${resume.pathname}${resume.search}`).expect(303);
    const consentUid = interactionUid(consent);
    const consentDetails = await agent.get(`/interaction/${consentUid}`).expect(200);
    expect(consentDetails.body).toMatchObject({
      uid: consentUid,
      prompt: 'consent',
      clientId: client.client_id,
    });

    const consentComplete = await agent.post(`/interaction/${consentUid}`)
      .send({})
      .expect(303);
    expect(consentComplete.headers.location).toContain('/auth/');
    const consentResume = new URL(consentComplete.headers.location, 'http://auth.example.test');
    const authorizationComplete = await agent.get(`${consentResume.pathname}${consentResume.search}`).expect(303);
    if (authorizationComplete.headers.location?.startsWith('/interaction/')) {
      const nextUid = interactionUid(authorizationComplete);
      const nextInteraction = await agent.get(`/interaction/${nextUid}`).expect(200);
      throw new Error(`Unexpected interaction after consent: ${nextInteraction.body.prompt}`);
    }
    const callback = new URL(authorizationComplete.headers.location);
    expect(callback.origin).toBe('https://external.example.test');
    expect(callback.pathname).toBe('/callback');
    expect(callback.searchParams.get('state')).toBe('client-state');
    const code = callback.searchParams.get('code');
    expect(code).toBeTruthy();

    const token = await request(app).post('/token')
      .auth(client.client_id, client.client_secret)
      .type('form')
      .send({
        grant_type: 'authorization_code',
        code,
        redirect_uri: client.redirect_uris[0],
      })
      .expect(200);
    expect(token.headers['content-type']).toMatch(/^application\/json/);
    expect(token.body).toMatchObject({
      token_type: 'Bearer',
      access_token: expect.any(String),
      refresh_token: expect.any(String),
      expires_in: expect.any(Number),
    });

    const refreshed = await request(app).post('/token')
      .auth(client.client_id, client.client_secret)
      .type('form')
      .send({ grant_type: 'refresh_token', refresh_token: token.body.refresh_token })
      .expect(200);
    expect(refreshed.headers['content-type']).toMatch(/^application\/json/);
    expect(refreshed.body).toMatchObject({
      token_type: 'Bearer',
      access_token: expect.any(String),
      refresh_token: expect.any(String),
    });

    const consumedCode = await request(app).post('/token')
      .auth(client.client_id, client.client_secret)
      .type('form')
      .send({
        grant_type: 'authorization_code',
        code,
        redirect_uri: client.redirect_uris[0],
      })
      .expect(400);
    expect(consumedCode.headers['content-type']).toMatch(/^application\/json/);
    expect(consumedCode.body).toMatchObject({ error: 'invalid_grant' });
  });

  it('handles ORCID passthru authorization checks and redirecting', async () => {
    const harness = createRouteHarness();

    await request(harness.app).get('/orcid-passthru/').expect(401, { error: 'Unauthorized' });

    const redirected = await request(harness.app).get('/orcid-passthru/').set('Cookie', 'access=valid').expect(302);
    expect(redirected.headers.location).toContain('sandbox.orcid.org/oauth/authorize');
    expect(redirected.headers.location).toContain('client_id=test-client-id');
  });

  it('handles ORCID callback validation and success/error paths', async () => {
    const harness = createRouteHarness();
    const exchangeCode = jest.spyOn(OrcidService.prototype, 'exchangeCode');
    const readRecord = jest.spyOn(OrcidService.prototype, 'readRecord');
    const createConnection = jest.spyOn(ExternalOAuthConnection.prototype, 'create');

    await request(harness.app).get('/orcid-callback/token-id').expect(400, { error: 'Invalid request parameters' });
    await request(harness.app).get('/orcid-callback/token-id').query({ code: 'abc' })
      .expect(401, { error: 'Unauthorized' });
    await request(harness.app).get('/orcid-callback/not-token-id').set('Cookie', 'access=valid').query({ code: 'abc' })
      .expect(400, { error: 'Invalid request parameters' });

    exchangeCode.mockResolvedValueOnce({
      access_token: 'access-token',
      refresh_token: 'refresh-token',
      token_type: 'bearer',
      expires_in: 3600,
      scope: '/read-limited /activities/update',
      orcid: '0000-0002-1825-0097',
    });
    readRecord.mockResolvedValueOnce({ record: true });
    createConnection.mockResolvedValueOnce({ success: true });
    harness.findById.mockResolvedValueOnce({ id: 'user-1' });
    harness.setOrcid.mockResolvedValueOnce(true);
    await request(harness.app).get('/orcid-callback/token-id').set('Cookie', 'access=valid').query({ code: 'abc' })
      .expect(201, { success: true, orcid: 'https://orcid.org/0000-0002-1825-0097' });

    exchangeCode.mockRejectedValueOnce(new Error('exchange failed'));
    await request(harness.app).get('/orcid-callback/token-id').set('Cookie', 'access=valid').query({ code: 'abc' })
      .expect(500, { error: 'Unable to complete ORCID authentication at this time.' });
  });
});
