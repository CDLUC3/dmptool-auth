import { afterAll, jest } from '@jest/globals';
import type request from 'supertest';
import http from 'node:http';
import type { Config, OAuthClient } from '../../types.js';
import type { CacheInterface } from '../../cache.js';
import type { Mail, SMTPSentMessageInfo } from 'nodemailer';
import { MockMySqlStore } from '../../__tests__/mocks/mockMySql.js';
import { MockValkeyCache } from '../../__tests__/mocks/mockValkey.js';

export let database: MockMySqlStore;
export const queryTable: jest.Mock<(config: unknown, sql: string, values?: unknown[]) => Promise<unknown>> = jest.fn((config: unknown, sql: string, values?: unknown[]) =>
  database.query(config, sql, values),
);

jest.unstable_mockModule('@dmptool/utils', () => ({ queryTable }));
jest.unstable_mockModule('../../cache.js', () => ({ Cache: MockValkeyCache }));

import type { Logger } from 'pino';
const { createApp } = await import('../../app.js');
const { safeReturnTo } = await import('../../utils.js');
export { safeReturnTo };
const { Cache } = await import('../../cache.js');
const { KeyStore } = await import('../../models/keyStore.js');
const { createProvider } = await import('../../oidc.js');
const { TokenService } = await import('../../tokenService.js');
const { UserStore } = await import('../../models/userStore.js');
export const shibbolethProxyHeaders = { 'x-shib-proxy-secret': 'test-shibboleth-secret' };
const mockLogger = { debug: jest.fn(), error: jest.fn(), info: jest.fn(), warn: jest.fn() } as unknown as Logger;
export const sendMail: jest.Mock<(message: { html?: string }) => Promise<{ messageId: string }>> = jest.fn<(message: { html?: string }) => Promise<{ messageId: string }>>();
const emailer = { sendMail } as unknown as Mail<SMTPSentMessageInfo>;

// Supertest normally starts each app with `listen(0)` on every interface and then sends requests to 127.0.0.1.
// On macOS that port can already be held on 127.0.0.1 by another app (e.g. VS Code), so the request reaches that
// app instead and the test randomly gets its 404. Listening on 127.0.0.1 ourselves means the OS only hands out a
// port that is free there. Supertest uses a server that is already listening as-is.
const servers: http.Server[] = [];
const listenOnLoopback = async (handler: http.RequestListener): Promise<http.Server> => {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  servers.push(server);
  return server;
};

afterAll(async () => {
  await Promise.all(servers.map((server) => new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  })));
});

export const buildApp = async (env = 'test') => {
  const config: Config = {
    logger: mockLogger,
    port: 3000,
    env,
    domain: 'https://app.example.test',
    applicationName: 'DMP Tool',
    helpDeskAddress: 'help@example.test',
    helpPageUrl: 'https://app.example.test/help',
    doNotReplyAddress: 'no-reply@example.test',
    maxFailedSignInAttempts: 5,
    issuer: 'http://auth.example.test',
    audienceUI: 'my-ui',
    audienceAPI: 'my-api',
    oidcApiResourceUri: "https://api.example.test",
    tokens: {
      access: 'test_access',
      refresh: 'test_refresh',
      ssoPending: 'test_sso_pending',
      validAudiences: ['my-ui', 'my-api'],
      keyRotationSeconds: 60 * 60 * 24 * 30,
    },
    cache: {},
    database: {
      logger: mockLogger,
      host: 'localhost',
      port: 3306,
      user: 'test',
      password: 'test',
      database: 'test',
    },
    ses: {
      region: 'us-west-2',
      accessKey: 'test-access-key',
      accessSecret: 'test-access-secret',
      endpoint: 'email-smtp.us-west-2.amazonaws.com',
      port: 587,
    },
    cookieSecure: false,
    shibbolethProxySecret: shibbolethProxyHeaders['x-shib-proxy-secret'],
    pepperSecret: 'test-pepper-secret',
    bcryptSaltRounds: 4,
    ttl: {
      csrf: 3600,
      uiAccess: 600,
      uiRefresh: 604800,
      uiPendingSSOSignup: 600,
      passwordReset: 123,
      emailConfirmation: 456,
      oidcCode: 120,
      oidcAccess: 900,
      oidcRefresh: 31536000,
      oidcGrant: 120,
      oidcIdToken: 600,
      oidcInteraction: 600,
      oidcClientCredentialsToken: 300
    },
    oidcClients: [{
      client_id: 'web',
      client_secret: 'secret',
      redirect_uris: ['http://client.example.test/callback'],
      response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token'],
    } as OAuthClient],
  };
  const cache: CacheInterface = new Cache(config);
  const keys = await KeyStore.load(config);
  const users = new UserStore(config);
  jest.spyOn(users, 'findSsoEntityIdById').mockResolvedValue({
    affiliationId: 'https://ror.org/example',
    displayName: 'Example University',
    ssoEntityId: 'https://idp.example.test',
  });
  // The account's own affiliation: only https://ror.org/example is configured with the test identity provider
  jest.spyOn(users, 'findSsoEntityIdByURI').mockImplementation(async (uri: string) => (
    uri === 'https://ror.org/example'
      ? { affiliationId: uri, displayName: 'Example University', ssoEntityId: 'https://idp.example.test' }
      : undefined
  ));
  const provider = createProvider(config, cache, users, keys);
  const tokens = new TokenService(
    cache,
    keys,
    config.ttl.uiAccess,
    config.ttl.uiRefresh,
    config.ttl.passwordReset,
    config.ttl.uiPendingSSOSignup,
    config.ttl.emailConfirmation,
  );
  return {
    app: await listenOnLoopback(createApp({
      config,
      cache,
      emailer,
      users,
      provider,
      tokens,
      keys,
    })),
    cache,
    users,
    provider,
    tokens,
  };
};
export const resetTestState = (): void => {
  database = new MockMySqlStore();
  queryTable.mockClear();
  sendMail.mockReset();
  sendMail.mockResolvedValue({ messageId: 'message-1' });
};

export const setCookies = (response: request.Response): string[] => {
  const value = response.headers['set-cookie'];
  return value === undefined ? [] : Array.isArray(value) ? value : [value];
};

export const cookie = (response: request.Response, name: string): string | undefined =>
  setCookies(response)
    .find((value) => value.startsWith(`${name}=`))
    ?.split(';')[0]
    ?.slice(`${name}=`.length);

export const interactionUid = (response: request.Response): string => {
  const uid = response.headers.location?.match(/^\/interaction\/([^?]+)$/)?.[1];
  if (!uid) throw new Error(`Expected an interaction redirect, received: ${response.headers.location}`);
  return uid;
};
