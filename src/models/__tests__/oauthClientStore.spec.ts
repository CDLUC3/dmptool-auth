import { beforeEach, describe, expect, it, jest } from '@jest/globals';

const queryTable = jest.fn<(config: unknown, sql: string, values?: unknown[]) => Promise<unknown>>();
jest.unstable_mockModule('@dmptool/utils', () => ({ queryTable }));
const { OauthClientStore } = await import('../oauthClientStore.js');

const config = { database: {}, logger: {} };

beforeEach(() => {
  queryTable.mockReset();
});

describe('OauthClientStore', () => {
  it('loads active client metadata and normalized redirect URIs', async () => {
    queryTable.mockResolvedValueOnce({
      results: [{
        clientId: 'web',
        clientSecret: 'secret',
        clientName: 'DMP UI',
        applicationType: 'web',
        tokenEndpointAuthMethod: 'client_secret_basic',
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        pkce: 1,
        extraClientMetadata: {
          contactName: 'DMP Support',
          contactEmail: 'support@example.test',
          post_logout_redirect_uris: ['https://app.example.test/logout'],
        },
        redirectUris: 'https://app.example.test/callback,https://app.example.test/alternate-callback',
      }],
      fields: [],
    });

    await expect(new OauthClientStore().listActive(config as never)).resolves.toEqual([{
      client_id: 'web',
      client_secret: 'secret',
      client_name: 'DMP UI',
      contact_name: 'DMP Support',
      contact_email: 'support@example.test',
      application_type: 'web',
      token_endpoint_auth_method: 'client_secret_basic',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      pkce: true,
      extraClientMetadata: {
        contactName: 'DMP Support',
        contactEmail: 'support@example.test',
        post_logout_redirect_uris: ['https://app.example.test/logout'],
      },
      redirect_uris: ['https://app.example.test/callback', 'https://app.example.test/alternate-callback'],
    }]);
  });

  it('adds a client with cryptographically random credentials and its redirect URIs', async () => {
    queryTable.mockResolvedValue({});
    const newClient = {
      client_id: '',
      client_secret: null,
      client_name: 'DMP UI',
      contact_name: 'DMP Support',
      contact_email: 'support@example.test',
      application_type: 'web',
      token_endpoint_auth_method: 'client_secret_basic',
      grant_types: ['authorization_code'],
      response_types: ['code'],
      pkce: true,
      extraClientMetadata: { contactName: 'DMP Support', contactEmail: 'support@example.test' },
      redirect_uris: ['https://app.example.test/callback', 'https://app.example.test/alternate-callback'],
    };

    await new OauthClientStore().addClient(config as never, newClient);

    expect(queryTable).toHaveBeenCalledTimes(3);
    const [dbConfig, insertQuery, insertValues] = queryTable.mock.calls[0]!;
    expect(dbConfig).toEqual({ logger: config.logger });
    expect(insertQuery).toContain('INSERT INTO oauth_clients');
    expect(insertValues).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'DMP UI',
      'web',
      'client_secret_basic',
      ['authorization_code'],
      ['code'],
      1,
      JSON.stringify(newClient.extraClientMetadata),
    ]);

    const clientId = insertValues?.[0];
    expect(clientId).not.toEqual(insertValues?.[1]);
    expect(queryTable.mock.calls[1]?.[1]).toContain('INSERT INTO oauth_client_redirect_uris');
    expect(queryTable.mock.calls[1]?.[2]).toEqual([clientId, newClient.redirect_uris[0]]);
    expect(queryTable.mock.calls[2]?.[2]).toEqual([clientId, newClient.redirect_uris[1]]);
  });

  it('adds clients with defaults and without redirect URI inserts', async () => {
    queryTable.mockResolvedValue({});
    const newClient = {
      client_id: '',
      client_secret: null,
      client_name: null,
      contact_name: 'Owner',
      contact_email: null,
      application_type: '',
      token_endpoint_auth_method: '',
      grant_types: [],
      response_types: [],
      pkce: false,
      extraClientMetadata: {},
      redirect_uris: [],
    };

    await new OauthClientStore().addClient(config as never, newClient);

    expect(queryTable).toHaveBeenCalledTimes(1);
    expect(queryTable.mock.calls[0]?.[2]).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'Owner',
      'web',
      'client_secret_basic',
      [],
      [],
      0,
      '{}',
    ]);
  });

  it('refreshes a client secret using a cryptographically random value', async () => {
    queryTable.mockResolvedValue({});

    await new OauthClientStore().refreshClientSecret(config as never, 'client-123');

    expect(queryTable.mock.calls[0]?.[1]).toContain('UPDATE oauth_clients SET clientSecret = ? WHERE clientId = ?');
    expect(queryTable.mock.calls[0]?.[2]).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'client-123',
    ]);
  });

  it('deactivates a client and replaces its secret', async () => {
    queryTable.mockResolvedValue({});

    await new OauthClientStore().deactivateClient(config as never, 'client-123');

    expect(queryTable.mock.calls[0]?.[1]).toContain(
      'UPDATE oauth_clients SET active = FALSE, clientSecret = ? WHERE clientId = ?',
    );
    expect(queryTable.mock.calls[0]?.[2]).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'client-123',
    ]);
  });

  it('updates defined client fields without changing the client ID or secret', async () => {
    queryTable.mockResolvedValue({});

    await new OauthClientStore().updateClient(config as never, 'client-123', {
      client_id: 'replacement-id',
      client_secret: 'replacement-secret',
      client_name: 'Updated client',
      application_type: undefined,
    });

    expect(queryTable.mock.calls[0]?.[1]).toContain('UPDATE oauth_clients SET clientName = ? WHERE clientId = ?');
    expect(queryTable.mock.calls[0]?.[2]).toEqual(['Updated client', 'client-123']);
  });

  it('does not query the database when there are no updatable client fields', async () => {
    await new OauthClientStore().updateClient(config as never, 'client-123', {
      client_id: 'replacement-id',
      client_secret: 'replacement-secret',
      client_name: undefined,
    });

    expect(queryTable).not.toHaveBeenCalled();
  });

  it('returns no registrations when the query has no rows', async () => {
    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(new OauthClientStore().listActive(config as never)).resolves.toEqual([]);
  });

  it.each([
    undefined,
    { results: undefined, fields: [] },
    { results: {}, fields: [] },
  ])('returns no registrations for an unusable query result', async (response) => {
    queryTable.mockResolvedValueOnce(response);
    await expect(new OauthClientStore().listActive(config as never)).resolves.toEqual([]);
  });

  it('preserves false PKCE and maps a missing redirect URI list to an empty list', async () => {
    queryTable.mockResolvedValueOnce({
      results: [{
        clientId: 'native',
        clientSecret: null,
        clientName: null,
        applicationType: 'native',
        tokenEndpointAuthMethod: 'none',
        grantTypes: ['authorization_code'],
        responseTypes: ['code'],
        pkce: 0,
        clientMetadata: null,
        redirectUris: '',
      }],
      fields: [],
    });

    await expect(new OauthClientStore().listActive(config as never)).resolves.toEqual([
      expect.objectContaining({ client_id: 'native', pkce: false, redirect_uris: [] }),
    ]);
  });

  it('finds one active client by ID for on-demand provider resolution', async () => {
    queryTable.mockResolvedValueOnce({
      results: [{
        clientId: 'external',
        clientSecret: 'secret',
        clientName: 'External integration',
        applicationType: 'web',
        tokenEndpointAuthMethod: 'client_secret_basic',
        grantTypes: ['authorization_code'],
        responseTypes: ['code'],
        pkce: 0,
        clientMetadata: null,
        redirectUris: 'https://external.example.test/callback',
      }],
      fields: [],
    });

    await expect(new OauthClientStore().findActive(config as never, 'external')).resolves.toEqual(
      expect.objectContaining({
        client_id: 'external',
        redirect_uris: ['https://external.example.test/callback'],
      }),
    );
    expect(queryTable.mock.calls[0]![1]).toContain('c.active = TRUE AND c.clientId = ?');
    expect(queryTable.mock.calls[0]![2]).toEqual(['external']);
  });

  it('returns undefined when an active client is not found', async () => {
    queryTable.mockResolvedValueOnce({ results: [], fields: [] });

    await expect(new OauthClientStore().findActive(config as never, 'missing')).resolves.toBeUndefined();
  });
});
