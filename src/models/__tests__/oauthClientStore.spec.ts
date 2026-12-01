import { beforeEach, describe, expect, it, jest } from '@jest/globals';

const queryTable = jest.fn<(config: unknown, sql: string, values?: unknown[]) => Promise<unknown>>();
jest.unstable_mockModule('@dmptool/utils', () => ({ queryTable }));
const { OauthClientStore } = await import('../oauthClientStore.js');

const config = { database: {}, logger: {} };
const clientRow = (overrides: Record<string, unknown> = {}) => ({
  clientId: 'client-id',
  clientSecret: 'client-secret',
  clientName: 'Client',
  applicationType: 'web',
  tokenEndpointAuthMethod: 'client_secret_basic',
  grantTypes: ['client_credentials'],
  responseTypes: [],
  pkce: 0,
  extraClientMetadata: { userId: 'user-1', contactName: 'Owner', contactEmail: 'owner@example.test' },
  redirectUris: 'https://client.example.test/callback',
  ...overrides,
});
const activeClientResult = (overrides: Record<string, unknown> = {}) => ({
  results: [clientRow(overrides)],
  fields: [],
});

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

  it('adds an owned client, inserts its redirect URIs, and returns it', async () => {
    queryTable
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce(activeClientResult());

    const client = await new OauthClientStore().addClient(
      config as never,
      'user-1',
      'DMP Support',
      'support@example.test',
      'DMP UI',
      ['https://app.example.test/callback', 'https://app.example.test/alternate-callback'],
    );

    expect(client).toMatchObject({
      client_id: 'client-id',
      client_secret: 'client-secret',
    });
    expect(queryTable).toHaveBeenCalledTimes(4);
    const [dbConfig, insertQuery, insertValues] = queryTable.mock.calls[0]!;
    expect(dbConfig).toEqual({ logger: config.logger });
    expect(insertQuery).toContain('INSERT INTO oauth_clients');
    expect(insertValues).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'DMP UI',
      'web',
      'client_secret_basic',
      ['client_credentials'],
      [],
      0,
      JSON.stringify({ userId: 'user-1', contactName: 'DMP Support', contactEmail: 'support@example.test' }),
      1
    ]);

    const generatedClientId = insertValues?.[0];
    expect(generatedClientId).not.toEqual(insertValues?.[1]);
    expect(queryTable.mock.calls[1]?.[1]).toContain('INSERT INTO oauth_client_redirect_uris');
    expect(queryTable.mock.calls[1]?.[2]).toEqual([generatedClientId, 'https://app.example.test/callback']);
    expect(queryTable.mock.calls[2]?.[2]).toEqual([generatedClientId, 'https://app.example.test/alternate-callback']);
    expect(queryTable.mock.calls[3]?.[2]).toEqual([generatedClientId]);
  });

  it('uses the default client name and omits redirect inserts when no URIs are supplied', async () => {
    queryTable.mockResolvedValueOnce({}).mockResolvedValueOnce(activeClientResult({ clientName: 'Unknown Client' }));

    await new OauthClientStore().addClient(config as never, 'user-1', 'Owner', 'owner@example.test');

    expect(queryTable).toHaveBeenCalledTimes(2);
    expect(queryTable.mock.calls[0]?.[2]).toEqual([
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      'Unknown Client',
      'web',
      'client_secret_basic',
      ['client_credentials'],
      [],
      0,
      JSON.stringify({ userId: 'user-1', contactName: 'Owner', contactEmail: 'owner@example.test' }),
      1
    ]);
  });

  it('updates client contact details and redirect URIs while retaining existing metadata', async () => {
    queryTable
      .mockResolvedValueOnce(activeClientResult({
        extraClientMetadata: {
          userId: 'user-1',
          contactName: 'Old Owner',
          contactEmail: 'old@example.test',
          extra: 'retained',
        },
      }))
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce(activeClientResult({
        clientName: 'Updated Client',
        extraClientMetadata: {
          userId: 'user-1',
          contactName: 'New Owner',
          contactEmail: 'new@example.test',
          extra: 'retained',
        },
        redirectUris: 'https://new.example.test/callback',
      }));

    const client = await new OauthClientStore().updateClient(
      config as never,
      'client-id',
      'client-secret',
      'New Owner',
      'new@example.test',
      'Updated Client',
      ['https://new.example.test/callback'],
    );

    expect(client).toMatchObject({
      client_name: 'Updated Client',
      extraClientMetadata: {
        userId: 'user-1',
        contactName: 'New Owner',
        contactEmail: 'new@example.test',
        extra: 'retained',
      },
      redirect_uris: ['https://new.example.test/callback'],
    });
    expect(queryTable.mock.calls[1]?.[1]).toContain('DELETE FROM oauth_client_redirect_uris');
    expect(queryTable.mock.calls[1]?.[2]).toEqual(['client-id']);
    expect(queryTable.mock.calls[2]?.[2]).toEqual(['client-id', 'https://new.example.test/callback']);
    expect(queryTable.mock.calls[3]?.[1]).toContain('UPDATE oauth_clients SET clientName = ?, clientSecret = ?, extraClientMetadata = ? WHERE clientId = ?');
    expect(queryTable.mock.calls[3]?.[2]).toEqual([
      'Updated Client',
      'client-secret',
      JSON.stringify({
        userId: 'user-1',
        contactName: 'New Owner',
        contactEmail: 'new@example.test',
        extra: 'retained',
      }),
      'client-id',
    ]);
  });

  it('updates client metadata without changing redirect URIs when none are provided', async () => {
    queryTable
      .mockResolvedValueOnce(activeClientResult())
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce(activeClientResult({ clientName: 'Client' }));

    await new OauthClientStore().updateClient(
      config as never,
      'client-id',
      'client-secret',
      'New Owner',
      'new@example.test',
    );

    expect(queryTable).toHaveBeenCalledTimes(3);
    expect(queryTable.mock.calls[1]?.[1]).toContain('UPDATE oauth_clients SET clientName = ?, clientSecret = ?, extraClientMetadata = ? WHERE clientId = ?');
  });

  it('rejects updates when the active client does not exist', async () => {
    queryTable.mockResolvedValueOnce({ results: [], fields: [] });

    await expect(new OauthClientStore().updateClient(
      config as never,
      'missing',
      'client-secret',
      'Owner',
      'owner@example.test',
    )).rejects.toThrow('Client with ID missing not found');
    expect(queryTable).toHaveBeenCalledTimes(1);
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
