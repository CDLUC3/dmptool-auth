import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import crypto from 'node:crypto';

const queryTable = jest.fn<(config: unknown, sql: string, values?: unknown[]) => Promise<unknown>>();
jest.unstable_mockModule('@dmptool/utils', () => ({ queryTable }));
const { ExternalOAuthConnection } = await import('../externalOauthConnectionStore.js');

const config = {
  database: {},
  orcid: {
    salt: 'test-orcid-salt',
  },
  currentExternalOAuthSecret: 'test-external-oauth-secret',
  logger: { error: jest.fn(), debug: jest.fn() },
};

const decryptToken = (value: string): string => {
  const [version, encodedIv, encodedAuthTag, encodedCiphertext] = value.split(':');
  if (version !== 'v1' || !encodedIv || !encodedAuthTag) {
    throw new Error('Invalid encrypted token format');
  }

  const key = crypto.scryptSync(config.currentExternalOAuthSecret, config.orcid.salt, 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(encodedIv, 'base64'));
  decipher.setAuthTag(Buffer.from(encodedAuthTag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(encodedCiphertext ?? '', 'base64')),
    decipher.final(),
  ]).toString('utf8');
};

const validRow = {
  id: 11,
  userId: 7,
  externalServiceName: 'ORCID',
  accessToken: 'encrypted-access',
  refreshToken: 'encrypted-refresh',
  expiresAt: new Date('2030-01-01T00:00:00.000Z'),
  revokedAt: undefined,
  created: new Date('2029-01-01T00:00:00.000Z'),
  modified: new Date('2029-01-01T00:00:00.000Z'),
};

beforeEach(() => {
  queryTable.mockReset();
  config.logger.error.mockReset();
});

describe('ExternalOAuthConnection', () => {
  it('validates input and rejects unsupported services before querying', async () => {
    const store = new ExternalOAuthConnection(config as never);

    await expect(store.create({
      userId: 0,
      externalServiceName: 'UNKNOWN',
      accessToken: '',
      refreshToken: '',
      expiresIn: 3600,
    } as never)).resolves.toEqual({
      success: false,
      errors: {
        externalServiceName: 'Unknown service',
        userId: 'User id is required',
        accessToken: 'Access token is required',
      },
    });
    await expect(store.create({
      userId: 7,
      externalServiceName: '',
      accessToken: 'token',
      expiresIn: 3600,
    } as never)).resolves.toEqual({
      success: false,
      errors: { externalServiceName: 'Unknown service' },
    });
    expect(queryTable).not.toHaveBeenCalled();
  });

  it('creates a connection with encrypted access and refresh tokens', async () => {
    const store = new ExternalOAuthConnection(config as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(store.create({
      userId: 7,
      externalServiceName: 'ORCID',
      accessToken: ' access-token ',
      refreshToken: ' refresh-token ',
      expiresIn: 3600,
    })).resolves.toEqual({ success: true });

    expect(queryTable).toHaveBeenCalledTimes(1);
    const values = queryTable.mock.calls[0]?.[2] as unknown[];
    expect(values?.slice(0, 2)).toEqual([7, 'ORCID']);
    expect(values?.[2]).toEqual(expect.stringMatching(/^v1:[^:]+:[^:]*:[^:]*$/));
    expect(values?.[3]).toEqual(expect.stringMatching(/^v1:[^:]+:[^:]*:[^:]*$/));
    expect(decryptToken(values?.[2] as string)).toBe('access-token');
    expect(decryptToken(values?.[3] as string)).toBe('refresh-token');
    expect(values?.[4]).toBe(3600);
  });

  it('stores no refresh token when one is not provided', async () => {
    const store = new ExternalOAuthConnection(config as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(store.create({
      userId: 7,
      externalServiceName: 'ORCID',
      accessToken: 'access-token',
      expiresIn: 3600,
    })).resolves.toEqual({ success: true });

    const values = queryTable.mock.calls[0]?.[2] as unknown[];
    expect(decryptToken(values?.[2] as string)).toBe('access-token');
    expect(values?.[3]).toBeUndefined();
  });

  it('returns an error when create cannot insert the row', async () => {
    const store = new ExternalOAuthConnection(config as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });

    await expect(store.create({
      userId: 7,
      externalServiceName: 'ORCID',
      accessToken: 'token',
      refreshToken: 'refresh',
      expiresIn: 3600,
    })).resolves.toMatchObject({
      success: false,
      errors: { general: expect.stringContaining('Something went wrong while connecting your account') },
    });
    expect(config.logger.error).toHaveBeenCalled();
  });

  it('returns an error when the create response has no results', async () => {
    const store = new ExternalOAuthConnection(config as never);
    queryTable.mockResolvedValueOnce({});

    await expect(store.create({
      userId: 7,
      externalServiceName: 'ORCID',
      accessToken: 'token',
      expiresIn: 3600,
    })).resolves.toMatchObject({
      success: false,
      errors: { general: expect.stringContaining('Something went wrong while connecting your account') },
    });
    expect(config.logger.error).toHaveBeenCalled();
  });

  it('validates every field in a database row', () => {
    const store = new ExternalOAuthConnection(config as never);
    const invalidRows: unknown[] = [
      null,
      'not-a-row',
      { ...validRow, id: '11' },
      { ...validRow, userId: '7' },
      { ...validRow, externalServiceName: 1 },
      { ...validRow, accessToken: null },
      { ...validRow, refreshToken: 1 },
      { ...validRow, expiresAt: 'not-a-date' },
      { ...validRow, revokedAt: 'not-a-date' },
      { ...validRow, created: 'not-a-date' },
      { ...validRow, modified: 'not-a-date' },
    ];

    invalidRows.forEach((row) => {
      expect(store.isExternalOAuthConnectionRow(row)).toBe(false);
    });
    expect(store.isExternalOAuthConnectionRow({ ...validRow, refreshToken: null })).toBe(true);
    expect(store.isExternalOAuthConnectionRow({ ...validRow, revokedAt: new Date() })).toBe(true);
  });

  it('finds rows by id and by user/service while filtering malformed rows', async () => {
    const store = new ExternalOAuthConnection(config as never);

    queryTable.mockResolvedValueOnce({ results: [validRow], fields: [] });
    await expect(store.findById(11)).resolves.toEqual(validRow);

    queryTable.mockResolvedValueOnce({ results: [{ ...validRow, created: 'bad-date' }], fields: [] });
    await expect(store.findById(11)).resolves.toBeUndefined();

    queryTable.mockResolvedValueOnce({ results: [validRow], fields: [] });
    await expect(store.findByUserIdAndServiceName(7, 'ORCID')).resolves.toEqual(validRow);

    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(store.findByUserIdAndServiceName(7, 'ORCID')).resolves.toBeUndefined();

    queryTable.mockResolvedValueOnce([validRow]);
    await expect(store.findById(11)).resolves.toEqual(validRow);

    queryTable.mockResolvedValueOnce({});
    await expect(store.findByUserIdAndServiceName(7, 'ORCID')).resolves.toBeUndefined();
  });

  it('updates existing connections and handles missing/failed updates', async () => {
    const store = new ExternalOAuthConnection(config as never);

    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(store.update(11, 'new-access', 7200, 'new-refresh')).resolves.toEqual({
      success: false,
      errors: { general: 'External OAuth connection not found' },
    });

    queryTable
      .mockResolvedValueOnce({ results: [validRow], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });
    await expect(store.update(11, 'new-access', 7200, 'new-refresh')).resolves.toMatchObject({
      success: false,
      errors: { general: expect.stringContaining('Something went wrong while trying to update your connection') },
    });

    queryTable
      .mockResolvedValueOnce({ results: [validRow], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });
    await expect(store.update(11, 'new-access', 7200)).resolves.toEqual({ success: true });
    expect(queryTable.mock.calls.at(-1)?.[2]).toEqual([
      expect.stringMatching(/^v1:[^:]+:[^:]*:[^:]*$/),
      "NULL",
      7200,
      11,
    ]);
  });

  it('revokes existing connections and handles missing/failed revocations', async () => {
    const store = new ExternalOAuthConnection(config as never);

    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(store.revoke(11)).resolves.toEqual({
      success: false,
      errors: { general: 'External OAuth connection not found' },
    });

    queryTable
      .mockResolvedValueOnce({ results: [validRow], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });
    await expect(store.revoke(11)).resolves.toMatchObject({
      success: false,
      errors: { general: expect.stringContaining('Something went wrong while trying to revoke your connection') },
    });

    queryTable
      .mockResolvedValueOnce({ results: [validRow], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });
    await expect(store.revoke(11)).resolves.toEqual({ success: true });
  });
});
