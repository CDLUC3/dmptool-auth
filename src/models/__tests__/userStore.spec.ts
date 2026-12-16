import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';

const queryTable = jest.fn<(config: unknown, sql: string, values?: unknown[]) => Promise<unknown>>();
jest.unstable_mockModule('@dmptool/utils', () => ({ queryTable }));
const { UserStore } = await import('../userStore.js');

const config = {
  database: {},
  bcryptSaltRounds: 4,
  pepperSecret: 'test-pepper-secret',
  maxFailedSignInAttempts: 5,
  logger: { error: jest.fn() },
};

const pepperPassword = (password: string): string => crypto
  .createHmac('sha256', config.pepperSecret)
  .update(password.trim())
  .digest('hex');

beforeEach(() => {
  queryTable.mockReset();
});

describe('UserStore', () => {
  it.each([8, 12, 24])('generates a valid password of length %i', (length) => {
    const repository = new UserStore(config as never);
    const password = repository['generateRandomPassword'](length);

    expect(password).toHaveLength(length);
    expect(password).toMatch(/[A-Z]/);
    expect(password).toMatch(/[a-z]/);
    expect(password).toMatch(/\d/);
    expect(password).toMatch(/[!@#$%^&*_+\-=?~]/);
    expect(password).not.toMatch(/[(){}[\]|\\:;"'<>,./]/);
  });

  it.each([7, 8.5, NaN])('rejects invalid generated password length %s', (length) => {
    const repository = new UserStore(config as never);
    expect(() => repository['generateRandomPassword'](length)).toThrow(RangeError);
  });

  it('creates a normalized public user and claims its outstanding collaborations', async () => {
    queryTable
      .mockResolvedValueOnce({ results: [], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1, insertId: 42 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: [{
        id: 42, email: 'alice@example.test', password: 'hash', role: 'RESEARCHER',
        givenName: 'Alice', surName: 'Example', affiliationId: 'affiliation-1', languageId: 'en-US',
        ssoId: null, locked: 0, failed_sign_in_attempts: 0,
      }], fields: [] });
    const repository = new UserStore(config as never);
    const user = await repository.create({
      email: ' ALICE@example.test ',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: ' affiliation-1 ',
      languageId: ' en-US ',
      role: 'RESEARCHER',
      acceptedTerms: true,
      remainingSignInAttempts: 5,
      locked: false,
    } as never);

    expect(user).toMatchObject({ id: '42', email: 'alice@example.test', role: 'RESEARCHER' });
    expect(user).not.toHaveProperty('passwordHash');
    expect(queryTable.mock.calls[1][2]).toEqual([
      expect.any(String), 'RESEARCHER', 'Alice', 'Example', 'affiliation-1', true, 'en-US', null,
    ]);
    expect(queryTable.mock.calls[4][2]).toEqual([42, 'alice@example.test']);
    expect(queryTable.mock.calls[5][2]).toEqual([42, 'alice@example.test']);
  });

  it('creates a new affiliation when the user selects "other" and enters a name', async () => {
    queryTable
      .mockResolvedValueOnce({ results: [], fields: [] }) // findByEmail
      .mockResolvedValueOnce({ results: { affectedRows: 1, insertId: 42 }, fields: [] }) // insert user
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] }) // backfill createdById
      .mockResolvedValueOnce({ results: [], fields: [] }) // find affiliation by name
      .mockResolvedValueOnce({ results: { affectedRows: 1, insertId: 7 }, fields: [] }) // insert affiliation
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] }) // set user affiliationId
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] }) // insert email
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] })
      .mockResolvedValueOnce({ results: [{
        id: 42, email: 'alice@example.test', password: 'hash', role: 'RESEARCHER',
        givenName: 'Alice', surName: 'Example', affiliationId: 'https://dmptool.org/affiliations/abc123',
        languageId: 'en-US', ssoId: null, locked: 0, failed_sign_in_attempts: 0,
      }], fields: [] });
    const repository = new UserStore(config as never);
    const user = await repository.create({
      email: 'alice@example.test',
      password: 'Passw0rd!',
      givenName: 'Alice',
      surName: 'Example',
      affiliationId: 'other',
      otherAffiliationName: ' New Test Org ',
      languageId: 'en-US',
      role: 'RESEARCHER',
      acceptedTerms: true,
    } as never);

    expect(user).toMatchObject({ id: '42' });
    // The "other" placeholder is never stored on the user
    expect(queryTable.mock.calls[1][2]?.[4]).toBeNull();
    expect(queryTable.mock.calls[3][2]).toEqual(['new test org', 'new test org']);
    const insertParams = queryTable.mock.calls[4][2] as unknown[];
    expect(insertParams[0]).toMatch(/^https:\/\/dmptool\.org\/affiliations\/[0-9a-f]{6}$/);
    expect(insertParams.slice(1, 4)).toEqual(['New Test Org', 'New Test Org', 'NTO']);
    expect(insertParams.slice(-2)).toEqual([42, 42]);
    expect(queryTable.mock.calls[5][2]).toEqual([insertParams[0], 42]);
  });

  it('reuses an existing affiliation that matches the "other" name', async () => {
    queryTable.mockResolvedValueOnce({ results: [{ uri: 'https://ror.org/existing' }], fields: [] });
    const repository = new UserStore(config as never);
    await expect(repository.findOrCreateAffiliationByName('Existing Org', 42))
      .resolves.toBe('https://ror.org/existing');
    expect(queryTable).toHaveBeenCalledTimes(1);
  });

  it('rejects the "other" affiliation without a name', async () => {
    const repository = new UserStore(config as never);
    const resp = await repository.create({
      email: 'user@example.test', password: 'Passw0rd!', acceptedTerms: true, givenName: 'User', surName: 'Example',
      affiliationId: 'other', otherAffiliationName: '  ', languageId: 'en', role: 'RESEARCHER',
    } as never);
    expect(resp).toMatchObject({ signupFailed: true, errors: { otherAffiliationName: expect.any(String) } });
    expect(queryTable).not.toHaveBeenCalled();
  });

  it.each([
    ['invalid email', { email: 'not-an-email', password: 'Passw0rd!', acceptedTerms: true }, 'email', 'Invalid email format'],
    ['weak password', { email: 'user@example.test', password: 'password', acceptedTerms: true }, 'password', 'Invalid password format'],
    ['unaccepted terms', { email: 'user@example.test', password: 'Passw0rd!', acceptedTerms: false }, 'acceptedTerms', 'Terms must be accepted'],
  ])('rejects %s before querying the database', async (_, input, field, message) => {
    const repository = new UserStore(config as never);
    const resp = await repository.create({
      remainingSignInAttempts: 5, locked: false, givenName: 'User', surName: 'Example', affiliationId: '', languageId: 'en',
      hasSSO: false, wasJustLocked: false, role: 'RESEARCHER', ...input,
    });
    expect(resp).toEqual({"errors": {[field]: message}, "signupFailed": true});
    expect(queryTable).not.toHaveBeenCalled();
  });

  it.each([
    ['too short', 'Pw1!'],
    ['without uppercase', 'password1!'],
    ['without lowercase', 'PASSWORD1!'],
    ['without digit', 'Password!'],
    ['without special character', 'Password1'],
    ['with a disallowed character', 'Password1!('],
  ])('rejects a password that is %s', async (_, password) => {
    const repository = new UserStore(config as never);
    const resp = await repository.create({
      email: 'user@example.test', password, givenName: 'User', surName: 'Example',
      affiliationId: '', languageId: 'en', role: 'RESEARCHER', acceptedTerms: true,
      remainingSignInAttempts: 5, locked: false, hasSSO: false, wasJustLocked: false
    });
    expect(resp).toEqual({"errors": {"password": "Invalid password format"}, "signupFailed": true});
  });

  it('handles duplicate and database-failed user creation paths', async () => {
    const repository = new UserStore(config as never);
    jest.spyOn(repository, 'findByEmail').mockResolvedValueOnce({
      id: '1', email: 'user@example.test', passwordHash: 'hash', givenName: '', surName: '',
      role: 'RESEARCHER', affiliationId: '', languageId: 'en', tokenVersion: 0, acceptedTerms: true,
      remainingSignInAttempts: 5, locked: false, wasJustLocked: false, hasSSO: false
    });
    const resp = await repository.create({
      email: 'user@example.test', password: 'Passw0rd!', givenName: 'User', surName: 'Example',
      affiliationId: '', languageId: 'en', role: 'RESEARCHER', acceptedTerms: true,
      hasSSO: false, wasJustLocked: false, remainingSignInAttempts: 5, locked: false
    });
    expect(resp).toEqual({"errors": {"general": "A user with this email already exists"}, "signupFailed": true});

    jest.spyOn(repository, 'findByEmail').mockResolvedValueOnce(undefined);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });
    const resp2 = await repository.create({
      email: 'user@example.test', password: 'Passw0rd!', givenName: 'User', surName: 'Example',
      affiliationId: '', languageId: 'en', role: 'RESEARCHER', acceptedTerms: true,
      remainingSignInAttempts: 5, locked: false, wasJustLocked: false, hasSSO: false
    });
    expect(resp2).toEqual({"errors": {"general": "Something went wrong while creating your account. Please try again later."}, "signupFailed": true});

    jest.spyOn(repository, 'findByEmail').mockResolvedValueOnce(undefined);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1, insertId: 0 }, fields: [] });
    const resp3 = await repository.create({
      email: 'user@example.test', password: 'Passw0rd!', givenName: '', surName: '',
      affiliationId: '', languageId: '', role: 'RESEARCHER', acceptedTerms: true,
      remainingSignInAttempts: 5, locked: false, wasJustLocked: false, hasSSO: false
    });
    expect(resp3).toEqual({"errors": {"general": "Unable to create your account. Please try again later."}, "signupFailed": true});
    expect(config.logger.error).toHaveBeenCalled();
  });

  it('creates a user through its successful SQL and collaboration paths', async () => {
    const repository = new UserStore(config as never);
    jest.spyOn(repository, 'findByEmail').mockResolvedValue(undefined);
    jest.spyOn(repository, 'findById').mockResolvedValue({
      id: '7', email: 'alice@example.test', givenName: '', surName: '', role: 'RESEARCHER',
      affiliationId: '', languageId: 'en-US', tokenVersion: 0, acceptedTerms: true,
      remainingSignInAttempts: 5, locked: false, wasJustLocked: false, hasSSO: false
    });
    queryTable
      .mockResolvedValueOnce({ results: { affectedRows: 1, insertId: 7 }, fields: [] })
      .mockResolvedValue({ results: { affectedRows: 1 }, fields: [] });

    const input = {
      email: ' ALICE@example.test ', password: 'Passw0rd!', givenName: '', surName: '',
      ssoId: ' sso-1 ',
      role: 'ADMIN', acceptedTerms: true,
    } as never;
    await expect(repository.create(input)).resolves.toMatchObject({ id: '7', email: 'alice@example.test' });
    const values = queryTable.mock.calls[0]![2] as unknown[];
    expect(values.slice(0, 7)).toEqual([
      expect.any(String), 'RESEARCHER', '', '', null, true, 'en-US',
    ]);
    expect(pepperPassword(' sso-1 ')).toEqual(values[7] as string);
  });

  const row = {
    id: 1, email: 'user@example.test', password: 'hash', role: 'RESEARCHER',
    givenName: 'User', surName: 'Example', affiliationId: 'org', languageId: 'en', ssoId: 'sso-1',
    failed_sign_in_attempts: 0,
    locked: 0,
  };

  it('maps valid raw rows for all public lookup methods', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce([row]);
    await expect(repository.findById('1')).resolves.toMatchObject({ id: '1', email: row.email });
    queryTable.mockResolvedValueOnce([{ ...row, id: '2', givenName: null, surName: null, affiliationId: null, languageId: null, ssoId: null }]);
    await expect(repository.findByEmail(' USER@EXAMPLE.TEST ')).resolves.toMatchObject({
      id: '2', givenName: '', languageId: 'en', hasSSO: false,
    });
    queryTable.mockResolvedValueOnce([row]);
    await expect(repository.findBySsoId('sso-1')).resolves.toMatchObject({ id: '1', hasSSO: true });
    expect(queryTable.mock.calls[1]![2]).toEqual(['user@example.test']);
    expect(pepperPassword('sso-1')).toEqual(queryTable.mock.calls[2]![2]![0] as string);

    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(repository.findById('missing')).resolves.toBeUndefined();
  });

  it('migrates legacy plaintext SSO IDs after an encrypted lookup misses', async () => {
    const repository = new UserStore(config as never);
    queryTable
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([row])
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(repository.findBySsoId(' sso-1 ')).resolves.toMatchObject({ id: '1', hasSSO: true });
    expect(pepperPassword(' sso-1 ')).toEqual(queryTable.mock.calls[0]![2]![0] as string);
    expect(queryTable.mock.calls[1]![2]).toEqual([' sso-1 ']);
    expect(queryTable.mock.calls[2]![1]).toContain('UPDATE users SET ssoId = ?');
    expect(queryTable.mock.calls[2]![2]?.[1]).toBe('1');
    expect(queryTable.mock.calls[2]![2]![0]).toBe(pepperPassword(' sso-1 '));
  });

  it('returns undefined when no encrypted or legacy SSO ID matches', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce([]).mockResolvedValueOnce([]);

    await expect(repository.findBySsoId('sso-1')).resolves.toBeUndefined();
    expect(queryTable).toHaveBeenCalledTimes(2);
    expect(pepperPassword('sso-1')).toEqual(queryTable.mock.calls[0]![2]![0] as string);
    expect(queryTable.mock.calls[1]![2]).toEqual(['sso-1']);
  });

  it('reads SELECT rows from the queryTable response wrapper', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce({ results: [row], fields: [] });
    await expect(repository.findById('1')).resolves.toMatchObject({ id: '1' });
  });

  it('finds the SSO entity for an email domain', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce({
      results: [{
        affiliationId: 'https://ror.org/example',
        displayName: 'Example University',
        ssoEntityId: 'https://idp.example.test',
      }],
      fields: [],
    });

    await expect(repository.findAffiliationByEmail('user@example.test')).resolves.toEqual({
      affiliationId: 'https://ror.org/example',
      displayName: 'Example University',
      ssoEntityId: 'https://idp.example.test',
    });
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('FROM affiliationEmailDomains AS aed JOIN affiliations AS a'),
      ['example.test'],
    );
  });

  it.each([
    ['invalid email', 'invalid-email', undefined],
    ['missing affiliation', 'user@example.test', { results: [], fields: [] }],
    ['unexpected query result', 'user@example.test', { results: { affectedRows: 0 }, fields: [] }],
  ])('returns undefined for a %s', async (_, email, queryResult) => {
    const repository = new UserStore(config as never);
    if (queryResult) queryTable.mockResolvedValueOnce(queryResult);

    await expect(repository.findAffiliationByEmail(email)).resolves.toBeUndefined();
    if (queryResult) expect(queryTable).toHaveBeenCalledWith(expect.anything(), expect.any(String), ['example.test']);
    else expect(queryTable).not.toHaveBeenCalled();
  });

  it('finds the SSO entity for an entity ID', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce({
      results: [{
        affiliationId: 'https://ror.org/example',
        displayName: 'Example University',
        ssoEntityId: 'https://idp.example.test',
      }],
      fields: [],
    });

    await expect(repository.findSsoEntityIdById('https://idp.example.test')).resolves.toEqual({
      affiliationId: 'https://ror.org/example',
      displayName: 'Example University',
      ssoEntityId: 'https://idp.example.test',
    });
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('FROM affiliations AS a WHERE a.ssoEntityId = ?'),
      ['https://idp.example.test'],
    );

    queryTable.mockResolvedValueOnce({ results: [], fields: [] });
    await expect(repository.findSsoEntityIdById('missing')).resolves.toBeUndefined();
  });

  it('finds the SSO entity for an affiliation URI', async () => {
    const repository = new UserStore(config as never);
    const entity = {
      affiliationId: 'https://ror.org/example',
      displayName: 'Example University',
      ssoEntityId: 'https://idp.example.test',
    };
    queryTable
      .mockResolvedValueOnce({ results: [entity], fields: [] })
      .mockResolvedValueOnce({ results: [], fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });

    await expect(repository.findSsoEntityIdByURI(entity.affiliationId)).resolves.toEqual(entity);
    await expect(repository.findSsoEntityIdByURI('https://ror.org/missing')).resolves.toBeUndefined();
    await expect(repository.findSsoEntityIdByURI('https://ror.org/unexpected')).resolves.toBeUndefined();
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('FROM affiliations AS a WHERE a.uri = ?'),
      [entity.affiliationId],
    );
  });

  it.each([
    [{ ...row, id: false }],
    [{ ...row, id: 1, email: 4 }],
    [{ ...row, password: null }],
    [{ ...row, role: null }],
    [{ ...row, givenName: 3 }],
    [{ ...row, surName: 3 }],
    [{ ...row, affiliationId: 3 }],
    [{ ...row, languageId: 3 }],
    [{ ...row, ssoId: 3 }],
    [{ ...row, failed_sign_in_attempts: '3' }],
    [[]],
  ])('returns undefined for malformed raw rows', async (rows) => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce(rows);
    await expect((repository as never as { findRaw: (sql: string, values: unknown[]) => Promise<unknown> })
      .findRaw('SELECT', [])).resolves.toBeUndefined();
  });

  it('authenticates valid passwords and resets failed login attempts', async () => {
    const repository = new UserStore(config as never);
    const user = {
      id: '1', email: row.email, passwordHash: await bcrypt.hash(pepperPassword('Passw0rd!'), 4), givenName: 'User',
      surName: 'Example', role: 'RESEARCHER', affiliationId: 'org', languageId: 'en',
      tokenVersion: 0, acceptedTerms: true, locked: false, remainingSignInAttempts: 5,
    };
    await expect(repository.authenticate('bad-email', 'Passw0rd!')).resolves.toMatchObject({ authenticationFailed: true });
    await expect(repository.authenticate(row.email)).resolves.toMatchObject({ authenticationFailed: true });
    jest.spyOn(repository, 'findByEmail').mockResolvedValueOnce(user as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });
    await expect(repository.authenticate(row.email, 'Passw0rd!')).resolves.toMatchObject({
      id: user.id,
      remainingSignInAttempts: 5,
    });
    expect(queryTable).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.stringContaining('failed_sign_in_attempts = 0'),
      ['PASSWORD', user.id],
    );
  });

  it('resets failed login attempts after incorrect passwords', async () => {
    const repository = new UserStore(config as never);
    const user = {
      id: '1', email: row.email, passwordHash: await bcrypt.hash(pepperPassword('Passw0rd!'), 4), givenName: 'User',
      surName: 'Example', role: 'RESEARCHER', affiliationId: 'org', languageId: 'en',
      tokenVersion: 0, acceptedTerms: true, locked: false, remainingSignInAttempts: 5,
    };
    const findByEmail = jest.spyOn(repository, 'findByEmail');
    findByEmail.mockResolvedValueOnce(user as never).mockResolvedValueOnce({ ...user, remainingSignInAttempts: 4 } as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(repository.authenticate(row.email, 'wrong')).resolves.toMatchObject({
      authenticationFailed: true,
      locked: false,
      remainingSignInAttempts: 4,
    });
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('failed_sign_in_attempts = failed_sign_in_attempts + 1'),
      [user.id, 4],
    );

    findByEmail
      .mockResolvedValueOnce({ ...user, remainingSignInAttempts: 1 } as never)
      .mockResolvedValueOnce({ ...user, locked: true, remainingSignInAttempts: 0 } as never);
    queryTable
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(repository.authenticate(row.email, 'Wrongpass1!')).resolves.toMatchObject({
      authenticationFailed: true,
      locked: true,
      remainingSignInAttempts: 0,
      wasJustLocked: true,
    });
    expect(queryTable).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.stringContaining('failed_sign_in_attempts = failed_sign_in_attempts + 1, locked = 1'),
      [user.id, 4],
    );

    findByEmail.mockResolvedValueOnce({ ...user, locked: true, remainingSignInAttempts: 0 } as never);
    await expect(repository.authenticate(row.email, 'Passw0rd!')).resolves.toMatchObject({ locked: true });
    expect(queryTable).toHaveBeenCalledTimes(3);
  });

  it('does not clear a concurrent lockout after a failed password attempt', async () => {
    const repository = new UserStore(config as never);
    const staleUser = {
      id: '1', email: row.email, passwordHash: await bcrypt.hash(pepperPassword('Passw0rd!'), 4), givenName: 'User',
      surName: 'Example', role: 'RESEARCHER', affiliationId: 'org', languageId: 'en',
      tokenVersion: 0, acceptedTerms: true, locked: false, remainingSignInAttempts: 2,
    };
    jest.spyOn(repository, 'findByEmail')
      .mockResolvedValueOnce(staleUser as never)
      .mockResolvedValueOnce({ ...staleUser, locked: true, remainingSignInAttempts: 0 } as never);
    queryTable
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] })
      .mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });

    await expect(repository.authenticate(row.email, 'wrong')).resolves.toMatchObject({
      authenticationFailed: true,
      locked: true,
      wasJustLocked: false,
      remainingSignInAttempts: 0,
    });
    expect(queryTable).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.stringContaining('locked = 1'),
      [staleUser.id, 4],
    );
  });

  it('resets failed login attempts after a successful SSO login', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });
    await expect(repository.ssoLogin('1')).resolves.toBeUndefined();
    expect(queryTable).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.stringContaining('failed_sign_in_attempts = 0'),
      ['SSO', '1'],
    );
  });

  it('links a trusted SSO identity to an active user', async () => {
    const repository = new UserStore(config as never);
    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });

    await expect(repository.linkSsoId('1', 'mock:user@example.test')).resolves.toBeUndefined();
    expect(queryTable).toHaveBeenCalledWith(
      expect.anything(),
      expect.stringContaining('UPDATE users SET ssoId = ?'),
      [expect.any(String), '1'],
    );
    expect(pepperPassword('mock:user@example.test')).toEqual(queryTable.mock.calls[0]![2]![0] as string);

    queryTable.mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });
    await expect(repository.linkSsoId('missing', 'mock:missing@example.test'))
      .rejects.toThrow('Unable to link SSO identity for user missing');
  });

  it('validates and persists reset passwords', async () => {
    const repository = new UserStore(config as never);
    await expect(repository.resetPassword('1', 'password')).rejects.toThrow('Invalid password format');

    queryTable.mockResolvedValueOnce({ results: { affectedRows: 1 }, fields: [] });
    await expect(repository.resetPassword('1', 'Newpass1!')).resolves.toBe(true);
    expect(queryTable).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.stringContaining('UPDATE users SET password = ?'),
      [expect.any(String), '1'],
    );

    queryTable.mockResolvedValueOnce({ results: { affectedRows: 0 }, fields: [] });
    await expect(repository.resetPassword('1', 'Newpass1!')).resolves.toBe(false);
  });

  describe('email confirmation', () => {
    const rows = (...entries: Array<{ id: number; userId: number; isPrimary?: number; isConfirmed?: number; email?: string }>) => ({
      results: entries.map((entry) => ({
        email: 'alias@example.test', isPrimary: 0, isConfirmed: 0, ...entry,
      })),
      fields: [],
    });
    const updated = (affectedRows: number) => ({ results: { affectedRows }, fields: [] });

    it('looks up every copy of the email address, ignoring case', async () => {
      const repository = new UserStore(config as never);
      queryTable.mockResolvedValueOnce(rows());

      await repository.emailConfirmationStatus('1', ' Alias@Example.TEST ');

      expect(queryTable).toHaveBeenLastCalledWith(
        expect.anything(),
        expect.stringContaining('SELECT id, userId, email, isPrimary, isConfirmed FROM user_emails WHERE LOWER(email) = ?'),
        ['alias@example.test'],
      );
    });

    it('reports the status of an email address for the user', async () => {
      const repository = new UserStore(config as never);

      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 2 }));
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('missing');

      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 1, isConfirmed: 1 }));
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('confirmed');

      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 1 }, { id: 2, userId: 2 }));
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('pending');

      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 1 }, { id: 2, userId: 2, isPrimary: 1 }));
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('claimedByOther');

      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 1 }, { id: 2, userId: 2, isConfirmed: 1 }));
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('claimedByOther');

      // Some queryTable versions return the rows directly instead of in a wrapper
      queryTable.mockResolvedValueOnce(rows({ id: 1, userId: 1 }).results);
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('pending');

      queryTable.mockResolvedValueOnce({ results: undefined, fields: [] });
      await expect(repository.emailConfirmationStatus('1', 'alias@example.test')).resolves.toBe('missing');
    });

    it('confirms the email, claims invitations and removes unconfirmed copies on other accounts', async () => {
      const repository = new UserStore(config as never);
      queryTable
        .mockResolvedValueOnce(rows({ id: 10, userId: 1, email: 'Alias@example.test' }, { id: 11, userId: 2 }, { id: 12, userId: 3 }))
        .mockResolvedValueOnce(updated(1))
        .mockResolvedValueOnce(updated(2))
        .mockResolvedValueOnce(updated(1))
        .mockResolvedValueOnce(updated(2));

      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('confirmed');

      const calls = queryTable.mock.calls.map(([, sql, values]) => [sql.replace(/\s+/g, ' ').trim(), values]);
      expect(calls[1]).toEqual([
        'UPDATE user_emails SET isConfirmed = 1, modifiedById = ?, modified = CURRENT_TIMESTAMP WHERE id = ? AND userId = ?',
        ['1', 10, '1'],
      ]);
      expect(calls[2]).toEqual(['UPDATE template_collaborators SET userId = ? WHERE email = ?', [1, 'Alias@example.test']]);
      expect(calls[3]).toEqual(['UPDATE project_collaborators SET userId = ? WHERE email = ?', [1, 'Alias@example.test']]);
      expect(calls[4]).toEqual([
        'DELETE FROM user_emails WHERE id IN (?, ?) AND isPrimary = 0 AND isConfirmed = 0',
        [11, 12],
      ]);
    });

    it('does not delete anything when no other account added the email', async () => {
      const repository = new UserStore(config as never);
      queryTable
        .mockResolvedValueOnce(rows({ id: 10, userId: 1 }))
        .mockResolvedValueOnce(updated(1))
        .mockResolvedValueOnce(updated(0))
        .mockResolvedValueOnce(updated(0));

      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('confirmed');
      expect(queryTable).toHaveBeenCalledTimes(4);
      expect(queryTable.mock.calls.some(([, sql]) => sql.includes('DELETE'))).toBe(false);
    });

    it('does not confirm an email the user has not added', async () => {
      const repository = new UserStore(config as never);
      queryTable.mockResolvedValueOnce(rows({ id: 11, userId: 2 }));

      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('notFound');
      expect(queryTable).toHaveBeenCalledTimes(1);
    });

    it('does not confirm an email that another account owns', async () => {
      const repository = new UserStore(config as never);
      queryTable.mockResolvedValueOnce(rows({ id: 10, userId: 1 }, { id: 11, userId: 2, isPrimary: 1 }));
      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('claimedByOther');

      queryTable.mockResolvedValueOnce(rows({ id: 10, userId: 1 }, { id: 11, userId: 2, isConfirmed: 1 }));
      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('claimedByOther');
      expect(queryTable).toHaveBeenCalledTimes(2);
    });

    it('reports notFound and claims nothing when the update does not change a row', async () => {
      const repository = new UserStore(config as never);
      queryTable
        .mockResolvedValueOnce(rows({ id: 10, userId: 1 }))
        .mockResolvedValueOnce(updated(0));
      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('notFound');

      queryTable
        .mockResolvedValueOnce(rows({ id: 10, userId: 1 }))
        .mockResolvedValueOnce({ results: [], fields: [] });
      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('notFound');

      queryTable
        .mockResolvedValueOnce(rows({ id: 10, userId: 1 }))
        .mockResolvedValueOnce({ results: undefined, fields: [] });
      await expect(repository.confirmEmail('1', 'alias@example.test')).resolves.toBe('notFound');
      expect(queryTable).toHaveBeenCalledTimes(6);
    });

    describe('addSsoEmail', () => {
      const statements = () => queryTable.mock.calls.map(([, sql, values]) => [sql.replace(/\s+/g, ' ').trim(), values]);

      it('adds a missing email as a non-primary address and confirms it', async () => {
        const repository = new UserStore(config as never);
        queryTable
          .mockResolvedValueOnce(rows({ id: 11, userId: 2 })) // status: missing for user 1
          .mockResolvedValueOnce(updated(1)) // insert
          .mockResolvedValueOnce(rows({ id: 10, userId: 1 }, { id: 11, userId: 2 })) // confirmEmail lookup
          .mockResolvedValueOnce(updated(1)) // confirm
          .mockResolvedValueOnce(updated(0)) // claim template invitations
          .mockResolvedValueOnce(updated(0)) // claim project invitations
          .mockResolvedValueOnce(updated(1)); // delete other unconfirmed copies

        await expect(repository.addSsoEmail('1', ' Alias@Example.TEST ')).resolves.toBe('confirmed');

        const calls = statements();
        expect(calls[1]).toEqual([
          'INSERT INTO user_emails (userId, email, isPrimary, isConfirmed, createdById, modifiedById) VALUES (?, ?, ?, ?, ?, ?)',
          ['1', 'alias@example.test', false, false, '1', '1'],
        ]);
        expect(calls[3]).toEqual([
          'UPDATE user_emails SET isConfirmed = 1, modifiedById = ?, modified = CURRENT_TIMESTAMP WHERE id = ? AND userId = ?',
          ['1', 10, '1'],
        ]);
        expect(calls[6]).toEqual([
          'DELETE FROM user_emails WHERE id IN (?) AND isPrimary = 0 AND isConfirmed = 0',
          [11],
        ]);
      });

      it('confirms an email the user already added without adding it again', async () => {
        const repository = new UserStore(config as never);
        queryTable
          .mockResolvedValueOnce(rows({ id: 10, userId: 1 })) // status: pending
          .mockResolvedValueOnce(rows({ id: 10, userId: 1 })) // confirmEmail lookup
          .mockResolvedValueOnce(updated(1))
          .mockResolvedValueOnce(updated(0))
          .mockResolvedValueOnce(updated(0));

        await expect(repository.addSsoEmail('1', 'alias@example.test')).resolves.toBe('confirmed');
        expect(queryTable.mock.calls.some(([, sql]) => sql.includes('INSERT'))).toBe(false);
      });

      it.each(['', '   ', 'not-an-email', 'two@at@example.test', 'no-domain@', 'spaces in@example.test'])(
        'rejects the invalid asserted email %p without querying the database',
        async (email) => {
          const repository = new UserStore(config as never);
          await expect(repository.addSsoEmail('1', email)).resolves.toBe('invalid');
          expect(queryTable).not.toHaveBeenCalled();
        },
      );

      it('changes nothing when the email is already confirmed or another account owns it', async () => {
        const repository = new UserStore(config as never);

        queryTable.mockResolvedValueOnce(rows({ id: 10, userId: 1, isConfirmed: 1 }));
        await expect(repository.addSsoEmail('1', 'alias@example.test')).resolves.toBe('confirmed');

        queryTable.mockResolvedValueOnce(rows({ id: 11, userId: 2, isPrimary: 1 }));
        await expect(repository.addSsoEmail('1', 'alias@example.test')).resolves.toBe('claimedByOther');

        queryTable.mockResolvedValueOnce(rows({ id: 10, userId: 1 }, { id: 11, userId: 2, isConfirmed: 1 }));
        await expect(repository.addSsoEmail('1', 'alias@example.test')).resolves.toBe('claimedByOther');

        expect(queryTable).toHaveBeenCalledTimes(3);
      });
    });
  });
});
