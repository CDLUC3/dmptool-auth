import { describe, expect, it } from '@jest/globals';
import type { PublicUser } from '../types.js';
import { handleUserAuthErrors, isValidEmail, normalizeEmail, safeReturnTo, stringArray } from '../utils.js';

describe('stringArray', () => {
  it('returns an array of strings unchanged, including an empty array', () => {
    const values = ['one', '', 'two'];
    expect(stringArray(values)).toBe(values);
    expect(stringArray([])).toEqual([]);
  });

  it.each([undefined, null, 'one', 42, {}, ['one', 2], [null]])(
    'returns an empty array for invalid input %p',
    (value) => {
      expect(stringArray(value)).toEqual([]);
    },
  );
});

describe('isValidEmail', () => {
  it.each(['jane@example.com', 'Jane.Doe+tag@sub.example.org', 'a@b.c'])(
    'accepts a basic email address: %s',
    (email) => {
      expect(isValidEmail(email)).toBe(true);
    },
  );

  it.each([
    '', 'jane', '@example.com', 'jane@', 'jane@example', 'jane@@example.com',
    ' jane@example.com', 'jane@example.com ', 'jane doe@example.com', 'jane@exam ple.com',
  ])('rejects an invalid email address: %s', (email) => {
    expect(isValidEmail(email)).toBe(false);
  });
});

describe('normalizeEmail', () => {
  it('trims surrounding whitespace and lowercases the address', () => {
    expect(normalizeEmail('  Jane.Doe@Example.COM \t')).toBe('jane.doe@example.com');
  });

  describe('handleUserAuthErrors', () => {
    const user: PublicUser = {
      id: 'user-1',
      email: 'user@example.test',
      givenName: 'Test',
      surName: 'User',
      role: 'RESEARCHER',
      affiliationId: '',
      languageId: 'en',
      tokenVersion: 0,
      acceptedTerms: true,
      locked: false,
      hasSSO: false,
      remainingSignInAttempts: 5,
      wasJustLocked: false,
    };

    it('accepts a user with a valid ID and no authentication failure', () => {
      expect(handleUserAuthErrors(user)).toBeUndefined();
    });

    it.each([
      { ...user, id: '' },
      { ...user, locked: true },
      { ...user, authenticationFailed: true as const },
    ])('rejects an invalid, locked, or failed authentication', (invalidUser) => {
      expect(handleUserAuthErrors(invalidUser)).toBe('Invalid credentials');
    });
  });

  describe('safeReturnTo', () => {
    it.each([
      ['/', '/'],
      ['/plans?page=2#top', '/plans?page=2#top'],
      ['/a/../b', '/b'],
      ['/a//b', '/a//b'],
      [`/${'a'.repeat(2047)}`, `/${'a'.repeat(2047)}`],
    ])('accepts and normalizes local path %s', (value, expected) => {
      expect(safeReturnTo(value)).toBe(expected);
    });

    it.each([
      undefined, null, 42, ['/a'], '', 'plans', 'https://evil.example', 'javascript:alert(1)',
      '//evil.example', '/\\evil.example', '/\tfoo', '/a\nb', '/a\u007fb',
      `/${'a'.repeat(2048)}`, '/..//evil.example', '/.//evil.example',
      '/%2e%2e//evil.example', '/%2e//evil.example', '/a/..//evil.example',
    ])('rejects unsafe return value %p', (value) => {
      expect(safeReturnTo(value)).toBeUndefined();
    });
  });

  it('leaves an already normalized address unchanged', () => {
    expect(normalizeEmail('jane.doe@example.com')).toBe('jane.doe@example.com');
  });

  it('returns an empty string for a whitespace-only value', () => {
    expect(normalizeEmail('   ')).toBe('');
  });
});
