import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { PublicUser } from "./types.js";

/**
 * Checks if the given value is an array of strings. If it is, the value is returned as a
 * string array. If not, an empty array is returned.
 *
 * @param value The value to check if it is an array of strings.
 * @returns The value as a string array if it is an array of strings, or an empty array if not.
 */
export const stringArray = (value: unknown): string[] =>
  Array.isArray(value) && value.every((item): item is string => typeof item === "string") ? value : [];

/**
 * Checks if the given email address is valid using a basic regex pattern.
 *
 * @param email The email address to validate.
 * @returns True if the email address is valid, false otherwise.
 */
export const isValidEmail = (email: string): boolean => {
  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailPattern.test(email);
};

/**
 * Normalizes an email address by trimming whitespace and converting to lowercase.
 *
 * @param email The email address to normalize.
 * @returns The normalized email address.
 */
export const normalizeEmail = (email: string): string => email.trim().toLowerCase();

/**
 * Handle user authentication errors by checking the user's account status and responding with
 * appropriate error messages.
 *
 * @param user the authenticated user object containing account information
 * @returns The error message, or undefined if no error is found.
 */
export const handleUserAuthErrors = (
  user: PublicUser & { authenticationFailed?: true },
): string | undefined => {
  // If no user was found, their account is locked or the authentication failed
  if (!user.id || user.locked || user.authenticationFailed) {
    return 'Invalid credentials';
  }

  return undefined;
};

/**
 * Returns the given value only if it is a path on the UI's own site (e.g. `/email/confirm-email/abc`), so that a
 * `returnTo` value can't be used to send users to another website after they sign in.
 *
 * @param value the requested return path
 * @returns the path, or undefined if it is missing or not a path on this site
 */
export const safeReturnTo = (value: unknown): string | undefined => {
  if (typeof value !== 'string' || value.length > 2048) return undefined;
  // Must start with a single "/". "//host" and "/\\host" are read by browsers as links to another site
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return undefined;
  // Rejects any "returnTo" value containing a control character, which could be used to inject headers or other
  // malicious content
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(value)) return undefined;
  // A placeholder path so that we can parse the path with "new URL()" and check that the origin is the same as the placeholder
  const base = 'http://return-to.invalid';
  const parsed = new URL(value, base);
  // parsed.search is the query string. parsed.hash is the fragment #.
  const path = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  // Check the parsed path too: dot segments can collapse it into "//host" (e.g. "/..//evil.com" becomes
  // "//evil.com"), which browsers read as a link to another site
  return parsed.origin === base && !path.startsWith('//') ? path : undefined;
};

/**
 * Type guard to check if a value is either a string or null.
 *
 * @param value The value to check.
 * @returns True if the value is a string or null, false otherwise.
 */
export const isNullableString = (value: unknown): value is string | null =>
  typeof value === 'string' || value === null;

/**
 * Gets a peppered version of a value using the configured pepper secret.
 *
 * @param value - The value to pepper.
 * @param pepperSecret - The secret used to pepper the value.
 * @returns The peppered value string.
 */
export const getPepperedValue = (
  pepperSecret: string,
  value: string
): string => {
  return crypto
    .createHmac('sha256', pepperSecret)
    .update(value.trim())
    .digest('hex');
}

/**
 * Hashes a value using bcrypt with the configured number of salt rounds.
 *
 * @param value - The value to hash.
 * @param pepperSecret - The secret used to pepper the value before hashing.
 * @param saltRounds - The number of salt rounds to use for bcrypt hashing.
 * @returns A Promise that resolves to the hashed value string.
 */
export const hashValue = async (
  value: string,
  pepperSecret: string,
  saltRounds: number
): Promise<string> => {
  const peppered: string = getPepperedValue(value, pepperSecret);
  const salt: string = await bcrypt.genSalt(saltRounds);
  return await bcrypt.hash(peppered, salt);
}
