import type { ResultSetHeader } from "mysql2";
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { queryTable } from '@dmptool/utils';
import type { Config, dbQueryResponse, PublicUser, SsoEntityRow, User, UserRow } from '../types.js';
import { isNullableString, normalizeEmail } from "../utils.js";

const passwordSpecialCharacters = /[`!@#$%^&*_+\-=?~\s]/;
const disallowedPasswordCharacters = /[(){}[\]|\\:;"'<>,./]/;
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// TODO: Update the @dmptool/utils package to support withTransaction and use it here to ensure that user
//  creation is atomic and that the user is not created if any of the subsequent steps fail.

const usersTable: string = process.env.DB_USERS_TABLE || 'users';
const userEmailsTable: string = process.env.DB_USER_EMAILS_TABLE || 'user_emails';
const templateCollaboratorsTable: string = process.env.DB_TEMPLATE_COLLABORATORS_TABLE || 'template_collaborators';
const projectCollaboratorsTable: string = process.env.DB_PROJECT_COLLABORATORS_TABLE || 'project_collaborators';
const affiliationsTable: string = process.env.DB_AFFILIATIONS_TABLE || 'affiliations';

// Base URI for affiliations that were manually added by users (mirrors the Apollo server)
const DEFAULT_DMPTOOL_AFFILIATION_URL = 'https://dmptool.org/affiliations/';

// The placeholder affiliationId the UI sends when the user selects "Other" and types in a name
export const OTHER_AFFILIATION_ID = 'other';

export type SignupAttempt = PublicUser & {
  signupFailed?: true;
  errors?: Record<string, string | undefined>;
};

type AuthenticationAttempt = PublicUser & {
  authenticationFailed?: true;
};

// Where an email address stands for a given user:
//   - missing: the user has not added the address
//   - pending: the user added it and it is waiting to be confirmed
//   - confirmed: the user already confirmed it
//   - claimedByOther: another account uses it as its primary email or has already confirmed it
export type EmailConfirmationStatus = 'missing' | 'pending' | 'confirmed' | 'claimedByOther';

export type ConfirmEmailResult = 'confirmed' | 'notFound' | 'claimedByOther';

// Adding an SSO-asserted email can also fail because the identity provider sent a value that is not an email address
export type AddSsoEmailResult = ConfirmEmailResult | 'invalid';

interface UserEmailRow {
  id: number;
  userId: number;
  email: string;
  isPrimary: number | boolean;
  isConfirmed: number | boolean;
}

/**
 * Converts a User object to a PublicUser object by omitting the passwordHash field.
 *
 * @param user the User object to convert
 * @returns a PublicUser object with the same properties as the input User, except for passwordHash
 */
const publicUser = (user: User): PublicUser => ({
  id: user.id,
  email: user.email,
  givenName: user.givenName,
  surName: user.surName,
  role: user.role,
  affiliationId: user.affiliationId,
  languageId: user.languageId,
  tokenVersion: user.tokenVersion,
  hasSSO: user.hasSSO,
  acceptedTerms: user.acceptedTerms,
  locked: user.locked,
  remainingSignInAttempts: user.remainingSignInAttempts,
  wasJustLocked: user.wasJustLocked,
});

/**
 * Converts a database row to a User object.
 *
 * @param maxSigninAttempts The maximum number of allowed sign-in attempts for a user.
 * @param row The database row to convert.
 * @returns A User object.
 */
const toUser = (
  maxSigninAttempts: number,
  row: UserRow
): User => ({
  id: String(row.id),
  email: row.email,
  passwordHash: row.password,
  givenName: row.givenName ?? '',
  surName: row.surName ?? '',
  role: row.role,
  affiliationId: row.affiliationId ?? '',
  languageId: row.languageId ?? 'en',
  tokenVersion: row.tokenVersion ?? 0,
  hasSSO: !!row.ssoId,
  acceptedTerms: true,
  locked: row.locked ?? false,
  wasJustLocked: false,
  remainingSignInAttempts: row.locked
    ? 0
    : calculateRemainingSignInAttempts(row.failed_sign_in_attempts ?? 0, maxSigninAttempts) ?? 0,
});

/**
 * Validates a password based on the following criteria:
 * - Minimum length of 8 characters
 * - Contains at least one uppercase letter
 * - Contains at least one lowercase letter
 * - Contains at least one digit
 * - Contains at least one special character from the set: `!@#$%^&*_+-=?~`
 * - Does not contain any disallowed characters: `(){}[]|\\:;"'<>,./`
 *
 * @param password The password string to validate.
 * @returns True if the password meets all criteria, false otherwise.
 */
const isValidPassword = (password: string): boolean =>
  password.length >= 8
  && /[A-Z]/.test(password)
  && /[a-z]/.test(password)
  && /\d/.test(password)
  && passwordSpecialCharacters.test(password)
  && !disallowedPasswordCharacters.test(password);

/**
 * Type guard to check if a database row conforms to the UserRow interface.
 *
 * @param row The database row to check.
 * @returns True if the row is a UserRow, false otherwise.
 */
const isUserRow = (row: Record<string, unknown>): row is UserRow =>
  (typeof row.id === 'number' || typeof row.id === 'string')
  && typeof row.email === 'string'
  && typeof row.password === 'string'
  && typeof row.role === 'string'
  && isNullableString(row.givenName)
  && isNullableString(row.surName)
  && isNullableString(row.affiliationId)
  && isNullableString(row.languageId)
  && isNullableString(row.ssoId)
  && typeof row.locked === 'number'
  && (typeof row.failed_sign_in_attempts === 'number' || row.failed_sign_in_attempts === null);

/**
 * Calculates the remaining sign-in attempts for a user based on the number of failed sign-in
 * attempts and the maximum allowed attempts.
 *
 * @param failedSignInAttempts The number of failed sign-in attempts for the user.
 * @param maxAttempts The maximum number of allowed sign-in attempts (default is 5).
 * @returns The number of remaining sign-in attempts for the user.
 */
const calculateRemainingSignInAttempts = (
  failedSignInAttempts: number,
  maxAttempts = 5,
): number => Math.max(0, maxAttempts - failedSignInAttempts);

/**
 * Manages DMPTool user accounts stored in the `users` and `userEmails` tables.
 */
export class UserStore {
  constructor(private readonly config: Config) {}

  /**
   * Gets a peppered version of the password using the configured pepper secret.
   *
   * @param password - The password to pepper.
   * @returns The peppered password string.
   */
  private getPepperedPassword(password: string): string {
    return crypto.createHmac("sha256", this.config.pepperSecret).update(password.trim()).digest("hex");
  }

  /**
   * Hashes a password using bcrypt with the configured number of salt rounds.
   *
   * @param password - The password to hash.
   * @returns A Promise that resolves to the hashed password string.
   */
  private async hashPassword(password: string): Promise<string> {
    const peppered: string = this.getPepperedPassword(password);
    const salt: string = await bcrypt.genSalt(this.config.bcryptSaltRounds);
    return await bcrypt.hash(peppered, salt);
  }

  /**
   * Generates a random password of the requested length that meets the password validation criteria.
   *
   *  - Minimum length of 8 characters
   *  - Contains at least one uppercase letter
   *  - Contains at least one lowercase letter
   *  - Contains at least one digit
   *  - Contains at least one special character from the set: `!@#$%^&*_+-=?~`
   *
   * @private
   * @param length - The desired password length (minimum 8 characters).
   * @returns A randomly generated password string.
   */
  generateRandomPassword(length: number): string {
    if (!Number.isInteger(length) || length < 8) {
      throw new RangeError("Password length must be an integer of at least 8 characters");
    }

    const uppercaseCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const lowercaseCharacters = "abcdefghijklmnopqrstuvwxyz";
    const digitCharacters = "0123456789";
    const specialCharacters = "!@#$%^&*_+-=?~";
    const allCharacters = uppercaseCharacters + lowercaseCharacters + digitCharacters + specialCharacters;
    const passwordCharacters = [
      uppercaseCharacters[crypto.randomInt(uppercaseCharacters.length)],
      lowercaseCharacters[crypto.randomInt(lowercaseCharacters.length)],
      digitCharacters[crypto.randomInt(digitCharacters.length)],
      specialCharacters[crypto.randomInt(specialCharacters.length)],
      ...Array.from({ length: length - 4 }, () => allCharacters[crypto.randomInt(allCharacters.length)]),
    ];

    for (let index = passwordCharacters.length - 1; index > 0; index -= 1) {
      const swapIndex = crypto.randomInt(index + 1);
      [passwordCharacters[index], passwordCharacters[swapIndex]] = [
        passwordCharacters[swapIndex],
        passwordCharacters[index],
      ];
    }

    return passwordCharacters.join("");
  }

  /**
   * Creates a new user account in the database with the provided input data.
   *
   * @param input - An object containing the user's email, password, and optional fields such as role,
   * givenName, surName, affiliationId, languageId, and ssoId.
   * @returns A Promise that resolves to a PublicUser object representing the newly created user or
   * undefined if the creation fails.
   */
  async create(
    input: Omit<User, "id" | "passwordHash" | "tokenVersion"> & {
      password: string;
      claimOpenInvitations?: boolean;
      otherAffiliationName?: string;
    },
  ): Promise<SignupAttempt> {
    const errors: Record<string, string | undefined> = {};

    // Normalize and validate the email and password
    const email: string = normalizeEmail(input.email);
    if (!emailPattern.test(email)) errors["email"] = "Invalid email format";
    if (!isValidPassword(input.password)) errors["password"] = "Invalid password format";
    if (!input.acceptedTerms) errors["acceptedTerms"] = "Terms must be accepted";

    // The "other" placeholder is not a real affiliation, so it must be accompanied by a name
    const otherAffiliationName: string | undefined = input.otherAffiliationName?.trim() || undefined;
    const rawAffiliationId: string | undefined = input.affiliationId?.trim();
    const affiliationId: string | null =
      rawAffiliationId && rawAffiliationId.toLowerCase() !== OTHER_AFFILIATION_ID ? rawAffiliationId : null;
    if (!affiliationId && rawAffiliationId?.toLowerCase() === OTHER_AFFILIATION_ID && !otherAffiliationName) {
      errors["otherAffiliationName"] = "Please enter the name of your institution";
    }
    if (Object.keys(errors).length > 0) return { signupFailed: true, errors } as SignupAttempt;

    // Make sure the email is not already in use
    const existing: User | undefined = await this.findByEmail(email);
    if (existing) errors["general"] = "A user with this email already exists";

    // Hash the password using bcrypt
    const passwordHash: string = await this.hashPassword(input.password);
    if (Object.keys(errors).length > 0) {
      return { signupFailed: true, errors } as SignupAttempt;
    }

    // If an SSO id is provided encrypt it before storing it in the database
    let encryptedSsoId: string | null = null;
    if (input.ssoId) {
      encryptedSsoId = this.getPepperedPassword(input.ssoId);
    }

    const response: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `INSERT INTO ${usersTable}
        (password, role, givenName, surName, affiliationId, acceptedTerms, languageId, ssoId)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        passwordHash,
        "RESEARCHER", // New users are always created with the RESEARCHER role
        this.capitalize(input.givenName),
        this.capitalize(input.surName),
        affiliationId,
        true, // They wouldn't have been able to create an account without accepting the terms
        input.languageId?.trim() || "en-US",
        encryptedSsoId,
      ],
    );
    if (!response.results || (response.results as ResultSetHeader).affectedRows === 0) {
      this.config.logger.error({ input }, "Unable to create new user in the database");
      errors["general"] = "Something went wrong while creating your account. Please try again later.";
      return { signupFailed: true, errors } as SignupAttempt;
    }

    const userId: number | undefined = (response.results as ResultSetHeader).insertId;
    if (!userId) {
      this.config.logger.error({ input }, "No id was assigned to new user in the database");
      errors["general"] = "Unable to create your account. Please try again later.";
      return { signupFailed: true, errors } as SignupAttempt;
    }

    // Backfill the createdById and modifiedById fields for the new user
    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable} 
      SET createdById = ?, modifiedById = ?, last_sign_in_via = ?, last_sign_in = CURRENT_TIMESTAMP
      WHERE id = ?`,
      [userId, userId, input.ssoId ? "SSO" : "PASSWORD", userId],
    );

    // If the user entered an affiliation that is not in the list, find or create it and attach it.
    // This happens after the user is inserted because affiliations.createdById is required.
    if (!affiliationId && otherAffiliationName) {
      const otherAffiliationId: string | undefined = await this.findOrCreateAffiliationByName(
        otherAffiliationName,
        userId,
      );
      if (otherAffiliationId) {
        await queryTable(
          { ...this.config.database, logger: this.config.logger },
          `UPDATE ${usersTable} SET affiliationId = ? WHERE id = ?`,
          [otherAffiliationId, userId],
        );
      } else {
        this.config.logger.error({ otherAffiliationName, userId }, "Unable to create the affiliation for the new user");
      }
    }

    // Add the primary email address for the new user in the userEmails table
    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `INSERT INTO ${userEmailsTable} (userId, email, isPrimary, isConfirmed, createdById, modifiedById)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [userId, email, true, false, userId, userId],
    );

    if (input.claimOpenInvitations !== false) {
      await this.claimOpenTemplateCollaborations(email, userId);
      await this.claimOpenProjectCollaborations(email, userId);
    }

    const user: PublicUser | undefined = await this.findById(String(userId));
    if (!user) {
      this.config.logger.error({ input, userId: userId }, "Unable to retrieve newly created user from the database");
      errors["general"] = "Unable to create your account at this time. Please try again later.";
      return { signupFailed: true, errors } as SignupAttempt;
    }

    return user;
  }

  /**
   * Authenticates a user by their email and password.
   * If the email and password are valid, updates the user's last sign-in timestamp and returns
   * the public user object.
   * If the email or password are invalid, returns an authentication failure result.
   *
   * @param email The email address of the user to authenticate.
   * @param password The password of the user to authenticate.
   * @returns A Promise that resolves to the public user object or an authentication failure result.
   */
  async authenticate(email: string, password?: string): Promise<AuthenticationAttempt> {
    // Normalize and validate the email and password
    if (!emailPattern.test(normalizeEmail(email)) || !password) {
      return { authenticationFailed: true } as AuthenticationAttempt;
    }

    // Look up the user by email
    const user: User | undefined = await this.findByEmail(email);
    if (!user) return { authenticationFailed: true } as AuthenticationAttempt;

    // If the user is locked, return the public user object without checking the password
    if (user.locked) return publicUser(user);

    // Compare the provided password with the stored password hash
    const passwordHash: string = this.getPepperedPassword(password);
    if (!(await bcrypt.compare(passwordHash, user.passwordHash))) {
      const lockThreshold = this.config.maxFailedSignInAttempts - 1;
      const increment = await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `UPDATE ${usersTable}
         SET failed_sign_in_attempts = failed_sign_in_attempts + 1
         WHERE id = ? AND active = 1 AND locked = 0 AND failed_sign_in_attempts < ?`,
        [user.id, lockThreshold],
      );
      const incremented = Boolean(
        increment.results &&
        !Array.isArray(increment.results) &&
        (increment.results as ResultSetHeader).affectedRows > 0,
      );

      let wasJustLocked = false;
      if (!incremented) {
        const lock = await queryTable(
          { ...this.config.database, logger: this.config.logger },
          `UPDATE ${usersTable}
           SET failed_sign_in_attempts = failed_sign_in_attempts + 1, locked = 1
           WHERE id = ? AND active = 1 AND locked = 0 AND failed_sign_in_attempts >= ?`,
          [user.id, lockThreshold],
        );
        wasJustLocked = Boolean(
          lock.results && !Array.isArray(lock.results) && (lock.results as ResultSetHeader).affectedRows > 0,
        );
      }

      const currentUser = await this.findByEmail(email);
      if (!currentUser) return { authenticationFailed: true } as AuthenticationAttempt;

      return {
        ...publicUser(currentUser),
        wasJustLocked,
        authenticationFailed: true,
      };
    }

    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable}
       SET failed_sign_in_attempts = 0, last_sign_in = CURRENT_TIMESTAMP, last_sign_in_via = ?
       WHERE id = ?`,
      ["PASSWORD", user.id],
    );
    return {
      ...publicUser(user),
      remainingSignInAttempts: this.config.maxFailedSignInAttempts,
    };
  }

  /**
   * Replace a user's password using the same validation and bcrypt settings as account creation. This also increments
   * the token version for the user, which invalidates any existing refresh tokens.
   *
   * @param id The ID of the user whose password is to be reset.
   * @param password The new password to set for the user.
   * @returns A Promise that resolves to true if the password was successfully reset, or false otherwise.
   */
  async resetPassword(id: string, password: string): Promise<boolean> {
    if (!isValidPassword(password)) throw new Error("Invalid password format");

    const passwordHash: string = await this.hashPassword(password);
    const response: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable} SET password = ?, tokenVersion = tokenVersion + 1
        WHERE id = ? AND active = 1 AND locked = 0`,
      [passwordHash, id],
    );
    return Boolean(
      response.results && !Array.isArray(response.results) && (response.results as ResultSetHeader).affectedRows > 0,
    );
  }

  /**
   * Change a user's password after verifying their current password.
   *
   * @param id The ID of the authenticated user.
   * @param currentPassword The user's current password.
   * @param newPassword The replacement password.
   * @returns Whether the current password was valid and the update succeeded.
   */
  async changePassword(id: string, currentPassword: string, newPassword: string): Promise<boolean> {
    if (!isValidPassword(newPassword)) throw new Error("Invalid password format");

    const pepperedPassword: string = this.getPepperedPassword(currentPassword);
    const user: User | undefined = await this.findRaw(
      `SELECT u.id, u.password, u.role, u.givenName, u.surName, u.affiliationId, u.languageId, u.ssoId, u.tokenVersion, ue.email, u.locked, u.failed_sign_in_attempts
       FROM ${usersTable} u JOIN ${userEmailsTable} ue ON ue.userId = u.id AND ue.isPrimary = 1
       WHERE u.id = ? AND u.active = 1 AND u.locked = 0 LIMIT 1`,
      [id],
    );
    if (!user || !(await bcrypt.compare(pepperedPassword, user.passwordHash))) return false;

    return this.resetPassword(id, newPassword);
  }

  /**
   * Logs in a user via SSO.
   *
   * @param userId The ID of the user to log in.
   */
  async ssoLogin(userId: string): Promise<void> {
    // Update the last sign-in timestamp and method for the user
    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable} SET failed_sign_in_attempts = 0, last_sign_in = CURRENT_TIMESTAMP,
           last_sign_in_via = ?
         WHERE id = ?`,
      ["SSO", userId],
    );
  }

  /**
   * Associates a trusted SSO subject with an existing user account.
   *
   * @param userId The user to associate with the SSO subject.
   * @param ssoId The trusted SSO subject.
   */
  async linkSsoId(userId: string, ssoId: string): Promise<void> {
    // Encrypt the SSO ID before storing it in the database
    const encryptedSsoId: string | null = this.getPepperedPassword(ssoId);

    const response: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable} SET ssoId = ? WHERE id = ? AND active = 1 AND (ssoId IS NULL OR ssoId = '')`,
      [encryptedSsoId, userId],
    );
    if (
      !response.results ||
      Array.isArray(response.results) ||
      (response.results as ResultSetHeader).affectedRows === 0
    ) {
      throw new Error(`Unable to link SSO identity for user ${userId}`);
    }
  }

  /**
   * Sets the ORCID for a user in the database.
   *
   * @param userId The ID of the user to update.
   * @param orcid The ORCID to set for the user.
   * @returns true if the update was successful, false otherwise.
   * @throws Will throw an error if the update fails or if no rows are affected.
   */
  async setOrcid(userId: string, orcid: string): Promise<boolean> {
    const response: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${usersTable} SET orcid = ? WHERE id = ? AND active = 1`,
      [orcid, userId],
    );
    return Boolean(response.results && (response.results as ResultSetHeader).affectedRows > 0);
  }

  /**
   * Finds a user by their ID.
   *
   * @param id The ID of the user to find.
   * @returns The user if found, otherwise undefined.
   */
  async findById(id: string): Promise<PublicUser | undefined> {
    const user: User | undefined = await this.findRaw(
      `SELECT u.id, u.password, u.role, u.givenName, u.surName, u.affiliationId, u.languageId,
         u.ssoId, u.tokenVersion, ue.email, u.locked, u.failed_sign_in_attempts
       FROM ${usersTable} u JOIN ${userEmailsTable} ue ON ue.userId = u.id AND ue.isPrimary = 1
       WHERE u.id = ? AND u.active = 1 AND u.locked = 0 LIMIT 1`,
      [id],
    );
    return user ? publicUser(user) : undefined;
  }

  /**
   * Finds a user by their email address.
   *
   * @param email The email address of the user to find.
   * @returns The user if found, otherwise undefined.
   */
  async findByEmail(email: string): Promise<User | undefined> {
    return this.findRaw(
      `SELECT u.id, u.password, u.role, u.givenName, u.surName, u.affiliationId, u.languageId,
         u.ssoId, u.tokenVersion, ue.email, u.locked, u.failed_sign_in_attempts
       FROM ${usersTable} u JOIN ${userEmailsTable} ue ON ue.userId = u.id
       WHERE LOWER(ue.email) = ? AND (ue.isPrimary = 1 OR ue.isConfirmed = 1)
         AND u.active = 1 LIMIT 1`,
      [normalizeEmail(email)],
    );
  }

  /**
   * Finds a user by their SSO ID.
   *
   * @param ssoId The SSO ID of the user to find.
   * @returns The user if found, otherwise undefined.
   */
  async findBySsoId(ssoId: string): Promise<PublicUser | undefined> {
    const encryptedSsoId: string | null = this.getPepperedPassword(ssoId);
    const sql = `SELECT u.id, u.password, u.role, u.givenName, u.surName, u.affiliationId, u.languageId,
         u.ssoId, u.tokenVersion, ue.email, u.locked, u.failed_sign_in_attempts
       FROM ${usersTable} u JOIN ${userEmailsTable} ue ON ue.userId = u.id AND ue.isPrimary = 1 
       WHERE u.ssoId = ? AND u.active = 1 LIMIT 1`;

    // First try to find the encrypted version,
    // then try to find the user by the plain SSO ID to support legacy migrated data,
    let user: User | undefined = await this.findRaw(sql, [encryptedSsoId]);
    if (!user) {
      user = await this.findRaw(sql, [ssoId]);

      // If we did find the unencrypted version, encrypt it for the future
      if (user) {
        await queryTable(
          { ...this.config.database, logger: this.config.logger },
          `UPDATE ${usersTable} SET ssoId = ? WHERE id = ? AND active = 1`,
          [encryptedSsoId, user.id],
        );
      }
    }
    return user ? publicUser(user) : undefined;
  }

  /**
   * Finds the affiliation associated with the email domain of the provided email address.
   *
   * @param email The email address to check for an associated affiliation.
   * @returns A Promise that resolves to the affiliation and display name if found, otherwise undefined.
   */
  async findAffiliationByEmail(email: string): Promise<SsoEntityRow | undefined> {
    if (!emailPattern.test(email)) return undefined;

    const emailParts: string[] = email.trim().split("@");
    if (emailParts.length <= 1) return undefined;

    const domain: string = emailParts[emailParts.length - 1]?.trim()?.toLowerCase();
    if (!domain) return undefined;

    const ssoEntityRows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT aed.affiliationId, a.displayName, a.ssoEntityId
       FROM affiliationEmailDomains AS aed JOIN affiliations AS a ON aed.affiliationId = a.uri
       WHERE TRIM(a.ssoEntityId) != '' AND aed.emailDomain = ? AND a.active = 1 LIMIT 1;`,
      [domain],
    );
    if (!ssoEntityRows.results || !Array.isArray(ssoEntityRows.results)) return undefined;

    const ssoEntityRow = ssoEntityRows.results[0] as SsoEntityRow | undefined;
    return ssoEntityRow || undefined;
  }

  /**
   * Finds an affiliation by its name or display name (case-insensitive), creating a new DMPTool-managed
   * affiliation if none exists. Mirrors processOtherAffiliationName in the Apollo server.
   *
   * @param name The name of the affiliation entered by the user.
   * @param userId The id of the user creating the affiliation (used for createdById/modifiedById).
   * @returns A Promise that resolves to the affiliation URI, or undefined if it could not be created.
   */
  async findOrCreateAffiliationByName(name: string, userId: number): Promise<string | undefined> {
    const displayName: string = name.trim();
    if (!displayName) return undefined;

    const dbConfig = { ...this.config.database, logger: this.config.logger };
    const findByName = async (): Promise<string | undefined> => {
      const existing: dbQueryResponse = await queryTable(
        dbConfig,
        `SELECT uri FROM ${affiliationsTable}
         WHERE TRIM(LOWER(name)) = ? OR TRIM(LOWER(displayName)) = ? LIMIT 1`,
        [displayName.toLowerCase(), displayName.toLowerCase()],
      );
      const row = Array.isArray(existing.results) ? (existing.results[0] as { uri?: string } | undefined) : undefined;
      return row?.uri || undefined;
    };

    const existingUri: string | undefined = await findByName();
    if (existingUri) return existingUri;

    // Build the abbreviation the same way the Apollo server does
    const words: string[] = displayName.split(" ").filter((word) => word.length > 0);
    const displayAbbreviation: string =
      words.length > 1
        ? words
            .slice(0, 4)
            .map((word) => word[0].toUpperCase())
            .join("")
        : displayName.replace(" ", "").slice(0, 4).toUpperCase();

    const uri = `${DEFAULT_DMPTOOL_AFFILIATION_URL}${crypto.randomBytes(3).toString("hex")}`;
    try {
      const response: dbQueryResponse = await queryTable(
        dbConfig,
        `INSERT INTO ${affiliationsTable}
          (uri, provenance, name, displayName, displayAbbreviation, searchName, types, acronyms, aliases,
           feedbackEmails, managed, active, createdById, modifiedById)
         VALUES (?, 'DMPTOOL', ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)`,
        [
          uri,
          displayName,
          displayName,
          displayAbbreviation,
          [displayName, displayAbbreviation].join(" | ").substring(0, 249),
          JSON.stringify(["OTHER"]),
          JSON.stringify([]),
          JSON.stringify([]),
          JSON.stringify([]),
          userId,
          userId,
        ],
      );
      if (response.results && (response.results as ResultSetHeader).affectedRows > 0) return uri;
    } catch (error) {
      // Most likely a race where another signup created the same displayName (it has a unique index)
      this.config.logger.error({ error, displayName }, "Unable to insert new affiliation");
    }

    return await findByName();
  }

  /**
   * Finds the SSO information for the affiliation associated with the uri.
   *
   * @param uri The the affiliation URI to check for an associated SSO entity ID.
   * @returns A Promise that resolves to the SSO entity ID and display name if found, otherwise undefined.
   */
  async findSsoEntityIdByURI(uri: string): Promise<SsoEntityRow | undefined> {
    const ssoEntityRows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT a.uri as affiliationId, a.displayName, a.ssoEntityId
      FROM affiliations AS a WHERE a.uri = ? LIMIT 1;`,
      [uri],
    );
    if (!ssoEntityRows.results || !Array.isArray(ssoEntityRows.results)) return undefined;

    const ssoEntityRow = ssoEntityRows.results[0] as SsoEntityRow | undefined;
    return ssoEntityRow || undefined;
  }

  /**
   * Finds the SSO information for the Affiliation associated with the entityId.
   *
   * @param entityId The SSO entity ID to check for an associated Affiliation.
   * @returns A Promise that resolves to the SSO entity ID and display name if found, otherwise undefined.
   */
  async findSsoEntityIdById(entityId: string): Promise<SsoEntityRow | undefined> {
    const ssoEntityRows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT a.uri as affiliationId, a.displayName, a.ssoEntityId
      FROM affiliations AS a WHERE a.ssoEntityId = ? LIMIT 1;`,
      [entityId],
    );
    if (!ssoEntityRows.results || !Array.isArray(ssoEntityRows.results)) return undefined;

    const ssoEntityRow = ssoEntityRows.results[0] as SsoEntityRow | undefined;
    return ssoEntityRow || undefined;
  }

  /**
   * Helpers to find a user by executing a raw SQL query and returning the first matching user, if any.
   *
   * @param sql the SQL query to execute
   * @param values the values to use in the SQL query
   * @private
   */
  private async findRaw(sql: string, values: unknown[]): Promise<User | undefined> {
    const rows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      sql,
      values,
    );
    const results: unknown[] = Array.isArray(rows) ? rows : Array.isArray(rows.results) ? rows.results : [];
    if (results[0]) {
      const isUser: boolean = isUserRow(results[0] as UserRow);
      return isUser ? toUser(this.config.maxFailedSignInAttempts, results[0] as UserRow) : undefined;
    }
    return undefined;
  }

  /**
   * Claims any open invitations to collaborate on a Template for the email
   *
   * @param email the email address of the user
   * @param userId the ID of the user
   * @private
   */
  private async claimOpenTemplateCollaborations(email: string, userId: number): Promise<void> {
    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${templateCollaboratorsTable} SET userId = ? WHERE email = ?`,
      [userId, email],
    );
  }

  /**
   * Claims any open invitations to collaborate on a Project for the email
   *
   * @param email the email address of the user
   * @param userId the ID of the user
   * @private
   */
  private async claimOpenProjectCollaborations(email: string, userId: number): Promise<void> {
    await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${projectCollaboratorsTable} SET userId = ? WHERE email = ?`,
      [userId, email],
    );
  }

  /**
   * Determine where an email address stands for the given user, so that we only send confirmation emails
   * for addresses the user has added and that nobody else owns.
   *
   * @param userId the ID of the user
   * @param email the email address
   * @returns the status of the email address for the user
   */
  async emailConfirmationStatus(userId: string, email: string): Promise<EmailConfirmationStatus> {
    const rows: UserEmailRow[] = await this.findUserEmailRows(email);
    const own: UserEmailRow | undefined = rows.find((row): boolean => String(row.userId) === String(userId));
    if (!own) return "missing";
    if (own.isConfirmed) return "confirmed";

    const claimed: boolean = rows.some(
      (row): boolean => String(row.userId) !== String(userId) && (Boolean(row.isPrimary) || Boolean(row.isConfirmed)),
    );
    return claimed ? "claimedByOther" : "pending";
  }

  /**
   * Mark an email address as confirmed for the user. This also claims any open invitations to collaborate on
   * templates and projects that were sent to the address, and removes unconfirmed copies of the address that
   * other accounts added.
   *
   * @param userId the ID of the user who confirmed the email address
   * @param email the email address that was confirmed
   * @returns whether the email was confirmed, could not be found, or is owned by another account
   */
  async confirmEmail(userId: string, email: string): Promise<ConfirmEmailResult> {
    const rows: UserEmailRow[] = await this.findUserEmailRows(email); // filters by email address, regardless of userId
    // Find the record that belongs to the user confirming the email address
    const own: UserEmailRow | undefined = rows.find((row): boolean => String(row.userId) === String(userId));
    if (!own) return "notFound";

    // Same email address that belongs to different users
    const others: UserEmailRow[] = rows.filter((row): boolean => String(row.userId) !== String(userId));
    if (others.some((row): boolean => Boolean(row.isPrimary) || Boolean(row.isConfirmed))) {
      return "claimedByOther";
    }

    const response: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `UPDATE ${userEmailsTable} SET isConfirmed = 1, modifiedById = ?, modified = CURRENT_TIMESTAMP
       WHERE id = ? AND userId = ?`,
      [userId, own.id, userId],
    );
    if (
      !response.results ||
      Array.isArray(response.results) ||
      (response.results as ResultSetHeader).affectedRows === 0
    ) {
      return "notFound";
    }

    await this.claimOpenTemplateCollaborations(own.email, Number(userId));
    await this.claimOpenProjectCollaborations(own.email, Number(userId));

    // Deleting unconfirmed copies of the email address that were not created by user signing up (i.e., not primary). This is safe because
    // we already checked that there are no other confirmed or primary copies of the email address.
    if (others.length > 0) {
      const ids: number[] = others.map((row): number => row.id);
      await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `DELETE FROM ${userEmailsTable} WHERE id IN (${ids.map((): string => "?").join(", ")})
         AND isPrimary = 0 AND isConfirmed = 0`,
        ids,
      );
    }
    return "confirmed";
  }

  /**
   * Add an email address asserted by a trusted SSO login to the user's account as a confirmed, non-primary
   * email. A successful SSO login is treated as proof that the user owns the address. Like `confirmEmail`,
   * this claims open invitations sent to the address and removes unconfirmed copies on other accounts.
   *
   * @param userId the ID of the user who signed in with SSO
   * @param email the email address from the SSO assertion
   * @returns whether the email is now confirmed for the user, is owned by another account, or is not a valid
   * email address
   */
  async addSsoEmail(userId: string, email: string): Promise<AddSsoEmailResult> {
    // The identity provider's value is untrusted input, so apply the same rule as sign-up before any query
    const normalized: string = normalizeEmail(email);
    if (!emailPattern.test(normalized)) return 'invalid';

    const rows: UserEmailRow[] = await this.findUserEmailRows(normalized);
    const own: UserEmailRow | undefined = rows.find((row): boolean => String(row.userId) === String(userId));
    if (own?.isConfirmed) return 'confirmed';

    // Check before adding the address, so that we never add a copy of an address another account owns
    const claimed: boolean = rows.some((row): boolean => String(row.userId) !== String(userId)
      && (Boolean(row.isPrimary) || Boolean(row.isConfirmed)));
    if (claimed) return 'claimedByOther';

    if (!own) {
      await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `INSERT INTO ${userEmailsTable} (userId, email, isPrimary, isConfirmed, createdById, modifiedById)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [userId, normalized, false, false, userId, userId],
      );
    }
    return this.confirmEmail(userId, normalized);
  }

  /**
   * Find every userEmails record for the email address, regardless of which user added it.
   *
   * @param email the email address
   * @returns the matching records
   * @private
   */
  private async findUserEmailRows(email: string): Promise<UserEmailRow[]> {
    const rows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT id, userId, email, isPrimary, isConfirmed FROM ${userEmailsTable} WHERE LOWER(email) = ?`,
      [normalizeEmail(email)],
    );
    const results: unknown[] = Array.isArray(rows) ? rows : Array.isArray(rows.results) ? rows.results : [];
    return results as UserEmailRow[];
  }

  /**
   * Capitalizes the first letter of a string.
   *
   * @param str The string to capitalize.
   * @returns The capitalized string.
   * @private
   */
  private capitalize(str: string): string {
    if (!str) return "";
    return str.charAt(0).toUpperCase() + str.slice(1);
  }
}
