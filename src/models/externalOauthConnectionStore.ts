import crypto, { type CipherGCM } from "node:crypto";
import type {
  Config,
  dbQueryResponse,
  ExternalOAuthConnectionAttempt,
  ExternalOAuthConnectionInput,
  ExternalOAuthConnectionRow,
} from "../types.js";
import { isNullableString } from "../utils.js";
import { queryTable } from "@dmptool/utils";
import type { ResultSetHeader } from "mysql2";

const table: string = process.env.DB_EXTERNAL_OAUTH_CONNECTIONS_TABLE || "externalOauthConnections";

/**
 * List of valid/supported External service connections
 */
export const ExternalServiceNameMap = {
  ORCID: 'ORCID',
};

type KeyVersion = 'v1'; // Add additional versions by appending them like: `| 'v2'`;

/**
 * Represents an external OAuth connection for a user, including access and
 * refresh tokens, expiration, and revocation information.
 */
export class ExternalOAuthConnection {
  private secretsByVersion: Record<KeyVersion, string>;

  constructor(private readonly config: Config) {
    this.secretsByVersion = {
      v1: this.config.currentExternalOAuthSecret,
    };
  }

  /**
   * The current key version used for encrypting and decrypting tokens. This is used to determine which
   * secret to use from the SECRETS_BY_VERSION mapping.
   * @private
   */
  private CURRENT_KEY_VERSION: KeyVersion = 'v1';

  /**
   * Derives a 32-byte encryption key from the provided secret using the scrypt key derivation function.
   *
   * @returns A Buffer containing the derived encryption key.
   */
  private deriveKey = (): Buffer => {
    const secret: string = this.secretsByVersion[this.CURRENT_KEY_VERSION];
    return crypto.scryptSync(secret, this.config.orcid.salt, 32);
  };

  /**
   * Encrypts a token using AES-256-GCM with a derived key from the provided secret.
   * The encrypted token is returned as a base64-encoded string containing the IV, authentication tag, and ciphertext.
   *
   * @param plaintext The plaintext token to encrypt.
   * @returns The encrypted token as a base64-encoded string.
   */
  private encryptToken = (plaintext: string): string => {
    const key: Buffer<ArrayBufferLike> = this.deriveKey();
    // Post quantum safe encryption using AES-256-GCM with a random IV and authentication tag
    const iv: Buffer = crypto.randomBytes(12);
    const cipher: CipherGCM = crypto.createCipheriv("aes-256-gcm", key, iv);

    const encrypted: Buffer<ArrayBuffer> = Buffer.concat([cipher.update(plaintext.trim(), "utf8"), cipher.final()]);
    const authTag: Buffer = cipher.getAuthTag();

    return [
      this.CURRENT_KEY_VERSION,
      iv.toString("base64"),
      authTag.toString("base64"),
      encrypted.toString("base64")
    ].join(":");
  };

  /**
   * Type guard to check if a database row conforms to the ExternalOauthConnectionRow interface.
   *
   * @param row The database row to check.
   * @returns True if the row is a UserRow, false otherwise.
   */
  isExternalOAuthConnectionRow = (row: unknown): row is ExternalOAuthConnectionRow => {
    if (!row || typeof row !== "object") return false;
    const record = row as Record<string, unknown>;

    return (
      typeof record.id === "number" &&
      typeof record.userId === "number" &&
      typeof record.externalServiceName === "string" &&
      typeof record.accessToken === "string" &&
      isNullableString(record.refreshToken) &&
      record.expiresAt instanceof Date &&
      (record.revokedAt === undefined || record.revokedAt === null || record.revokedAt instanceof Date) &&
      record.created instanceof Date &&
      record.modified instanceof Date
    );
  };

  /**
   * Creates a new user account in the database with the provided input data.
   *
   * @param input - An object containing the user's email, password, and optional fields such as role,
   * givenName, surName, affiliationId, languageId, and ssoId.
   * @returns A promise that resolves to an ExternalOAuthConnectionAttempt indicating the success or failure of the creation.
   */
  async create(input: ExternalOAuthConnectionInput): Promise<ExternalOAuthConnectionAttempt> {
    const errors: Record<string, string> = {};

    // First make sure the record is valid
    if (!input.externalServiceName) {
      errors.externalServiceName = "Service name is required";
    }
    if (!ExternalServiceNameMap[input.externalServiceName as keyof typeof ExternalServiceNameMap]) {
      errors.externalServiceName = "Unknown service";
    }

    if (!input.userId) {
      errors.userId = "User id is required";
    }
    if (!input.accessToken) {
      errors.accessToken = "Access token is required";
    }

    if (Object.keys(errors).length === 0) {
      const encryptedAccessToken: string = this.encryptToken(input.accessToken);
      const encryptedRefreshToken: string | undefined = input.refreshToken
        ? this.encryptToken(input.refreshToken)
        : undefined;

      const response: dbQueryResponse = await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `INSERT INTO ${table}
        (userId, externalServiceName, accessToken, refreshToken, expiresAt, created, modified)
       VALUES (?, ?, ?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? SECOND), NOW(), NOW())`,
        [input.userId, input.externalServiceName, encryptedAccessToken, encryptedRefreshToken, input.expiresIn],
      );
      if (!response.results || (response.results as ResultSetHeader).affectedRows === 0) {
        this.config.logger.error({ input }, "Unable to create new external OAuth connection in database.");
        errors["general"] =
          `Something went wrong while connecting your account to ${input.externalServiceName}. Please try again later.`;
        return { success: false, errors };
      }

      return { success: true };
    }

    return { success: false, errors };
  }

  /**
   * Revokes the ExternalOAuthConnection by setting its revokedAt timestamp to the current time.
   *
   * @param id the external OAuth connection ID to revoke
   * @returns A promise that resolves to an ExternalOAuthConnectionAttempt indicating the success or failure of the revocation.
   */
  async revoke(id: number): Promise<ExternalOAuthConnectionAttempt | null> {
    const connection: ExternalOAuthConnectionRow | undefined = await this.findById(id);

    if (connection) {
      const response: dbQueryResponse = await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `UPDATE ${table} SET revokedAt = NOW(), modified = NOW() WHERE id = ?`,
        [id],
      );
      if (!response.results || (response.results as ResultSetHeader).affectedRows === 0) {
        this.config.logger.error({ id }, "Unable to revoke external OAuth connection in database.");
        return {
          success: false,
          errors: {
            general: `Something went wrong while trying to revoke your connection to ${connection.externalServiceName}. Please try again later`,
          },
        };
      }

      return { success: true };
    }

    return { success: false, errors: { general: "External OAuth connection not found" } };
  }

  /**
   * Updates the ExternalOAuthConnection record new tokens in the database. This would
   * typically occur when the refresh token was used to fetch a new access token
   *
   * @param id the external OAuth connection ID to update
   * @param accessToken the new access token
   * @param expiresIn the number of seconds until the access token expires
   * @param refreshToken the new refresh token (optional, only if it has changed)
   * @returns A promise that resolves to the ExternalOAuthConnectionAttempt indicating the success or failure
   * of the update, or null if the connection was not found.
   */
  async update(
    id: number,
    accessToken: string,
    expiresIn: number,
    refreshToken?: string,
  ): Promise<ExternalOAuthConnectionAttempt> {
    const connection: ExternalOAuthConnectionRow | undefined = await this.findById(id);

    if (connection) {
      const response: dbQueryResponse = await queryTable(
        { ...this.config.database, logger: this.config.logger },
        `UPDATE ${table} 
                SET accessToken = ?, refreshToken = ?, expiresAt = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? SECOND), modified = NOW() 
                WHERE id = ?`,
        [
          this.encryptToken(accessToken),
          refreshToken ? this.encryptToken(refreshToken) : "NULL",
          expiresIn,
          id
        ],
      );
      if (!response.results || (response.results as ResultSetHeader).affectedRows === 0) {
        this.config.logger.error({ id }, "Unable to update the external OAuth connection in database.");
        return {
          success: false,
          errors: {
            general: `Something went wrong while trying to update your connection to ${connection.externalServiceName}. Please try again later`,
          },
        };
      }

      return { success: true };
    }

    return { success: false, errors: { general: "External OAuth connection not found" } };
  }

  /**
   * Finds an ExternalOAuthConnection by its ID.
   *
   * @param id the ID of the ExternalOAuthConnection to find
   * @returns A promise that resolves to the found ExternalOAuthConnectionRow or undefined if not found.
   */
  async findById(id: number): Promise<ExternalOAuthConnectionRow | undefined> {
    const rows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT * FROM ${table} WHERE id = ? AND (revokedAt IS NULL OR revokedAt > NOW())`,
      [id],
    );
    const results: unknown[] = Array.isArray(rows) ? rows : Array.isArray(rows.results) ? rows.results : [];
    if (results[0]) {
      const isUser: boolean = this.isExternalOAuthConnectionRow(results[0] as ExternalOAuthConnectionRow);
      return isUser ? (results[0] as ExternalOAuthConnectionRow) : undefined;
    }
    return undefined;
  }

  /**
   * Finds an ExternalOAuthConnection by user ID and client ID.
   *
   * @param userId the user ID of the ExternalOAuthConnection to find
   * @param serviceName the service name of the ExternalOAuthConnection to find
   * @returns A promise that resolves to the found ExternalOAuthConnectionRow or undefined if not found.
   */
  async findByUserIdAndServiceName(
    userId: number,
    serviceName: string,
  ): Promise<ExternalOAuthConnectionRow | undefined> {
    const rows: dbQueryResponse = await queryTable(
      { ...this.config.database, logger: this.config.logger },
      `SELECT * FROM ${table} WHERE userId = ? AND externalServiceName = ? AND (revokedAt IS NULL OR revokedAt > NOW())`,
      [userId, serviceName],
    );
    const results: unknown[] = Array.isArray(rows) ? rows : Array.isArray(rows.results) ? rows.results : [];
    if (results[0]) {
      const isUser: boolean = this.isExternalOAuthConnectionRow(results[0] as ExternalOAuthConnectionRow);
      return isUser ? (results[0] as ExternalOAuthConnectionRow) : undefined;
    }
    return undefined;
  }
}
