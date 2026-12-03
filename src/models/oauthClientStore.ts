import { formatISO9075 } from "date-fns";
import { randomBytes } from 'node:crypto';
import { queryTable } from '@dmptool/utils';
import type { Config, dbQueryResponse, OAuthClient, OAuthClientRow, OAuthGrant, OAuthGrantRow } from "../types.js";

const clientsTable: string = process.env.DB_OAUTH_CLIENTS_TABLE || 'oauth_clients';
const redirectUrisTable: string = process.env.DB_OAUTH_CLIENT_REDIRECT_URIS_TABLE || 'oauth_client_redirect_uris';

/**
 * Loads OAuth client registrations and their redirect URIs for oidc-provider.
 */
export class OauthClientStore {
  constructor() {}

  /**
   * Generate a new client id
   *
   * @returns A new client id as a base64url-encoded string
   */
  private generateClientId(): string {
    return randomBytes(32).toString("base64url");
  }

  /**
   * Generate a new client secret
   *
   * @returns A new client secret as a base64url-encoded string
   */
  private generateClientSecret(): string {
    return randomBytes(32).toString("base64url");
  }

  /**
   * Validates the format of a client secret.
   *
   * @param clientSecret The client secret to validate
   * @returns True if the client secret is valid, false otherwise
   */
  isValidClientSecret(clientSecret: string): boolean {
    // Check if the clientSecret is at least 32 characters long, a non-empty string, and matches the expected format (crypto.randomUUID())
    return typeof clientSecret === 'string' && clientSecret.length >= 32 && /^[A-Za-z0-9_-]+$/.test(clientSecret);
  }

  /**
   * Adds a new client to the database. This is used by the DMP Tool UI.
   *
   * @param config The configuration object containing database and logger information
   * @param userId The ID of the user creating the client
   * @param contactName The contact name for the OAuth client
   * @param contactEmail The contact email for the OAuth client
   * @param clientName (Optional) The name of the OAuth client
   * @param redirectUris (Optional) An array of redirect URIs for the OAuth client
   * @returns A promise that resolves to the newly created OAuth client or undefined if creation failed
   */
  async addClient(
    config: Config,
    userId: string,
    contactName: string,
    contactEmail: string,
    clientName?: string,
    redirectUris?: string[],
  ): Promise<OAuthClient | undefined> {
    const newClientId: string = this.generateClientId();
    const date: string = formatISO9075(new Date());
    const insertQuery: string = `INSERT INTO ${clientsTable} (clientId, clientSecret, 
      clientName, applicationType, tokenEndpointAuthMethod, grantTypes, responseTypes, 
      pkce, extraClientMetadata, active, created, modified, userId)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;
    const insertValues: unknown[] = [
      newClientId,
      this.generateClientSecret(),
      clientName || "Unknown Client",
      "web",
      "client_secret_basic",
      ["client_credentials"],
      [],
      0,
      JSON.stringify({ contactName, contactEmail }),
      1,
      date,
      date,
      userId,
    ];

    await queryTable({ ...config.database, logger: config.logger }, insertQuery, insertValues);

    // Insert redirect URIs into the redirect URIs table
    if (redirectUris && redirectUris.length > 0) {
      const redirectUriInsertQuery: string = `INSERT INTO ${redirectUrisTable} (clientId, redirectUri) VALUES (?, ?)`;
      for (const redirectUri of redirectUris) {
        await queryTable({ ...config.database, logger: config.logger }, redirectUriInsertQuery, [
          newClientId,
          redirectUri,
        ]);
      }
    }
    return await this.findActive(config, newClientId);
  }

  /**
   * Deactivates a client and refreshes its secret. This is used by the DMP Tool UI.
   *
   * @param config The configuration object containing database and logger information
   * @param clientId The client ID of the OAuth client to deactivate
   * @returns A promise that resolves when the deactivation is complete
   */
  async deactivateClient(config: Config, clientId: string): Promise<void> {
    const newClientSecret: string = this.generateClientSecret();
    const date: string = formatISO9075(new Date());
    const updateQuery: string = `UPDATE ${clientsTable} SET active = FALSE, clientSecret = ?, 
      modified = ? WHERE clientId = ?`;
    await queryTable({ ...config.database, logger: config.logger }, updateQuery, [newClientSecret, date, clientId]);
  }

  /**
   * Update the client information. This is used by the DMP Tool UI.
   *
   * @param config The configuration object containing database and logger information
   * @param clientId The client ID of the OAuth client to update
   * @param clientSecret The client secret of the OAuth client to update (used for authentication)
   * @param contactName The new contact name for the OAuth client
   * @param contactEmail The new contact email for the OAuth client
   * @param clientName (Optional) The new client name for the OAuth client
   * @param redirectUris (Optional) An array of new redirect URIs for the OAuth client
   * @returns A promise that resolves when the update is complete
   */
  async updateClient(
    config: Config,
    clientId: string,
    clientSecret: string,
    contactName: string,
    contactEmail: string,
    clientName?: string,
    redirectUris?: string[],
  ): Promise<OAuthClient | undefined> {
    // First fetch the existing client to ensure it exists
    const existingClient: OAuthClient | undefined = await this.findActive(config, clientId);
    if (!existingClient) {
      throw new Error(`Client with ID ${clientId} not found`);
    }

    // Update the redirect URIs if provided
    if (redirectUris) {
      // Delete existing redirect URIs for the client
      const deleteQuery: string = `DELETE FROM ${redirectUrisTable} WHERE clientId = ?`;
      await queryTable({ ...config.database, logger: config.logger }, deleteQuery, [clientId]);

      // Insert new redirect URIs
      const insertQuery: string = `INSERT INTO ${redirectUrisTable} (clientId, redirectUri) VALUES (?, ?)`;
      for (const redirectUri of redirectUris) {
        await queryTable({ ...config.database, logger: config.logger }, insertQuery, [clientId, redirectUri]);
      }
    }

    // Update the client information
    const date: string = formatISO9075(new Date());
    const updateQuery: string = `UPDATE ${clientsTable} SET clientName = ?, clientSecret = ?, 
      extraClientMetadata = ?, modified = ? WHERE clientId = ?`;
    const extraClientMetadata: Record<string, unknown> = {
      ...existingClient.extraClientMetadata,
      contactName,
      contactEmail,
    };
    await queryTable({ ...config.database, logger: config.logger }, updateQuery, [
      clientName || existingClient.client_name,
      clientSecret,
      JSON.stringify(extraClientMetadata),
      date,
      clientId,
    ]);

    return await this.findActive(config, clientId);
  }

  /**
   * Find active OIDC grants for a given user ID. This is used by the DMP Tool UI to display the list of active grants for the authenticated user.
   *
   * @param config The configuration object containing database and logger information
   * @param userId The user ID for which to find active grants
   * @returns A promise that resolves to an array of active OAuth grants for the given user ID
   */
  async findActiveGrantsByUserId(config: Config, userId: string): Promise<OAuthGrant[]> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT model, id as grantId, payload, expiresAt, created, modified FROM oidcRecords
      WHERE model = 'Grant' AND (expiresAt IS NULL OR expiresAt > UTC_TIMESTAMP())
      AND payload->>'$.accountId' = ?;`,
      [userId],
    );

    if (!response || !Array.isArray(response.results) || response.results.length === 0) {
      return [];
    }

    const clients: OAuthClient[] = await this.listActive(config);
    const grants: OAuthGrantRow[] = response.results
      .map((row: unknown): OAuthGrantRow => row as OAuthGrantRow)
      .filter((oauthRow: OAuthGrantRow): boolean => {
        return !!oauthRow.payload &&
          !!oauthRow.payload.clientId &&
          !!oauthRow.payload.accountId &&
          oauthRow.payload.accountId === userId &&
          clients.some((client) => client.client_id === oauthRow.payload.clientId);
      });

    // Map the filtered grants to OAuthGrant objects, including client information
    return grants.map((grant: OAuthGrantRow): OAuthGrant | undefined => {
      const client: OAuthClient | undefined = clients.find((c: OAuthClient): boolean => c.client_id === grant.payload.clientId);
      if (!client) return undefined; // This should not happen due to the filter above, but added for type safety

      return {
        id: grant.grantId,
        userId,
        clientId: grant.payload.clientId,
        clientName: client.client_name || undefined,
        scope: grant.payload.openid?.scope || '',
        claims: grant.payload.openid?.claims || [],
        resources: grant.payload.resources || {},
        expiresAt: grant.expiresAt,
        created: grant.created,
        modified: grant.modified,
      } as OAuthGrant;
    }).filter((grant): grant is OAuthGrant => !!grant);
  }

  /**
   * Finds one active client when oidc-provider receives an authorization or token request.
   *
   * @param config The configuration object containing database and logger information
   * @param clientId The client ID of the OAuth client to find
   * @returns A promise that resolves to the found OAuth client or undefined if not found
   */
  async findActive(config: Config, clientId: string): Promise<OAuthClient | undefined> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT c.clientId, c.clientSecret, c.clientName, c.applicationType,
              c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
              c.extraClientMetadata, c.userId,
              GROUP_CONCAT(r.redirectUri SEPARATOR ',') as redirectUris
       FROM ${clientsTable} c
       LEFT JOIN ${redirectUrisTable} r ON r.clientId = c.clientId
       WHERE c.active = TRUE AND c.clientId = ?
       GROUP BY c.clientId, c.clientSecret, c.clientName, c.applicationType,
                c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
                c.extraClientMetadata, c.userId
       ORDER BY c.clientId`,
      [clientId],
    );
    if (!response || !Array.isArray(response.results) || !response.results[0]) return undefined;
    return this.toClient(response.results[0] as OAuthClientRow);
  }

  /**
   * Finds one active client for a given user ID. This is used by the DMP Tool UI to
   * retrieve the client details for the authenticated user.
   *
   * @param config The configuration object containing database and logger information
   * @param userId The user ID of the OAuth client to find
   * @returns A promise that resolves to the found OAuth client or undefined if not found
   */
  async findActiveByUserId(config: Config, userId: string): Promise<OAuthClient | undefined> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT c.clientId, c.clientSecret, c.clientName, c.applicationType,
              c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
              c.extraClientMetadata, c.userId,
              GROUP_CONCAT(r.redirectUri SEPARATOR ',') as redirectUris
       FROM ${clientsTable} c
       LEFT JOIN ${redirectUrisTable} r ON r.clientId = c.clientId
       WHERE c.active = TRUE AND c.userId = ?
       GROUP BY c.clientId, c.clientSecret, c.clientName, c.applicationType,
                c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
                c.extraClientMetadata, c.userId
       ORDER BY c.clientId`,
      [userId],
    );
    if (!response || !Array.isArray(response.results) || !response.results[0]) return undefined;
    return this.toClient(response.results[0] as OAuthClientRow);
  }

  /**
   * Lists all active clients. This is used by the DMP Tool UI.
   *
   * @param config The configuration object containing database and logger information
   * @returns A promise that resolves to an array of active OAuth clients
   */
  async listActive(config: Config): Promise<OAuthClient[]> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT c.clientId, c.clientSecret, c.clientName, c.applicationType,
              c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
              c.extraClientMetadata, c.userId,
              GROUP_CONCAT(r.redirectUri SEPARATOR ',') as redirectUris
       FROM ${clientsTable} c
       LEFT JOIN ${redirectUrisTable} r ON r.clientId = c.clientId
       WHERE c.active = TRUE
       GROUP BY c.clientId, c.clientSecret, c.clientName, c.applicationType,
                c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
                c.extraClientMetadata, c.userId
       ORDER BY c.clientId`,
    );

    if (response && Array.isArray(response.results) && response.results.length > 0) {
      return response.results.map((row: unknown): OAuthClient => this.toClient(row as OAuthClientRow));
    }
    return [];
  }

  /**
   * Converts a database row to an OAuthClient object.
   *
   * @param client The database row representing the OAuth client
   * @returns The OAuthClient object
   * @private
   */
  private toClient(client: OAuthClientRow): OAuthClient {
    return {
      userId: client.userId,
      client_id: client.clientId,
      client_secret: client.clientSecret,
      client_name: client.clientName,
      application_type: client.applicationType,
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
      grant_types: client.grantTypes,
      response_types: client.responseTypes,
      pkce: !!client.pkce,
      extraClientMetadata: client.extraClientMetadata,
      redirect_uris: client.redirectUris ? (client.redirectUris as string).split(",") : [],
    };
  }
}
