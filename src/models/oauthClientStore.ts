import { randomBytes } from 'node:crypto';
import { queryTable } from '@dmptool/utils';
import type { Config, dbQueryResponse, OAuthClient, OAuthClientRow } from "../types.js";

const clientsTable: string = process.env.DB_OAUTH_CLIENTS_TABLE || 'oauth_clients';
const redirectUrisTable: string = process.env.DB_OAUTH_CLIENT_REDIRECT_URIS_TABLE || 'oauth_client_redirect_uris';

/**
 * Loads OAuth client registrations and their redirect URIs for oidc-provider.
 */
export class OauthClientStore {
  constructor() {}

  /**
   * Generate a new client id
   */
  private generateClientId(): string {
    return randomBytes(32).toString('base64url');
  }

  /**
   * Generate a new client secret
   */
  private generateClientSecret(): string {
    return randomBytes(32).toString('base64url');
  }

  /**
   * Adds a new client to the database. This is used by the DMP Tool UI.
   */
  async addClient(config: Config, newClient: OAuthClient): Promise<void> {
    const newClientId: string = this.generateClientId();

    const insertQuery: string = `INSERT INTO ${clientsTable} (clientId, clientSecret, clientName, applicationType,
      tokenEndpointAuthMethod, grantTypes, responseTypes, pkce, extraClientMetadata)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`;
    const insertValues: unknown[] = [
      newClientId,
      this.generateClientSecret(),
      newClient.client_name || newClient.contact_name || "Unknown Client",
      newClient.application_type || "web",
      newClient.token_endpoint_auth_method || "client_secret_basic",
      newClient.grant_types || ["client_credentials"],
      newClient.response_types || [],
      newClient.pkce ? 1 : 0,
      JSON.stringify(newClient.extraClientMetadata || {}),
    ];

    await queryTable(
      { ...config.database, logger: config.logger },
      insertQuery,
      insertValues,
    );

    // Insert redirect URIs into the redirect URIs table
    if (newClient.redirect_uris && newClient.redirect_uris.length > 0) {
      const redirectUriInsertQuery: string = `INSERT INTO ${redirectUrisTable} (clientId, redirectUri) VALUES (?, ?)`;
      for (const redirectUri of newClient.redirect_uris) {
        await queryTable(
          { ...config.database, logger: config.logger },
          redirectUriInsertQuery,
          [newClientId, redirectUri],
        );
      }
    }
  }

  /**
   * Refresh the client secret for an existing client. This is used by the DMP Tool UI.
   */
  async refreshClientSecret(config: Config, clientId: string): Promise<void> {
    const updateQuery: string = `UPDATE ${clientsTable} SET clientSecret = ? WHERE clientId = ?`;
    await queryTable(
      { ...config.database, logger: config.logger },
      updateQuery,
      [this.generateClientSecret(), clientId],
    );
  }

  /**
   * Deactivates a client and refreshes its secret. This is used by the DMP Tool UI.
   */
  async deactivateClient(config: Config, clientId: string): Promise<void> {
    const newClientSecret: string = this.generateClientSecret();
    const updateQuery: string = `UPDATE ${clientsTable} SET active = FALSE, clientSecret = ? WHERE clientId = ?`;
    await queryTable(
      { ...config.database, logger: config.logger },
      updateQuery,
      [newClientSecret, clientId],
    );
  }

  /**
   * Update the client information. This is used by the DMP Tool UI.
   */
  async updateClient(config: Config, clientId: string, updatedClient: Partial<OAuthClient>): Promise<void> {
    const updateFields: string[] = [];
    const updateValues: unknown[] = [];
    const databaseColumns = new Map<string, string>([
      ['client_name', 'clientName'],
      ['application_type', 'applicationType'],
      ['token_endpoint_auth_method', 'tokenEndpointAuthMethod'],
      ['grant_types', 'grantTypes'],
      ['response_types', 'responseTypes'],
      ['pkce', 'pkce'],
      ['extraClientMetadata', 'extraClientMetadata'],
    ]);

    for (const [key, value] of Object.entries(updatedClient)) {
      const databaseColumn = databaseColumns.get(key);
      if (databaseColumn && value !== undefined) {
        updateFields.push(`${databaseColumn} = ?`);
        updateValues.push(value);
      }
    }

    if (updateFields.length === 0) {
      return; // Nothing to update
    }

    const query: string = `UPDATE ${clientsTable} SET ${updateFields.join(', ')} WHERE clientId = ?`;
    updateValues.push(clientId);

    await queryTable(
      { ...config.database, logger: config.logger },
      query,
      updateValues,
    );
  }

  /**
   * Finds one active client when oidc-provider receives an authorization or token request.
   */
  async findActive(config: Config, clientId: string): Promise<OAuthClient | undefined> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT c.clientId, c.clientSecret, c.clientName, c.applicationType,
              c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
              c.extraClientMetadata,
              GROUP_CONCAT(r.redirectUri SEPARATOR ',') as redirectUris
       FROM ${clientsTable} c
       LEFT JOIN ${redirectUrisTable} r ON r.clientId = c.clientId
       WHERE c.active = TRUE AND c.clientId = ?
       GROUP BY c.clientId, c.clientSecret, c.clientName, c.applicationType,
                c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
                c.extraClientMetadata
       ORDER BY c.clientId`,
      [clientId],
    );
    if (!response || !Array.isArray(response.results) || !response.results[0]) return undefined;
    return this.toClient(response.results[0] as OAuthClientRow);
  }

  async listActive(config: Config): Promise<OAuthClient[]> {
    const response: dbQueryResponse = await queryTable(
      { ...config.database, logger: config.logger },
      `SELECT c.clientId, c.clientSecret, c.clientName, c.applicationType,
              c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
              c.extraClientMetadata,
              GROUP_CONCAT(r.redirectUri SEPARATOR ',') as redirectUris
       FROM ${clientsTable} c
       LEFT JOIN ${redirectUrisTable} r ON r.clientId = c.clientId
       WHERE c.active = TRUE
       GROUP BY c.clientId, c.clientSecret, c.clientName, c.applicationType,
                c.tokenEndpointAuthMethod, c.grantTypes, c.responseTypes, c.pkce,
                c.extraClientMetadata
       ORDER BY c.clientId`,
    );

    if (response && Array.isArray(response.results) && response.results.length > 0) {
      return response.results.map((row: unknown): OAuthClient => this.toClient(row as OAuthClientRow));
    }
    return [];
  }

  private toClient(client: OAuthClientRow): OAuthClient {
    const { contactName, contactEmail } = client.extraClientMetadata || {};
    return {
      client_id: client.clientId,
      client_secret: client.clientSecret,
      client_name: client.clientName,
      contact_name: contactName || null,
      contact_email: contactEmail || null,
      application_type: client.applicationType,
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
      grant_types: client.grantTypes,
      response_types: client.responseTypes,
      pkce: !!client.pkce,
      extraClientMetadata: client.extraClientMetadata,
      redirect_uris: client.redirectUris ? (client.redirectUris as string).split(',') : [],
    };
  }
}
