import type { OrcidConfig, OrcidTokens } from "./types.js";

/**
 * An error class for ORCID API errors, including an optional HTTP status code.
 */
export class OrcidApiError extends Error {
  constructor(message: string, public readonly status?: number) {
    super(message);
    this.name = 'OrcidApiError';
  }
}

/**
 * Context for managing ORCID tokens.
 */
export interface OrcidTokenContext {
  refreshToken?: string;
  expiresAt?: Date | string;
  staleLeewaySeconds?: number;
  onRefresh?: (tokens: OrcidTokens) => Promise<void> | void;
}

/**
 * A service for interacting with the ORCID API.
 */
export class OrcidService {
  constructor(private readonly config: OrcidConfig) {
    for (const endpoint of [config.authUrl, config.tokenUrl, config.baseApiUrl]) {
      const url = new URL(endpoint);
      if (url.protocol !== "https:" || url.username || url.password) {
        throw new OrcidApiError("ORCID endpoints must use HTTPS without URL credentials");
      }
    }
  }

  /**
   * Builds a URL for a user to grant read-limited and activities/update access.
   * State must be unpredictable, short-lived, and bound to the user's session.
   *
   * @param state - A unique string to bind the authorization request to the user's session.
   * @returns A URL to redirect the user to for authorization.
   * @throws {OrcidApiError} If the state is not provided.
   */
  authorizationUrl(state: string): string {
    if (!state) throw new OrcidApiError("ORCID authorization state is required");
    const url = new URL(this.config.authUrl);
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("redirect_uri", `${this.config.callbackUrl}/${state}`);
    url.searchParams.set("scope", "/read-limited /activities/update");
    return url.toString();
  }

  /**
   * Exchange the single-use authorization code after validating callback state.
   *
   * @param state - A unique string to bind the authorization request to the user's session.
   * @param code - The authorization code to exchange.
   * @returns A promise that resolves to the ORCID tokens.
   * @throws {OrcidApiError} If the request fails or the response is invalid.
   */
  async exchangeCode(state: string, code: string): Promise<OrcidTokens> {
    if (!state) throw new OrcidApiError("ORCID authorization state is required");
    if (!code) throw new OrcidApiError("ORCID authorization code is required");
    return this.requestTokens({
      grant_type: "authorization_code",
      code,
      redirect_uri: `${this.config.callbackUrl}/${state}`,
    });
  }

  /**
   * Exchange an existing refresh token; the old access token is not revoked.
   *
   * @param refreshToken - The refresh token to exchange.
   * @returns A promise that resolves to the new ORCID tokens.
   * @throws {OrcidApiError} If the request fails or the response is invalid.
   */
  async refreshTokens(refreshToken: string): Promise<OrcidTokens> {
    if (!refreshToken) throw new OrcidApiError("ORCID refresh token is required");
    return this.requestTokens({ grant_type: "refresh_token", refresh_token: refreshToken });
  }

  /**
   * Builds a URL for the ORCID record or work endpoint for a given ORCID iD.
   *
   * @param orcid - The ORCID iD of the user.
   * @param endpoint - The endpoint to access, either 'record' or 'work'.
   * @param putCode - Optional put code for accessing a specific work.
   * @returns A URL to the ORCID record or work endpoint.
   * @throws {OrcidApiError} If the ORCID iD is invalid.
   * @private
   */
  private recordUrl(orcid: string, endpoint: "record" | "work" | "works", putCode?: string): string {
    if (!/^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/.test(orcid)) throw new OrcidApiError("Invalid ORCID iD");
    const base = this.config.baseApiUrl.endsWith("/") ? this.config.baseApiUrl : `${this.config.baseApiUrl}/`;
    if (endpoint === "work" && putCode) return new URL(`${orcid}/${endpoint}/${putCode}`, base).toString();
    return new URL(`${orcid}/${endpoint}`, base).toString();
  }

  /**
   * Read the record with a token for the same ORCID iD.
   *
   * @param orcid - The ORCID iD of the user.
   * @param accessToken - The access token for the user.
   * @param tokenContext - Optional token metadata used to auto-refresh stale tokens.
   * @returns A promise that resolves to the ORCID record.
   * @throws {OrcidApiError} If the request fails or the response is invalid.
   */
  async readRecord(orcid: string, accessToken: string, tokenContext?: OrcidTokenContext): Promise<unknown> {
    const activeAccessToken: string = await this.resolveAccessToken(accessToken, tokenContext);
    const response = await this.request(this.recordUrl(orcid, "record"), {
      method: "GET",
      headers: this.apiHeaders(activeAccessToken),
      redirect: "error",
    });
    if (!response.ok) throw new OrcidApiError("ORCID record request failed", response.status);
    return this.readJson(response);
  }

  /**
   * Request ORCID tokens from the token endpoint with the given parameters.
   *
   * @param parameters - The parameters to send in the token request.
   * @returns A promise that resolves to the ORCID tokens.
   * @throws {OrcidApiError} If the request fails or the response is invalid.
   * @private
   */
  private async requestTokens(parameters: Record<string, string>): Promise<OrcidTokens> {
    const body = new URLSearchParams({
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      ...parameters,
    });
    const response = await this.request(this.config.tokenUrl, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
      body,
      redirect: "error",
    });
    if (!response.ok) throw new OrcidApiError("ORCID token request failed", response.status);
    const data = await this.readJson(response);
    if (
      typeof data !== "object" ||
      data === null ||
      !("access_token" in data) ||
      typeof data.access_token !== "string" ||
      !data.access_token ||
      !("refresh_token" in data) ||
      typeof data.refresh_token !== "string" ||
      !data.refresh_token ||
      !("token_type" in data) ||
      typeof data.token_type !== "string" ||
      data.token_type.toLowerCase() !== "bearer" ||
      !("expires_in" in data) ||
      typeof data.expires_in !== "number" ||
      !Number.isFinite(data.expires_in) ||
      data.expires_in <= 0 ||
      !("scope" in data) ||
      typeof data.scope !== "string" ||
      !data.scope ||
      !("orcid" in data) ||
      typeof data.orcid !== "string" ||
      !/^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/.test(data.orcid)
    ) {
      throw new OrcidApiError("ORCID returned an invalid token response");
    }
    return {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      token_type: data.token_type,
      expires_in: data.expires_in,
      scope: data.scope,
      orcid: data.orcid,
    };
  }

  /**
   * Builds the headers for an ORCID API request, including the access token.
   *
   * @param accessToken - The access token for the user.
   * @returns An object containing the headers for the request.
   * @throws {OrcidApiError} If the access token is not provided.
   * @private
   */
  private apiHeaders(accessToken: string): Record<string, string> {
    if (!accessToken) throw new OrcidApiError("ORCID access token is required");
    return { Accept: "application/vnd.orcid+json", Authorization: `Bearer ${accessToken}` };
  }

  /**
   * Resolve the access token to use for API calls, refreshing it first when stale
   * and a refresh token is available.
   */
  private async resolveAccessToken(accessToken: string, tokenContext?: OrcidTokenContext): Promise<string> {
    if (!tokenContext?.refreshToken || !this.isTokenStale(tokenContext.expiresAt, tokenContext.staleLeewaySeconds)) {
      return accessToken;
    }

    const refreshed: OrcidTokens = await this.refreshTokens(tokenContext.refreshToken);
    if (tokenContext.onRefresh) await tokenContext.onRefresh(refreshed);
    return refreshed.access_token;
  }

  /**
   * Returns true when the token is expired or close to expiry.
   */
  private isTokenStale(expiresAt?: Date | string, staleLeewaySeconds = 60): boolean {
    if (!expiresAt) return false;
    const date: Date = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
    if (Number.isNaN(date.valueOf())) return false;
    return date.getTime() <= Date.now() + Math.max(0, staleLeewaySeconds) * 1000;
  }

  /**
   * Make a fetch request to the given URL with the specified options, handling network errors.
   *
   * @param url - The URL to request.
   * @param options - The options for the fetch request.
   * @returns A promise that resolves to the fetch response.
   * @throws {OrcidApiError} If the request fails due to a network error.
   * @private
   */
  private async request(url: string, options: NonNullable<Parameters<typeof fetch>[1]>): Promise<Response> {
    try {
      return await fetch(url, options);
    } catch {
      throw new OrcidApiError("ORCID request could not be completed");
    }
  }

  /**
   * Read the JSON body of a fetch response, throwing an error if the body is not valid JSON.
   *
   * @param response - The fetch response to read.
   * @returns A promise that resolves to the parsed JSON object.
   * @throws {OrcidApiError} If the response body is not valid JSON.
   * @private
   */
  private async readJson(response: Response): Promise<unknown> {
    try {
      return (await response.json()) as unknown;
    } catch {
      throw new OrcidApiError("ORCID returned invalid JSON", response.status);
    }
  }
}
