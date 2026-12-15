import type { Express, NextFunction, Request, Response } from "express";
import type {
  AddOAuthClientInput,
  Config,
  ExternalOAuthConnectionAttempt,
  OAuthClient,
  OAuthGrant,
  OrcidTokens,
  PublicUser,
  TokenClaims,
  UpdateOAuthClientInput,
} from "../types.js";
import type { Grant, Interaction, Provider, UnknownObject } from "oidc-provider";
import { handleUserAuthErrors, isValidEmail, normalizeEmail, stringArray } from "../utils.js";
import type { UserStore } from "../models/userStore.js";
import { OauthClientStore } from "../models/oauthClientStore.js";
import { signedInUser } from "./auth.js";
import type { TokenService } from "../tokenService.js";
import { nocache } from "./noCache.js";
import { OrcidService } from "../orcid.js";
import { ExternalOAuthConnection, ExternalServiceNameMap } from "../models/externalOauthConnectionStore.js";

/**
 * Sets up the OAuth routes for the Express application.
 *
 * @param config The configuration object containing application settings and logger
 * @param app The Express application instance
 * @param provider The OIDC provider instance used for handling OAuth interactions
 * @param tokens The token service instance used for issuing and verifying access and refresh tokens
 * @param users The user store instance used for managing user accounts and authentication
 */
export const oAuthRoutes = (
  config: Config,
  app: Express,
  provider: Provider,
  tokens: TokenService,
  users: UserStore,
): void => {
  /**
   * Endpoint for retrieving interaction details.
   *
   * @route GET /interaction/:uid
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response containing the interaction details
   */
  app.get("/interaction/:uid", async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const details: Interaction = await provider.interactionDetails(request, response);
      config.logger.debug({ details }, "OIDC interaction - received request");

      response.status(200).json({
        uid: details.uid,
        prompt: details.prompt.name,
        clientId: details.params.client_id,
        params: details.params,
      });
    } catch (error) {
      config.logger.error({ error }, "OIDC interaction - error");
      next(error);
    }
  });

  /**
   * Endpoint for handling interaction responses.
   *
   * @route POST /interaction/:uid
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post("/interaction/:uid", async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const details: Interaction = await provider.interactionDetails(request, response);

      // Handle login interaction
      if (details.prompt.name === "login") {
        config.logger.debug({ details }, "OIDC interaction - login initiated");
        const { email, password } = request.body as Record<string, string>;
        const user = await users.authenticate(email, password);

        // Check for any authentication errors, such as invalid credentials or account lockout
        const errMessage: string | undefined = handleUserAuthErrors(user);
        if (errMessage) {
          config.logger.debug({ email, message: errMessage }, "OIDC interaction - failed");
          response.status(401).json({ success: false, message: errMessage });
          return;
        }

        config.logger.debug({ details }, "OIDC interaction - login successful");
        await provider.interactionFinished(request, response, {
          login: { accountId: user.id, acr: "pwd", amr: ["pwd"], remember: true, ts: Math.floor(Date.now() / 1000) },
        });
        return;
      }

      // Handle consent interaction
      if (details.prompt.name === "consent") {
        config.logger.debug({ details }, "OIDC interaction - consent initiated");
        const accountId: string | undefined = details.session?.accountId;
        const clientId: string | unknown = details.params.client_id;
        if (typeof accountId !== "string" || typeof clientId !== "string") {
          config.logger.debug({ details }, "OIDC interaction - missing account or client ID");
          throw new Error("Consent interaction is missing an account or client ID");
        }
        const grant: Grant | undefined = details.grantId
          ? await provider.Grant.find(details.grantId)
          : new provider.Grant({
              accountId,
              clientId,
            });
        config.logger.debug({ grant }, "OIDC interaction - fetched grant");
        if (!grant) throw new Error(`Unable to load grant: ${details.grantId}`);

        const consentDetails: UnknownObject = details.prompt.details;
        const missingScopes: string[] = stringArray(consentDetails.missingOIDCScope);
        if (missingScopes.length > 0) {
          config.logger.debug({ details, missingScopes }, "OIDC interaction - adding scope");
          grant.addOIDCScope(missingScopes.join(" "));
        }
        const missingClaims: string[] = stringArray(consentDetails.missingOIDCClaims);
        if (missingClaims.length > 0) {
          config.logger.debug({ details, missingClaims }, "OIDC interaction - adding claims");
          grant.addOIDCClaims(missingClaims);
        }
        if (consentDetails.missingResourceScopes) {
          for (const [resource, scopes] of Object.entries(consentDetails.missingResourceScopes)) {
            const missingResourceScopes: string[] = stringArray(scopes);
            if (missingResourceScopes.length > 0) {
              config.logger.debug({ details, resource, scopes }, "OIDC interaction - adding resource scopes");
              grant.addResourceScope(resource, missingResourceScopes.join(" "));
            }
          }
        }
        await provider.interactionFinished(
          request,
          response,
          { consent: { grantId: await grant.save() } },
          { mergeWithLastSubmission: true },
        );
        config.logger.debug({ details }, "OIDC interaction - success");
        return;
      }

      config.logger.debug({ details }, "OIDC interaction - unsupported");
      response.status(400).json({ error: "unsupported_interaction" });
    } catch (error) {
      config.logger.error({ error }, "OIDC interaction - error");
      next(error);
    }
  });

  /**
   * Endpoint to fetch an Oauth client by its client ID.
   *
   * @route GET /oauth-clients/:userId
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response containing the client details or an error message
   */
  app.get(
    "/oauth-clients/:userId",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        const { userId } = request.params;
        if (!userId) {
          response.status(400).json({ error: "User ID is required" });
          return;
        }

        // Make sure the caller has an authenticated session
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        if (!details) {
          config.logger.debug({ userId }, "OIDC client - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        // Lookup the client in the database using the provided clientId
        const clientStore: OauthClientStore = new OauthClientStore();
        const client: OAuthClient | undefined = await clientStore.findActiveByUserId(
          config,
          Array.isArray(userId) ? userId[0] : userId,
        );

        // If the client is not found or the userId associated with the client does not match
        // the authenticated user's ID, return a 404 error
        if (!client || client.userId.toString() !== details.id) {
          config.logger.debug({ userId }, "OIDC client - not found");
          response.status(404).json({ error: "Client not found" });
          return;
        }

        config.logger.debug({ userId }, "OIDC client - retrieved");
        response.status(200).json({ success: true, client });
      } catch (error) {
        config.logger.error({ error }, "OIDC client - error retrieving client");
        next(error);
      }
    },
  );

  /**
   * Endpoint for registering a new OIDC client.
   *
   * @route POST /oauth-clients
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response containing the newly registered client or an error message
   */
  app.post(
    "/oauth-clients",
    async (request: Request, response: Response): Promise<void> => {
      try {
        // Make sure the caller has an authenticated session
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        if (!details) {
          config.logger.debug("OIDC client - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        // Make sure the request body contains the required contact information
        const { contactName, contactEmail, clientName, redirectUris } = request.body as AddOAuthClientInput;
        if (!contactName || !isValidEmail(contactEmail) || (redirectUris && !Array.isArray(redirectUris))) {
          config.logger.debug("OIDC client - missing contact information");
          response.status(400).json({ error: "Contact name and email are required" });
          return;
        }

        // Register the new client in the database
        const clientStore: OauthClientStore = new OauthClientStore();
        const client: OAuthClient | undefined = await clientStore.addClient(
          config,
          details.id,
          contactName,
          normalizeEmail(contactEmail),
          clientName || contactName,
          redirectUris
        );

        if (!client) {
          config.logger.debug("OIDC client - failed to register");
          response.status(500).json({ error: "Failed to register client" });
          return;
        }

        config.logger.debug({ clientId: client.client_id }, "OIDC client - registered");
        response.status(201).json({ success: true, client });
      } catch (error) {
        config.logger.error({ error }, "OIDC client - error registering client");
        response.status(500).json({ error: "Unable to add new client at this time." });
      }
    },
  );

  /**
   * Endpoint for updating an OIDC client.
   *
   * @route PUT /oauth-clients/:clientId
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response containing the updated client or an error message
   */
  app.put(
    "/oauth-clients/:clientId",
    async (request: Request, response: Response): Promise<void> => {
      try {
        const { clientId } = request.params;
        if (!clientId) {
          response.status(400).json({ error: "Client ID is required" });
          return;
        }

        // Make sure the caller has an authenticated session
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        if (!details) {
          config.logger.debug({ clientId }, "OIDC client - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        const clientStore: OauthClientStore = new OauthClientStore();

        // Make sure the request body contains the required contact information
        const { contactName, contactEmail, clientName, clientSecret, redirectUris } = request.body as UpdateOAuthClientInput;
        if (!contactName || !isValidEmail(contactEmail) || (redirectUris && !Array.isArray(redirectUris))
          || !clientStore.isValidClientSecret(clientSecret)) {
          config.logger.debug("OIDC client - invalid contact information or client secret");
          response.status(400).json({ error: "Contact information or client secret is invalid" });
          return;
        }

        // Lookup the client in the database using the provided clientId
        const client: OAuthClient | undefined = await clientStore.findActive(
          config,
          Array.isArray(clientId) ? clientId[0] : clientId,
        );

        // If the client is not found or the userId associated with the client does not match
        // the authenticated user's ID, return a 404 error
        if (!client || client.userId?.toString() !== details.id) {
          config.logger.debug({ clientId }, "OIDC client - not found");
          response.status(404).json({ error: "Client not found" });
          return;
        }

        // Update the client with the new information
        const updatedClient = await clientStore.updateClient(
          config,
          client.client_id,
          clientSecret,
          contactName,
          contactEmail,
          clientName,
          redirectUris,
        );

        config.logger.debug({ clientId }, "OIDC client - updated");
        response.status(200).json({ success: true, client: updatedClient });
      } catch (error) {
        config.logger.error({ error }, "OIDC client - error updating client");
        response.status(500).json({ error: "Unable to update client at this time." });
      }
    },
  );

  /**
   * Endpoint for deactivating an OIDC client.
   *
   * @route DELETE /oauth-clients/:clientId
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.delete(
    "/oauth-clients/:clientId",
    async (request: Request, response: Response): Promise<void> => {
      try {
        const { clientId } = request.params;
        if (!clientId) {
          response.status(400).json({ error: "Client ID is required" });
          return;
        }

        // Make sure the caller has an authenticated session
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        if (!details) {
          config.logger.debug({ clientId }, "OIDC client - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        // Lookup the client in the database using the provided clientId
        const clientStore: OauthClientStore = new OauthClientStore();
        const client: OAuthClient | undefined = await clientStore.findActive(
          config,
          Array.isArray(clientId) ? clientId[0] : clientId,
        );
        // If the client is not found or the userId associated with the client does not match
        // the authenticated user's ID, return a 404 error
        if (!client || client.userId?.toString() !== details.id) {
          config.logger.debug({ clientId }, "OIDC client - not found");
          response.status(404).json({ error: "Client not found" });
          return;
        }

        // Deactivate the client
        await clientStore.deactivateClient(config, client.client_id);

        config.logger.debug({ clientId }, "OIDC client - deactivated");
        response.status(200).json({ success: true });
      } catch (error) {
        config.logger.error({ error }, "OIDC client - error deactivating client");
        response.status(500).json({ error: "Unable to deactivate client at this time." });
      }
    },
  );

  /**
   * Endpoint to fetch all active OIDC grants for the given user.
   *
   * @route GET /oauth-grants/:userId
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response containing the list of active grants or an error message
   */
  app.get(
    "/oauth-grants/:userId",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        const { userId } = request.params;
        if (!userId) {
          response.status(400).json({ error: "User ID is required" });
          return;
        }

        // Make sure the caller has an authenticated session and is either a super admin
        // or the user whose grants are being requested
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        const isSuperAdmin: boolean = details?.role === "SUPERADMIN";

        if (!details || (!isSuperAdmin && details.id !== (Array.isArray(userId) ? userId[0] : userId))) {
          config.logger.debug({ userId }, "OIDC grants - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        // Lookup the grants in the database using the provided userId
        const clientStore: OauthClientStore = new OauthClientStore();
        config.logger.debug({ userId: userId }, "Fetching OIDC grants for user");
        const grants: OAuthGrant[] = await clientStore.findActiveGrantsByUserId(
          config,
          Array.isArray(userId) ? userId[0] : userId,
        );

        // If no grants are found, return an empty array
        if (!grants || grants.length === 0) {
          config.logger.debug({ userId }, "OIDC grants - no active grants found");
          response.status(200).json({ success: true, grants: [] });
          return;
        }

        config.logger.debug({ userId, grantCount: grants.length }, "OIDC grants - retrieved");
        response.status(200).json({ success: true, grants });
      } catch (error) {
        config.logger.error({ error }, "OIDC grants - error retrieving grants");
        next(error);
      }
    },
  );

  /**
   * Endpoint to revoke an OIDC grant by its grant ID.
   *
   * @route DELETE /oauth-grants/:grantId
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.delete(
    "/oauth-grants/:grantId",
    async (request: Request, response: Response): Promise<void> => {
      try {
        const { grantId } = request.params;
        if (!grantId) {
          response.status(400).json({ error: "Grant ID is required" });
          return;
        }

        // Make sure the caller has an authenticated session
        const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
        const isSuperAdmin: boolean = details?.role === "SUPERADMIN";
        if (!details) {
          config.logger.debug({ grantId }, "OIDC grant - unauthorized");
          response.status(401).json({ error: "Unauthorized" });
          return;
        }

        // Fetch the grant and verify that it belongs to the authenticated user or
        // that the user is a super admin
        const grantIdToRevoke: string = Array.isArray(grantId) ? grantId[0] : grantId;
        const grant: Grant | undefined = await provider.Grant.find(grantIdToRevoke);

        if (!grant || (!isSuperAdmin && grant.accountId?.toString() !== details.id)) {
          config.logger.debug({ grantId }, "OIDC grant - not found");
          response.status(404).json({ error: "Grant not found" });
          return;
        }

        if (!grant.jti) {
          config.logger.debug({ grantId }, "OIDC grant - not found for revocation");
          response.status(404).json({ error: "Grant not found for revocation" });
          return;
        }

        await grant.destroy();
        config.logger.debug({ grantId }, "OIDC grant - destroyed");
        response.status(204).json({ success: true });
      } catch (error) {
        config.logger.error({ error }, "OIDC grant - error revoking grant");
        response.status(500).json({ error: "Unable to revoke grant at this time." });
      }
    },
  );

  /**
   * Endpoint to redirect the user to the specified external service to begin the OAuth
   * authorization code workflow.
   *
   * @route POST /oauth-connect/
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.all(
    '/orcid-passthru/',
    async (request: Request, response: Response): Promise<void> => {
      // The user must be signed in to initiate the OAuth workflow
      const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
      if (!details) {
        config.logger.debug("OIDC passthru - unauthorized");
        response.status(401).json({ error: "Unauthorized" });
        return;
      }
      const orcid = new OrcidService(config.orcid);
      const orcidUrl: string = orcid.authorizationUrl(details.jti);

      config.logger.debug({ orcidUrl }, "OIDC passthru - redirecting to ORCID");
      response.redirect(302, orcidUrl);
    }
  );

  app.all(
    '/orcid-callback/:jti',
    async (request: Request, response: Response): Promise<void> => {
      const { jti } = request.params;
      const { code } = request.query;

      // Validate the request params and body for required parameters
      if (!code || !jti) {
        config.logger.debug("ORCID callback - missing code or jti");
        response.status(400).json({ error: "Invalid request parameters" });
        return;
      }

      // The user must be signed in to initiate the OAuth workflow
      const details: TokenClaims | undefined = await signedInUser(config, request, tokens);
      if (!details || !details.jti) {
        config.logger.debug("OIDC passthru - unauthorized");
        response.status(401).json({ error: "Unauthorized" });
        return;
      }

      // Make sure the jti in the request params matches the jti in the user's session
      if (details.jti !== jti) {
        config.logger.debug({ jti, sessionJti: details.jti }, "ORCID callback - jti mismatch");
        response.status(400).json({ error: "Invalid request parameters" });
        return;
      }

      // Exchange the auth code for tokens and fetch the user's ORCID record
      const orcid = new OrcidService(config.orcid);
      try {
        let orcidTokens: OrcidTokens = await orcid.exchangeCode(details.jti, code as string);

        if (!orcidTokens || !orcidTokens.orcid || !orcidTokens.access_token) {
          config.logger.debug({ jti }, "ORCID callback - failed to exchange code for tokens");
          response.status(500).json({ error: "Unable to exchange ORCID code for tokens at this time." });
          return;
        }

        // Make sure we can fetch the user's ORCID record with the access token
        const record: unknown = await orcid.readRecord(orcidTokens.orcid, orcidTokens.access_token, {
          refreshToken: orcidTokens.refresh_token,
          expiresAt: new Date(Date.now() + orcidTokens.expires_in * 1000),
          onRefresh: (refreshed: OrcidTokens): void => {
            orcidTokens = refreshed;
          },
        });
        if (record) {
          config.logger.debug({ jti, orcid: orcidTokens.orcid }, "ORCID callback - success");

          // fetch the currently logged in user
          const user: PublicUser | undefined = await users.findById(details.id);
          if (!user) {
            config.logger.debug({ jti, orcid: orcidTokens.orcid }, "ORCID callback - user not found");
            response.status(404).json({ error: "User not found" });
            return;
          }

          // Update the user's ORCID id
          const fullOrcid = `${config.orcid.baseIdUrl}/${orcidTokens.orcid}`;
          if (!(await users.setOrcid(details.id, fullOrcid))) {
            config.logger.debug({ jti, orcid: orcidTokens.orcid }, "ORCID callback - failed to set ORCID");
            response.status(500).json({ error: "Unable to set ORCID at this time." });
            return;
          }

          // Add the tokens to the user's external OAuth connections
          const externalOauthConnectionStore = new ExternalOAuthConnection(config);
          const connectionAttempt: ExternalOAuthConnectionAttempt = await externalOauthConnectionStore.create({
            userId: Number(details.id),
            externalServiceName: ExternalServiceNameMap.ORCID,
            accessToken: orcidTokens.access_token,
            expiresIn: orcidTokens.expires_in,
            refreshToken: orcidTokens.refresh_token,
          });

          if (!connectionAttempt.success) {
            config.logger.debug({ jti, orcid: orcidTokens.orcid }, "ORCID callback - failed to save tokens");
            response.status(500).json({ error: "Unable to save ORCID tokens at this time." });
            return;
          }


          // If there is a valid access token, redirect to the user's profile because they were
          // linking their account.
          response
            .status(302)
            .location("/account/connections?linked-orcid=true")
            .send();
        } else {
          config.logger.debug({ jti, orcid: orcidTokens.orcid }, "ORCID callback - failed to fetch record");
          response.status(500).json({ error: "Unable to fetch ORCID record at this time." });
        }
      } catch (error) {
        config.logger.error({ error }, "ORCID callback - error exchanging code for tokens");
        response.status(500).json({ error: "Unable to complete ORCID authentication at this time." });
      }
    }
  );

  /**
   * Delegate unmatched OAuth requests to oidc-provider after registering service routes.
   */
  app.use((request: Request, response: Response): Promise<void> => provider.callback()(request, response));
};
