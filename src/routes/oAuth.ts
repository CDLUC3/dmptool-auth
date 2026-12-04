import type { Express, NextFunction, Request, Response } from "express";
import type {
  AddOAuthClientInput,
  Config,
  OAuthClient,
  OAuthGrant,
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
   * Delegate unmatched OAuth requests to oidc-provider after registering service routes.
   */
  app.use((request: Request, response: Response): Promise<void> => provider.callback()(request, response));
};
