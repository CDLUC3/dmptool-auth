import type { Config, PublicUser, ShibbolethAssertion, SsoEntityRow, TokenClaims } from "../types.js";
import type { Express, NextFunction, Request, Response } from "express";
import { nocache } from "./noCache.js";
import type { AddSsoEmailResult, UserStore } from "../models/userStore.js";
import { normalizeEmail, safeReturnTo } from "../utils.js";
import { timingSafeEqual } from "node:crypto";
import type { AuthTokens, TokenService } from "../tokenService.js";
import { cookieOptions, writeTokens } from "./auth.js";

// The error returned when the account being linked belongs to a different affiliation than the identity provider
export const affiliationMismatchError = "sso-affiliation-mismatch";
const affiliationMismatchMessage = "Your account's affiliation does not match the organization you signed in with";

// Extract Shibboleth assertion from request headers
const assertionFromHeaders = (headers: Request["headers"]): ShibbolethAssertion => ({
  uid: headers["x-shib-eppn"]?.toString(),
  entityId: headers["x-shib-identity-provider"]?.toString(),
  email: headers["x-shib-mail"]?.toString(),
  affiliation: headers["x-shib-affiliation"]?.toString(),
  displayName: headers["x-shib-displayname"]?.toString(),
  givenName: headers["x-shib-given-name"]?.toString(),
  surName: headers["x-shib-sn"]?.toString(),
  sessionId: headers["x-shib-session-id"]?.toString(),
});

/**
 * Check if the request is coming from a trusted Shibboleth proxy by comparing the
 * supplied secret in the headers with the expected secret.
 *
 * @param headers The request headers containing the Shibboleth proxy secret
 * @param secret The expected secret to compare against
 * @returns True if the supplied secret matches the expected secret, false otherwise
 */
const hasTrustedShibbolethProxy = (headers: Request["headers"], secret: string | undefined): boolean => {
  const supplied = headers["x-shib-proxy-secret"]?.toString();
  if (!secret || !supplied) return false;
  const expectedBuffer = Buffer.from(secret);
  const suppliedBuffer = Buffer.from(supplied);
  return expectedBuffer.length === suppliedBuffer.length && timingSafeEqual(expectedBuffer, suppliedBuffer);
};

/**
 * Sets up the SSO authentication routes for the Express application.
 *
 * @param config The configuration object containing application settings and logger
 * @param app The Express application instance
 * @param tokens The token service instance used for issuing and verifying access and refresh tokens
 * @param users The user store instance used for managing user accounts and authentication
 */
export const ssoAuth = (
  config: Config,
  app: Express,
  tokens: TokenService,
  users: UserStore
): void => {
  /**
   * Add the email address asserted by the identity provider to the user's account as a confirmed,
   * non-primary email. Failing to add it does not stop the user from signing in. Successful login via
   * SSO proves the user owns the asserted email, so it is safe to add it to their account.
   *
   * @param userId The ID of the user who signed in
   * @param email The email address from the Shibboleth assertion
   */
  const addAssertedEmail = async (userId: string, email: string): Promise<void> => {
    try {
      const result: AddSsoEmailResult = await users.addSsoEmail(userId, email);
      if (result !== "confirmed") {
        config.logger.warn({ userId, result }, "SSO Callback - unable to add the asserted email to the account");
      }
    } catch (error) {
      config.logger.error({ userId, error }, "SSO Callback - error adding the asserted email to the account");
    }
  };

  /**
   * Check whether the account's affiliation uses the identity provider that sent the assertion. This starts
   * from the account's own affiliation, because several affiliations can share one identity provider, so the
   * provider alone does not identify a single affiliation.
   *
   * @param affiliationId The URI of the account's affiliation
   * @param entityId The entity ID of the identity provider from the Shibboleth assertion
   * @returns True if the account's affiliation is configured with the identity provider, false otherwise
   */
  const affiliationUsesIdentityProvider = async (
    affiliationId: string | null | undefined,
    entityId: string,
  ): Promise<boolean> => {
    if (!affiliationId) return false;
    const affiliation: SsoEntityRow | undefined = await users.findSsoEntityIdByURI(affiliationId);
    return affiliation?.ssoEntityId === entityId;
  };

  /**
   * Check if an email address is associated with an affiliation and if it supports SSO
   *
   * @route GET /sso-check
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating whether the email is associated with an SSO entity and the corresponding entityId
   */
  app.all("/sso-check", nocache, async (request: Request, response: Response): Promise<void> => {
    const values: unknown = request.method === "GET" ? request.query : request.body;
    const { email } = values as Record<string, string>;
    if (!email || !email.includes("@")) {
      config.logger.warn({ email }, "SSO Check - invalid email");
      response.status(400).json({
        success: false,
        message: "Invalid email address",
      });
      return;
    }

    // First see if the incoming email domain is associated with an SSO entity.
    let affiliation: SsoEntityRow | undefined = await users.findAffiliationByEmail(email);
    if (!affiliation?.ssoEntityId || !affiliation.displayName) {
      // No matching SSO entity found for the email, check if the user exists and has an SSO entity associated with their account
      const user: PublicUser | undefined = await users.findByEmail(email);
      if (user) {
        affiliation = await users.findAffiliationByEmail(email);
      }
    }

    if (!affiliation || !affiliation.displayName) {
      config.logger.warn({ email }, "SSO Check - no affiliation found for email");
      response.status(404).json({
        success: false,
        message: "No affiliation found for this email",
      });
      return;
    }

    config.logger.debug({ email, affiliation }, "SSO Check - affiliation found");
    response.status(200).json({
      success: true,
      email,
      entityId: affiliation.ssoEntityId,
      affiliationId: affiliation.affiliationId,
      displayName: affiliation.displayName,
    });
  });

  /**
   * Endpoint for handling SSO login.
   *
   * @route POST /sso
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A redirect response to the SSO login page
   */
  app.all(["/sso", "/sso/passthru"], nocache, async (request: Request, response: Response): Promise<void> => {
    const values: unknown = request.method === "GET" ? request.query : request.body;
    const { email, entityId, returnTo } = values as Record<string, string>;
    if (!email || !email.includes("@")) {
      config.logger.warn({ email, entityId }, "SSO Passthru - invalid email");
      response.status(400).json({ success: false, message: "Invalid email address" });
      return;
    }
    if (!entityId) {
      config.logger.warn({ email }, "SSO Passthru - missing entityId");
      response.status(400).json({ success: false, message: "entityId is required" });
      return;
    }
    const target = new URL("/sso/callback", config.issuer);
    // Carry the page the user should return to (e.g. the email confirmation page) through the SSO provider
    const safeReturn: string | undefined = safeReturnTo(returnTo);
    if (safeReturn) target.searchParams.set("returnTo", safeReturn);
    const queryString = `target=${encodeURIComponent(target.toString())}&entityID=${encodeURIComponent(entityId)}`;
    config.logger.debug({ email, entityId, target, queryString }, "SSO Passthru - initiated");
    response.redirect(302, `/Shibboleth.sso/Login?${queryString}`);
  });

  /**
   * Endpoint for handling SSO callback from the identity provider.
   *
   * @route GET /sso/callback
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A redirect response to the sign-up page if the user is not found, or a redirect to the `returnTo`
   * path (or the home page) if the user is authenticated
   */
  app.all(
    ["/sso/callback", "/sso/callback/:id"],
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        if (!hasTrustedShibbolethProxy(request.headers, config.shibbolethProxySecret)) {
          config.logger.warn({ params: request.params }, "SSO Callback - untrusted proxy");
          response.status(401).json({ success: false, message: "Untrusted Shibboleth proxy" });
          return;
        }

        const assertion: ShibbolethAssertion = assertionFromHeaders(request.headers);

        // Check that the required Shibboleth identity headers are present. If any are missing,
        // return an error response.
        const subject: string | undefined = assertion.uid ?? assertion.email;
        if (!subject || !assertion.email || !assertion.sessionId || !assertion.entityId) {
          config.logger.warn({ assertion }, "SSO Callback - missing Shibboleth identity headers");
          response.status(400).json({ success: false, message: "Missing Shibboleth identity headers" });
          return;
        }

        // Find the SSO entity info for the given entityId. If no entity info is found,
        // return an error response.
        const entityInfo: SsoEntityRow | undefined = await users.findSsoEntityIdById(assertion.entityId);
        if (!entityInfo) {
          config.logger.error({ entityId: assertion.entityId }, "SSO Callback - no entity info found for entityId");
          response.status(400).json({ success: false, message: "No SSO entity info found for this entityId" });
          return;
        }

        // Get the user associated with the SSO identity.
        let user: PublicUser | undefined = await users.findBySsoId(subject);
        const matchedBySsoId: boolean = user !== undefined;

        // See if there is a currently logged-in user
        const accessToken: string | undefined = request.cookies[config.tokens.access] as string | undefined;
        const accessClaim: TokenClaims | undefined = accessToken
          ? await tokens.verifyAccessToken(accessToken)
          : undefined;
        const authenticatedUser: PublicUser | undefined = accessClaim
          ? await users.findById(accessClaim.id)
          : undefined;

        // If there is a currently logged-in user, then we are attempting to link the SSO
        // identity to their account from the account/connections page.
        if (authenticatedUser) {
          // If the SSO identity is already linked to another account, return an error response.
          if (user && user.id !== authenticatedUser.id) {
            config.logger.warn(
              { userId: authenticatedUser.id, subject },
              "SSO Callback - SSO identity linked to another account",
            );
            response.status(409).json({ success: false, message: "SSO identity is already linked to another account" });
            return;
          }

          // If the current user already has an SSO identity linked to their account,
          // return an error response.
          if (!user && authenticatedUser.hasSSO) {
            config.logger.warn(
              { userId: authenticatedUser.id, subject },
              "SSO Callback - account already linked to an SSO identity",
            );
            response.status(409).json({ success: false, message: "Account is already linked to an SSO identity" });
            return;
          }

          // If the SSO identity was not linked to any account, link it to the current user. The user
          // must belong to the affiliation of the identity provider, otherwise the account would be marked
          // as having SSO without an SSO entity to show on the account/connections page.
          if (!user) {
            if (!(await affiliationUsesIdentityProvider(authenticatedUser.affiliationId, assertion.entityId))) {
              config.logger.warn(
                { userId: authenticatedUser.id, entityId: assertion.entityId },
                "SSO Callback - account affiliation does not match the SSO affiliation",
              );
              response.status(302).location(`/account/connections?error=${affiliationMismatchError}`).send();
              return;
            }
            await users.linkSsoId(authenticatedUser.id, subject);
          }

          user = authenticatedUser;
        }

        // If no user is found, check if there is a matching user by email. If it is locked,
        // return an error response.
        if (!user) {
          user = await users.findByEmail(assertion.email);
          if (user && user.id) {
            if (user?.locked) {
              config.logger.warn({ email: assertion.email }, "SSO Callback - account is locked");
              response.status(401).json({ success: false, message: "Account is locked" });
              return;
            }

            // Only auto-link when the account's affiliation uses the identity provider
            if (!(await affiliationUsesIdentityProvider(user.affiliationId, assertion.entityId))) {
              config.logger.warn(
                { userId: user.id, entityId: assertion.entityId },
                "SSO Callback - account affiliation does not match the SSO affiliation",
              );
              response.status(409).json({ success: false, message: affiliationMismatchMessage });
              return;
            }

            // The SAML assertion email matched one in the DB so link them
            await users.linkSsoId(user.id, subject);
          }
        }

        // If no user was found, store the SSO assertion in the cache, add a cookie with the
        // information the user will need to finish the sign-up process and redirect to the
        // sign-up page
        if (!user) {
          // Splice the affiliation info into the assertion
          assertion.displayName = entityInfo.displayName;
          assertion.affiliation = entityInfo.affiliationId;

          config.logger.debug({ subject }, "SSO Callback - no matching user found");
          const { token } = await tokens.issuePendingSSOSignupToken(config.audienceUI, assertion);
          response.cookie(config.tokens.ssoPending, token, cookieOptions(config.cookieSecure, 600));
          response.status(302).location("/signup").send();
          next();
        } else {
          // A successful SSO login proves the user owns the asserted email, so add it to the account
          // as a confirmed secondary email if the user was matched by their SSO identity. The SSO ID is
          // looked up by subject alone, so only trust the email when the asserting identity provider is the
          // one for the account's affiliation (the issuer of the link). Otherwise, skip the write.
          if (matchedBySsoId && normalizeEmail(user.email) !== normalizeEmail(assertion.email)) {
            if (await affiliationUsesIdentityProvider(user.affiliationId, assertion.entityId)) {
              await addAssertedEmail(user.id, assertion.email);
            } else {
              config.logger.debug(
                { userId: user.id, entityId: assertion.entityId },
                "SSO Callback - identity provider does not match the account's affiliation, not adding the asserted email",
              );
            }
          }

          // Record the successful login for the user and issue new access and refresh tokens
          await users.ssoLogin(user.id);
          config.logger.debug({ user }, "SSO Callback - user authenticated");
          const issued: AuthTokens = await tokens.issue(config.audienceUI, user);
          writeTokens(response, issued, config);

          // If there is a valid access token, redirect to the user's profile because they were
          // linking their account. Otherwise return to the page the user started from (e.g. the email
          // confirmation page), or the home page
          const returnTo: string = safeReturnTo(request.query.returnTo) ?? "/";
          response
            .status(302)
            .location(accessClaim ? "/account/connections?linked=true" : returnTo)
            .send();
        }
      } catch (error) {
        next(error);
      }
    },
  );
};
