import type { Express, NextFunction, Request, Response } from "express";
import { nocache } from "./noCache.js";
import type {
  Config,
  PendingSSOSignupClaim,
  PublicUser,
  RefreshTokenData,
  ShibbolethAssertion,
  TokenClaims,
} from "../types.js";
import type { CacheInterface } from "../cache.js";
import type { AuthTokens, TokenService } from "../tokenService.js";
import { handleUserAuthErrors, normalizeEmail } from "../utils.js";
import type { SignupAttempt, UserStore } from "../models/userStore.js";
import { sendAccountLockedEmail, sendResetPasswordEmail } from "../email.js";
import type { Mail, SMTPSentMessageInfo, TransportOptions } from "nodemailer";
import { decodeJwt } from "jose";
import type { KeyStore } from "../models/keyStore.js";

/**
 * Options for setting cookies in the response.
 *
 * @param secure Whether the cookie should be marked as secure (only sent over HTTPS)
 * @param maxAge The maximum age of the cookie in seconds
 * @returns An object containing the cookie options
 */
export const cookieOptions = (secure: boolean, maxAge: number) => ({
  httpOnly: true,
  secure,
  sameSite: "lax" as const,
  path: "/",
  maxAge: maxAge * 1000,
});

/**
 * Return the claims of the signed-in user's access token, or undefined if there is no valid access token.
 *
 * @param config The configuration object containing settings for the authentication routes
 * @param request The Express request object
 * @param tokens The token service instance used for issuing and verifying access and refresh tokens
 * @returns The access token claims
 */
export const signedInUser = async (
  config: Config,
  request: Request,
  tokens: TokenService
): Promise<TokenClaims | undefined> => {
  const accessToken = request.cookies[config.tokens.access] as string | undefined;
  return accessToken ? await tokens.verifyAccessToken(accessToken) : undefined;
};

/**
 * Write the access and refresh tokens to the response cookies.
 *
 * @param response the Express response object to which the cookies will be written
 * @param tokens the access and refresh tokens to be written to the cookies
 * @param config the configuration object containing cookie settings
 */
export const writeTokens = (
  response: Response,
  tokens: Awaited<ReturnType<TokenService['issue']>>,
  config: Config
): void => {
  response.cookie(config.tokens.access, tokens.accessToken, cookieOptions(config.cookieSecure, tokens.expiresIn));
  response.cookie(config.tokens.refresh, tokens.refreshToken, cookieOptions(config.cookieSecure, config.ttl.uiRefresh));
};

/**
 * Set up the non-OAuth authentication routes for the Express application.
 *
 * @param config The configuration object containing settings for the authentication routes
 * @param app The Express application instance to which the authentication routes will be added
 * @param cache The cache instance used for storing temporary data such as CSRF tokens and pending SSO assertions
 * @param emailer The emailer instance used for sending emails such as password reset and account lockout notifications
 * @param tokens The token service instance used for issuing and verifying access and refresh tokens
 * @param keys The key store instance used for managing public and private keys for signing and verifying JWTs
 * @param users The user store instance used for managing user accounts and authentication
 */
export const authRoutes = (
  config: Config,
  app: Express,
  cache: CacheInterface,
  emailer: Mail<SMTPSentMessageInfo, TransportOptions>,
  tokens: TokenService,
  keys: KeyStore,
  users: UserStore,
): void => {
  /**
   * Redirect endpoint for the JWKS (JSON Web Key Set) to the well-known location.
   *
   * @param _request The Express request object
   * @param response The Express response object
   * @returns A JSON response indicating the success or failure of the operation
   * @returns A 302 redirect response to the well-known JWKS location
   */
  app.get("/jwks.json", (_request: Request, response: Response): void => {
    response.redirect(302, "/.well-known/jwks.json");
  });

  app.get("/.well-known/jwks", (_request: Request, response: Response): void => {
    response.type("application/jwk-set+json").json(keys.publicJwks());
  });

  /**
   * Endpoint for checking whether an access token has been revoked.
   *
   * @route GET /revocations/:jti
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating whether the JTI is revoked
   */
  app.get("/revocations/:jti", async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const { jti } = request.params;
      if (typeof jti !== "string") {
        config.logger.debug({ params: request.params }, "Revocations - missing JTI parameter");
        response.status(400).json({ success: false, message: "jti must be a string" });
        return;
      }
      config.logger.debug({ jti }, "Revocations - received request");
      response.status(200).json({ revoked: await tokens.isRevoked(jti) });
    } catch (error) {
      next(error);
    }
  });

  /**
   * Endpoint for signing up a new user.
   *
   * @route POST /sign-up
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post("/sign-up", nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const body = request.body as Record<string, string | undefined>;

      // If this is a pending SSO signup, we will have a pending SSO token in the cookies.
      // We need to verify that token and extract the assertion from it.
      const pendingSSOToken: string | undefined = request.cookies[`${config.tokens.ssoPending}`] as string | undefined;
      const pendingClaim: PendingSSOSignupClaim | undefined = pendingSSOToken
        ? await tokens.verifyPendingSSOSignupToken(pendingSSOToken)
        : undefined;
      const assertion: ShibbolethAssertion | undefined = pendingClaim
        ? await tokens.getPendingSSOSignupAssertion(pendingClaim.signupId)
        : undefined;

      const email: string | undefined = body.email;
      let password: string | undefined = body.password;
      const givenName: string | undefined = body.givenName;
      const surName: string | undefined = body.surName;
      const affiliationId: string | undefined = body.affiliationId || assertion?.affiliation;
      const otherAffiliationName: string | undefined = body.otherAffiliationName;
      const acceptedTerms: boolean =
        typeof body.acceptedTerms === "string"
          ? ["1", "true", "yes"].includes(body.acceptedTerms.toLowerCase())
          : Boolean(body.acceptedTerms);
      const languageId: string | undefined = body.languageId;
      const ssoId: string | undefined = assertion?.uid;
      // If the user is signing up with an SSO assertion, we will allow them to claim any open
      // invitations that were sent to the email address in the assertion.
      const claimOpenInvitations: boolean =
        !assertion?.email || normalizeEmail(email ?? "") === normalizeEmail(assertion.email);

      // If this is a pending SSO signup, no password will be provided so we should
      // generate a random password for the user
      if (pendingSSOToken && ssoId && !password) {
        password = users.generateRandomPassword(12);
      }

      if (!email || !password || !givenName || !surName) {
        response.status(400).json({ success: false, message: "email, password, givenName, and surName are required" });
        return;
      }

      config.logger.debug(
        { email, givenName, surName, affiliationId, otherAffiliationName },
        "Sign up - received request",
      );
      const user: SignupAttempt = await users.create({
        email,
        password,
        givenName,
        surName,
        affiliationId: affiliationId ?? "",
        otherAffiliationName,
        languageId: languageId ?? "",
        role: "RESEARCHER", // We always default to RESEARCHER for new signups
        ssoId,
        hasSSO: !!ssoId,
        acceptedTerms,
        locked: false,
        wasJustLocked: false,
        remainingSignInAttempts: 0,
        claimOpenInvitations,
      });

      if (!user || user.signupFailed) {
        config.logger.debug({ email }, "Sign up - failure to create user");
        const generalError: string | undefined = user.errors?.general;

        const status: number =
          generalError === "A user with this email already exists" ? 409 : generalError === undefined ? 400 : 500;

        response.status(status).json({
          success: false,
          message: (user.errors || {})["general"] || "Unable to create your account.",
          errors: user.errors || [],
        });
        return;
      }

      const issued: AuthTokens = await tokens.issue(config.audienceUI, user);
      writeTokens(response, issued, config);
      if (pendingClaim) {
        // Remove the pending SSO assertion from the cache
        await cache.del([`auth:sso-pending:${pendingClaim.signupId}`]);
        response.clearCookie(config.tokens.ssoPending, { path: "/" });
      }
      config.logger.debug({ email }, "Sign up - user created successfully");
      response.status(201).json({ success: true, message: "ok" });
    } catch (error) {
      config.logger.error({ error }, "Sign up - error occurred");
      if (error instanceof Error && error.message.includes("already exists")) {
        response.status(409).json({ success: false, message: error.message });
        return;
      }
      next(error);
    }
  });

  /**
   * Endpoint for signing in a user via email and password.
   *
   * @route POST /sign-in
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post("/sign-in", nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const { email, password } = request.body as Record<string, string>;

      if (!email || !password) {
        config.logger.debug({ email }, "Sign in - failed");
        response.status(401).json({ success: false, message: "Invalid credentials" });
        return;
      }
      // Authenticate the user using the provided email and password
      const user = await users.authenticate(email, password);

      // If the account was just locked by this attempt, email the user notifying them
      // of the lockout
      if (user.wasJustLocked) {
        await sendAccountLockedEmail(config, emailer, user.email);
      }

      // Check for any authentication errors, such as invalid credentials or account lockout
      const errMessage: string | undefined = handleUserAuthErrors(user);
      if (errMessage) {
        config.logger.debug({ email, message: errMessage }, "Sign in - failed");
        response.status(401).json({ success: false, message: errMessage });
        return;
      }

      // Issue new access and refresh tokens for the authenticated user
      config.logger.debug({ email }, "Sign in - issuing tokens");
      const issued: AuthTokens = await tokens.issue(config.audienceUI, user);
      writeTokens(response, issued, config);
      response.status(200).json({ success: true, message: "ok" });
    } catch (error) {
      next(error);
    }
  });

  /**
   * Endpoint for refreshing the access token using a valid refresh token.
   *
   * @route POST /refresh-token
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post(
    "/refresh-token",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        const refreshToken = request.cookies[config.tokens.refresh] as string | undefined;
        config.logger.debug({ refreshToken }, "Refresh token - from cache");

        if (!refreshToken) {
          config.logger.debug({ refreshToken }, "Refresh token - Not found in cache");
          response.status(401).json({ success: false, message: "No refresh token available" });
          return;
        }

        // Fetch the refresh token record from the cache and validate it against the user record
        const record: RefreshTokenData | undefined = await tokens.consumeRefreshToken(refreshToken);
        config.logger.debug({ refreshToken, userId: record?.userId }, "Refresh token - found user ID");
        const user: PublicUser | undefined = record ? await users.findById(record.userId) : undefined;
        if (!record || !user || user.tokenVersion !== record.tokenVersion) {
          config.logger.debug({ refreshToken, tokenVersion: record?.tokenVersion }, "Refresh token - expired");
          response.status(401).json({ success: false, message: "Refresh token has expired" });
          return;
        }

        // Consume the old refresh token and issue a new one.
        const issued: AuthTokens = await tokens.issue(config.audienceUI, user);

        // Write the new access and refresh tokens to the response cookies
        config.logger.debug({ refreshToken, userId: record?.userId }, "Refresh token - issuing new tokens");
        writeTokens(response, issued, config);
        response.status(200).json({ success: true, message: "ok" });
      } catch (error) {
        next(error);
      }
    },
  );

  /**
   * Endpoint for signing out a user.
   *
   * @route POST /sign-out
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post("/sign-out", nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const accessToken = request.cookies[config.tokens.access] as string | undefined;
      const refreshToken = request.cookies[config.tokens.refresh] as string | undefined;
      if (accessToken) {
        config.logger.debug({ accessToken }, "Sign out - revoking access token");
        const { jti } = decodeJwt(accessToken);
        if (typeof jti === "string") await tokens.revoke(jti);
      }
      if (refreshToken) await tokens.consumeRefreshToken(refreshToken);
      config.logger.debug({ accessToken }, "Sign out - clearing cookies");
      response.clearCookie(config.tokens.access, { path: "/" });
      response.clearCookie(config.tokens.refresh, { path: "/" });
      response.clearCookie(config.tokens.ssoPending, { path: "/" });
      response.status(200).json({});
    } catch (error) {
      next(error);
    }
  });

  /**
   * Create a password reset token for the specified email address
   *
   * @route POST /password-reset/token
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation
   */
  app.post("/password-reset/token", async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const email = (request.body as Record<string, unknown> | undefined)?.email;
      if (typeof email !== "string") {
        response.status(400).json({ success: false, message: "Email is required" });
        return;
      }
      const claims: PublicUser | undefined = await users.findByEmail(email);
      if (!claims) {
        response.status(404).json({ success: false, message: "User not found" });
        return;
      }
      const token: string = await tokens.issuePasswordResetToken(claims.id);

      const delivered: boolean = await sendResetPasswordEmail(config, emailer, claims.email, token);
      if (!delivered) {
        await tokens.deletePasswordResetToken(token);
        response.status(502).json({ success: false, message: "Unable to send password reset email" });
        return;
      }
      response.status(201).json({ success: true, message: "ok" });
    } catch (error) {
      next(error);
    }
  });

  /**
   * Check whether a password reset token is still valid without consuming it.
   *
   * @route POST /password-reset/verify
   */
  app.post(
    "/password-reset/verify",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        const token = (request.body as Record<string, unknown> | undefined)?.token;

        const valid = typeof token === "string" && Boolean(await tokens.passwordResetUserId(token));
        if (!valid) {
          response.status(400).json({ valid: false, message: "Invalid or expired password reset token" });
          return;
        }

        response.status(200).json({ valid });
      } catch (error) {
        next(error);
      }
    },
  );

  /**
   * Reset a password using a time-limited password reset token. This will also invalidate any refresh tokens that have
   * been issued for the user, requiring them to sign in again with their new password.
   *
   * @route POST /password-reset
   */
  app.post(
    "/password-reset",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        // Check that the required fields are present and valid
        const { token, password, passwordConfirmation } = request.body as Record<string, unknown>;
        if (typeof token !== "string" || typeof password !== "string" || typeof passwordConfirmation !== "string") {
          response
            .status(400)
            .json({ success: false, message: "token, password, and passwordConfirmation are required" });
          return;
        }
        if (password !== passwordConfirmation) {
          response.status(400).json({ success: false, message: "Passwords do not match" });
          return;
        }

        // Reset the password for the user associated with the provided password reset token
        const userId: string | undefined = await tokens.passwordResetUserId(token);
        if (!userId || !(await users.resetPassword(userId, password))) {
          response.status(400).json({ success: false, message: "Invalid or expired password reset token" });
          return;
        }

        // delete the password reset token after successful password reset
        await tokens.deletePasswordResetToken(token);
        response.status(200).json({ success: true, message: "ok" });
      } catch (error) {
        if (error instanceof Error && error.message === "Invalid password format") {
          response.status(400).json({ success: false, message: error.message });
          return;
        }
        next(error);
      }
    },
  );

  /**
   * Change the authenticated user's password after verifying their current password.
   *
   * @route POST /change-password
   */
  app.post(
    "/change-password",
    nocache,
    async (request: Request, response: Response, next: NextFunction): Promise<void> => {
      try {
        const { currentPassword, newPassword, newPasswordConfirmation } = request.body as Record<string, unknown>;
        if (
          typeof currentPassword !== "string" ||
          typeof newPassword !== "string" ||
          typeof newPasswordConfirmation !== "string"
        ) {
          response.status(400).json({
            success: false,
            message: "currentPassword, newPassword, and newPasswordConfirmation are required",
          });
          return;
        }
        if (newPassword !== newPasswordConfirmation) {
          response.status(400).json({ success: false, message: "Passwords do not match" });
          return;
        }

        const accessToken = request.cookies[config.tokens.access] as string | undefined;
        const claims = accessToken ? await tokens.verifyAccessToken(accessToken) : undefined;
        if (!claims) {
          response.status(401).json({ success: false, message: "Invalid access token" });
          return;
        }
        if (!(await users.changePassword(claims.id, currentPassword, newPassword))) {
          response.status(401).json({ success: false, message: "Invalid current password" });
          return;
        }
        response.status(200).json({ success: true, message: "ok" });
      } catch (error) {
        if (error instanceof Error && error.message === "Invalid password format") {
          response.status(400).json({ success: false, message: error.message });
          return;
        }
        next(error);
      }
    },
  );
};
