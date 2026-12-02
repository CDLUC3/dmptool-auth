import type { Express, NextFunction, Request, Response } from 'express';
import type { ConfirmEmailResult, EmailConfirmationStatus, UserStore } from "../models/userStore.js";
import { nocache } from "./noCache.js";
import type { Config, TokenClaims } from "../types.js";
import { signedInUser } from "./auth.js";
import { normalizeEmail } from "../utils.js";
import { sendEmailConfirmationEmail } from "../email.js";
import type { EmailConfirmationClaim, TokenService } from "../tokenService.js";
import type { Mail, SMTPSentMessageInfo, TransportOptions } from "nodemailer";

/**
 * Set up the email confirmation routes for the Express application. These routes handle
 * sending email confirmation tokens and confirming email addresses.
 *
 * @param config The configuration object containing application settings
 * @param app The Express application instance
 * @param tokens The token service instance used for issuing and verifying email confirmation tokens
 * @param emailer The emailer instance used for sending email confirmation emails
 * @param users The user store instance used for managing user accounts and email confirmation status
 */
export const emailConfirmationRoutes = (
  config: Config,
  app: Express,
  tokens: TokenService,
  emailer: Mail<SMTPSentMessageInfo, TransportOptions>,
  users: UserStore
) => {
  /**
   * Send an email with a link that confirms the signed-in user owns an email address they added to their account.
   * The token is only ever sent to the email address. It is never returned to the caller.
   *
   * @route POST /email-confirmation/token
   * @param request The Express request object. The body must include the `email` to confirm
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating the success or failure of the operation. A 409 includes a `reason` of
   * `alreadyConfirmed` or `claimedByOther` so callers don't need to rely on the message text
   */
  app.post('/email-confirmation/token', nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const claims: TokenClaims | undefined = await signedInUser(config, request, tokens);
      if (!claims) {
        response.status(401).json({ success: false, message: 'Invalid access token' });
        return;
      }
      const email = (request.body as Record<string, unknown> | undefined)?.email;
      if (typeof email !== 'string' || email.trim() === '') {
        response.status(400).json({ success: false, message: 'Email is required' });
        return;
      }

      const userId = String(claims.id);
      const status: EmailConfirmationStatus = await users.emailConfirmationStatus(userId, email);
      if (status === 'missing') {
        response.status(404).json({ success: false, message: 'Email not found for this account' });
        return;
      }
      if (status === 'confirmed') {
        response.status(409).json({ success: false, reason: 'alreadyConfirmed', message: 'Email is already confirmed' });
        return;
      }
      if (status === 'claimedByOther') {
        response.status(409).json({
          success: false,
          reason: 'claimedByOther',
          message: 'Email has already been confirmed by another account',
        });
        return;
      }

      const token: string = await tokens.issueEmailConfirmationToken(userId, normalizeEmail(email));
      const delivered: boolean = await sendEmailConfirmationEmail(config, emailer, userId, email.trim(), token);
      if (!delivered) {
        await tokens.deleteEmailConfirmationToken(token);
        response.status(502).json({ success: false, message: 'Unable to send email confirmation email' });
        return;
      }
      response.status(201).json({ success: true, message: 'ok' });
    } catch (error) {
      next(error);
    }
  });

  /**
   * Confirm an email address using the token from an email confirmation link. The token must have been issued
   * to the signed-in user. If it was issued to a different account it is left unused, so the same link still
   * works once the right account signs in.
   *
   * @route POST /email-confirmation/confirm
   * @param request The Express request object. The body must include the `token` from the link
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response with the confirmed `email`, or a `reason` of `invalid`, `wrongAccount` or
   * `claimedByOther` when the email could not be confirmed
   */
  app.post('/email-confirmation/confirm', nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const claims: TokenClaims | undefined = await signedInUser(config, request, tokens);
      if (!claims) {
        response.status(401).json({ success: false, message: 'Invalid access token' });
        return;
      }
      const invalid = { success: false, reason: 'invalid', message: 'Invalid or expired email confirmation token' };
      const raw = (request.body as Record<string, unknown> | undefined)?.token;
      const token = typeof raw === 'string' ? raw.trim() : '';
      if (token === '') {
        response.status(400).json(invalid);
        return;
      }

      // Check who the token belongs to before using it up, so that a wrong-account click doesn't burn the link
      const pending: EmailConfirmationClaim | undefined = await tokens.emailConfirmationClaim(token);
      if (!pending) {
        response.status(400).json(invalid);
        return;
      }
      if (pending.userId !== String(claims.id)) {
        response.status(403).json({
          success: false,
          reason: 'wrongAccount',
          message: 'This email confirmation link was sent for a different account',
        });
        return;
      }

      const consumed: EmailConfirmationClaim | undefined = await tokens.consumeEmailConfirmationToken(token);
      if (!consumed) {
        response.status(400).json(invalid);
        return;
      }

      const result: ConfirmEmailResult = await users.confirmEmail(consumed.userId, consumed.email);
      if (result === 'notFound') {
        response.status(400).json(invalid);
        return;
      }
      if (result === 'claimedByOther') {
        response.status(409).json({
          success: false,
          reason: 'claimedByOther',
          message: 'Email has already been confirmed by another account',
        });
        return;
      }
      response.status(200).json({ success: true, message: 'ok', email: consumed.email });
    } catch (error) {
      next(error);
    }
  });
}
