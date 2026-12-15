import cookieParser from 'cookie-parser';
import express, { type Express, type Request, type Response } from 'express';
import type { Provider } from 'oidc-provider';
import type { CacheInterface } from './cache.js';
import type { TokenService } from './tokenService.js';
import type { Config } from './types.js';
import type { UserStore } from './models/userStore.js';
import type { KeyStore } from './models/keyStore.js';
import type { Mail, SMTPSentMessageInfo, TransportOptions } from "nodemailer";
import { csrfRoutes } from "./routes/csrf.js";
import { authRoutes } from "./routes/auth.js";
import { ssoAuth } from "./routes/ssoAuth.js";
import { emailConfirmationRoutes } from "./routes/emailConfirmation.js";
import { oAuthRoutes } from "./routes/oAuth.js";
import { corsSetup } from "./routes/cors.js";

// Define the dependencies required to create the Express application
interface Dependencies {
  config: Config;
  cache: CacheInterface;
  emailer: Mail<SMTPSentMessageInfo, TransportOptions>;
  users: UserStore;
  tokens: TokenService;
  keys: KeyStore;
  provider: Provider;
}

/**
 * Create an Express application with the given dependencies.
 *
 * @param param0 An object containing the dependencies required to create the Express application
 * @param param0.config The configuration object containing application settings
 * @param param0.cache The cache object used for storing and retrieving data
 * @param param0.emailer The emailer object used for sending email notifications
 * @param param0.users The user repository used for managing user accounts
 * @param param0.tokens The token service used for issuing and managing access and refresh tokens
 * @param param0.keys The signing key store used to serve the public JWKS
 * @param param0.provider The OIDC provider used for handling OpenID Connect interactions
 * @returns An Express application instance with the configured routes and middleware
 */
export const createApp = (
  { config, cache, emailer, users, tokens, keys, provider }: Dependencies
): Express => {
  const app: Express = express();
  app.disable('x-powered-by');
  app.use(express.json());
  app.use(cookieParser());

  /**
   * Health check endpoint to verify that the application is running and able to connect to the cache.
   *
   * @route GET /healthz
   * @returns A JSON response with a status of "ok" if the application is healthy, or an error response if not
   */
  app.get('/healthz', async (_request: Request, response: Response): Promise<void> => {
    await cache.get('healthcheck');
    response.status(200).json({ status: 'ok' });
  });

  // Set up CORS middleware for handling cross-origin requests
  corsSetup(config, app);

  // Set up CSRF protection routes and middleware
  csrfRoutes(config, app, cache);

  // Log the method and route for each incoming request for debugging purposes
  app.use((req: Request, _res: Response, next: express.NextFunction): void => {
    config.logger.debug(`Incoming request: ${req.method} ${req.originalUrl}`);
    next();
  });

  // Set up authentication routes and middleware for email+password management
  authRoutes(config, app, cache, emailer, tokens, keys, users);

  // Set up SSO authentication routes
  ssoAuth(config, app, tokens, users);

  // Set up email confirmation routes and middleware for handling email confirmation tokens
  emailConfirmationRoutes(config, app, tokens, emailer, users);

  // Set up OAuth routes and middleware for handling OpenID Connect interactions
  oAuthRoutes(config, app, provider, tokens, users);

  /**
   * Error handling middleware to catch unhandled errors and return a 500 response.
   *
   * @param error The error object that was thrown
   * @param _request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response with a status of 500 and an error message
   */
  app.use((error: unknown, _request: Request, response: Response, next: express.NextFunction): void => {
    void next;
    response.status(500).json({ success: false, message: 'Internal server error' });
    if (process.env.NODE_ENV !== 'test') console.error(error);
  });
  return app;
};
