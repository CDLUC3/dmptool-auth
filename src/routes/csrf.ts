import {type Express, type NextFunction, type Request, type Response} from "express";
import { randomUUID } from "node:crypto";
import { nocache } from "./noCache.js";
import type { Config } from "../types.js";
import type { CacheInterface } from "../cache.js";

/**
 * The paths that require CSRF protection. These paths are protected by the CSRF middleware,
 * which checks for a valid CSRF token in the request headers.
 */
const CSRF_PATHS = [
  '/sign-up',
  '/sign-in',
  '/refresh-token',
  '/sign-out',
  '/password-reset/token',
  '/change-password',
  '/sso/link',
  '/email-confirmation/token',
  '/email-confirmation/confirm',
  'oauth-client/reset-password',
];

/**
 * Sets up CSRF protection routes and middleware for the Express application.
 *
 * @param config the configuration object containing settings for the application
 * @param app the Express application instance
 * @param cache the cache interface for storing and retrieving CSRF tokens
 */
export const csrfRoutes = (
  config: Config,
  app: Express,
  cache: CacheInterface
): void => {
  /**
   * CSRF token endpoint to generate and return a new CSRF token.
   *
   * @route GET /csrf
   * @returns A response with the generated CSRF token in the "X-CSRF-Token" header and a status of "ok"
   */
  app.get('/csrf', nocache, async (_request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const token = randomUUID().replaceAll('-', '');
      await cache.set(`auth:csrf:${token}`, '1', config.ttl.csrf);
      response.setHeader('X-CSRF-Token', token);
      response.status(200).send('ok');
    } catch (error) {
      next(error);
    }
  });

  /**
   * Endpoint for checking whether a CSRF token is valid without consuming it.
   *
   * @route POST /csrf/verify
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A JSON response indicating whether the CSRF token is valid
   */
  app.post('/csrf/verify', nocache, async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    try {
      const token: string | undefined = request.header('X-CSRF-Token');
      const isValid: boolean = Boolean(token && await cache.get(`auth:csrf:${token}`));
      response.status(200).json({
        valid: isValid,
        message: isValid ? 'valid CSRF token' : 'Invalid CSRF toke'
      });
    } catch (error) {
      next(error);
    }
  });

  /**
   * CSRF protection middleware to validate the CSRF token for certain routes.
   *
   * @param request The Express request object
   * @param response The Express response object
   * @param next The next middleware function in the stack
   * @returns A response with a status of 403 if the CSRF token is invalid, or calls the next middleware function if valid
   */
  app.use(async (request: Request, response: Response, next: NextFunction): Promise<void> => {
    if (!(CSRF_PATHS.includes(request.path) || /^\/oauth-clients(?:\/[^/]+)?\/?$/i.test(request.path))
      || ['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
      next();
      return;
    }

    // Fetch the CSRF token from the request header and validate it against the cache
    const token: string | undefined = request.header('X-CSRF-Token');
    if (!token || !(await cache.consume(`auth:csrf:${token}`))) {
      response.status(403).json({ message: 'Invalid CSRF token' });
      return;
    }

    next();
  });
}
