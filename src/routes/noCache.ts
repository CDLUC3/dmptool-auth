import type { NextFunction, Request, Response } from "express";

/**
 * Express middleware to disable caching for all responses. This middleware sets the appropriate headers
 * to prevent caching of responses by clients and intermediaries.
 *
 * @param _req the Express request object
 * @param res the Express response object
 * @param next the next middleware function in the stack
 */
export const nocache = (
  _req: Request,
  res: Response,
  next: NextFunction
): void => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Surrogate-Control', 'no-store');
  next();
};
