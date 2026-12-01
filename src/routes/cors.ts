import cors from "cors";
import type { Express } from "express";
import type { Config } from "../types.js";

/**
 * Sets up CORS (Cross-Origin Resource Sharing) for the Express application.
 *
 * @param config The configuration object containing application settings and logger
 * @param app The Express application instance
 */
export const corsSetup = (
  config: Config,
  app: Express
): void => {
  // Enable CORS for all routes except the ALB health check
  app.use(
    cors({
      origin: (origin, callback) => {
        // Allow requests with no origin (like mobile apps, curl, or server-to-server Next.js SSR)
        if (!origin) return callback(null, true);

        const allowedOrigins = ["development", "test"].includes(config.env)
          ? ["http://localhost:3000", `http://localhost:4060`]
          : [`http://${process.env.DOMAIN}`, `https://${process.env.DOMAIN}`];

        if (allowedOrigins.includes(origin)) {
          // Echo back the exact requesting origin (required when credentials: true)
          return callback(null, origin);
        }

        return callback(new Error("Not allowed by CORS"));
      },
      credentials: true,
      methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization", "X-CSRF-Token", "X-Requested-With"],
      exposedHeaders: ["X-CSRF-Token"],
    }),
  );
};
