# dmptool-auth CHANGELOG

## v1.0.4
- Added new ORCID `externalOAuthSecret` and `orcid.salt` environment variable that is used to hash ORCID access/refresh tokens
- Updated `/sso/callback` to only link an SSO identity to an account whose affiliation is configured with the asserting identity provider (several affiliations may share one). A signed-in user linking from another affiliation is redirected to `/account/connections?error=sso-affiliation-mismatch`; an email match from another affiliation returns a `409` instead of being auto-linked [#598]
- Updated `/sso/callback` to add the email from the Shibboleth assertion to a user matched by their SSO identity as a confirmed, non-primary email, unless it is not a valid email address, another account owns it, or the identity provider is not the one for the account's affiliation. Added `addSsoEmail` to the `UserStore` [#598]

## v1.0.3
- Added new endpoints to support management of OAuth clients: `GET /oauth-clients/:userId`, `POST /oauth-clients`, `PUT /oauth-clients/:clientId`, and `DELETE /oauth-clients/:clientId`. These endpoints allow for fetching, creating, updating, and deleting OAuth clients respectively.
- Refactored `app.ts` to move routes into separate files for better organization and maintainability. 
- Added functionality to the `oAuthClientStore` to support creating, updating, and deleting OAuth clients.
- Added `findActiveGrantsByUserId` function to the `oauthClientStore` model
- Added `GET /oauth-grants/:userId` and `DELETE /oauth-grants:/grantId` endpoints

## v1.0.2
- Added `POST /email-confirmation/token` and `POST /email-confirmation/confirm` so users can confirm alias email addresses they added to their account. Confirming an email claims open template and project invitations sent to it and removes unconfirmed copies on other accounts. The confirmation email tells the user to sign in with the email they normally use, not the one being confirmed [#106]
- Added an optional `returnTo` param to `/sso/passthru`. It is carried through the SSO provider to `/sso/callback`, which sends a signed-in user back to that path instead of `/` (only paths on the UI's own site are accepted) [#106]
- Added `EMAIL_CONFIRMATION_TOKEN_TTL` environment variable (default `43200`, 12 hours) to configure the lifetime of email confirmation tokens [#106]
- Updated `DOMAIN` handling: it is now checked and turned into the UI's base URL when the config loads, so a malformed value stops the service at startup instead of breaking password reset and email confirmation links. The link protocol is set by `NODE_ENV` (`http` in development and test, `https` otherwise), and a `DOMAIN` with a path, query string or fragment is rejected [#106]
- Added `X-Requested-With` header to support Swagger preflight checks
- Added `OIDC_API_RESOURCE_URI` ENV variable to identify the Location of the REST API
- Added a separate absolute API resource URI setting for OAuth resource indicators `OIDC_API_RESOURCE_URI`.
- Logic to issue RS256 JWT access tokens for the configured API audience in `authorization-code` and `client-credentials` grants.
- Fixed several bugs with existing queries on the `oauthClients` and `oidcRecords` tables
- Updated README
- Updated `/sign-out` function to revoke `jti` rather than `userId`, so that user can sign out and log back in with a valid access token before the 15-minute period. Updated `revoke` and `isRevoked` in `tokenService.ts`to use `jti` rather than `userId` to revoke. Also, addressed `zod` and `body-parser` vulnerabilities.
- Added OAuth 2.0 client-credentials access-token issuance and client-authenticated token revocation.
- Added `OIDC_CLIENT_CREDENTIALS_TOKEN_TTL` environment variable to configure the lifetime of the client-credentials access-token.

## v1.0.1
- Fixed issue where a user could not sign up with affiliation "OTHER". It was inserting "Other" as the `affiliationId` in the `users` table.
- Updated `/sign-out` function to revoke `jti` rather than `userId`, so that user can sign out and log back in with a valid access token before the 15-minute period. Updated `revoke` and `isRevoked` in `tokenService.ts`to use `jti` rather than `userId` to revoke. Also, addressed `zod` and `body-parser` vulnerabilities.
- Added `AGENTS.md` and `CLAUDE.md` files
- Fix issue where the `affiliation` and `affiliationId` in the token were incorrect and causing the UI to send back the affiliation's display name in the final sign up
- Fix a logic issue where an SSO sign up that has an exact match on the email the SSO returned to an entry in the `userEmails` table was logging in, but not linking the account.
- Fix an issue where successful login was directing the user to their `/account/connections` page instead of `/`
- Fix an issue with encrypting the SSO ids.
- Fixed mismatching `u.failedLoginAttempts` to `u.failed_sign_in_attempts` because updating password was failing
- Added `x-shib-identity-provider` header so that we can look up the Affiliation in `/sso/callback`
- Removed errors describing lock outs and remaining attempts
- Added `wasJustLocked` flag to `PublicUser` to indicate if the user was just locked out after a failed login attempt
- Updated `/sso/callback` to look up the user by their email address they used or the SSO id
- Updated the `/sso-check` to see if the user already has an sso id and then use their org or check by email domain
- Added an `auth:sso-login-attempt` cache key to retain the email the user used to begin the `/sso/passthru` process so we can use it in `/sso/callback` to look up the user by email address if they don't have an sso id yet
- Added a "locked out of your account" email that gets sent to the user when they are locked out of their account after too many failed login attempts
- Updated the Pending SSO sign up token creation 

## v1.0.0
- Initial release of the dmptool-auth service, providing authentication and authorization functionalities for the DMP Tool application.
- Added `POST sso-check` endpoint to verify whether an email address is associated with an affiliation that supports SSO.
- Added `findSsoEntityId` function to retrieve the SSO entity ID for a given email domain.
