# DMP Tool Auth Service

The DMP Tool Auth Service provides email/password authentication, institutional SSO through a Shibboleth SP, and OAuth 2.0/OpenID Connect (OIDC) authorization-code flows. It persists users, signing keys, OAuth clients, and OIDC records in MySQL; Valkey holds short-lived CSRF, refresh-token, SSO-handoff, password-reset, email-confirmation, and revocation state.

Browser authentication issues an RS256 access-token cookie and a refresh-token cookie. Their names default to `access_token` and `refresh_token` and can be changed with `ACCESS_TOKEN_NAME` and `REFRESH_TOKEN_NAME`.

## Run locally

```sh
cp .env.example .env
docker compose up --build
```

The Compose setup connects to the Apollo MySQL, Valkey, and LocalStack services on the external `dmptool-apollo-server_dmptool-network` network. It supplies `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `CACHE_HOST`, `CACHE_PORT`, and `SSM_ENDPOINT`; configure the remaining values in `.env`.

The database credentials are not read from `MYSQL_URL` or `REDIS_URL`. At startup, the service reads `RdsUsername` and `RdsPassword` from AWS Systems Manager Parameter Store for `DEPLOYMENT_ENV`. The AWS credential provider chain must be able to read those parameters.

## ORCID client

`src/orcid.ts` provides a server-side Member API client for authorization-code
exchange, token refresh, reading a record, and adding a work. It requests
`/read-limited` and `/activities/update`; ORCID Member API credentials are required.
Construct it with the authorization and token endpoint URLs, registered callback
URI, versioned Member API base URL, client ID, and client secret. The existing
`config.orcid` fields match the client configuration, but the caller must also
supply `tokenUrl` (the sandbox endpoint is `https://sandbox.orcid.org/oauth/token`;
production uses `https://orcid.org/oauth/token`). Sandbox and production endpoints
and credentials must belong to the same ORCID environment.

The client is not yet connected to routes or persistent storage. The caller must
generate a cryptographically random, short-lived, single-use state bound to the
authenticated user and browser session, verify and consume it on the callback,
and exchange the code immediately. Store access and refresh tokens encrypted,
alongside the ORCID iD, granted scopes, and expiration; do not expose tokens to
the browser or logs. Verify the granted scopes before relying on them. On refresh,
securely persist the returned tokens; the old access token is not automatically
revoked. ORCID can revoke access, so callers must handle authorization errors.

Works use ORCID's v3.0 JSON format; see the
[ORCID work tutorial](https://github.com/ORCID/ORCID-Source/blob/main/orcid-api-web/tutorial/works.md).
Save the returned put-code for future updates. If ORCID reports a successful
creation without a usable put-code, reconcile the record before retrying to
avoid duplicates. No OIDC ID token is requested or validated by this client.

## Routes

All routes are rooted at `ISSUER`. Routes marked **CSRF** require a valid `X-CSRF-Token` header obtained from `GET /csrf`; consuming one returns a replacement token in the same header.

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Verifies that the service can reach Valkey and returns `{ "status": "ok" }`. |
| `GET` | `/csrf` | Creates a CSRF token, returns `ok`, and exposes it in `X-CSRF-Token`. |
| `POST` | `/csrf/verify` | Checks, without consuming, the supplied `X-CSRF-Token`; returns `{ "valid": boolean }`. |
| `POST` | `/sign-up` **CSRF** | Creates a `RESEARCHER` user from `email`, `password`, `givenName`, `surName`, optional `affiliationId`, `languageId`, and `acceptedTerms`; then sets browser auth cookies. A pending SSO handoff supplies the SSO identity and a generated password when no password is submitted. It claims invitations only when the submitted email matches the asserted SSO email. |
| `POST` | `/sign-in` **CSRF** | Authenticates `email` and `password`, then sets browser auth cookies. |
| `POST` | `/refresh-token` **CSRF** | Consumes the refresh-token cookie and replaces both browser auth cookies. |
| `POST` | `/sign-out` **CSRF** | Revokes the current access and refresh tokens, then clears both browser auth cookies. |
| `POST` | `/password-reset/token` | Creates a one-time password-reset token for a known email address and sends it by email. |
| `POST` | `/password-reset/verify` | Checks whether body field `token` is valid without consuming it; returns `{ "valid": boolean }`. |
| `POST` | `/password-reset` | Consumes `token`, `password`, and `passwordConfirmation` to reset a password. |
| `POST` | `/change-password` **CSRF** | Requires a valid access-token cookie; verifies `currentPassword` and applies `newPassword` and `newPasswordConfirmation`. |
| `POST` | `/email-confirmation/token` **CSRF** | Requires a valid access-token cookie. Emails a one-time confirmation link for body field `email`, which must be an unconfirmed address on the signed-in user's account that no other account uses as its primary email or has confirmed. Returns `201`; the token is only sent by email, never returned. A new link replaces the previous one. |
| `POST` | `/email-confirmation/confirm` **CSRF** | Requires a valid access-token cookie. Consumes body field `token`, marks the email confirmed, claims open template and project invitations sent to it, and removes unconfirmed copies on other accounts. Returns `{ "email" }`, or `reason` `invalid` (`400`), `wrongAccount` (`403`, the token is left unused) or `claimedByOther` (`409`). |
| `GET` | `/revocations/:jti` | Reports whether an access-token JTI has been revoked. |
| `GET`, `POST` | `/sso-check` | Looks up the supplied email domain's configured SSO entity ID. Returns the email and entity ID when SSO is available, or `404` when it is not. |
| `GET`, `POST` | `/sso`, `/sso/passthru` | Requires `email` and `entityId`; redirects the browser to the local Shibboleth SP login endpoint. An optional `returnTo` path on the UI's site is passed on to `/sso/callback`. |
| `GET`, `POST` | `/sso/callback`, `/sso/callback/:id` | Accepts only requests from the trusted Shibboleth proxy. An asserted SSO identity signs in its linked account and is redirected to `returnTo` (if it is a path on the UI's site) or `/`. A valid browser access-token cookie can link an unlinked asserted identity to that account. Otherwise, an unlinked identity receives a short-lived SSO handoff cookie and is redirected to `/signup`. |
| `GET` | `/interaction/:uid` | Returns the pending OIDC interaction's UID, prompt, client ID, and parameters. |
| `POST` | `/interaction/:uid` | Completes an OIDC `login` interaction with `email` and `password`, or completes the pending `consent` interaction. |
| `GET` | `/jwks.json` | Legacy redirect to `/.well-known/jwks.json`. |

`oidc-provider` handles the following routes after the application-specific routes above:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET`, `OPTIONS` | `/.well-known/openid-configuration` | OIDC discovery metadata. |
| `GET`, `OPTIONS` | `/.well-known/oauth-authorization-server` | OAuth 2.0 authorization-server metadata. |
| `GET` | `/.well-known/jwks` | Public JSON Web Key Set. |
| `GET` | `/auth` | Starts an authorization request. |
| `GET` | `/auth/:uid` | Resumes an authorization request after an interaction completes. |
| `POST` | `/token` | Exchanges an authorization code or refresh token, or issues a client-credentials access token to an authenticated confidential client. |
| `POST` | `/token/revocation` | Revokes an access token issued to the authenticated client. |
| `GET`, `POST` | `/me` | Returns OIDC userinfo for an access token with the appropriate scope. |

```mermaid
flowchart TB
    Browser[Browser or UI]
    Client[OAuth/OIDC client]
    Auth[DMP Tool Auth Service]
    SP[Shibboleth SP]
    IdP[Institutional IdP]
    MySQL[MySQL]
    Valkey[Valkey]

    Browser -->|GET /healthz, GET /csrf, POST /csrf/verify| Auth
    Browser -->|POST /sign-up, /sign-in, /refresh-token, /sign-out| Auth
    Browser -->|POST /password-reset/token, /password-reset, /change-password| Auth
    Browser -->|GET /revocations/:jti, GET /jwks.json| Auth
    Browser -->|GET or POST /sso-check| Auth
    Browser -->|GET or POST /sso, /sso/passthru| Auth
    Auth -->|/Shibboleth.sso/Login| SP
    SP <--> IdP
    SP -->|GET or POST /sso/callback/:id| Auth
    Client -->|discovery, GET /auth, POST /token, GET or POST /me, JWKS| Auth
    Browser -->|GET or POST /interaction/:uid| Auth
    Auth <--> MySQL
    Auth <--> Valkey
```

## OAuth and OIDC

Active OAuth clients are resolved from the `oauth_clients` and `oauth_client_redirect_uris` tables for every authorization and token request. `OIDC_CLIENTS_JSON` is a development/bootstrap fallback only when there are no active database registrations. Static client IDs take precedence, so do not duplicate static registrations in MySQL.

The provider supports authorization-code, refresh-token, and client-credentials grants configured for each client. Access tokens for the configured `AUDIENCE_API` are RS256 JWTs and can be verified using the published JWKS. Client-credentials clients must be confidential and authenticate using their registered token endpoint authentication method. These tokens represent the client, not a user, and do not include user claims or refresh tokens; clients obtain a new access token with their client credentials when it expires. Clients can revoke their access tokens at the provider's revocation endpoint. PKCE is enforced for authorization-code clients when registration requires it. OIDC claims include `openid`, `profile`, `email`, and the service-specific `dmp` claims (`id`, `givenName`, `surName`, `role`, `affiliationId`, and `languageId`) for user grants.

```mermaid
sequenceDiagram
    participant Client as OAuth/OIDC client
    participant Browser
    participant Auth as Auth service
    participant MySQL
    participant Valkey

    Client->>Auth: GET /auth (client_id, redirect_uri, scope, PKCE challenge)
    Auth->>MySQL: Resolve active client and OIDC records
    Auth-->>Browser: Redirect to configured UI or /interaction/:uid
    Browser->>Auth: GET /interaction/:uid
    Auth-->>Browser: Pending login or consent details
    Browser->>Auth: POST /interaction/:uid
    Auth->>MySQL: Authenticate account or persist grant
    Auth-->>Browser: Resume URL: GET /auth/:uid
    Browser->>Auth: GET /auth/:uid
    Auth-->>Client: Redirect with authorization code
    Client->>Auth: POST /token (authorization_code, code_verifier when required)
    Auth->>MySQL: Consume code and persist access-token record
    Auth->>Valkey: Store rotated refresh-token state
    Auth-->>Client: Access token, refresh token, ID token when requested
    Client->>Auth: GET or POST /me with access token
    Auth-->>Client: Scoped userinfo claims
    Client->>Auth: POST /token (refresh_token)
    Auth->>Valkey: Consume and rotate refresh token
    Auth-->>Client: Replacement tokens
```

## Browser authentication and SSO

Public signup always assigns the `RESEARCHER` role; an administrator must promote users separately. Password reset tokens expire after `PASSWORD_RESET_TOKEN_TTL`. Email confirmation tokens expire after `EMAIL_CONFIRMATION_TOKEN_TTL` and are stored in Valkey by their SHA-256 hash. SSO account linking requires both a valid browser access token for the existing account and a trusted SSO assertion. The asserted email does not need to match the account's preferred email.

```mermaid
sequenceDiagram
    participant Browser
    participant Auth as Auth service
    participant SP as Shibboleth SP
    participant IdP as Institutional IdP
    participant MySQL
    participant Valkey

    Browser->>Auth: GET /csrf
    Auth->>Valkey: Store one-time CSRF token
    Auth-->>Browser: X-CSRF-Token
    alt Email and password
        Browser->>Auth: POST /sign-up or /sign-in + X-CSRF-Token
        Auth->>MySQL: Create user or verify password
    else Institutional SSO
        Browser->>Auth: GET or POST /sso-check (email)
        Auth->>MySQL: Look up SSO entity ID for email domain
        Auth-->>Browser: SSO entity ID or not found
        Browser->>Auth: GET or POST /sso (email, entityId)
        Auth-->>SP: Redirect to /Shibboleth.sso/Login
        SP->>IdP: SAML authentication request
        IdP-->>SP: Validated assertion
        SP->>Auth: /sso/callback + trusted X-Shib-* headers
        Auth->>MySQL: Find user by SSO ID
        alt Signed in with a valid access token and no linked SSO identity
            Auth->>MySQL: Link unlinked SSO ID to the authenticated account
        else New SSO user
            Auth->>Valkey: Store 10-minute SSO signup handoff
            Auth-->>Browser: sso_pending_token cookie and redirect to /signup
            Browser->>Auth: POST /signup + X-CSRF-Token
            Auth->>MySQL: Create user with SSO ID
            Note over Auth,MySQL: Claim invitations only when signup and asserted emails match
        end
    end
    Auth->>Valkey: Store refresh-token state
    Auth-->>Browser: access-token and refresh-token cookies
    Browser->>Auth: POST /password-reset/verify (token)
    Auth->>Valkey: Check reset-token state without consuming it
    Auth-->>Browser: { valid }
    Browser->>Auth: POST /refresh-token, /signout, or password routes + X-CSRF-Token
    Auth->>Valkey: Rotate or revoke token state
```

```mermaid
flowchart TD
    A[Trusted /sso/callback assertion] --> B{SSO subject already linked?}
    B -->|Yes| C[Sign in linked account]
    B -->|No| D{Valid browser access token?}
    D -->|No| E[Create short-lived pending SSO handoff]
    E --> F[Redirect to /signup]
    F --> G{Signup email matches asserted email?}
    G -->|Yes| H[Create SSO account and claim matching invitations]
    G -->|No| I[Create SSO account without claiming invitations]
    D -->|Yes| J{Authenticated account has no SSO identity?}
    J -->|Yes| K[Link asserted subject to authenticated account]
    J -->|No| L[Return conflict]
    K --> C
```

## Environment variables

The service reads all configuration from environment variables and AWS SSM Parameter Store. Values marked **required** have no safe production default or are required by the selected feature. All durations are in seconds.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `NODE_ENV` | Production | `development` | Set to `production` for production behavior; production requires HTTPS issuer and secure cookies. |
| `PORT` | No | `3000` | HTTP listen port. |
| `ISSUER` | Production | `http://localhost:3000` | Public issuer URL, without a trailing slash. Must be HTTPS in production. |
| `AUDIENCE_UI` | Yes | `my-ui` | The audience name to use for the UI access token. |
| `AUDIENCE_API` | Yes | `my-api` | The JWT audience claim for API access tokens. |
| `OIDC_API_RESOURCE_URI` | No | `http://localhost:4060` | Absolute URI used as the OAuth resource indicator for API access tokens. This is distinct from `AUDIENCE_API`; pass this URI as the `resource` parameter if selecting it explicitly. |
| `DOMAIN` | No | `localhost` | Host (and optional port) of the UI, used to build links in emails, e.g. `localhost:3000` or `https://dmptool.org`. The protocol is set by `NODE_ENV` (`http` in development and test, `https` otherwise). The service won't start if the value is malformed or includes a path. |
| `APPLICATION_NAME` | No | `my app` | Application name used in email content. |
| `HELP_DESK_ADDRESS` | No | `help@example.com` | Help-desk address used in email content. |
| `HELP_HOST` | No | `localhost` | Help-page URL used in email content. |
| `DO_NOT_REPLY_ADDRESS` | No | `no-reply@example.com` | Sender address for service emails. |
| `MAX_FAILED_SIGNIN_ATTEMPTS` | No | `5` | Failed password attempts before an account is locked. |
| `DEPLOYMENT_ENV` | Deployment-specific | `DEV` | `@dmptool/utils` environment used to locate `RdsUsername` and `RdsPassword` in SSM. |
| `AWS_REGION` | No | `us-west-2` | AWS region used for Parameter Store. |
| `SSM_ENDPOINT` | Local only | none | Parameter Store endpoint override, such as LocalStack. Its presence disables TLS for the SSM connection. |
| AWS credentials | **Yes, unless an IAM role/profile supplies them** | none | Standard AWS credential-provider-chain input; for environment credentials use `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and, when applicable, `AWS_SESSION_TOKEN`. The principal must read the two required SSM parameters. |
| `DB_HOST` | No | `localhost` | MySQL host. |
| `DB_PORT` | No | `3306` | MySQL port. |
| `DB_DATABASE` | No | `dmp` | MySQL database name. |
| `CACHE_HOST` | No | `localhost` | Valkey host. |
| `CACHE_PORT` | No | `6379` | Valkey port. |
| `CACHE_CONNECT_TIMEOUT` | No | `30000` | Valkey connection timeout. |
| `CACHE_DISCONNECT_TIMEOUT` | No | `30000` | Valkey disconnect timeout. |
| `CACHE_KEEP_ALIVE` | No | `60000` | Valkey TCP keep-alive interval. |
| `LOG_LEVEL` | No | `INFO` | Logger level accepted by `@dmptool/utils`. |
| `COOKIE_SECURE` | **Yes in production** | `false` | Set exactly to `true` to mark cookies secure; required in production. |
| `ACCESS_TOKEN_NAME` | No | `access_token` | Access-token cookie name. |
| `REFRESH_TOKEN_NAME` | No | `refresh_token` | Refresh-token cookie name. |
| `SSO_PENDING_TOKEN_NAME` | No | `sso_pending_token` | Short-lived SSO signup-handoff cookie name. |
| `SIGNING_KEY_ROTATION_INTERVAL` | No | `2592000` | Seconds between signing-key rotations, evaluated at service startup. Retired public keys remain in the JWKS for the longest access-token lifetime plus 60 seconds. |
| `PEPPER_SECRET` | **Yes in production** | `default-pepper-secret` | Password-hash pepper. Set a unique secret outside local development. |
| `BCRYPT_SALT_ROUNDS` | No | `10` | BCrypt work factor for passwords. |
| `CSRF_TTL` | No | `3600` | CSRF token lifetime. |
| `UI_ACCESS_TOKEN_TTL` | No | `900` | Browser access-token lifetime. |
| `UI_REFRESH_TOKEN_TTL` | No | `604800` | Browser refresh-token lifetime. |
| `UI_PENDING_SSO_SIGNUP_TOKEN_TTL` | No | `600` | Pending SSO signup-handoff lifetime. |
| `PASSWORD_RESET_TOKEN_TTL` | No | `7200` | Password-reset token lifetime. |
| `EMAIL_CONFIRMATION_TOKEN_TTL` | No | `43200` | Email confirmation token lifetime (12 hours). |
| `SHIBBOLETH_PROXY_SECRET` | **Yes when SSO is enabled** | none | Shared secret expected in `X-Shib-Proxy-Secret`. Without it, SSO callbacks return `401`. The proxy must remove externally supplied `X-Shib-*` and `X-Shib-Proxy-Secret` headers. |
| `OAUTH2_SIGN_IN_URL` | No | none | UI URL to which OIDC interactions are redirected with `uid`; without it, interactions use `/interaction/:uid`. |
| `OIDC_CLIENTS_JSON` | Bootstrap only | `[]` | Valid JSON array of static OAuth client objects. Used only if MySQL has no active client registrations. |
| `OIDC_CODE_TTL` | No | `120` | Authorization-code lifetime. |
| `OIDC_ACCESS_TOKEN_TTL` | No | `900` | OAuth/OIDC access-token lifetime. |
| `OIDC_REFRESH_TOKEN_TTL` | No | `3.154e+7` | OAuth/OIDC refresh-token and session lifetime (365 days). |
| `OIDC_GRANT_TTL` | No | `120` | OIDC grant lifetime. |
| `OIDC_ID_TOKEN_TTL` | No | `600` | OIDC ID-token lifetime. |
| `OIDC_CLIENT_CREDENTIALS_TOKEN_TTL` | No | `3600` | OIDC client-credentials access-token lifetime. |
| `OIDC_INTERACTION_TTL` | No | `600` | OIDC interaction lifetime. |
| `SES_ENDPOINT` | No | `localhost` | SMTP endpoint for the emailer. |
| `SES_PORT` | No | `587` | SMTP endpoint port. |
| `DB_USERS_TABLE` | No | `users` | Users table name. |
| `DB_USER_EMAILS_TABLE` | No | `user_emails` | User email-address table name. |
| `DB_TEMPLATE_COLLABORATORS_TABLE` | No | `template_collaborators` | Template collaborator table name. |
| `DB_PROJECT_COLLABORATORS_TABLE` | No | `project_collaborators` | Project collaborator table name. |
| `DB_AUTH_KEYS_TABLE` | No | `auth_keys` | Persisted signing-key table name. |
| `DB_OAUTH_CLIENTS_TABLE` | No | `oauth_clients` | OAuth client-registration table name. |
| `DB_OAUTH_CLIENT_REDIRECT_URIS_TABLE` | No | `oauth_client_redirect_uris` | OAuth client redirect-URI table name. |
| `DB_OIDC_RECORDS_TABLE` | No | `oidc_records` | `oidc-provider` persistence table name. |

`RdsUsername` and `RdsPassword` are required SSM parameter names, not environment variables. The service exits if either cannot be read.

## OIDC record storage

`oidc_records` is the `oidc-provider` adapter's polymorphic persistence table. `model` identifies records such as `Grant`, `AuthorizationCode`, `AccessToken`, and `Session`; `(model, id)` is its primary key. The provider-owned `payload` JSON is model-specific. `grant_id`, `uid`, `user_code`, and `expires_at` support grant revocation, interaction/device lookups, and expiration. OIDC refresh-token records use the Valkey adapter for fast rotation.

## Emails

The system sends out emails for password resets and account lockouts. `DO_NOT_REPLY_ADDRESS` sets the sender address, and `HELP_DESK_ADDRESS` supplies the help-desk address used in message content. The service uses the `@dmptool/utils` emailer, which supports SMTP and AWS SES.

## Tests

```sh
npm test
npm run build
npm run lint
```
