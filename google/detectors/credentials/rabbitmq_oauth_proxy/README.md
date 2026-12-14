# RabbitMQ OAuth2 Token Proxy Auth Bypass Detector (`GHSA-cfvg-5q96-8mhm`)

This plugin detects **GHSA-cfvg-5q96-8mhm**, an authentication bypass in the
RabbitMQ Management Plugin (`>= 4.2.9, < 4.2.13`, `>= 4.3.3, < 4.3.8`,
`>= 4.4.0, < 4.4.1`) when `rabbitmq_auth_backend_oauth2` and a confidential
OAuth2 client secret (`management.oauth_client_secret`) are configured.

## Detection Logic

1. Sends an unauthenticated `GET` request to `/js/oidc-oauth/bootstrap.js` and
   extracts enabled OAuth2 resource server configurations (`set_oauth_settings`
   JSON or legacy bootstrap variables).
2. Submits an unauthenticated `POST` request with
   `grant_type=client_credentials` to `/js/oidc-oauth/token-endpoint/<id>`
   (retrying once with non-OIDC resource scopes if the identity provider
   returns `invalid_scope` or `invalid_request`, and stopping immediately on
   patched `unsupported_grant_type` brokers).
3. Validates the structure, JWS header (`alg` != `none`), claims (`sub` /
   `client_id` / `azp` and `iss` / `exp`), and signature length of the minted
   3-segment base64url JWT, and performs a read-only `GET /api/whoami` check
   without storing raw bearer tokens in scan reports.
