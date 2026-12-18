# Identity & Auth Platform – OAuth2 / OIDC with Spring Authorization Server

![CI](https://github.com/BishwajeetBarnwal/identity-auth-platform/actions/workflows/ci.yml/badge.svg)
![Java](https://img.shields.io/badge/Java-21-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.5-brightgreen)
![Spring Security](https://img.shields.io/badge/Spring%20Security-6-blue)

A self-hosted identity provider and a protected API, built the way a bank or fintech would
need it: standard OAuth2/OIDC flows, short-lived signed tokens, role- and scope-based access,
brute-force protection and an audit trail.

## Components

| Module | Port | What it does |
|---|---|---|
| `auth-server` | 9000 | OAuth2 Authorization Server + OIDC provider (Spring Authorization Server), users in PostgreSQL |
| `orders-api` | 8080 | Stateless resource server: validates JWTs, enforces scopes + roles, rate-limits per caller |

```mermaid
sequenceDiagram
    autonumber
    participant U as User (browser)
    participant W as Web client (orders-web)
    participant A as auth-server
    participant O as orders-api

    W->>A: /oauth2/authorize + PKCE code_challenge
    U->>A: login form (lockout after 5 failures)
    A-->>W: authorization code
    W->>A: /oauth2/token + code_verifier
    A-->>W: access token (JWT, 10 min, roles + scopes) + rotating refresh token
    W->>O: GET /api/v1/orders/mine  (Bearer JWT)
    O->>A: /oauth2/jwks (once, cached)
    O-->>W: 200 – only the caller's orders
```

## Security features

| Feature | Where |
|---|---|
| Authorization Code + **PKCE** for public clients, consent screen | `AuthorizationServerConfig` |
| **Client Credentials** for service-to-service calls | `AuthorizationServerConfig` |
| RS256-signed JWTs, JWK set endpoint, OIDC discovery | Spring Authorization Server |
| 10-minute access tokens, **refresh-token rotation** | `TokenSettings` |
| `roles` claim added to user tokens for RBAC | `rolesClaimCustomizer` |
| Scope + role checks with `@PreAuthorize` | `OrderController` |
| 404 instead of 403 for other users' resources (no id probing) | `OrderController#get` |
| **Account lockout** after 5 failed logins, auto-unlock after 15 min | `AppUser`, `LoginAttemptService` |
| Password policy (length-first, NIST 800-63B style), BCrypt via `DelegatingPasswordEncoder` | `UserRegistrationService` |
| **Security audit trail** (register, login success/failure, lockout) – admin-only API | `AuditService` |
| Per-caller **token-bucket rate limiting** with `Retry-After` | `RateLimitFilter` |
| Stateless API, CSRF off only where there are no cookies | `SecurityConfig` |

## Tech stack

Java 21 · Spring Boot 3.5 · Spring Security 6 · Spring Authorization Server · OAuth2 / OIDC · JWT (Nimbus) ·
Spring Data JPA · PostgreSQL · Flyway · JUnit 5 · Spring Security Test · Docker · GitHub Actions

## Run it

```bash
docker compose up --build
```

Get a machine-to-machine token and call the API:

```bash
TOKEN=$(curl -s -u reporting-service:local-reporting-secret \
  -d grant_type=client_credentials -d scope=orders.read \
  http://localhost:9000/oauth2/token | jq -r .access_token)

curl -H "Authorization: Bearer $TOKEN" localhost:8080/api/v1/orders/mine   # 200
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"product":"Laptop","amount":999}' localhost:8080/api/v1/orders         # 403: machine client, no USER role
```

Register a user and look at the discovery document:

```bash
curl -X POST localhost:9000/api/v1/users -H 'Content-Type: application/json' \
  -d '{"username":"priya","password":"correct horse battery staple"}'
curl localhost:9000/.well-known/openid-configuration
```

The authorization-code flow can be tried with any OIDC client (e.g. Postman) using client id
`orders-web`, PKCE, and redirect URI `http://127.0.0.1:8080/login/oauth2/code/orders-web`.

## Tests

```bash
mvn verify
```

- `AuthServerIntegrationTest` – real token endpoint: signed JWT, wrong secret, invalid scope, discovery,
  registration rules, **lockout after 5 failures**, admin-only audit API
- `AppUserTest`, `PasswordPolicyTest` – lockout and password rules
- `OrderControllerSecurityTest` – every scope/role combination, 401 vs 403 vs 404
- `JwtAuthoritiesTest`, `RateLimitFilterTest` – claim mapping, burst + refill + `Retry-After`

## Production notes

- **Signing keys** are generated at start-up here. In production they come from a KMS/HSM or keystore and
  are rotated, keeping the previous public key in the JWK set until old tokens expire.
- **Registered clients and authorizations** are in memory. For several instances, switch to
  `JdbcRegisteredClientRepository` and `JdbcOAuth2AuthorizationService`.
- **Rate-limit buckets** are per instance. Behind a load balancer, move them to Redis (or the API gateway).
- Add MFA (TOTP/WebAuthn) as an extra authentication step for admin users.
