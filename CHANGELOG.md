# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [2.1.1] - 2026-12-18

### Changed

- `GET /?format=json` leaves out attributes that are `null` (`version`, `idpHint`, `healthy`,
  `lastSeen`, `redirectUrl`) instead of writing `"key": null`.

## [2.1.0] - 2026-12-18

### Added

- `GET /?format=json` returns the content of the public home page as JSON, optionally with
  `idp-hint` permalinks. `lastSeen` is an ISO-8601 instant. The service URI is never exposed. Other
  `format` values fall back to HTML, and a request carrying `service-id` still enters the redirect
  flow.
- Test suite (MockMvc) against an in-process OIDC provider stub. Tests run in
  `target/test-workdir`, so a local `data/` directory is never touched.
- `/actuator/info` shows build, Java, OS and process information.

### Changed

- Migrated to Spring Boot 4.1.4, Java 25 and Jackson 3 (`tools.jackson.*`).
  - Starters `spring-boot-starter-webmvc`, `spring-boot-starter-restclient` and
    `spring-boot-starter-security-oauth2-client`.
  - l9g-crypto 2.0.1. Values encrypted with 1.0.5 still decrypt with the same `secret.bin`.
  - `server.error.*` is now `spring.web.error.*`.
  - Old `redirect-services.json` files without newer boolean fields still load
    (`fail-on-null-for-primitives: false`).
- The jar no longer contains a launch script. Start it with `java -jar`.
- The docker compose files run `bellsoft/liberica-openjdk-debian:25` with the mounted jar instead
  of a custom image. `data/` is mounted read-write at `/data`, and the container runs as
  `1000:1000`. The healthcheck uses `curl` against `/actuator/health` on port 9000.
- The actuator exposes `health` and `info` on management port 9000.

### Removed

- `spring-boot-starter-jersey` (unused).

## [2.0.5] - 2026-08-13

### Fixed

- The store file now defaults to `data/redirect-services.json`. Before, it landed in the
  container's writable layer, where it was invisible on the host and lost on every recreation.
  The container uses `WORKDIR /` and mounts `data/` at `/data`.
- A failed admin login no longer loops until `ERR_TOO_MANY_REDIRECTS`. It ends with a 401 and
  the log event `admin-login-failed`.
- Behind a reverse proxy, `server.forward-headers-strategy: framework` makes the OAuth2
  `redirect_uri` use `https://`.

### Added

- `GET /?idp-hint=<hint>` shows a ready-to-use permalink for each service on the home page.

### Changed

- Error responses include no stack trace, message or exception details.

## [2.0.1] - 2026-08-13

### Added

- Admin UI at `/admin` (Spring Security `oauth2Login`, gated on a Keycloak client role). It edits
  the services and the valid IdP hints, which are stored in `redirect-services.json`.
- Public home page with the services flagged `showOnHomePage`.
- Periodic health checks of the services flagged `healthCheckEnabled`.
- Structured JSON log messages (`LogMessage`) with a stable `event` field.
- Favicon and banner.

## [0.0.1-SNAPSHOT] - 2025-10-21

### Added

- Backchannel logout (`POST /backchannel-logout`).
- Permalink redirect via a hand-rolled OIDC authorization code flow with PKCE, and Docker setup.
