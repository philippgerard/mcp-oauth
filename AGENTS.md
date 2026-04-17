# AGENTS.md

Orientation for LLM coding assistants working in this repo. Read this before making changes.

## What this is

`mcp-oauth` is a **library**, not a server. It implements `@modelcontextprotocol/sdk`'s `OAuthServerProvider` interface and wires up a full OAuth 2.1 auth flow (`/authorize`, `/token`, `/register`, `/.well-known/*`, plus a `/login` page) backed by SQLite. Consumers mount the returned `router` on their Express app and drop `authMiddleware` in front of `/mcp`.

It is deliberately minimal: **one user, one password, SQLite only, no admin UI**. If a request pushes the library toward multi-tenant, multi-user, or admin flows, the right answer is usually "use a real IdP instead" rather than growing this one.

## Source layout

| File | Purpose |
|---|---|
| `src/index.ts` | Public `createMcpOAuth(config)` entry point. Mounts the SDK's `mcpAuthRouter`, wires the login POST with per-IP + global rate limiters, returns `{ router, authMiddleware }`. |
| `src/oauth-provider.ts` | `SqliteOAuthProvider` — implements `OAuthServerProvider` (`authorize`, `exchangeAuthorizationCode`, `exchangeRefreshToken`, `verifyAccessToken`, `revokeToken`) plus the `handleLogin` callback used by the login page. Also holds `SqliteClientsStore` for dynamic client registration. |
| `src/sqlite-store.ts` | SQLite schema + CRUD for clients, codes, pending auth, access tokens, refresh tokens. Also the periodic `cleanup()` used for expired-row sweeping. |
| `src/login-page.ts` | Inline HTML template for the login page. |
| `src/types.ts` | `OAuthConfig` and the stored-row interfaces. |
| `package.json` | esbuild bundle target → `dist/index.js`. |

## Stack & conventions

- TypeScript, ESM, Node 20+
- [`@modelcontextprotocol/sdk`](https://www.npmjs.com/package/@modelcontextprotocol/sdk) — we implement its provider/store interfaces, don't invent our own
- `better-sqlite3` in WAL mode, synchronous API
- [`express-rate-limit`](https://www.npmjs.com/package/express-rate-limit) for brute-force protection
- `timingSafeEqual` for credential comparison — never `===` on secrets
- Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`)
- No emojis in code, docs, or commit messages

## Security-critical invariants

These are non-negotiable. If a change touches any of them, double-check.

- **PKCE** is always verified on code exchange (`challengeForAuthorizationCode` returns the stored challenge, SDK enforces the match).
- **Authorization codes** are single-use — `exchangeAuthorizationCode` deletes the row before issuing tokens.
- **Refresh tokens** rotate on every exchange — the old one is deleted.
- **Login success** is defined as a 3xx redirect. The rate limiter's `requestWasSuccessful` hook MUST keep treating 200 (re-rendered form on bad credentials) as a failure, or the limiter silently stops working.
- **Usernames in logs** are sanitized (`/[^\w.@-]/g → '?'`) before hitting stderr — do NOT `console.error` raw user input.
- Consumers MUST call `app.set('trust proxy', 1)` when behind a reverse proxy. The library's rate limiters key on `req.ip`; without `trust proxy` every request looks like `127.0.0.1` and the limiter either locks everyone out together or fails open. The README warns about this — keep the warning.

## Running locally

There is no local "server" — this is a library. To exercise it, run one of the consumer servers ([`time-mcp`](https://github.com/philippgerard/time-mcp), etc.) and point its `file:` dep at your working copy:

```bash
npm install
npm run build   # produces dist/index.js for consumers

# in a consumer repo:
# package.json: "mcp-oauth": "file:/absolute/path/to/this/checkout"
npm install
npm run build
npm start
```

After any change here, rebuild `mcp-oauth` AND re-run `npm install` in each consumer so npm picks up the new `dist/`.

## Before you commit

- `npm run build` must succeed
- If you change the schema in `sqlite-store.ts`, make it additive — existing `oauth.db` files in production must keep working
- Do not commit `dist/`, `node_modules/`, or any `.db` files

## Things to avoid

- **Don't log secrets** — access tokens, refresh tokens, passwords, PKCE challenges all stay out of stderr.
- **Don't skip the sanitization** of logged user input (see above).
- **Don't weaken rate limits** — if they're tripping in normal use, fix the consumer's `trust proxy` config first.
- **Don't add scopes/permissions** without a concrete use case — the current model (empty scopes, uniform access) is intentional.
- **Don't switch to an in-memory store** as a "simpler" default — persistence across restarts is load-bearing for MCP clients that hold long-lived refresh tokens.
- **Don't break the `OAuthServerProvider` interface** — we implement it, we don't own it.

## Related repos

- [`time-mcp`](https://github.com/philippgerard/time-mcp), [`logbook-mcp`](https://github.com/philippgerard/logbook-mcp), [`caldav-mcp`](https://github.com/philippgerard/caldav-mcp), [`agent-bridge`](https://github.com/philippgerard/agent-bridge) — the four MCP servers that consume this library. Each pins it via a `file:` dep.
