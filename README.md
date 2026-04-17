# mcp-oauth

A small, opinionated OAuth 2.1 provider for self-hosted [Model Context Protocol](https://modelcontextprotocol.io) servers. It plugs into `@modelcontextprotocol/sdk`'s `OAuthServerProvider` interface and gives you:

- The full auth flow wired up: `/authorize`, `/token`, `/register`, `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`.
- **Dynamic client registration** (per the MCP spec), so MCP clients like Claude Desktop or ChatGPT connectors can register themselves.
- **PKCE** enforcement (`code_challenge` is stored with the authorization code and verified on exchange).
- **SQLite-backed persistence** for clients, codes, pending auth, access tokens, and refresh tokens — survives restarts, single-file deployment.
- **Login page** with single-user username/password (timing-safe comparison), or `autoApprove: true` for trusted deployments.
- **Bearer-token middleware** ready to drop in front of `/mcp`.
- **Brute-force protection**: per-IP rate limiter (5 failed logins / 15 min) plus a global limiter (50 / 15 min) so distributed attacks still hit a wall. Counts only 3xx redirects as successful logins so wrong-password attempts actually consume budget.
- **Log-injection safe**: usernames are sanitized before reaching stderr, so fail2ban-style log parsers can't be tricked by attacker-controlled newlines.
- Periodic cleanup of expired codes, pending auth, and access tokens (on start and every 6h).

This is the library behind [`time-mcp`](https://github.com/philippgerard/time-mcp), [`logbook-mcp`](https://github.com/philippgerard/logbook-mcp), [`caldav-mcp`](https://github.com/philippgerard/caldav-mcp), and [`agent-bridge`](https://github.com/philippgerard/agent-bridge) — each of those has a full systemd + Caddy deployment walkthrough in its README.

## Install

Consumed as a local `file:` dependency. Clone once per host, then reference it from each server's `package.json`:

```bash
git clone https://github.com/philippgerard/mcp-oauth.git /opt/shared/mcp-oauth
cd /opt/shared/mcp-oauth
npm install
npm run build   # bundles src/index.ts -> dist/index.js
```

```jsonc
// in the consuming server's package.json
{
  "dependencies": {
    "mcp-oauth": "file:/opt/shared/mcp-oauth"
  }
}
```

Rebuild `mcp-oauth` whenever you update it, and re-run `npm install` in each consumer so npm picks up the new build output.

## Usage

```ts
import express from 'express';
import { createMcpOAuth } from 'mcp-oauth';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

const app = express();
app.set('trust proxy', 1); // REQUIRED — rate limiters key on req.ip

const { router, authMiddleware } = createMcpOAuth({
  publicUrl: process.env.PUBLIC_URL!,      // e.g. "https://time.example.com"
  serviceName: 'My MCP Service',            // shown on the login page
  sqlitePath: '/var/lib/my-mcp/oauth.db',
  credentials: {
    username: process.env.MCP_AUTH_USERNAME!,
    password: process.env.MCP_AUTH_PASSWORD!,
  },
  // autoApprove: true,                     // skip login page — trusted deploys only
  // tokenExpirySeconds: 86400,             // default: 1 day
});

app.use(router);

app.post('/mcp', authMiddleware, async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  const server = createMyMcpServer();
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
  await server.close();
});

app.listen(8096, '127.0.0.1');
```

`app.set('trust proxy', 1)` is **not optional** if you are behind a reverse proxy: without it, every request looks like it came from `127.0.0.1` (the proxy), and the per-IP limiter either locks everyone out at once or never trips.

The server should bind to `127.0.0.1` and let a TLS-terminating reverse proxy (Caddy, nginx, …) publish it. A minimal Caddy block that works with this library:

```caddyfile
mcp.example.com {
    reverse_proxy 127.0.0.1:8096
}
```

`publicUrl` in the config must match the hostname Caddy serves — it is used verbatim as the OAuth issuer URL, and MCP clients will reject a mismatch.

## Config

```ts
interface OAuthConfig {
  publicUrl: string;                // OAuth issuer URL — must match the URL clients reach you at
  serviceName: string;              // Display name on the login page
  sqlitePath: string;               // Path to the SQLite file (will be created)
  autoApprove?: boolean;            // Skip login page and issue codes immediately
  credentials?: { username; password }; // Required unless autoApprove
  tokenExpirySeconds?: number;      // Access token TTL, default 86400 (1 day)
  refreshTokenExpirySeconds?: number;
}
```

## What gets stored

Single SQLite file with tables for:
- `clients` — dynamically registered MCP clients
- `codes` — short-lived (5 min) authorization codes bound to PKCE challenge
- `pending_auth` — short-lived state between `/authorize` and the login POST
- `access_tokens` — bearer tokens with per-token expiry
- `refresh_tokens` — rotated on every refresh

All expiry is enforced on read; a background job additionally sweeps expired rows every 6 hours.

## Scope

This library is deliberately minimal: one-user, one-password, SQLite-only, no admin UI, no multi-tenant flows. If you need more, swap in a real IdP.
