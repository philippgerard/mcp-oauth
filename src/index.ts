import { timingSafeEqual } from 'node:crypto';
import express from 'express';
import { rateLimit, ipKeyGenerator } from 'express-rate-limit';
import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { SqliteStore } from './sqlite-store.js';
import { SqliteOAuthProvider } from './oauth-provider.js';
import type { OAuthConfig } from './types.js';

export type { OAuthConfig } from './types.js';

export function createMcpOAuth(config: OAuthConfig): {
  router: express.RequestHandler;
  authMiddleware: express.RequestHandler;
} {
  const store = new SqliteStore(config.sqlitePath);
  const provider = new SqliteOAuthProvider(store, config);

  // Run cleanup on start and periodically
  store.cleanup();
  setInterval(() => store.cleanup(), 6 * 60 * 60 * 1000);

  // Create a wrapper router that includes SDK routes + login handler
  const wrapperRouter = express.Router();

  // SDK's auth router (handles /authorize, /token, /register, /.well-known/*)
  wrapperRouter.use(mcpAuthRouter({
    provider,
    issuerUrl: new URL(config.publicUrl),
    baseUrl: new URL(config.publicUrl),
    resourceServerUrl: new URL(config.publicUrl + '/mcp'),
    resourceName: config.serviceName,
  }));

  // Login handler (only used when autoApprove is false)
  if (!config.autoApprove) {
    wrapperRouter.use(express.urlencoded({ extended: false }));

    // Brute-force protection on /login. NOTE: this only works because the
    // consuming Express app sets `app.set('trust proxy', 1)`. Without that,
    // every request would appear to come from 127.0.0.1 (Caddy) and the
    // per-IP limiter would either lock everyone out at once or fail open.
    //
    // We treat *only* a 3xx redirect as a successful login. The handler
    // re-renders the login form with status 200 on wrong credentials, so
    // the express-rate-limit default ("<400 == success") would skip those
    // and defeat the entire limiter. Counting only 3xx as success makes
    // wrong-password attempts consume budget as intended.
    const wasSuccessfulLogin = (_req: express.Request, res: express.Response) =>
      res.statusCode >= 300 && res.statusCode < 400;

    const perIpLoginLimiter = rateLimit({
      windowMs: 15 * 60 * 1000, // 15 minutes
      max: 5,                   // 5 failed attempts per IP per window
      skipSuccessfulRequests: true,
      requestWasSuccessful: wasSuccessfulLogin,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      keyGenerator: (req) => ipKeyGenerator(req.ip ?? ''),
      message: 'Too many failed login attempts. Try again later.',
    });

    // Looser global cap so a botnet spread across many IPs still hits a wall.
    const globalLoginLimiter = rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 50,
      skipSuccessfulRequests: true,
      requestWasSuccessful: wasSuccessfulLogin,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      keyGenerator: () => 'global',
      message: 'Too many failed login attempts. Try again later.',
    });

    wrapperRouter.post('/login', perIpLoginLimiter, globalLoginLimiter, (req: express.Request, res: express.Response) => {
      const { pending_id, username, password } = req.body;
      if (!pending_id || !username || !password) {
        res.status(400).send('Missing required fields');
        return;
      }
      provider.handleLogin(pending_id, username, password, req.ip ?? 'unknown', res);
    });
  }

  // Auth middleware for MCP endpoints. Two bypasses skip the OAuth flow, and
  // BOTH require the absence of any X-Forwarded-For header: a reverse proxy
  // (Caddy/Traefik) always sets XFF when it forwards public traffic, so its
  // absence proves the request reached us directly on the private network and
  // was not tunneled in from the public internet. Public traffic therefore
  // always carries XFF and always runs the full OAuth flow.
  //
  //   1. Direct loopback caller (a local agent on the same box) — no auth.
  //   2. Direct caller on the private overlay (e.g. the lethe agent in a
  //      sibling container) carrying the shared MCP_STATIC_TOKEN. This is
  //      defence-in-depth: a leaked token is useless without a foothold on the
  //      private network, and network access is useless without the token.
  //      Unset MCP_STATIC_TOKEN disables this path entirely.
  const sdkAuth = requireBearerAuth({ verifier: provider });
  const staticToken = (process.env.MCP_STATIC_TOKEN ?? '').trim();

  const normalizePeer = (addr: string | undefined): string =>
    (addr ?? '').replace(/^::ffff:/, '');
  const isLoopbackPeer = (peer: string): boolean =>
    peer === '127.0.0.1' || peer === '::1';
  // RFC1918 (incl. the Docker overlay's 10.x) + IPv6 unique-local.
  const isPrivatePeer = (peer: string): boolean =>
    /^10\./.test(peer) ||
    /^192\.168\./.test(peer) ||
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(peer) ||
    /^f[cd][0-9a-f]{2}:/i.test(peer);
  const carriesStaticToken = (req: express.Request): boolean => {
    if (!staticToken) return false;
    const header = req.headers['authorization'];
    if (typeof header !== 'string') return false;
    const match = /^Bearer\s+(.+)$/i.exec(header.trim());
    if (!match) return false;
    const provided = Buffer.from(match[1]);
    const expected = Buffer.from(staticToken);
    // Length check first — timingSafeEqual throws on length mismatch.
    return provided.length === expected.length && timingSafeEqual(provided, expected);
  };

  const authMiddleware: express.RequestHandler = (req, res, next) => {
    if (!req.headers['x-forwarded-for']) {
      const peer = normalizePeer(req.socket.remoteAddress);
      if (isLoopbackPeer(peer)) return next();
      if (isPrivatePeer(peer) && carriesStaticToken(req)) return next();
    }
    return sdkAuth(req, res, next);
  };

  return { router: wrapperRouter, authMiddleware };
}
