import { randomBytes, randomUUID, timingSafeEqual } from 'crypto';
import type { Response } from 'express';
import type { OAuthServerProvider, AuthorizationParams } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { OAuthRegisteredClientsStore } from '@modelcontextprotocol/sdk/server/auth/clients.js';
import type { OAuthClientInformationFull, OAuthTokens, OAuthTokenRevocationRequest } from '@modelcontextprotocol/sdk/shared/auth.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { SqliteStore } from './sqlite-store.js';
import { renderLoginPage } from './login-page.js';
import type { OAuthConfig } from './types.js';

class SqliteClientsStore implements OAuthRegisteredClientsStore {
  constructor(private store: SqliteStore) {}

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    return this.store.getClient(clientId);
  }

  registerClient(client: Omit<OAuthClientInformationFull, 'client_id' | 'client_id_issued_at'>): OAuthClientInformationFull {
    const clientId = randomUUID();
    const clientSecret = randomBytes(32).toString('hex');
    const full: OAuthClientInformationFull = {
      ...client,
      client_id: clientId,
      client_secret: clientSecret,
      client_id_issued_at: Math.floor(Date.now() / 1000),
    };
    this.store.saveClient(full);
    console.error(`[oauth] Registered client: ${clientId} (${client.client_name || 'unnamed'})`);
    return full;
  }
}

export class SqliteOAuthProvider implements OAuthServerProvider {
  private _clientsStore: SqliteClientsStore;
  private store: SqliteStore;
  private config: OAuthConfig;
  private tokenExpiryMs: number;
  private refreshTokenExpirySeconds: number;

  constructor(store: SqliteStore, config: OAuthConfig) {
    this.store = store;
    this.config = config;
    this._clientsStore = new SqliteClientsStore(store);
    this.tokenExpiryMs = (config.tokenExpirySeconds ?? 86400) * 1000;
    this.refreshTokenExpirySeconds = config.refreshTokenExpirySeconds ?? 30 * 24 * 60 * 60;
  }

  get clientsStore(): OAuthRegisteredClientsStore {
    return this._clientsStore;
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    if (this.config.autoApprove) {
      // Auto-approve: generate code and redirect immediately
      const code = randomBytes(32).toString('hex');
      const expiresAt = Math.floor(Date.now() / 1000) + 300; // 5 min
      this.store.saveCode(code, client.client_id, params.codeChallenge, params.redirectUri, expiresAt);

      const redirectUrl = new URL(params.redirectUri);
      redirectUrl.searchParams.set('code', code);
      if (params.state) redirectUrl.searchParams.set('state', params.state);

      console.error(`[oauth] Auto-approved client ${client.client_id}`);
      res.redirect(redirectUrl.toString());
      return;
    }

    // Login required: store pending auth and show login page
    const pendingId = randomBytes(32).toString('hex');
    const expiresAt = Math.floor(Date.now() / 1000) + 300; // 5 min

    this.store.savePendingAuth(pendingId, client.client_id, params.codeChallenge, params.redirectUri, params.state ?? null, expiresAt);

    console.error(`[oauth] Showing login for client ${client.client_id}`);
    res.status(200).send(renderLoginPage({
      serviceName: this.config.serviceName,
      pendingId,
      clientName: client.client_name,
      redirectUri: params.redirectUri,
    }));
  }

  // Called by the /login handler (not by SDK)
  handleLogin(pendingId: string, username: string, password: string, clientIp: string, res: Response): void {
    const pendingIdShort = pendingId.slice(0, 8);
    // Sanitize username before logging — it's attacker-controlled and an
    // unescaped newline / space would let an attacker forge fake "Login FAILED
    // ip=…" lines in the journal and trick fail2ban into banning arbitrary IPs.
    const safeUser = username.replace(/[^\w.@-]/g, '?').slice(0, 64);
    const pending = this.store.getPendingAuth(pendingId);
    if (!pending) {
      console.error(`[oauth] Login REJECTED (no pending auth) ip=${clientIp} pendingId=${pendingIdShort}`);
      res.status(400).send(renderLoginPage({
        serviceName: this.config.serviceName,
        pendingId,
        error: 'Authorization request expired. Please try again.',
      }));
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    if (pending.expires_at < now) {
      this.store.deletePendingAuth(pendingId);
      console.error(`[oauth] Login REJECTED (pending auth expired) ip=${clientIp} pendingId=${pendingIdShort}`);
      res.status(400).send(renderLoginPage({
        serviceName: this.config.serviceName,
        pendingId,
        error: 'Authorization request expired. Please try again.',
      }));
      return;
    }

    // Re-fetch client so the retry page can show what's being authorized.
    const client = this.store.getClient(pending.client_id);

    // Timing-safe credential check
    const creds = this.config.credentials!;
    const usernameValid = safeEquals(username, creds.username);
    const passwordValid = safeEquals(password, creds.password);

    if (!usernameValid || !passwordValid) {
      console.error(`[oauth] Login FAILED user=${safeUser} ip=${clientIp} pendingId=${pendingIdShort}`);
      res.status(200).send(renderLoginPage({
        serviceName: this.config.serviceName,
        pendingId,
        clientName: client?.client_name,
        redirectUri: pending.redirect_uri,
        error: 'Invalid username or password.',
      }));
      return;
    }

    // Credentials valid — issue auth code
    const code = randomBytes(32).toString('hex');
    const codeExpiresAt = Math.floor(Date.now() / 1000) + 300;
    this.store.saveCode(code, pending.client_id, pending.code_challenge, pending.redirect_uri, codeExpiresAt);
    this.store.deletePendingAuth(pendingId);

    const redirectUrl = new URL(pending.redirect_uri);
    redirectUrl.searchParams.set('code', code);
    if (pending.state) redirectUrl.searchParams.set('state', pending.state);

    console.error(`[oauth] Login SUCCESS user=${safeUser} ip=${clientIp} client=${pending.client_id}`);
    res.redirect(redirectUrl.toString());
  }

  async challengeForAuthorizationCode(_client: OAuthClientInformationFull, authorizationCode: string): Promise<string> {
    const stored = this.store.getCode(authorizationCode);
    if (!stored) throw new Error('Invalid authorization code');
    return stored.code_challenge;
  }

  async exchangeAuthorizationCode(client: OAuthClientInformationFull, authorizationCode: string): Promise<OAuthTokens> {
    // Atomic: only one concurrent request can consume a given code.
    const stored = this.store.consumeCode(authorizationCode);
    if (!stored || stored.client_id !== client.client_id) {
      throw new Error('Invalid authorization code');
    }
    const now = Math.floor(Date.now() / 1000);
    if (stored.expires_at < now) {
      throw new Error('Authorization code expired');
    }

    const accessToken = randomBytes(32).toString('hex');
    const refreshToken = randomBytes(32).toString('hex');
    const expiresIn = this.config.tokenExpirySeconds ?? 86400;
    const refreshExpiresAt = now + this.refreshTokenExpirySeconds;

    this.store.saveAccessToken(accessToken, client.client_id, [], Date.now() + expiresIn * 1000);
    this.store.saveRefreshToken(refreshToken, client.client_id, [], refreshExpiresAt);

    console.error(`[oauth] Issued tokens for client ${client.client_id}`);

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: expiresIn,
      refresh_token: refreshToken,
    };
  }

  async exchangeRefreshToken(client: OAuthClientInformationFull, refreshToken: string): Promise<OAuthTokens> {
    const stored = this.store.getRefreshToken(refreshToken);
    if (!stored || stored.client_id !== client.client_id) {
      throw new Error('Invalid refresh token');
    }
    const now = Math.floor(Date.now() / 1000);
    if (stored.expires_at < now) {
      this.store.deleteRefreshToken(refreshToken);
      throw new Error('Refresh token expired');
    }

    const newAccessToken = randomBytes(32).toString('hex');
    const newRefreshToken = randomBytes(32).toString('hex');
    const expiresIn = this.config.tokenExpirySeconds ?? 86400;
    const scopes = JSON.parse(stored.scopes);
    const refreshExpiresAt = now + this.refreshTokenExpirySeconds;

    this.store.saveAccessToken(newAccessToken, client.client_id, scopes, Date.now() + expiresIn * 1000);
    this.store.saveRefreshToken(newRefreshToken, client.client_id, scopes, refreshExpiresAt);
    this.store.deleteRefreshToken(refreshToken);

    return {
      access_token: newAccessToken,
      token_type: 'Bearer',
      expires_in: expiresIn,
      refresh_token: newRefreshToken,
    };
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const stored = this.store.getAccessToken(token);
    if (!stored) {
      throw new InvalidTokenError('Invalid access token');
    }
    if (stored.expires_at < Date.now()) {
      this.store.deleteAccessToken(token);
      throw new InvalidTokenError('Access token expired');
    }
    return {
      token,
      clientId: stored.client_id,
      scopes: JSON.parse(stored.scopes),
      expiresAt: Math.floor(stored.expires_at / 1000),
    };
  }

  async revokeToken(_client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest): Promise<void> {
    this.store.deleteAccessToken(request.token);
    this.store.deleteRefreshToken(request.token);
  }
}

function safeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    // Still do the comparison to avoid timing leaks on length
    timingSafeEqual(bufA, Buffer.alloc(bufA.length));
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}
