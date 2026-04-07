import Database from 'better-sqlite3';
import type { OAuthClientInformationFull } from '@modelcontextprotocol/sdk/shared/auth.js';
import type { StoredCode, StoredAccessToken, StoredRefreshToken, PendingAuth } from './types.js';

export class SqliteStore {
  private db: Database.Database;

  constructor(dbPath: string) {
    this.db = new Database(dbPath);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.initTables();
  }

  private initTables() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_data TEXT NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
      );
      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_access_tokens (
        token TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        scopes TEXT NOT NULL DEFAULT '[]',
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
        token TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        scopes TEXT NOT NULL DEFAULT '[]'
      );
      CREATE TABLE IF NOT EXISTS oauth_pending_auth (
        pending_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        state TEXT,
        expires_at INTEGER NOT NULL
      );
    `);
  }

  // --- Clients ---

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    const row = this.db.prepare('SELECT client_data FROM oauth_clients WHERE client_id = ?').get(clientId) as { client_data: string } | undefined;
    if (!row) return undefined;
    return JSON.parse(row.client_data);
  }

  saveClient(client: OAuthClientInformationFull): void {
    this.db.prepare('INSERT OR REPLACE INTO oauth_clients (client_id, client_data) VALUES (?, ?)').run(client.client_id, JSON.stringify(client));
  }

  // --- Auth Codes ---

  saveCode(code: string, clientId: string, codeChallenge: string, redirectUri: string, expiresAt: number): void {
    this.db.prepare('INSERT INTO oauth_codes (code, client_id, code_challenge, redirect_uri, expires_at) VALUES (?, ?, ?, ?, ?)').run(code, clientId, codeChallenge, redirectUri, expiresAt);
  }

  getCode(code: string): StoredCode | undefined {
    const row = this.db.prepare('SELECT * FROM oauth_codes WHERE code = ?').get(code) as StoredCode | undefined;
    return row;
  }

  deleteCode(code: string): void {
    this.db.prepare('DELETE FROM oauth_codes WHERE code = ?').run(code);
  }

  // --- Access Tokens ---

  saveAccessToken(token: string, clientId: string, scopes: string[], expiresAt: number): void {
    this.db.prepare('INSERT INTO oauth_access_tokens (token, client_id, scopes, expires_at) VALUES (?, ?, ?, ?)').run(token, clientId, JSON.stringify(scopes), expiresAt);
  }

  getAccessToken(token: string): StoredAccessToken | undefined {
    return this.db.prepare('SELECT * FROM oauth_access_tokens WHERE token = ?').get(token) as StoredAccessToken | undefined;
  }

  deleteAccessToken(token: string): void {
    this.db.prepare('DELETE FROM oauth_access_tokens WHERE token = ?').run(token);
  }

  // --- Refresh Tokens ---

  saveRefreshToken(token: string, clientId: string, scopes: string[]): void {
    this.db.prepare('INSERT INTO oauth_refresh_tokens (token, client_id, scopes) VALUES (?, ?, ?)').run(token, clientId, JSON.stringify(scopes));
  }

  getRefreshToken(token: string): StoredRefreshToken | undefined {
    return this.db.prepare('SELECT * FROM oauth_refresh_tokens WHERE token = ?').get(token) as StoredRefreshToken | undefined;
  }

  deleteRefreshToken(token: string): void {
    this.db.prepare('DELETE FROM oauth_refresh_tokens WHERE token = ?').run(token);
  }

  // --- Pending Auth ---

  savePendingAuth(pendingId: string, clientId: string, codeChallenge: string, redirectUri: string, state: string | null, expiresAt: number): void {
    this.db.prepare('INSERT INTO oauth_pending_auth (pending_id, client_id, code_challenge, redirect_uri, state, expires_at) VALUES (?, ?, ?, ?, ?, ?)').run(pendingId, clientId, codeChallenge, redirectUri, state, expiresAt);
  }

  getPendingAuth(pendingId: string): PendingAuth | undefined {
    return this.db.prepare('SELECT * FROM oauth_pending_auth WHERE pending_id = ?').get(pendingId) as PendingAuth | undefined;
  }

  deletePendingAuth(pendingId: string): void {
    this.db.prepare('DELETE FROM oauth_pending_auth WHERE pending_id = ?').run(pendingId);
  }

  // --- Cleanup ---

  cleanup(): void {
    const now = Date.now();
    const nowSeconds = Math.floor(now / 1000);
    this.db.prepare('DELETE FROM oauth_codes WHERE expires_at < ?').run(nowSeconds);
    this.db.prepare('DELETE FROM oauth_access_tokens WHERE expires_at < ?').run(now);
    this.db.prepare('DELETE FROM oauth_pending_auth WHERE expires_at < ?').run(nowSeconds);
    // Clean old clients with no active tokens (older than 90 days)
    const ninetyDaysAgo = nowSeconds - 90 * 24 * 60 * 60;
    this.db.prepare(`
      DELETE FROM oauth_clients WHERE created_at < ?
      AND client_id NOT IN (SELECT DISTINCT client_id FROM oauth_access_tokens)
      AND client_id NOT IN (SELECT DISTINCT client_id FROM oauth_refresh_tokens)
    `).run(ninetyDaysAgo);
  }
}
