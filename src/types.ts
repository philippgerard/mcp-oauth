export interface OAuthConfig {
  publicUrl: string;
  serviceName: string;
  sqlitePath: string;
  autoApprove?: boolean;
  credentials?: {
    username: string;
    password: string;
  };
  tokenExpirySeconds?: number;
  refreshTokenExpirySeconds?: number;
}

export interface StoredCode {
  code: string;
  client_id: string;
  code_challenge: string;
  redirect_uri: string;
  expires_at: number;
}

export interface StoredAccessToken {
  token: string;
  client_id: string;
  scopes: string;
  expires_at: number;
}

export interface StoredRefreshToken {
  token: string;
  client_id: string;
  scopes: string;
  expires_at: number;
}

export interface PendingAuth {
  pending_id: string;
  client_id: string;
  code_challenge: string;
  redirect_uri: string;
  state: string | null;
  expires_at: number;
}
