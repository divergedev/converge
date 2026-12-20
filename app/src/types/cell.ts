export interface AuthDiscoveryDocument {
  issuer: string;
  mobileClientId?: string;
  cliClientId?: string;
  scopes?: string[];
  cellRegion?: string;
  displayName?: string;
  webBaseUrl?: string;
  apiBaseUrl?: string;
  redirectUri?: string;
  universalLinkHost?: string;
}

export interface CellConfig {
  id: string;
  apiBaseUrl: string;
  webBaseUrl: string;
  universalLinkHost: string;
  issuer: string;
  mobileClientId: string;
  scopes: string[];
  redirectUri: string;
  cellRegion: string;
  displayName: string;
  devBypassToken?: string;
}

export interface TokenSet {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  expiresAtMs: number;
  scope?: string;
}

export interface PairingPayload {
  apiUrl: string;
  webUrl?: string;
  region?: string;
  displayName?: string;
}
