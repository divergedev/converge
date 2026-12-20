import type { CellConfig, TokenSet } from '@/src/types/cell';

export interface SignInOptions {
  promptLogin?: boolean;
  maxAgeZero?: boolean;
}

export interface AuthAdapter {
  signIn(cell: CellConfig, opts?: SignInOptions): Promise<TokenSet | null>;
  stepUp(cell: CellConfig): Promise<TokenSet | null>;
  signOut(cell: CellConfig): Promise<void>;
  getValidAccessToken(cell: CellConfig, forceRefresh?: boolean): Promise<string | null>;
  getDevBypassToken(cell: CellConfig): string | null;
}

export declare const authAdapter: AuthAdapter;
