import { useColorScheme } from 'react-native';

export interface ThemeTokens {
  isDark: boolean;
  bg: string;
  surface: string;
  surfaceAlt: string;
  border: string;
  text: string;
  textMuted: string;
  primary: string;
  primaryText: string;
  danger: string;
  dangerBg: string;
  dangerText: string;
  warn: string;
  warnBg: string;
  warnText: string;
  ok: string;
  okBg: string;
  okText: string;
}

const lightTokens: ThemeTokens = {
  isDark: false,
  bg: '#f8fafc',
  surface: '#ffffff',
  surfaceAlt: '#f1f5f9',
  border: '#cbd5e1',
  text: '#0f172a',
  textMuted: '#475569',
  primary: '#1d4ed8',
  primaryText: '#ffffff',
  danger: '#b91c1c',
  dangerBg: '#fee2e2',
  dangerText: '#7f1d1d',
  warn: '#b45309',
  warnBg: '#fef3c7',
  warnText: '#78350f',
  ok: '#15803d',
  okBg: '#dcfce7',
  okText: '#14532d',
};

const darkTokens: ThemeTokens = {
  isDark: true,
  bg: '#0b1120',
  surface: '#111827',
  surfaceAlt: '#1e293b',
  border: '#334155',
  text: '#f8fafc',
  textMuted: '#94a3b8',
  primary: '#60a5fa',
  primaryText: '#0b1120',
  danger: '#f87171',
  dangerBg: '#450a0a',
  dangerText: '#fecaca',
  warn: '#fbbf24',
  warnBg: '#451a03',
  warnText: '#fde68a',
  ok: '#4ade80',
  okBg: '#052e16',
  okText: '#bbf7d0',
};

export function useTheme(): ThemeTokens {
  const scheme = useColorScheme();
  return scheme === 'dark' ? darkTokens : lightTokens;
}

export function regionBadgeColors(region: string, isDark: boolean): { bg: string; fg: string } {
  const r = region.toLowerCase();
  if (r.includes('eu')) {
    return isDark ? { bg: '#3b0764', fg: '#e9d5ff' } : { bg: '#f3e8ff', fg: '#581c87' };
  }
  if (r.includes('prd') || r.includes('prod')) {
    return isDark ? { bg: '#451a03', fg: '#fde68a' } : { bg: '#fef3c7', fg: '#78350f' };
  }
  return isDark ? { bg: '#172554', fg: '#bfdbfe' } : { bg: '#dbeafe', fg: '#1e3a8a' };
}
