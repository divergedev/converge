import { QueryClient } from '@tanstack/react-query';

/**
 * Strictly memory-only TanStack Query client:
 * - Zero disk persistence (no AsyncStorage persister)
 * - Always online-only (never queue mutations offline)
 * - Never retry mutations automatically
 */
export function createConvergeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        networkMode: 'online',
        staleTime: 10_000,
        gcTime: 5 * 60_000,
        retry: 1,
        refetchOnWindowFocus: false,
      },
      mutations: {
        networkMode: 'online',
        retry: 0,
      },
    },
  });
}
