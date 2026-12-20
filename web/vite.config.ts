import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

const studioCSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'";

const securityHeaders = {
  'Content-Security-Policy': studioCSP,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

export default defineConfig({
  plugins: [react()],
  base: './',
  build: {
    outDir: '../pkg/api/ui/dist',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: false,
  },
  preview: {
    port: 5273,
    strictPort: true,
    headers: securityHeaders,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    testTimeout: 15000,
    setupFiles: ['./src/test-setup.ts'],
    exclude: ['**/node_modules/**', '**/dist/**', 'e2e/**'],
  },
});
