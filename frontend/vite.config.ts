import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// Dev server proxies the API + websockets to the FastAPI backend (stackhull web).
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8800',
      '/ws': { target: 'ws://127.0.0.1:8800', ws: true },
    },
  },
  test: {
    // unit tests live in src/ — keep vitest out of e2e/ (those are Playwright *.spec.ts)
    include: ['src/**/*.{test,spec}.{ts,tsx}'],
    environment: 'jsdom',
    globals: true,
    setupFiles: './src/test/setup.ts',
    css: false,
    testTimeout: 15_000,
    coverage: {
      provider: 'v8',
      reporter: ['text'],
      // Only source files: a bare `src/**` also matched the vendored icons' LICENSE
      // and other non-code files, which the v8 provider cannot parse.
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/**/*.test.{ts,tsx}', 'src/test/**', 'src/**/*.d.ts'],
      // Measured locally with `npm run test:coverage` (2026-12-11): statements
      // 93.76, branches 88.67, functions 90.63, lines 95.95. Each floor sits about
      // two points below its measured total so normal environment noise does not
      // fail the build; raise a floor if the total rises, never lower one.
      thresholds: { lines: 94, statements: 92, functions: 89, branches: 87 },
    },
  },
})
