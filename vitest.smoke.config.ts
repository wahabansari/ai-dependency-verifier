import { defineConfig } from 'vitest/config';

// Smoke tests use the REAL network and the BUILT package (npm pack + clean install).
export default defineConfig({
  test: {
    include: ['tests/smoke/**/*.test.ts'],
    testTimeout: 240_000,
    hookTimeout: 240_000,
    fileParallelism: false,
  },
});
