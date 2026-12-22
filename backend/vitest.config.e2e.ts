import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { tsconfigPaths: true },
  test: {
    globals: true,
    root: './',
    include: ['**/*.e2e-spec.ts'],
    // Loads .env.test and aborts unless DATABASE_URL names a *_test database.
    setupFiles: ['./test/setup-e2e.ts'],
    // Test files share one database: run them one at a time.
    fileParallelism: false,
    // Argon2 hashing makes registration and login deliberately slow.
    testTimeout: 15_000,
    hookTimeout: 30_000,
  },
});
