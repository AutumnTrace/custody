import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

// Nest relies on emitted decorator metadata for dependency injection, which
// Vite's own transform doesn't produce, so TypeScript goes through SWC here.
const nodeProject = {
  plugins: [swc.vite({ jsc: { transform: { legacyDecorator: true, decoratorMetadata: true }, target: 'es2023' } })],
  resolve: { conditions: ['source'] },
  ssr: { resolve: { conditions: ['source'], externalConditions: ['source'] } },
};

export default defineConfig({
  test: {
    projects: [
      {
        ...nodeProject,
        test: {
          name: 'unit',
          environment: 'node',
          include: ['packages/*/src/**/*.test.ts', 'apps/{ingest,detector,console}/src/**/*.test.ts'],
          exclude: ['**/*.it.test.ts', '**/node_modules/**'],
        },
      },
      {
        ...nodeProject,
        test: {
          name: 'integration',
          environment: 'node',
          include: ['tests/**/*.it.test.ts'],
          testTimeout: 60_000,
          hookTimeout: 120_000,
          fileParallelism: false,
        },
      },
    ],
  },
});
