import { defineConfig } from 'tsup';

export default defineConfig([
  // 1. Library bundle: ESM (.mjs) + CJS (.cjs) + TypeScript declarations (.d.ts)
  {
    entry: ['src/index.ts'],
    format: ['esm', 'cjs'],
    dts: true,
    clean: true,
    sourcemap: true,
    splitting: false,
    outDir: 'dist',
    outExtension({ format }) {
      return {
        js: format === 'cjs' ? '.cjs' : '.mjs',
      };
    },
  },
  // 2. Standalone browser bundle (IIFE with window.syfetch, window.SyHeaders, window.SyResponse, window.SyRequest)
  {
    entry: {
      'syfetch.browser': 'src/index.ts',
      'syfetch.standalone': 'src/index.ts',
    },
    format: ['iife'],
    globalName: 'syfetchBundle',
    footer: {
      js: `if (typeof window !== "undefined") {
  if (typeof syfetchBundle !== "undefined") {
    Object.assign(window, syfetchBundle);
    window.syfetch = syfetchBundle.syfetch || syfetchBundle.default;
    window.SyHeaders = syfetchBundle.SyHeaders;
    window.SyResponse = syfetchBundle.SyResponse;
    window.SyRequest = syfetchBundle.SyRequest;
  }
}
if (typeof globalThis !== "undefined") {
  if (typeof syfetchBundle !== "undefined") {
    Object.assign(globalThis, syfetchBundle);
    globalThis.syfetch = syfetchBundle.syfetch || syfetchBundle.default;
    globalThis.SyHeaders = syfetchBundle.SyHeaders;
    globalThis.SyResponse = syfetchBundle.SyResponse;
    globalThis.SyRequest = syfetchBundle.SyRequest;
  }
}`,
    },
    dts: false,
    sourcemap: true,
    outDir: 'dist',
    outExtension() {
      return {
        js: '.js',
      };
    },
  },
]);
