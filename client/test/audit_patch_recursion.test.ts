/**
 * Regression test for self-recursion through patchGlobalFetch().
 *
 * syfetch verifies the proxy's /privacy endpoint over `globalThis.fetch`. Once
 * patchGlobalFetch() replaces that with syfetch, the verification call re-enters syfetch,
 * which verifies the same proxy again. syfetch must reach its own control plane through a
 * pinned native fetch rather than whatever currently sits on globalThis.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import * as http from 'http';
import type { AddressInfo } from 'net';

vi.mock('../src/wasm-loader.js', () => ({
  initWasm: async () => ({}),
  initWasmSync: () => {},
  ensureWasmInitialized: async () => {},
  isWasmInitialized: () => true,
  TlsClientSession: class {},
}));

const { syfetch, patchGlobalFetch, unpatchGlobalFetch, setDefaultProxyUrl } = await import(
  '../src/fetch.js'
);
const { clearProxyValidationCache } = await import('../src/privacy.js');

afterEach(() => {
  unpatchGlobalFetch();
  setDefaultProxyUrl(null);
  clearProxyValidationCache();
});

describe('[AUDIT] patchGlobalFetch self-recursion', () => {
  it('PR-01 a request after patching does not re-enter syfetch through /privacy', async () => {
    let privacyHits = 0;

    const server = http.createServer((req, res) => {
      if (req.url?.startsWith('/privacy')) {
        privacyHits++;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'ok',
            binary_sha256: 'a'.repeat(64),
            source_code_url: 'https://example.test/src',
          })
        );
        return;
      }
      // Not a WebSocket endpoint: the tunnel will fail, which is fine. The point is
      // that we get here at all rather than recursing.
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;

    try {
      setDefaultProxyUrl(`ws://127.0.0.1:${port}/ws`);
      patchGlobalFetch();

      // Whatever the outcome, it must resolve or reject promptly. Before the fix this
      // recurses into syfetch and blows the stack (or deadlocks on the shared cache).
      const result = await Promise.race([
        fetch('http://target.test/').then(
          () => 'resolved',
          (e) => `rejected: ${e?.name ?? 'Error'}`
        ),
        new Promise<string>((r) => setTimeout(() => r('TIMED_OUT'), 4000)),
      ]);

      expect(result).not.toBe('TIMED_OUT');
      expect(String(result)).not.toMatch(/Maximum call stack|stack size exceeded/i);
      // The control-plane request must have gone out over the native transport exactly
      // once, not once per level of recursion.
      expect(privacyHits).toBe(1);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  }, 10000);
});
