/**
 * Security audit regression tests for `fetch()` compatibility, especially the
 * consequences of `patchGlobalFetch()` replacing the platform implementation.
 *
 * Runs offline: the WASM loader is stubbed and no tunnel is ever opened, because every
 * case here must fail (or succeed) before any network I/O happens.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';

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

// A proxy URL that is syntactically valid but never connectable, so any test that gets
// as far as dialling fails fast rather than hanging.
const DEAD_PROXY = 'ws://127.0.0.1:1/ws';

afterEach(() => {
  unpatchGlobalFetch();
  setDefaultProxyUrl(null);
});

describe('[AUDIT] patchGlobalFetch drop-in compatibility', () => {
  it('PG-01 a relative URL must resolve against the document base, not throw', async () => {
    setDefaultProxyUrl(DEAD_PROXY);
    patchGlobalFetch();
    // Every same-origin call in an existing application looks like this. Today it dies
    // with `TypeError: Invalid URL` before a request is ever attempted.
    await expect(fetch('/api/session')).rejects.not.toThrow(/Invalid URL/);
  });

  it('PG-02 a platform Request object must be accepted', async () => {
    setDefaultProxyUrl(DEAD_PROXY);
    patchGlobalFetch();
    const req = new Request('https://example.test/a');
    // Today `String(request)` yields "[object Request]" and URL parsing throws.
    await expect(fetch(req)).rejects.not.toThrow(/Invalid URL/);
  });

  it('PG-03 a URL carrying credentials must be rejected like the platform does', async () => {
    // Fetch standard: "Request cannot be constructed from a URL that includes credentials".
    await expect(
      syfetch('https://user:hunter2@example.test/', { proxy: DEAD_PROXY })
    ).rejects.toThrow(TypeError);
  });

  it('PG-04 an unsupported scheme is rejected', async () => {
    await expect(syfetch('file:///etc/passwd', { proxy: DEAD_PROXY })).rejects.toThrow(
      TypeError
    );
    await expect(syfetch('ws://example.test/', { proxy: DEAD_PROXY })).rejects.toThrow(
      TypeError
    );
  });

  it('PG-05 unpatch restores the exact original function', () => {
    const original = globalThis.fetch;
    patchGlobalFetch();
    expect(globalThis.fetch).not.toBe(original);
    unpatchGlobalFetch();
    expect(globalThis.fetch).toBe(original);
  });

  it('PG-06 patching twice then unpatching once still restores the original', () => {
    const original = globalThis.fetch;
    patchGlobalFetch();
    patchGlobalFetch();
    unpatchGlobalFetch();
    expect(globalThis.fetch).toBe(original);
  });

  it('PG-07 an explicitly unsupported redirect mode must not be silently ignored', async () => {
    // syfetch never follows redirects. An application that asked for the default
    // "follow" behaviour, or explicitly for "error", must be told rather than handed a
    // 302 it does not expect.
    await expect(
      syfetch('https://example.test/', {
        proxy: DEAD_PROXY,
        redirect: 'error',
      } as any)
    ).rejects.toThrow(/redirect/i);
  });
});

describe('[AUDIT] forbidden request headers', () => {
  const forbidden = [
    ['host', 'evil.test'],
    ['connection', 'keep-alive'],
    ['content-length', '999'],
    ['transfer-encoding', 'chunked'],
    ['upgrade', 'websocket'],
    ['keep-alive', 'timeout=5'],
  ] as const;

  for (const [name, value] of forbidden) {
    it(`FH-${name} must not be settable by the caller`, async () => {
      // These control message framing and connection lifetime. The Fetch standard makes
      // them forbidden header names precisely so a caller cannot desynchronise a parser.
      await expect(
        syfetch('https://example.test/', {
          proxy: DEAD_PROXY,
          headers: { [name]: value },
        })
      ).rejects.toThrow(TypeError);
    });
  }
});
