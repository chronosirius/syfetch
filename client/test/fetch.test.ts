import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as http from 'http';
import {
  syfetch,
  setDefaultProxyUrl,
  getDefaultProxyUrl,
  patchGlobalFetch,
  unpatchGlobalFetch,
  clearProxyValidationCache,
  SyfetchConfigurationError,
  SyfetchResponseSizeLimitError,
} from '../src/index.js';
import { createMockProxyServer, type MockProxyInstance } from './mock_proxy_helper.js';

describe('syfetch Client Library', () => {
  const originalEnv = process.env.SYFETCH_URL;
  const originalGlobal = (globalThis as any).SYFETCH_URL;

  beforeEach(() => {
    clearProxyValidationCache();
    setDefaultProxyUrl(null);
    delete process.env.SYFETCH_URL;
    delete (globalThis as any).SYFETCH_URL;
  });

  afterEach(() => {
    clearProxyValidationCache();
    setDefaultProxyUrl(null);
    if (originalEnv !== undefined) process.env.SYFETCH_URL = originalEnv;
    else delete process.env.SYFETCH_URL;
    if (originalGlobal !== undefined) (globalThis as any).SYFETCH_URL = originalGlobal;
    else delete (globalThis as any).SYFETCH_URL;
    unpatchGlobalFetch();
  });

  describe('Proxy URL Configuration & Error Handling', () => {
    it('strictly throws SyfetchConfigurationError when no proxy URL is provided', async () => {
      await expect(syfetch('https://example.com/api/test')).rejects.toThrow(SyfetchConfigurationError);
      await expect(syfetch('https://example.com/api/test')).rejects.toThrow(/No proxy URL provided/);
    });

    it('resolves proxy URL from setDefaultProxyUrl', () => {
      setDefaultProxyUrl('ws://localhost:9999/ws');
      expect(getDefaultProxyUrl()).toBe('ws://localhost:9999/ws');
    });

    it('resolves proxy URL from globalThis.SYFETCH_URL', async () => {
      (globalThis as any).SYFETCH_URL = 'ws://127.0.0.1:8080/ws';
      await expect(syfetch('http://example.com')).rejects.not.toThrow(SyfetchConfigurationError);
    });

    it('resolves proxy URL from process.env.SYFETCH_URL', async () => {
      process.env.SYFETCH_URL = 'ws://127.0.0.1:8080/ws';
      await expect(syfetch('http://example.com')).rejects.not.toThrow(SyfetchConfigurationError);
    });
  });

  describe('Global Fetch Patching', () => {
    it('patches and unpatches global fetch cleanly', () => {
      const orig = globalThis.fetch;
      patchGlobalFetch();
      expect(globalThis.fetch).toBe(syfetch);

      unpatchGlobalFetch();
      expect(globalThis.fetch).toBe(orig);
    });
  });

  describe('End-to-End Relay via Local Mock Proxy', () => {
    let httpServer: http.Server;
    let mockProxy: MockProxyInstance;
    let httpPort: number;

    beforeEach(async () => {
      // 1. Target HTTP server
      httpServer = http.createServer((req, res) => {
        if (req.url === '/hello') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'X-Custom-Header': 'SyfetchTest' });
          res.end(JSON.stringify({ greeting: 'Hello from Syfetch Target!', method: req.method }));
        } else if (req.url === '/chunked') {
          res.writeHead(200, { 'Content-Type': 'text/plain', 'Transfer-Encoding': 'chunked' });
          res.write('chunk-1 ');
          setTimeout(() => {
            res.write('chunk-2 ');
            setTimeout(() => {
              res.end('chunk-3');
            }, 20);
          }, 20);
        } else if (req.url === '/large') {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': '1000' });
          res.end(Buffer.alloc(1000, 0x41)); // 1000 'A's
        } else {
          res.writeHead(404);
          res.end('Not Found');
        }
      });

      await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', () => resolve()));
      httpPort = (httpServer.address() as any).port;

      // 2. Blind WebSocket Relay Server with /privacy metadata
      mockProxy = await createMockProxyServer();
    });

    afterEach(async () => {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      await mockProxy.close();
    });

    it('performs HTTP GET request over WebSocket relay and parses JSON response', async () => {
      const proxyUrl = mockProxy.url;
      const res = await syfetch(`http://127.0.0.1:${httpPort}/hello`, {
        proxy: proxyUrl,
      });

      expect(res.ok).toBe(true);
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toBe('application/json');
      expect(res.headers.get('x-custom-header')).toBe('SyfetchTest');

      const data = await res.json();
      expect(data.greeting).toBe('Hello from Syfetch Target!');
      expect(data.method).toBe('GET');
    });

    it('streams chunked transfer encoding response correctly', async () => {
      const proxyUrl = mockProxy.url;
      const res = await syfetch(`http://127.0.0.1:${httpPort}/chunked`, {
        proxy: proxyUrl,
      });

      expect(res.ok).toBe(true);
      const text = await res.text();
      expect(text).toBe('chunk-1 chunk-2 chunk-3');
    });

    it('enforces configurable maxResponseSize limit', async () => {
      const proxyUrl = mockProxy.url;
      const res = await syfetch(`http://127.0.0.1:${httpPort}/large`, {
        proxy: proxyUrl,
        maxResponseSize: 200, // 200 bytes limit on a 1000-byte response
      });

      expect(res.status).toBe(200);
      await expect(res.bytes()).rejects.toThrow(SyfetchResponseSizeLimitError);
    });
  });
});
