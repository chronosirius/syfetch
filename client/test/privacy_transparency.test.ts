import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  syfetch,
  validateProxyPrivacy,
  clearProxyValidationCache,
  ProxyConnectionError,
} from '../src/index.js';
import { createMockProxyServer, type MockProxyInstance } from './mock_proxy_helper.js';

describe('Proxy Transparency & Privacy Metadata Validation', () => {
  let proxy: MockProxyInstance | null = null;
  let consoleErrorSpy: any;

  beforeEach(() => {
    clearProxyValidationCache();
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(async () => {
    consoleErrorSpy.mockRestore();
    clearProxyValidationCache();
    if (proxy) {
      await proxy.close();
      proxy = null;
    }
  });

  it('successfully validates a proxy with valid binary SHA-256 hash and source code URL', async () => {
    proxy = await createMockProxyServer({
      binarySha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef',
      sourceCodeUrl: 'https://github.com/chronosirius/syfetch',
    });

    const meta = await validateProxyPrivacy(proxy.url);
    expect(meta.binarySha256).toBe('a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef');
    expect(meta.sourceCodeUrl).toBe('https://github.com/chronosirius/syfetch');
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('blocks proxy and throws error in console when binary SHA-256 hash is missing', async () => {
    proxy = await createMockProxyServer({
      binarySha256: null,
      sourceCodeUrl: 'https://github.com/chronosirius/syfetch',
    });

    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(ProxyConnectionError);
    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(/missing binary SHA-256 hash/);

    expect(consoleErrorSpy).toHaveBeenCalled();
    const loggedError = consoleErrorSpy.mock.calls.flat().join(' ');
    expect(loggedError).toMatch(/missing binary SHA-256 hash/);
  });

  it('blocks proxy and throws error in console when source code URL is missing', async () => {
    proxy = await createMockProxyServer({
      binarySha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef',
      sourceCodeUrl: null,
    });

    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(ProxyConnectionError);
    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(/missing source code URL/);

    expect(consoleErrorSpy).toHaveBeenCalled();
    const loggedError = consoleErrorSpy.mock.calls.flat().join(' ');
    expect(loggedError).toMatch(/missing source code URL/);
  });

  it('blocks proxy and throws error when /privacy returns non-200 HTTP error', async () => {
    proxy = await createMockProxyServer({
      privacyStatus: 500,
    });

    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(ProxyConnectionError);
    await expect(validateProxyPrivacy(proxy.url)).rejects.toThrow(/returned HTTP 500/);

    expect(consoleErrorSpy).toHaveBeenCalled();
  });

  it('blocks syfetch requests through non-compliant proxies', async () => {
    proxy = await createMockProxyServer({
      binarySha256: null,
    });

    await expect(
      syfetch('https://example.com/test', {
        proxy: proxy.url,
      })
    ).rejects.toThrow(ProxyConnectionError);

    expect(consoleErrorSpy).toHaveBeenCalled();
  });
});
