import { ProxyConnectionError } from './errors.js';

export interface ProxyPrivacyMetadata {
  binarySha256: string;
  sourceCodeUrl: string;
  status?: string;
  name?: string;
  version?: string;
  description?: string;
  zeroKnowledge?: boolean;
  requiresConsentCheckmark?: boolean;
  consentCheckmarkText?: string;
}

const proxyValidationCache = new Map<string, Promise<ProxyPrivacyMetadata>>();

/**
 * Clears the cached proxy privacy validation promises. Useful in test suites.
 */
export function clearProxyValidationCache(): void {
  proxyValidationCache.clear();
}

/**
 * Derives the HTTP /privacy URL from any given proxy URL scheme (ws, wss, http, https).
 */
export function getProxyPrivacyUrl(proxyUrl: string): string {
  let urlStr = proxyUrl.trim();
  if (urlStr.startsWith('ws://')) {
    urlStr = 'http://' + urlStr.slice(5);
  } else if (urlStr.startsWith('wss://')) {
    urlStr = 'https://' + urlStr.slice(6);
  }

  try {
    const u = new URL(urlStr);
    u.pathname = '/privacy';
    u.search = '';
    u.hash = '';
    return u.toString();
  } catch {
    // If URL parsing fails, fall back to string manipulation
    const base = urlStr.split('?')[0].replace(/\/ws$|\/raw$|\/$/, '');
    return `${base}/privacy`;
  }
}

/**
 * Validates that a target proxy server provides required transparency metadata
 * via its /privacy endpoint (binary SHA-256 hash and source code URL).
 *
 * If the proxy fails verification, an error is logged to console and thrown,
 * blocking all communication through that proxy.
 */
export async function validateProxyPrivacy(proxyUrl: string): Promise<ProxyPrivacyMetadata> {
  const privacyUrl = getProxyPrivacyUrl(proxyUrl);

  if (proxyValidationCache.has(privacyUrl)) {
    return proxyValidationCache.get(privacyUrl)!;
  }

  const promise = (async (): Promise<ProxyPrivacyMetadata> => {
    try {
      const fetchFn = typeof globalThis.fetch === 'function' ? globalThis.fetch : null;
      if (!fetchFn) {
        throw new ProxyConnectionError(
          'Global fetch API is unavailable in this environment to verify proxy transparency metadata.'
        );
      }

      const res = await fetchFn(privacyUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });

      if (!res.ok) {
        const errorMsg = `[syfetch] PROXY BLOCKED: Proxy at '${proxyUrl}' returned HTTP ${res.status} ${res.statusText} on ${privacyUrl}`;
        console.error(errorMsg);
        throw new ProxyConnectionError(errorMsg);
      }

      const data = await res.json();
      const binarySha256 =
        data.binary_sha256 ||
        data.binarySha256 ||
        data.privacy?.binary_sha256 ||
        data.privacy?.binarySha256;
      const sourceCodeUrl =
        data.source_code_url ||
        data.sourceCodeUrl ||
        data.privacy?.source_code_url ||
        data.privacy?.sourceCodeUrl;

      if (!binarySha256 || typeof binarySha256 !== 'string' || binarySha256.trim() === '') {
        const errorMsg = `[syfetch] PROXY BLOCKED: Proxy at '${proxyUrl}' failed transparency validation: missing binary SHA-256 hash in /privacy response.`;
        console.error(errorMsg, { privacyUrl, response: data });
        throw new ProxyConnectionError(errorMsg);
      }

      if (!sourceCodeUrl || typeof sourceCodeUrl !== 'string' || sourceCodeUrl.trim() === '') {
        const errorMsg = `[syfetch] PROXY BLOCKED: Proxy at '${proxyUrl}' failed transparency validation: missing source code URL in /privacy response.`;
        console.error(errorMsg, { privacyUrl, response: data });
        throw new ProxyConnectionError(errorMsg);
      }

      return {
        binarySha256: binarySha256.trim(),
        sourceCodeUrl: sourceCodeUrl.trim(),
        status: data.status,
        name: data.name,
        version: data.version,
        description: data.privacy?.description || data.description,
        zeroKnowledge: data.privacy?.zeroKnowledge ?? data.zeroKnowledge,
        requiresConsentCheckmark: data.privacy?.requiresConsentCheckmark ?? data.requiresConsentCheckmark,
        consentCheckmarkText: data.privacy?.consentCheckmarkText ?? data.consentCheckmarkText,
      };
    } catch (err: any) {
      proxyValidationCache.delete(privacyUrl); // Do not cache failures permanently
      if (err instanceof ProxyConnectionError) {
        throw err;
      }
      const errorMsg = `[syfetch] PROXY BLOCKED: Failed to connect to proxy /privacy endpoint at '${privacyUrl}': ${err.message}`;
      console.error(errorMsg);
      throw new ProxyConnectionError(errorMsg);
    }
  })();

  proxyValidationCache.set(privacyUrl, promise);
  return promise;
}
