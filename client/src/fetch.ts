import { SyHeaders } from './headers.js';
import { SyRequest, type SyRequestInit } from './request.js';
import { SyResponse } from './response.js';
import { BlindSocketTunnel } from './tunnel.js';
import { TlsRunner } from './tls.js';
import {
  ChunkBufferReader,
  parseHttpResponseHeaders,
  serializeHttpRequest,
  checkResponseSizeLimit,
} from './http.js';
import {
  SyfetchConfigurationError,
  HttpProtocolError,
  SyfetchResponseSizeLimitError,
} from './errors.js';
import { validateProxyPrivacy } from './privacy.js';
import { initWasm, initWasmSync, ensureWasmInitialized } from './wasm-loader.js';

let defaultProxyUrl: string | null = null;
let defaultToken: string | null = null;
let originalFetch: typeof globalThis.fetch | null = null;

/**
 * Configure default proxy URL for all subsequent syfetch calls.
 */
export function setDefaultProxyUrl(url: string | null): void {
  defaultProxyUrl = url;
}

/**
 * Get current default proxy URL.
 */
export function getDefaultProxyUrl(): string | null {
  return defaultProxyUrl;
}

/**
 * Configure default auth token for all subsequent syfetch calls.
 */
export function setDefaultToken(token: string | null): void {
  defaultToken = token;
}

/**
 * Resolves the proxy URL from request options, global defaults, or environment variables.
 * Strictly throws SyfetchConfigurationError if no proxy URL is found.
 */
export function resolveProxyUrl(optionsProxy?: string): string {
  const proxy =
    optionsProxy ||
    defaultProxyUrl ||
    (typeof globalThis !== 'undefined' && (globalThis as any).SYFETCH_URL) ||
    (typeof process !== 'undefined' && process.env?.SYFETCH_URL);

  if (!proxy || typeof proxy !== 'string' || proxy.trim() === '') {
    throw new SyfetchConfigurationError(
      'syfetch: No proxy URL provided. You must specify a proxy URL via request options ' +
        '({ proxy: "ws://localhost:8080/ws" }), syfetch.setDefaultProxyUrl("ws://..."), or globalThis.SYFETCH_URL.'
    );
  }

  return proxy.trim();
}

/**
 * Privacy-preserving fetch client with WASM TLS 1.3 encryption over a blind proxy relay.
 */
export async function syfetch(
  input: string | URL | SyRequest | Request,
  init?: SyRequestInit
): Promise<SyResponse> {
  const req = new SyRequest(input as any, init);
  const targetUrl = new URL(req.url);

  if (targetUrl.protocol !== 'https:' && targetUrl.protocol !== 'http:') {
    throw new TypeError(`syfetch: Unsupported URL scheme '${targetUrl.protocol}'. Only https: and http: are supported.`);
  }

  const isHttps = targetUrl.protocol === 'https:';
  const targetHost = targetUrl.hostname;
  const targetPort = targetUrl.port ? parseInt(targetUrl.port, 10) : (isHttps ? 443 : 80);

  const proxyUrl = resolveProxyUrl(req.proxy);
  const token = req.token || defaultToken || undefined;

  // Validate proxy transparency metadata (/privacy binary hash and source code URL)
  await validateProxyPrivacy(proxyUrl);

  const tunnel = new BlindSocketTunnel({
    proxyUrl,
    targetHost,
    targetPort,
    token,
    connectTimeoutMs: req.timeout ?? 15000,
  });

  try {
    await tunnel.connect();
  } catch (err: any) {
    tunnel.close();
    throw err;
  }

  let tlsRunner: TlsRunner | null = null;

  if (isHttps) {
    tlsRunner = new TlsRunner(tunnel, {
      hostname: targetHost,
      handshakeTimeoutMs: req.timeout ?? 15000,
    });

    try {
      await tlsRunner.handshake();
    } catch (err: any) {
      tlsRunner.close();
      throw err;
    }
  }

  const tlsVersion = tlsRunner?.protocolVersion;
  const cipherSuite = tlsRunner?.cipherSuite;
  const alpn = tlsRunner?.negotiatedAlpn;

  const reqBytes = serializeHttpRequest(req.method, targetUrl, req.headers, req.body);

  if (tlsRunner) {
    await tlsRunner.writePlaintext(reqBytes);
  } else {
    await tunnel.send(reqBytes);
  }

  // Read response headers using ChunkBufferReader to eliminate O(N^2) copying
  const chunkReader = new ChunkBufferReader();
  let headerEndIdx = -1;

  while (headerEndIdx === -1) {
    const chunk = tlsRunner
      ? await tlsRunner.readPlaintextChunk()
      : await tunnel.readNext();

    if (!chunk) {
      if (tlsRunner) tlsRunner.close();
      else tunnel.close();
      throw new HttpProtocolError('Server closed connection before sending complete HTTP response headers');
    }

    chunkReader.append(chunk);
    headerEndIdx = chunkReader.findHeaderEnd();
  }

  const headerBytes = chunkReader.consumeBytes(headerEndIdx);
  const { httpVersion, status, statusText, headers } = parseHttpResponseHeaders(headerBytes);

  const contentLengthHeader = headers.get('content-length');
  const transferEncodingHeader = headers.get('transfer-encoding');
  const isChunked = transferEncodingHeader?.toLowerCase().includes('chunked') ?? false;
  const hasContentLength = contentLengthHeader !== null && !isNaN(parseInt(contentLengthHeader, 10));
  const contentLength = hasContentLength ? parseInt(contentLengthHeader!, 10) : -1;
  const maxResponseSize = req.maxResponseSize;

  let totalBytesStreamed = 0;

  // Build streaming body with true ReadableStream
  const bodyStream = new ReadableStream<any>({
    async start(controller) {
      try {
        if (isChunked) {
          // Chunked transfer decoding over chunkReader
          while (true) {
            let lineEndIdx = chunkReader.findLineEnd();
            while (lineEndIdx === -1) {
              const chunk = tlsRunner
                ? await tlsRunner.readPlaintextChunk()
                : await tunnel.readNext();
              if (!chunk) throw new HttpProtocolError('Unexpected EOF in chunked transfer header');
              chunkReader.append(chunk);
              lineEndIdx = chunkReader.findLineEnd();
            }

            const sizeLineBytes = chunkReader.consumeBytes(lineEndIdx);
            const sizeLineStr = new TextDecoder('latin1').decode(sizeLineBytes).trim();
            const chunkSize = parseInt(sizeLineStr.split(';')[0].trim(), 16);

            if (isNaN(chunkSize)) {
              throw new HttpProtocolError(`Invalid chunk size in chunked transfer: "${sizeLineStr}"`);
            }

            if (chunkSize === 0) {
              // Read trailer headers and trailing CRLF
              let trailerEnd = chunkReader.findHeaderEnd();
              if (trailerEnd === -1 && chunkReader.findLineEnd() !== -1) {
                chunkReader.consumeBytes(chunkReader.findLineEnd());
              }
              break;
            }

            // Read chunkSize data bytes + 2 CRLF bytes
            while (chunkReader.length < chunkSize + 2) {
              const chunk = tlsRunner
                ? await tlsRunner.readPlaintextChunk()
                : await tunnel.readNext();
              if (!chunk) throw new HttpProtocolError('Unexpected EOF inside chunk data');
              chunkReader.append(chunk);
            }

            const data = chunkReader.consumeBytes(chunkSize);
            chunkReader.consumeBytes(2); // Consume trailing \r\n

            totalBytesStreamed += data.byteLength;
            checkResponseSizeLimit(totalBytesStreamed, maxResponseSize);
            controller.enqueue(data);
          }
        } else if (hasContentLength) {
          // Content-Length framing
          let remaining = contentLength;
          while (remaining > 0) {
            if (chunkReader.length > 0) {
              const toConsume = Math.min(chunkReader.length, remaining);
              const data = chunkReader.consumeBytes(toConsume);
              remaining -= toConsume;
              totalBytesStreamed += data.byteLength;
              checkResponseSizeLimit(totalBytesStreamed, maxResponseSize);
              controller.enqueue(data);
            } else {
              const chunk = tlsRunner
                ? await tlsRunner.readPlaintextChunk()
                : await tunnel.readNext();
              if (!chunk) {
                if (remaining > 0) {
                  throw new HttpProtocolError(`Premature EOF: expected ${contentLength} bytes, received ${contentLength - remaining}`);
                }
                break;
              }
              chunkReader.append(chunk);
            }
          }
        } else {
          // Read until connection close / EOF
          if (chunkReader.length > 0) {
            const data = chunkReader.consumeAll();
            totalBytesStreamed += data.byteLength;
            checkResponseSizeLimit(totalBytesStreamed, maxResponseSize);
            controller.enqueue(data);
          }

          while (true) {
            const chunk = tlsRunner
              ? await tlsRunner.readPlaintextChunk()
              : await tunnel.readNext();
            if (!chunk) break;
            totalBytesStreamed += chunk.byteLength;
            checkResponseSizeLimit(totalBytesStreamed, maxResponseSize);
            controller.enqueue(chunk);
          }
        }

        controller.close();
      } catch (err) {
        controller.error(err);
      } finally {
        if (tlsRunner) tlsRunner.close();
        else tunnel.close();
      }
    },
    cancel() {
      if (tlsRunner) tlsRunner.close();
      else tunnel.close();
    },
  });

  return new SyResponse(bodyStream as any, {
    status,
    statusText,
    headers,
    url: targetUrl.toString(),
    tlsVersion,
    cipherSuite,
    alpn,
  });
}

/**
 * Replaces the global fetch with syfetch.
 */
export function patchGlobalFetch(): void {
  if (typeof globalThis !== 'undefined') {
    if (!originalFetch) {
      originalFetch = globalThis.fetch;
    }
    (globalThis as any).fetch = syfetch;
  }
}

/**
 * Restores the original global fetch.
 */
export function unpatchGlobalFetch(): void {
  if (typeof globalThis !== 'undefined' && originalFetch) {
    globalThis.fetch = originalFetch;
    originalFetch = null;
  }
}

syfetch.setDefaultProxyUrl = setDefaultProxyUrl;
syfetch.getDefaultProxyUrl = getDefaultProxyUrl;
syfetch.setDefaultToken = setDefaultToken;
syfetch.patchGlobalFetch = patchGlobalFetch;
syfetch.unpatchGlobalFetch = unpatchGlobalFetch;
syfetch.initWasm = initWasm;
syfetch.initWasmSync = initWasmSync;
syfetch.ensureWasmInitialized = ensureWasmInitialized;
