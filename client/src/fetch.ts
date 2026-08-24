import { SyHeaders } from './headers.js';
import { SyRequest, type SyRequestInit } from './request.js';
import { SyResponse } from './response.js';
import { BlindSocketTunnel } from './tunnel.js';
import { TlsRunner } from './tls.js';
import {
  ChunkBufferReader,
  parseHttpResponseHeaders,
  determineBodyFraming,
  eofTerminatedBodyIsComplete,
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

/** Largest response header block accepted before a hostile server is cut off. */
export const MAX_RESPONSE_HEADER_BYTES = 256 * 1024;

/** Default ceiling on a decoded response body when the caller sets no maxResponseSize. */
export const DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024 * 1024;

class SyfetchAbortError extends Error {
  constructor(message = 'The operation was aborted.') {
    super(message);
    this.name = 'AbortError';
  }
}

function throwIfAborted(signal: AbortSignal | null | undefined): void {
  if (signal?.aborted) {
    throw (signal as any).reason instanceof Error
      ? (signal as any).reason
      : new SyfetchAbortError();
  }
}

/** Resolves relative URLs the way the platform would, when a document base exists. */
function defaultBaseUrl(): string | undefined {
  const loc = (globalThis as any).location;
  return typeof loc?.href === 'string' ? loc.href : undefined;
}

/**
 * Races a read against the abort signal so a cancelled request stops waiting on the
 * network immediately instead of running to its own timeout.
 */
function withAbort<T>(promise: Promise<T>, signal: AbortSignal | null): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new SyfetchAbortError());
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new SyfetchAbortError());
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener('abort', onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener('abort', onAbort);
        reject(e);
      }
    );
  });
}

/**
 * Privacy-preserving fetch client with WASM TLS 1.3 encryption over a blind proxy relay.
 */
export async function syfetch(
  input: string | URL | SyRequest | Request,
  init?: SyRequestInit
): Promise<SyResponse> {
  const req = new SyRequest(input as any, init);

  const signal = req.signal ?? null;
  throwIfAborted(signal);

  let targetUrl: URL;
  try {
    targetUrl = new URL(req.url, defaultBaseUrl());
  } catch {
    throw new TypeError(`syfetch: Failed to parse URL from ${req.url}`);
  }

  if (targetUrl.protocol !== 'https:' && targetUrl.protocol !== 'http:') {
    throw new TypeError(`syfetch: Unsupported URL scheme '${targetUrl.protocol}'. Only https: and http: are supported.`);
  }

  // The Fetch standard rejects URLs carrying credentials rather than quietly dropping
  // them, because a caller who wrote them expects them to be sent.
  if (targetUrl.username !== '' || targetUrl.password !== '') {
    throw new TypeError(
      'syfetch: Request cannot be constructed from a URL that includes credentials. ' +
        'Use an Authorization header instead.'
    );
  }

  // Redirects are never followed. A caller who asked for "follow" (the default) or
  // "error" would silently get different behaviour, so say so instead.
  const redirectMode = (init as any)?.redirect;
  if (redirectMode !== undefined && redirectMode !== 'manual') {
    throw new TypeError(
      `syfetch: redirect: '${redirectMode}' is not supported; syfetch never follows ` +
        `redirects and returns the 3xx response as-is. Pass redirect: 'manual' to ` +
        `acknowledge this and handle Location yourself.`
    );
  }

  const isHttps = targetUrl.protocol === 'https:';
  const targetHost = targetUrl.hostname;
  const targetPort = targetUrl.port ? parseInt(targetUrl.port, 10) : (isHttps ? 443 : 80);

  const proxyUrl = resolveProxyUrl(req.proxy);
  const token = req.token || defaultToken || undefined;

  // Serialise the request before touching the network. A rejected method or a forbidden
  // header is a caller error, and reporting it should not depend on a proxy being
  // reachable, nor should it open a tunnel that is then abandoned.
  const reqBytes = serializeHttpRequest(req.method, targetUrl, req.headers, req.body);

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

  if (tlsRunner) {
    await tlsRunner.writePlaintext(reqBytes);
  } else {
    await tunnel.send(reqBytes);
  }

  // Read response headers using ChunkBufferReader to eliminate O(N^2) copying.
  //
  // 1xx responses are informational: they are consumed and discarded so the real
  // response is what reaches the caller. Real infrastructure emits these (100 Continue,
  // and 103 Early Hints from Cloudflare and Fastly), and treating one as the response
  // would hand the application a status of 103 with the real response as its body.
  const chunkReader = new ChunkBufferReader();
  const readNextPlaintext = async (): Promise<Uint8Array | null> =>
    withAbort(tlsRunner ? tlsRunner.readPlaintextChunk() : tunnel.readNext(), signal);

  const closeTransport = () => {
    if (tlsRunner) tlsRunner.close();
    else tunnel.close();
  };

  let status = 0;
  let statusText = '';
  let headers = new SyHeaders();

  for (;;) {
    let headerEndIdx = chunkReader.findHeaderEnd();

    while (headerEndIdx === -1) {
      if (chunkReader.length > MAX_RESPONSE_HEADER_BYTES) {
        closeTransport();
        throw new HttpProtocolError(
          `Response header block exceeded ${MAX_RESPONSE_HEADER_BYTES} bytes without a ` +
            `terminating CRLFCRLF`
        );
      }

      let chunk: Uint8Array | null;
      try {
        chunk = await readNextPlaintext();
      } catch (err) {
        closeTransport();
        throw err;
      }

      if (!chunk) {
        closeTransport();
        throw new HttpProtocolError('Server closed connection before sending complete HTTP response headers');
      }

      chunkReader.append(chunk);
      headerEndIdx = chunkReader.findHeaderEnd();
    }

    const headerBytes = chunkReader.consumeBytes(headerEndIdx);
    let parsed;
    try {
      parsed = parseHttpResponseHeaders(headerBytes);
    } catch (err) {
      closeTransport();
      throw err;
    }

    if (parsed.status >= 100 && parsed.status < 200) {
      continue; // informational; keep reading for the real response
    }

    status = parsed.status;
    statusText = parsed.statusText;
    headers = parsed.headers;
    break;
  }

  let framing;
  try {
    framing = determineBodyFraming(req.method, status, headers);
  } catch (err) {
    closeTransport();
    throw err;
  }

  const maxResponseSize = req.maxResponseSize ?? DEFAULT_MAX_RESPONSE_BYTES;
  let totalBytesStreamed = 0;

  const enqueue = (controller: ReadableStreamDefaultController<any>, data: Uint8Array) => {
    totalBytesStreamed += data.byteLength;
    checkResponseSizeLimit(totalBytesStreamed, maxResponseSize);
    controller.enqueue(data);
  };

  // `pull`, not `start`: the body is produced on demand so a consumer that reads slowly
  // (or not at all) applies real backpressure, instead of the whole response being
  // buffered into the stream's internal queue regardless of who is reading.
  let bodyDone = framing.kind === 'none';
  let remaining = framing.kind === 'length' ? framing.length : 0;

  const bodyStream = new ReadableStream<any>({
    async pull(controller) {
      if (bodyDone) {
        controller.close();
        return;
      }

      try {
        throwIfAborted(signal);

        if (framing.kind === 'chunked') {
          let lineEndIdx = chunkReader.findLineEnd();
          while (lineEndIdx === -1) {
            if (chunkReader.length > MAX_RESPONSE_HEADER_BYTES) {
              throw new HttpProtocolError('Chunk size line exceeded the maximum length');
            }
            const chunk = await readNextPlaintext();
            if (!chunk) throw new HttpProtocolError('Unexpected EOF in chunked transfer header');
            chunkReader.append(chunk);
            lineEndIdx = chunkReader.findLineEnd();
          }

          const sizeLineBytes = chunkReader.consumeBytes(lineEndIdx);
          const sizeLineStr = new TextDecoder('latin1').decode(sizeLineBytes).trim();
          const sizeToken = sizeLineStr.split(';')[0].trim();

          if (!/^[0-9a-fA-F]{1,12}$/.test(sizeToken)) {
            throw new HttpProtocolError(`Invalid chunk size in chunked transfer: "${sizeLineStr}"`);
          }
          const chunkSize = parseInt(sizeToken, 16);

          // Trip the size limit on the declaration, before buffering a chunk a hostile
          // server declared far larger than the caller is willing to accept.
          checkResponseSizeLimit(totalBytesStreamed + chunkSize, maxResponseSize);

          if (chunkSize === 0) {
            // Consume trailers and the terminating CRLF, then finish.
            let trailerEnd = chunkReader.findLineEnd();
            while (trailerEnd !== -1) {
              const line = chunkReader.consumeBytes(trailerEnd);
              if (line.byteLength <= 2) break; // the bare CRLF ending the trailer section
              trailerEnd = chunkReader.findLineEnd();
            }
            bodyDone = true;
            closeTransport();
            controller.close();
            return;
          }

          while (chunkReader.length < chunkSize + 2) {
            const chunk = await readNextPlaintext();
            if (!chunk) throw new HttpProtocolError('Unexpected EOF inside chunk data');
            chunkReader.append(chunk);
          }

          const data = chunkReader.consumeBytes(chunkSize);
          const crlf = chunkReader.consumeBytes(2);
          if (crlf[0] !== 0x0d || crlf[1] !== 0x0a) {
            throw new HttpProtocolError('Chunk data not terminated by CRLF');
          }
          enqueue(controller, data);
          return;
        }

        if (framing.kind === 'length') {
          if (remaining <= 0) {
            bodyDone = true;
            closeTransport();
            controller.close();
            return;
          }
          if (chunkReader.length > 0) {
            const data = chunkReader.consumeBytes(Math.min(chunkReader.length, remaining));
            remaining -= data.byteLength;
            enqueue(controller, data);
            if (remaining <= 0) {
              bodyDone = true;
              closeTransport();
              controller.close();
            }
            return;
          }
          const chunk = await readNextPlaintext();
          if (!chunk) {
            throw new HttpProtocolError(
              `Premature EOF: expected ${framing.length} bytes, received ${framing.length - remaining}`
            );
          }
          chunkReader.append(chunk);
          return;
        }

        // framing.kind === 'until-close'
        if (chunkReader.length > 0) {
          enqueue(controller, chunkReader.consumeAll());
          return;
        }
        const chunk = await readNextPlaintext();
        if (!chunk) {
          // This body is delimited only by end-of-stream, so a truncated stream is
          // indistinguishable from a complete one unless the transport reports that the
          // peer closed cleanly. Over TLS that signal is close_notify; without it a
          // relay that drops the connection mid-response silently hands the caller a
          // partial body that it would treat as whole.
          const complete = eofTerminatedBodyIsComplete(
            tlsRunner !== null,
            tlsRunner?.cleanEofSupported ?? false,
            tlsRunner?.receivedCleanEof ?? false
          );
          if (!complete) {
            throw new HttpProtocolError(
              'Connection closed without TLS close_notify while reading a body delimited ' +
                'only by end-of-stream; the response may have been truncated in transit'
            );
          }
          bodyDone = true;
          closeTransport();
          controller.close();
          return;
        }
        enqueue(controller, chunk);
      } catch (err) {
        bodyDone = true;
        closeTransport();
        controller.error(err);
      }
    },
    cancel() {
      bodyDone = true;
      closeTransport();
    },
  });

  if (framing.kind === 'none') {
    // Nothing to read; release the tunnel immediately.
    closeTransport();
  }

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
