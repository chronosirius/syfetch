import { SyHeaders, FORBIDDEN_REQUEST_HEADERS } from './headers.js';
import { HttpProtocolError, SyfetchResponseSizeLimitError } from './errors.js';

/**
 * Zero-copy chunk buffer reader for high-performance HTTP stream framing.
 * Eliminates O(N^2) quadratic buffer copying by managing an array of incoming Uint8Array slices.
 */
export class ChunkBufferReader {
  private chunks: Uint8Array[] = [];
  private totalRemaining = 0;
  private headOffset = 0;

  append(chunk: Uint8Array): void {
    if (!chunk || chunk.byteLength === 0) return;
    this.chunks.push(chunk);
    this.totalRemaining += chunk.byteLength;
  }

  get length(): number {
    return this.totalRemaining;
  }

  /**
   * Scans for \r\n\r\n (0x0D, 0x0A, 0x0D, 0x0A) delimiter across chunk boundaries
   * without reallocating or copying the buffer.
   * Returns the 1-based index (byte count) up to and including the trailing \n, or -1 if not found.
   */
  findHeaderEnd(): number {
    let globalIdx = 0;
    let state = 0; // 0: init, 1: \r, 2: \r\n, 3: \r\n\r, 4: \r\n\r\n

    for (let cIdx = 0; cIdx < this.chunks.length; cIdx++) {
      const chunk = this.chunks[cIdx];
      const start = cIdx === 0 ? this.headOffset : 0;

      for (let i = start; i < chunk.length; i++) {
        const b = chunk[i];
        if (state === 0 && b === 0x0d) state = 1;
        else if (state === 1 && b === 0x0a) state = 2;
        else if (state === 2 && b === 0x0d) state = 3;
        else if (state === 3 && b === 0x0a) {
          return globalIdx + 1;
        } else {
          state = b === 0x0d ? 1 : 0;
        }
        globalIdx++;
      }
    }
    return -1;
  }

  /**
   * Scans for a single \r\n (CRLF) line break across chunk boundaries.
   * Returns the byte count up to and including \n, or -1 if not found.
   */
  findLineEnd(): number {
    let globalIdx = 0;
    let state = 0; // 0: init, 1: \r, 2: \r\n

    for (let cIdx = 0; cIdx < this.chunks.length; cIdx++) {
      const chunk = this.chunks[cIdx];
      const start = cIdx === 0 ? this.headOffset : 0;

      for (let i = start; i < chunk.length; i++) {
        const b = chunk[i];
        if (state === 0 && b === 0x0d) state = 1;
        else if (state === 1 && b === 0x0a) {
          return globalIdx + 1;
        } else {
          state = b === 0x0d ? 1 : 0;
        }
        globalIdx++;
      }
    }
    return -1;
  }

  /**
   * Consumes exactly `n` bytes from the front of the buffer and returns them as a Uint8Array.
   */
  consumeBytes(n: number): Uint8Array {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new HttpProtocolError(`Invalid consume length: ${n}`);
    }
    if (n > this.totalRemaining) {
      throw new HttpProtocolError(`Insufficient buffered bytes: requested ${n}, available ${this.totalRemaining}`);
    }
    if (n === 0) return new Uint8Array(0);

    const out = new Uint8Array(n);
    let copied = 0;

    while (copied < n && this.chunks.length > 0) {
      const currentChunk = this.chunks[0];
      const availableInChunk = currentChunk.length - this.headOffset;
      const toCopy = Math.min(n - copied, availableInChunk);

      out.set(currentChunk.subarray(this.headOffset, this.headOffset + toCopy), copied);
      copied += toCopy;
      this.headOffset += toCopy;

      if (this.headOffset >= currentChunk.length) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }

    this.totalRemaining -= n;
    return out;
  }

  /**
   * Consumes all remaining bytes in the buffer.
   */
  consumeAll(): Uint8Array {
    return this.consumeBytes(this.totalRemaining);
  }
}

export interface ParsedHttpResponseHeaders {
  httpVersion: string;
  status: number;
  statusText: string;
  headers: SyHeaders;
}

/**
 * Parses raw HTTP/1.1 response header bytes into status and SyHeaders.
 *
 * The target server is treated as hostile, so this parser is strict rather than
 * forgiving: it requires CRLF line endings, rejects obs-fold, rejects whitespace between
 * a field name and its colon, and rejects non-token field names. Every one of those is a
 * construct that different parsers disagree about, and disagreement between parsers is
 * what request smuggling is made of.
 */
export function parseHttpResponseHeaders(headerBytes: Uint8Array): ParsedHttpResponseHeaders {
  const headerText = new TextDecoder('latin1').decode(headerBytes);

  // Strip the terminating CRLFCRLF, then require CRLF throughout.
  const body = headerText.replace(/\r\n\r\n$/, '');
  if (body.includes('\n') && !/\r\n/.test(body) && /\n/.test(body)) {
    throw new HttpProtocolError('HTTP response headers use bare LF line endings');
  }
  const lines = body.split('\r\n');
  for (const line of lines) {
    if (line.includes('\n') || line.includes('\r')) {
      throw new HttpProtocolError('HTTP response headers contain a bare CR or LF');
    }
  }

  if (lines.length === 0 || !lines[0]) {
    throw new HttpProtocolError('Empty or invalid HTTP response headers');
  }

  const statusLine = lines[0];
  const statusMatch = statusLine.match(/^HTTP\/(\d\.\d) (\d{3})(?: (.*))?$/);
  if (!statusMatch) {
    throw new HttpProtocolError(`Malformed HTTP status line: "${statusLine}"`);
  }

  const httpVersion = statusMatch[1];
  const status = parseInt(statusMatch[2], 10);
  const statusText = statusMatch[3] ?? '';

  const headers = new SyHeaders();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    if (line[0] === ' ' || line[0] === '\t') {
      throw new HttpProtocolError('HTTP response uses obsolete line folding (obs-fold)');
    }

    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) {
      throw new HttpProtocolError(`Malformed HTTP response header line: "${line}"`);
    }

    const name = line.slice(0, colonIdx);
    if (name !== name.trimEnd()) {
      throw new HttpProtocolError(
        `Whitespace before the colon in header "${name}"; RFC 9112 s5.1 requires this ` +
          `to be rejected`
      );
    }

    const value = line.slice(colonIdx + 1);
    // SyHeaders enforces the field-name token grammar and the field-value charset.
    headers.append(name, value);
  }

  return { httpVersion, status, statusText, headers };
}

/**
 * Whether a body delimited only by end-of-stream may be treated as complete.
 *
 * A read-until-EOF body carries no length of its own, so "the stream ended" is the only
 * end-of-body signal. That makes it indistinguishable from a stream a relay truncated,
 * unless the transport itself reports an orderly shutdown. Over TLS that report is the
 * peer's close_notify alert.
 *
 * @param overTls          the body arrived inside a TLS session
 * @param cleanEofSupported the engine can report whether close_notify was seen
 * @param receivedCleanEof  close_notify was seen
 */
export function eofTerminatedBodyIsComplete(
  overTls: boolean,
  cleanEofSupported: boolean,
  receivedCleanEof: boolean
): boolean {
  // Plain HTTP has no shutdown signal to check, which is one more reason `http://`
  // targets carry no integrity guarantee through a relay.
  if (!overTls) return true;
  // An engine too old to report cleanliness cannot be asked; failing every such request
  // would be worse than the status quo, so this degrades to the previous behaviour.
  if (!cleanEofSupported) return true;
  return receivedCleanEof;
}

/** How a response body is delimited. */
export type BodyFraming =
  | { kind: 'none' }
  | { kind: 'length'; length: number }
  | { kind: 'chunked' }
  | { kind: 'until-close' };

/**
 * Determines response body framing per RFC 9112 s6.3, rejecting every ambiguous
 * combination rather than picking a winner. Where two parsers could disagree about how
 * many bytes a message occupies, the only safe answer is to refuse the message.
 */
export function determineBodyFraming(
  requestMethod: string,
  status: number,
  headers: SyHeaders
): BodyFraming {
  // RFC 9112 s6.3 rules 1 and 2: these messages never carry a body, whatever they claim.
  if (
    requestMethod.toUpperCase() === 'HEAD' ||
    (status >= 100 && status < 200) ||
    status === 204 ||
    status === 304
  ) {
    return { kind: 'none' };
  }

  const teValues = headers.getAll('transfer-encoding');
  const clValues = headers.getAll('content-length');

  if (teValues.length > 0 && clValues.length > 0) {
    throw new HttpProtocolError(
      'Response carries both Transfer-Encoding and Content-Length; the framing is ' +
        'ambiguous and the message is rejected (RFC 9112 s6.3)'
    );
  }

  if (teValues.length > 0) {
    const encodings = teValues
      .join(',')
      .split(',')
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean);
    if (encodings[encodings.length - 1] !== 'chunked') {
      throw new HttpProtocolError(
        `Unsupported Transfer-Encoding "${teValues.join(', ')}": chunked must be the ` +
          `final encoding`
      );
    }
    if (encodings.filter((e) => e === 'chunked').length !== 1) {
      throw new HttpProtocolError('Transfer-Encoding lists chunked more than once');
    }
    return { kind: 'chunked' };
  }

  if (clValues.length > 0) {
    // Duplicates are permitted only when every value is identical.
    const distinct = new Set(clValues.map((v) => v.trim()));
    if (distinct.size > 1) {
      throw new HttpProtocolError(
        `Conflicting Content-Length values: ${clValues.join(', ')}`
      );
    }
    const raw = clValues[0].trim();
    if (!/^\d+$/.test(raw)) {
      throw new HttpProtocolError(`Invalid Content-Length: "${raw}"`);
    }
    const length = Number(raw);
    if (!Number.isSafeInteger(length)) {
      throw new HttpProtocolError(`Content-Length out of range: "${raw}"`);
    }
    return { kind: 'length', length };
  }

  return { kind: 'until-close' };
}

export interface SerializedHttpRequest {
  headerBytes: Uint8Array;
  bodyBytes?: Uint8Array | null;
}

/** RFC 9110 `method` is a token; anything else would inject into the request line. */
const METHOD_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * The authority for the Host header, which must name exactly the host whose certificate
 * was verified. The port is omitted only when it is the default for the scheme.
 */
function hostHeaderFor(url: URL): string {
  if (!url.port) return url.hostname;
  const isDefault =
    (url.protocol === 'https:' && url.port === '443') ||
    (url.protocol === 'http:' && url.port === '80');
  return isDefault ? url.hostname : `${url.hostname}:${url.port}`;
}

/**
 * Serializes an HTTP/1.1 request into wire bytes.
 *
 * Framing headers are owned by this function, never by the caller: Host is pinned to the
 * URL authority so it cannot diverge from the hostname TLS authenticated, and
 * Content-Length is derived from the body so it cannot disagree with what is actually
 * sent. A caller that supplies either is rejected rather than silently overridden.
 */
export function serializeHttpRequest(
  method: string,
  url: URL,
  headers: SyHeaders,
  body?: Uint8Array | null
): Uint8Array {
  if (!METHOD_RE.test(method)) {
    throw new TypeError(`Invalid HTTP method: ${JSON.stringify(method)}`);
  }

  for (const name of headers.keys()) {
    if (FORBIDDEN_REQUEST_HEADERS.has(name)) {
      throw new TypeError(
        `Refusing to send forbidden request header ${JSON.stringify(name)}: it controls ` +
          `message framing, connection lifetime, or the peer identity that syfetch ` +
          `authenticated, and is set by syfetch itself`
      );
    }
  }

  const pathAndQuery = (url.pathname || '/') + (url.search || '');
  const bodyLength = body?.byteLength ?? 0;
  const methodUpper = method.toUpperCase();

  const headerLines: string[] = [`${methodUpper} ${pathAndQuery} HTTP/1.1`];
  headerLines.push(`Host: ${hostHeaderFor(url)}`);

  if (!headers.has('user-agent')) {
    headerLines.push('User-Agent: syfetch/1.0.0');
  }
  if (!headers.has('accept')) {
    headerLines.push('Accept: */*');
  }
  headerLines.push('Connection: close');

  if (bodyLength > 0 || ['POST', 'PUT', 'PATCH'].includes(methodUpper)) {
    headerLines.push(`Content-Length: ${bodyLength}`);
  }

  // One line per value, so a repeated header is repeated on the wire rather than being
  // silently folded into a single comma-joined value.
  for (const [key, val] of headers.entriesRaw()) {
    headerLines.push(`${key}: ${val}`);
  }

  const headerString = headerLines.join('\r\n') + '\r\n\r\n';
  const headerBytes = new TextEncoder().encode(headerString);

  if (bodyLength > 0) {
    const totalBytes = new Uint8Array(headerBytes.byteLength + bodyLength);
    totalBytes.set(headerBytes, 0);
    totalBytes.set(body!, headerBytes.byteLength);
    return totalBytes;
  }

  return headerBytes;
}

/**
 * Helper to validate response size against configured maximum limit.
 */
export function checkResponseSizeLimit(currentSize: number, maxSize?: number): void {
  if (maxSize !== undefined && maxSize > 0 && currentSize > maxSize) {
    throw new SyfetchResponseSizeLimitError(currentSize, maxSize);
  }
}
