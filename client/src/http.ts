import { SyHeaders } from './headers.js';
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
 */
export function parseHttpResponseHeaders(headerBytes: Uint8Array): ParsedHttpResponseHeaders {
  const headerText = new TextDecoder('latin1').decode(headerBytes);
  const lines = headerText.split(/\r?\n/);

  if (lines.length === 0 || !lines[0]) {
    throw new HttpProtocolError('Empty or invalid HTTP response headers');
  }

  const statusLine = lines[0].trim();
  const statusMatch = statusLine.match(/^HTTP\/(\d\.\d)\s+(\d{3})(?:\s+(.*))?$/i);
  if (!statusMatch) {
    throw new HttpProtocolError(`Malformed HTTP status line: "${statusLine}"`);
  }

  const httpVersion = statusMatch[1];
  const status = parseInt(statusMatch[2], 10);
  const statusText = statusMatch[3] ?? '';

  const headers = new SyHeaders();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;

    const name = line.slice(0, colonIdx).trim();
    const value = line.slice(colonIdx + 1).trim();
    headers.append(name, value);
  }

  return { httpVersion, status, statusText, headers };
}

export interface SerializedHttpRequest {
  headerBytes: Uint8Array;
  bodyBytes?: Uint8Array | null;
}

/**
 * Serializes an HTTP/1.1 request into wire bytes.
 */
export function serializeHttpRequest(
  method: string,
  url: URL,
  headers: SyHeaders,
  body?: Uint8Array | null
): Uint8Array {
  const pathAndQuery = (url.pathname || '/') + (url.search || '');
  const hostHeader = url.port && url.port !== '443' && url.port !== '80'
    ? `${url.hostname}:${url.port}`
    : url.hostname;

  const headerLines: string[] = [`${method.toUpperCase()} ${pathAndQuery} HTTP/1.1`];

  if (!headers.has('host')) {
    headerLines.push(`Host: ${hostHeader}`);
  }
  if (!headers.has('user-agent')) {
    headerLines.push('User-Agent: syfetch/1.0.0');
  }
  if (!headers.has('accept')) {
    headerLines.push('Accept: */*');
  }
  if (!headers.has('connection')) {
    headerLines.push('Connection: close');
  }

  if (body && body.byteLength > 0) {
    if (!headers.has('content-length')) {
      headerLines.push(`Content-Length: ${body.byteLength}`);
    }
  } else if (['POST', 'PUT', 'PATCH'].includes(method.toUpperCase()) && !headers.has('content-length')) {
    headerLines.push('Content-Length: 0');
  }

  headers.forEach((val, key) => {
    headerLines.push(`${key}: ${val}`);
  });

  const headerString = headerLines.join('\r\n') + '\r\n\r\n';
  const headerBytes = new TextEncoder().encode(headerString);

  if (body && body.byteLength > 0) {
    const totalBytes = new Uint8Array(headerBytes.byteLength + body.byteLength);
    totalBytes.set(headerBytes, 0);
    totalBytes.set(body, headerBytes.byteLength);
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
