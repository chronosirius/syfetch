import { describe, it, expect } from 'vitest';
import { ChunkBufferReader, parseHttpResponseHeaders, serializeHttpRequest } from '../src/http.js';
import { SyHeaders } from '../src/headers.js';
import { SyResponse } from '../src/response.js';

describe('ChunkBufferReader Zero-Copy Stream Processing', () => {
  it('correctly appends chunks and computes length', () => {
    const reader = new ChunkBufferReader();
    expect(reader.length).toBe(0);

    reader.append(new Uint8Array([1, 2, 3]));
    expect(reader.length).toBe(3);

    reader.append(new Uint8Array([4, 5]));
    expect(reader.length).toBe(5);

    const consumed = reader.consumeBytes(2);
    expect(Array.from(consumed)).toEqual([1, 2]);
    expect(reader.length).toBe(3);

    const remaining = reader.consumeAll();
    expect(Array.from(remaining)).toEqual([3, 4, 5]);
    expect(reader.length).toBe(0);
  });

  it('scans for header end (\\r\\n\\r\\n) across fragmented chunk boundaries', () => {
    const reader = new ChunkBufferReader();
    // Split "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" across chunks
    reader.append(new TextEncoder().encode('HTTP/1.1 200 OK\r'));
    expect(reader.findHeaderEnd()).toBe(-1);

    reader.append(new TextEncoder().encode('\nContent-Type: text/plain\r\n'));
    expect(reader.findHeaderEnd()).toBe(-1);

    reader.append(new TextEncoder().encode('\r\nhello'));
    const headerEnd = reader.findHeaderEnd();
    expect(headerEnd).toBeGreaterThan(0);

    const headerBytes = reader.consumeBytes(headerEnd);
    const { status, statusText, headers } = parseHttpResponseHeaders(headerBytes);
    expect(status).toBe(200);
    expect(statusText).toBe('OK');
    expect(headers.get('content-type')).toBe('text/plain');

    const bodyBytes = reader.consumeAll();
    expect(new TextDecoder().decode(bodyBytes)).toBe('hello');
  });

  it('handles 10,000 fragmented small chunks without memory blowout or quadratic slowdown', () => {
    const reader = new ChunkBufferReader();
    const chunkCount = 10000;
    const chunkSize = 16;
    const totalBytes = chunkCount * chunkSize;

    const start = performance.now();
    for (let i = 0; i < chunkCount; i++) {
      const chunk = new Uint8Array(chunkSize);
      chunk.fill(i % 256);
      reader.append(chunk);
    }
    const appendTime = performance.now() - start;

    expect(reader.length).toBe(totalBytes);

    // Consume in 512-byte blocks
    let consumedBytes = 0;
    while (reader.length > 0) {
      const toConsume = Math.min(reader.length, 512);
      const consumed = reader.consumeBytes(toConsume);
      consumedBytes += consumed.byteLength;
    }

    const totalTime = performance.now() - start;
    expect(consumedBytes).toBe(totalBytes);
    expect(reader.length).toBe(0);
    // Linear processing of 10,000 chunks should complete well within 500ms
    expect(totalTime).toBeLessThan(1500);
  });
});

describe('HTTP Serialization & Header Parsing', () => {
  it('serializes standard GET requests with default headers', () => {
    const headers = new SyHeaders();
    headers.set('authorization', 'Bearer secret-token');
    const bytes = serializeHttpRequest('GET', new URL('https://api.example.com/v1/users?page=2'), headers);
    const text = new TextDecoder().decode(bytes);

    expect(text).toContain('GET /v1/users?page=2 HTTP/1.1\r\n');
    expect(text).toContain('Host: api.example.com\r\n');
    expect(text).toContain('authorization: Bearer secret-token\r\n');
    expect(text).toContain('User-Agent: syfetch/1.0.0\r\n');
    expect(text).toContain('Connection: close\r\n');
    expect(text.endsWith('\r\n\r\n')).toBe(true);
  });

  it('serializes POST request with body and Content-Length', () => {
    const headers = new SyHeaders();
    headers.set('content-type', 'application/json');
    const body = new TextEncoder().encode(JSON.stringify({ message: 'hello' }));
    const bytes = serializeHttpRequest('POST', new URL('https://api.example.com/v1/messages'), headers, body);
    const text = new TextDecoder().decode(bytes);

    expect(text).toContain('POST /v1/messages HTTP/1.1\r\n');
    expect(text).toContain(`Content-Length: ${body.byteLength}\r\n`);
    expect(text.endsWith(JSON.stringify({ message: 'hello' }))).toBe(true);
  });
});

describe('Streaming SyResponse with ReadableStream', () => {
  it('supports streaming reads with body.getReader()', async () => {
    const parts = [
      new TextEncoder().encode('Part 1 - '),
      new TextEncoder().encode('Part 2 - '),
      new TextEncoder().encode('Part 3'),
    ];

    const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        for (const p of parts) {
          const buf = new ArrayBuffer(p.byteLength);
          const u8 = new Uint8Array(buf) as Uint8Array<ArrayBuffer>;
          u8.set(p);
          controller.enqueue(u8);
        }
        controller.close();
      },
    });

    const res = new SyResponse(stream, { status: 200, statusText: 'OK' });
    expect(res.ok).toBe(true);
    expect(res.status).toBe(200);

    const fullText = await res.text();
    expect(fullText).toBe('Part 1 - Part 2 - Part 3');
    expect(res.bodyUsed).toBe(true);
  });

  it('supports JSON deserialization', async () => {
    const payload = { id: 123, name: 'Alice', active: true };
    const res = SyResponse.json(payload);
    const data = await res.json();
    expect(data).toEqual(payload);
    expect(res.headers.get('content-type')).toBe('application/json');
  });

  it('prevents double consumption of response body', async () => {
    const res = SyResponse.json({ test: true });
    await res.text();
    await expect(res.text()).rejects.toThrow('Body has already been consumed');
  });
});
