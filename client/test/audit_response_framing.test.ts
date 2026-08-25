/**
 * Security audit regression tests for response framing, truncation detection and
 * abort handling, driven end-to-end through `syfetch()`.
 *
 * These use `http://` targets so the TLS/WASM engine is not required: the code path
 * through `fetch.ts` (request serialisation, header parsing, body framing, stream
 * lifecycle) is byte-for-byte the same one an `https://` request takes after the
 * handshake. The WASM loader is stubbed so the suite runs with no Rust toolchain and
 * no network access.
 *
 * Tests marked FAILS-TODAY encode the correct behaviour, not the current behaviour.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as net from 'net';
import * as http from 'http';
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws';

vi.mock('../src/wasm-loader.js', () => ({
  initWasm: async () => ({}),
  initWasmSync: () => {},
  ensureWasmInitialized: async () => {},
  isWasmInitialized: () => true,
  TlsClientSession: class {},
}));

const { syfetch } = await import('../src/fetch.js');
const { HttpProtocolError } = await import('../src/errors.js');
const { eofTerminatedBodyIsComplete } = await import('../src/http.js');

(globalThis as any).WebSocket = WsWebSocket;

/**
 * A scriptable relay. Each connection hands the raw request bytes the client sent to
 * `handler`, which returns the bytes to send back and whether to close afterwards.
 */
type Script = (
  requestBytes: Buffer,
  send: (b: Buffer | string) => void,
  close: (code?: number) => void,
  /** Resolves once the client has gone away, so drip loops can stop. */
  gone: () => boolean
) => void | Promise<void>;

let server: http.Server;
let wss: WebSocketServer;
let port: number;
let currentScript: Script;

function setScript(s: Script) {
  currentScript = s;
}

beforeAll(async () => {
  // syfetch gates every request on the proxy's /privacy transparency endpoint, so the
  // mock relay has to serve one before any tunnel can be opened.
  server = http.createServer((req, res) => {
    if (req.url?.startsWith('/privacy')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          name: 'syfetch',
          binary_sha256: 'f'.repeat(64),
          source_code_url: 'https://example.test/syfetch',
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  wss = new WebSocketServer({ server });

  wss.on('connection', (ws) => {
    let dead = false;
    const gone = () => dead || ws.readyState !== ws.OPEN;
    ws.on('close', () => {
      dead = true;
    });
    ws.on('error', () => {
      dead = true;
    });
    const send = (b: Buffer | string) => {
      if (gone()) return;
      ws.send(typeof b === 'string' ? Buffer.from(b, 'latin1') : b);
    };
    const close = (code = 1000) => ws.close(code, 'upstream closed');

    ws.once('message', (msg: any) => {
      const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);
      void currentScript(buf, send, close, gone);
    });
  });

  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as net.AddressInfo).port;
});

afterAll(async () => {
  wss.close();
  await new Promise<void>((r) => server.close(() => r()));
});

const proxy = () => `ws://127.0.0.1:${port}/ws`;

describe('[AUDIT] response truncation detection', () => {
  it('TR-01 the truncation decision requires a clean TLS shutdown', () => {
    // A body delimited only by end-of-stream is indistinguishable from one a relay
    // truncated, unless the transport reports an orderly shutdown. Over TLS that report
    // is close_notify.
    //                                    overTls, supported, receivedCleanEof
    expect(eofTerminatedBodyIsComplete(true, true, true)).toBe(true);
    expect(eofTerminatedBodyIsComplete(true, true, false)).toBe(false);

    // An engine too old to report cleanliness cannot be asked, so this degrades to the
    // previous behaviour rather than failing every request.
    expect(eofTerminatedBodyIsComplete(true, false, false)).toBe(true);

    // Plain HTTP has no shutdown signal at all. This is inherent, and is one of the
    // reasons an `http://` target carries no integrity guarantee through a relay.
    expect(eofTerminatedBodyIsComplete(false, false, false)).toBe(true);
  });

  it('TR-01b over plain HTTP a mid-body close is NOT detectable (documented limitation)', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n');
      send('{"admin":false,"quota":10');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/policy', { proxy: proxy() });
    // Recorded deliberately: a relay can silently shorten an http:// response and there
    // is no signal that would reveal it. Use https:// for anything that matters.
    await expect(res.text()).resolves.toBe('{"admin":false,"quota":10');
  });

  it('TR-02 a Content-Length body cut short is correctly rejected', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n');
      send('short');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    await expect(res.text()).rejects.toThrow(/Premature EOF/);
  });

  it('TR-03 a chunked body cut short is correctly rejected', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n');
      send('5\r\nhello\r\n');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    await expect(res.text()).rejects.toThrow(/Unexpected EOF/);
  });
});

describe('[AUDIT] response framing edge cases', () => {
  it('FR-01 a 1xx informational response must be skipped, not returned', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 100 Continue\r\n\r\n');
      send('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('hi');
  });

  it('FR-02 a 103 Early Hints response must be skipped (Cloudflare/Fastly send these)', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n');
      send('HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('abc');
  });

  it('FR-03 a HEAD response must not wait for a body it will never receive', async () => {
    setScript((_req, send, close) => {
      // RFC 9110: HEAD carries the Content-Length the GET would have, with no body.
      send('HTTP/1.1 200 OK\r\nContent-Length: 51200\r\n\r\n');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { method: 'HEAD', proxy: proxy() });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-length')).toBe('51200');
    expect((await res.bytes()).byteLength).toBe(0);
  }, 5000);

  it('FR-04 a 204 response must have no body regardless of headers', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    expect(res.status).toBe(204);
    expect((await res.bytes()).byteLength).toBe(0);
  }, 5000);

  it('FR-05 a 304 response must have no body regardless of headers', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n');
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    expect(res.status).toBe(304);
    expect((await res.bytes()).byteLength).toBe(0);
  }, 5000);

  it('FR-06 conflicting duplicate Content-Length headers must be rejected', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 100\r\n\r\nhelloAAAA');
      setTimeout(() => close(1000), 20);
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy() }).then((r) => r.text())
    ).rejects.toThrow();
  });

  it('FR-07 a negative Content-Length must be rejected, not treated as an empty body', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nSECRET-BODY-DROPPED');
      setTimeout(() => close(1000), 20);
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy() }).then((r) => r.text())
    ).rejects.toThrow();
  });

  it('FR-08 a non-numeric Content-Length must be rejected, not silently ignored', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nContent-Length: 5abc\r\n\r\nhello');
      setTimeout(() => close(1000), 20);
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy() }).then((r) => r.text())
    ).rejects.toThrow();
  });

  it('FR-09 Content-Length together with Transfer-Encoding must be rejected', async () => {
    setScript((_req, send, close) => {
      send(
        'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n' +
          '5\r\nhello\r\n0\r\n\r\n'
      );
      setTimeout(() => close(1000), 20);
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy() }).then((r) => r.text())
    ).rejects.toThrow();
  });

  it('FR-10 a negative chunk size must be rejected as a protocol error', async () => {
    setScript((_req, send, close) => {
      send('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nxxxxx\r\n0\r\n\r\n');
      setTimeout(() => close(1000), 20);
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy() }).then((r) => r.text())
    ).rejects.toThrow(HttpProtocolError);
  });

  it('FR-11 a well-formed chunked body with a trailer decodes correctly', async () => {
    setScript((_req, send, close) => {
      send(
        'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' +
          '5\r\nhello\r\n5;ext=1\r\nworld\r\n0\r\nX-Trailer: t\r\n\r\n'
      );
      setTimeout(() => close(1000), 20);
    });

    const res = await syfetch('http://target.test/', { proxy: proxy() });
    expect(await res.text()).toBe('helloworld');
  });
});

describe('[AUDIT] resource limits against a hostile target', () => {
  it('RL-01 an unbounded header block must be capped, not buffered indefinitely', async () => {
    setScript((_req, send, _close, gone) => {
      send('HTTP/1.1 200 OK\r\n');
      // Never sends the terminating CRLFCRLF.
      let sent = 0;
      const tick = () => {
        if (gone() || sent > 12 * 1024 * 1024) return;
        send('X-Pad: ' + 'A'.repeat(64 * 1024) + '\r\n');
        sent += 64 * 1024;
        setTimeout(tick, 0);
      };
      tick();
    });

    await expect(
      syfetch('http://target.test/', { proxy: proxy(), maxResponseSize: 1024 * 1024 })
    ).rejects.toThrow();
  }, 8000);

  it('RL-02 a declared chunk larger than maxResponseSize must fail before buffering it', async () => {
    setScript((_req, send, _close, gone) => {
      send('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n');
      // Announce 4 GiB, then drip. The limit must trip on the declaration.
      send('100000000\r\n');
      let sent = 0;
      const tick = () => {
        if (gone() || sent > 16 * 1024 * 1024) return;
        send('B'.repeat(64 * 1024));
        sent += 64 * 1024;
        setTimeout(tick, 0);
      };
      tick();
    });

    const res = await syfetch('http://target.test/', {
      proxy: proxy(),
      maxResponseSize: 512 * 1024,
    });
    await expect(res.text()).rejects.toThrow();
  }, 8000);
});

describe('[AUDIT] abort and cancellation', () => {
  it('AB-01 an AbortSignal aborted while the body is streaming must error the body', async () => {
    setScript((_req, send) => {
      send('HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n');
      // Headers arrive, then the server stalls forever.
    });

    const ac = new AbortController();
    // Like the platform, syfetch resolves once headers are in; the abort must then
    // surface on the body rather than being ignored.
    const res = await syfetch('http://target.test/', { proxy: proxy(), signal: ac.signal });
    setTimeout(() => ac.abort(), 50);
    await expect(res.text()).rejects.toThrow(/abort/i);
  }, 6000);

  it('AB-03 an abort before the headers arrive rejects the request itself', async () => {
    setScript(() => {
      // Never respond.
    });

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 50);

    await expect(
      syfetch('http://target.test/', { proxy: proxy(), signal: ac.signal })
    ).rejects.toThrow(/abort/i);
  }, 6000);

  it('AB-02 a signal already aborted must reject immediately without opening a tunnel', async () => {
    setScript(() => {
      throw new Error('tunnel must not have been used');
    });

    const ac = new AbortController();
    ac.abort();

    await expect(
      syfetch('http://target.test/', { proxy: proxy(), signal: ac.signal })
    ).rejects.toThrow(/abort/i);
  }, 6000);
});
