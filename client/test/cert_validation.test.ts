import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as net from 'net';
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws';
import {
  syfetch,
  TlsClientSession,
  ensureWasmInitialized,
  SyfetchCertValidationError,
  SyfetchTlsError,
} from '../src/index.js';

describe('Rustls WASM TLS Engine & X.509 Certificate Validation', () => {
  beforeEach(async () => {
    await ensureWasmInitialized();
  });

  describe('TlsClientSession Unit Tests', () => {
    it('initializes a TLS 1.3 ClientHello session with webpki Mozilla trust store', () => {
      const session = new TlsClientSession('example.com', 'http/1.1');
      expect(session.hostname()).toBe('example.com');
      expect(session.handshake_done()).toBe(false);

      const clientHello = session.take_outgoing();
      expect(clientHello.length).toBeGreaterThan(100);
      // TLS record header: ContentType = Handshake (0x16), Version = TLS 1.0 (0x03, 0x01) or TLS 1.2
      expect(clientHello[0]).toBe(0x16);
      expect(clientHello[1]).toBe(0x03);
    });

    it('rejects invalid or empty SNI hostnames during construction', () => {
      expect(() => new TlsClientSession('')).toThrow(/Invalid SNI hostname/);
      expect(() => new TlsClientSession('   ')).toThrow(/Invalid SNI hostname/);
    });

    it('throws error when feeding corrupted/random ciphertext bytes', () => {
      const session = new TlsClientSession('example.com');
      const garbage = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x00, 0x01]);
      expect(() => session.feed_incoming(garbage)).toThrow(/TLS read error|verification error/);
    });
  });

  describe('Strict Rejection of Untrusted Certificates via Local Proxy Relay', () => {
    let wsServer: WebSocketServer;
    let wsPort: number;

    beforeEach(async () => {
      // Blind WebSocket Relay Server that buffers early client messages until TCP connects
      wsServer = new WebSocketServer({ port: 0 });
      await new Promise<void>((resolve) => wsServer.on('listening', resolve));
      wsPort = (wsServer.address() as any).port;

      wsServer.on('connection', (ws, req) => {
        const url = new URL(req.url || '', `http://${req.headers.host}`);
        const target = url.searchParams.get('target');
        if (!target) {
          ws.close();
          return;
        }

        const [host, portStr] = target.split(':');
        const port = parseInt(portStr || '443', 10);

        const earlyMsgs: Buffer[] = [];
        let tcpConnected = false;

        const tcpSocket = net.connect(port, host, () => {
          tcpConnected = true;
          for (const m of earlyMsgs) {
            tcpSocket.write(m);
          }
          earlyMsgs.length = 0;
        });

        ws.on('message', (msg: any) => {
          const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);
          if (tcpConnected) {
            tcpSocket.write(buf);
          } else {
            earlyMsgs.push(buf);
          }
        });

        tcpSocket.on('data', (chunk: Buffer) => {
          if (ws.readyState === WsWebSocket.OPEN) {
            ws.send(chunk);
          }
        });

        tcpSocket.on('error', () => ws.close());
        tcpSocket.on('close', () => ws.close());
        ws.on('close', () => tcpSocket.destroy());
      });
    });

    afterEach(async () => {
      await new Promise<void>((resolve) => wsServer.close(() => resolve()));
    });

    async function assertCertRejected(targetUrl: string, errorRegex: RegExp, maxAttempts = 2): Promise<void> {
      const proxyUrl = `ws://127.0.0.1:${wsPort}/ws`;
      let lastErr: any = null;

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          await syfetch(targetUrl, {
            proxy: proxyUrl,
            timeout: 10000,
          });
          expect.unreachable(`Should have rejected certificate for ${targetUrl}`);
        } catch (err: any) {
          lastErr = err;
          if (err instanceof SyfetchCertValidationError || err instanceof SyfetchTlsError) {
            expect(err.message).toMatch(errorRegex);
            return;
          }
        }
      }

      throw lastErr;
    }

    it('rejects expired certificates (https://expired.badssl.com/)', async () => {
      await assertCertRejected('https://expired.badssl.com/', /expired|certificate|verification/i);
    }, 35000);

    it('rejects hostname / SAN mismatch (https://wrong.host.badssl.com/)', async () => {
      await assertCertRejected('https://wrong.host.badssl.com/', /name|hostname|SAN|certificate|verification/i);
    }, 35000);

    it('rejects self-signed certificates (https://self-signed.badssl.com/)', async () => {
      await assertCertRejected('https://self-signed.badssl.com/', /issuer|unknown|authority|certificate|verification/i);
    }, 35000);

    it('rejects untrusted root CA (https://untrusted-root.badssl.com/)', async () => {
      await assertCertRejected('https://untrusted-root.badssl.com/', /issuer|authority|untrusted|certificate|verification/i);
    }, 35000);

    it('successfully connects to a valid HTTPS endpoint and completes TLS 1.3 handshake', async () => {
      const proxyUrl = `ws://127.0.0.1:${wsPort}/ws`;
      const res = await syfetch('https://cloudflare.com/cdn-cgi/trace', {
        proxy: proxyUrl,
        timeout: 15000,
      });

      expect(res.ok).toBe(true);
      expect(res.status).toBe(200);
      expect(res.tlsVersion).toBeDefined();

      const text = await res.text();
      expect(text).toContain('fl=');
    }, 35000);
  });
});
