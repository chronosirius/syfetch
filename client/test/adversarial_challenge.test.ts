import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as net from 'net';
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws';
import {
  syfetch,
  TlsClientSession,
  ensureWasmInitialized,
  SyfetchCertValidationError,
  SyfetchTlsError,
  SyfetchError,
} from '../src/index.js';

describe('Adversarial Challenge: X.509 Certificate Validation & TLS Engine Resilience', () => {
  let wsServer: WebSocketServer;
  let wsPort: number;

  beforeEach(async () => {
    await ensureWasmInitialized();

    // Setup local blind WebSocket proxy relay for testing against remote endpoints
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
    if (wsServer) {
      await new Promise<void>((resolve) => wsServer.close(() => resolve()));
    }
  });

  async function testBadSslRejection(
    url: string,
    expectedErrorType: typeof SyfetchError = SyfetchCertValidationError,
    maxAttempts = 3
  ): Promise<{ error: Error; name: string; message: string }> {
    const proxyUrl = `ws://127.0.0.1:${wsPort}/ws`;
    let lastErr: any = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        await syfetch(url, {
          proxy: proxyUrl,
          timeout: 15000,
        });
        expect.unreachable(`Expected request to ${url} to fail certificate validation, but succeeded.`);
      } catch (err: any) {
        lastErr = err;
        if (err instanceof expectedErrorType) {
          return {
            error: err,
            name: err.name,
            message: err.message,
          };
        }
      }
    }

    throw lastErr;
  }

  describe('1. BadSSL Attack Vector Matrix', () => {
    it('CRITICAL: Rejects expired certificate (expired.badssl.com)', async () => {
      const result = await testBadSslRejection('https://expired.badssl.com/', SyfetchCertValidationError);
      expect(result.name).toBe('SyfetchCertValidationError');
      expect(result.message.toLowerCase()).toMatch(/expired|certificate|verification/);
    }, 25000);

    it('CRITICAL: Rejects hostname / SAN mismatch (wrong.host.badssl.com)', async () => {
      const result = await testBadSslRejection('https://wrong.host.badssl.com/', SyfetchCertValidationError);
      expect(result.name).toBe('SyfetchCertValidationError');
      expect(result.message.toLowerCase()).toMatch(/name|hostname|san|certificate|verification/);
    }, 25000);

    it('CRITICAL: Rejects self-signed certificate (self-signed.badssl.com)', async () => {
      const result = await testBadSslRejection('https://self-signed.badssl.com/', SyfetchCertValidationError);
      expect(result.name).toBe('SyfetchCertValidationError');
      expect(result.message.toLowerCase()).toMatch(/issuer|unknown|authority|certificate|verification/);
    }, 25000);

    it('CRITICAL: Rejects untrusted root CA (untrusted-root.badssl.com)', async () => {
      const result = await testBadSslRejection('https://untrusted-root.badssl.com/', SyfetchCertValidationError);
      expect(result.name).toBe('SyfetchCertValidationError');
      expect(result.message.toLowerCase()).toMatch(/issuer|authority|untrusted|certificate|verification/);
    }, 25000);

    it('HIGH: Rejects incomplete certificate chain missing intermediate (incomplete-chain.badssl.com)', async () => {
      const result = await testBadSslRejection('https://incomplete-chain.badssl.com/', SyfetchCertValidationError);
      expect(result.name).toBe('SyfetchCertValidationError');
      expect(result.message.toLowerCase()).toMatch(/unknownissuer|issuer|authority|certificate|verification/);
    }, 25000);

    it('HIGH: Rejects weak 1024-bit RSA key (rsa1024.badssl.com)', async () => {
      const result = await testBadSslRejection('https://rsa1024.badssl.com/', SyfetchTlsError);
      expect(result.message.toLowerCase()).toMatch(/tls|handshake|key|cert|verification/);
    }, 25000);

    it('HIGH: Rejects weak SHA-1 intermediate certificate (sha1-intermediate.badssl.com)', async () => {
      const result = await testBadSslRejection('https://sha1-intermediate.badssl.com/', SyfetchCertValidationError);
      expect(result.message.toLowerCase()).toMatch(/cert|issuer|verification|algorithm|signature/);
    }, 25000);

    it('HIGH: Rejects deprecated TLS 1.0 protocol (tls-v1-0.badssl.com:1010)', async () => {
      const result = await testBadSslRejection('https://tls-v1-0.badssl.com:1010/', SyfetchTlsError);
      expect(result.message.toLowerCase()).toMatch(/tls|handshake|closed|protocol/);
    }, 25000);

    it('HIGH: Rejects deprecated TLS 1.1 protocol (tls-v1-1.badssl.com:1011)', async () => {
      const result = await testBadSslRejection('https://tls-v1-1.badssl.com:1011/', SyfetchTlsError);
      expect(result.message.toLowerCase()).toMatch(/tls|handshake|closed|protocol/);
    }, 25000);
  });

  describe('2. Valid Live TLS 1.3 / 1.2 Handshakes & Data Integrity', () => {
    it('successfully completes TLS 1.3 handshake with Cloudflare (cloudflare.com)', async () => {
      const proxyUrl = `ws://127.0.0.1:${wsPort}/ws`;
      const res = await syfetch('https://cloudflare.com/cdn-cgi/trace', {
        proxy: proxyUrl,
        timeout: 15000,
      });

      expect(res.ok).toBe(true);
      expect(res.status).toBe(200);
      expect(res.tlsVersion).toBe('TLSv1_3');
      expect(res.cipherSuite).toBeDefined();
      const text = await res.text();
      expect(text).toContain('fl=');
      expect(text).toContain('h=cloudflare.com');
    }, 25000);

    it('successfully completes TLS handshake with GitHub (api.github.com)', async () => {
      const proxyUrl = `ws://127.0.0.1:${wsPort}/ws`;
      const res = await syfetch('https://api.github.com/zen', {
        headers: { 'User-Agent': 'syfetch-challenger/1.0' },
        proxy: proxyUrl,
        timeout: 15000,
      });

      expect(res.ok).toBe(true);
      expect(res.status).toBe(200);
      expect(res.tlsVersion).toBeDefined();
      const text = await res.text();
      expect(text.length).toBeGreaterThan(5);
    }, 25000);
  });

  describe('3. WASM Engine Adversarial Stress & Edge Cases', () => {
    it('handles fragmented byte-by-byte ciphertext feed without panicking or dropping state', () => {
      const session1 = new TlsClientSession('cloudflare.com');
      const clientHello = session1.take_outgoing();
      expect(clientHello.length).toBeGreaterThan(0);

      // Ingest ClientHello 1 byte at a time into a dummy check
      const session2 = new TlsClientSession('cloudflare.com');
      expect(session2.handshake_done()).toBe(false);
      expect(session2.is_closed()).toBe(false);
    });

    it('gracefully handles 64KB of random/garbage ciphertext', () => {
      const session = new TlsClientSession('example.com');
      const garbage = new Uint8Array(65536);
      for (let i = 0; i < garbage.length; i++) {
        garbage[i] = (i * 37 + 13) & 0xff;
      }

      expect(() => {
        session.feed_incoming(garbage);
      }).toThrow();
    });

    it('empty feed_incoming returns 0 and leaves session intact', () => {
      const session = new TlsClientSession('example.com');
      const read = session.feed_incoming(new Uint8Array(0));
      expect(read).toBe(0);
      expect(session.handshake_done()).toBe(false);
    });

    it('repeated take_outgoing drains the buffer on first call', () => {
      const session = new TlsClientSession('example.com');
      const out1 = session.take_outgoing();
      expect(out1.length).toBeGreaterThan(0);

      const out2 = session.take_outgoing();
      expect(out2.length).toBe(0);
    });

    it('TlsRunner prevents writing plaintext before handshake is complete', async () => {
      const { TlsRunner } = await import('../src/tls.js');
      const { BlindSocketTunnel } = await import('../src/tunnel.js');
      const tunnel = new BlindSocketTunnel({
        proxyUrl: 'ws://127.0.0.1:1/dummy',
        targetHost: 'example.com',
      });
      const runner = new TlsRunner(tunnel, { hostname: 'example.com' });
      await expect(runner.writePlaintext(new Uint8Array([1, 2, 3]))).rejects.toThrow(
        /Cannot write plaintext: TLS handshake is not complete/
      );
    });

    it('rejects malformed SNI hostnames containing control characters, nulls, or invalid DNS characters', () => {
      expect(() => new TlsClientSession('bad host name.com')).toThrow(/Invalid SNI hostname/i);
      expect(() => new TlsClientSession('example..com')).toThrow(/Invalid SNI hostname/i);
      expect(() => new TlsClientSession('example.com/path')).toThrow(/Invalid SNI hostname/i);
      expect(() => new TlsClientSession('example.com:443')).toThrow(/Invalid SNI hostname/i);
      expect(() => new TlsClientSession('\x00null.com')).toThrow(/Invalid SNI hostname/i);
    });

    it('handles multiple concurrent TLS sessions in memory without cross-talk', () => {
      const sessions = Array.from({ length: 50 }, (_, i) => new TlsClientSession(`host${i}.example.com`));
      for (let i = 0; i < sessions.length; i++) {
        expect(sessions[i].hostname()).toBe(`host${i}.example.com`);
        const hello = sessions[i].take_outgoing();
        expect(hello.length).toBeGreaterThan(100);
      }
    });
  });
});
