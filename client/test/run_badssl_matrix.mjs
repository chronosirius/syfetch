import { spawn } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const {
  syfetch,
  ensureWasmInitialized,
  SyfetchCertValidationError,
  SyfetchTlsError,
  ProxyConnectionError,
} = require('../dist/index.cjs');

const bin = 'C:\\Users\\chronos\\syfetch\\server\\dist\\syfetch-proxy-windows-amd64.exe';

const testCases = [
  { host: 'cloudflare.com/cdn-cgi/trace', expected: 'PASS', desc: 'Valid TLS 1.3' },
  { host: 'self-signed.badssl.com/', expected: 'REJECT_CERT', desc: 'Self-signed certificate' },
  { host: 'untrusted-root.badssl.com/', expected: 'REJECT_CERT', desc: 'Untrusted root CA' },
  { host: 'incomplete-chain.badssl.com/', expected: 'REJECT_CERT', desc: 'Incomplete certificate chain' },
  { host: 'sha1-intermediate.badssl.com/', expected: 'REJECT_CERT', desc: 'SHA-1 intermediate certificate' },
  { host: 'expired.badssl.com/', expected: 'REJECT_CERT', desc: 'Expired certificate' },
  { host: 'wrong.host.badssl.com/', expected: 'REJECT_CERT', desc: 'Wrong host / SAN mismatch' },
  { host: 'rsa1024.badssl.com/', expected: 'REJECT_TLS', desc: 'Weak RSA 1024' },
  { host: 'tls-v1-0.badssl.com:1010/', expected: 'REJECT_TLS', desc: 'Deprecated TLS 1.0' },
  { host: 'tls-v1-1.badssl.com:1011/', expected: 'REJECT_TLS', desc: 'Deprecated TLS 1.1' },
];

async function main() {
  await ensureWasmInitialized();
  const proc = spawn(bin, ['-port', '18097', '-host', '127.0.0.1', '-allowed-ports', '*'], { stdio: ['ignore', 'pipe', 'pipe'] });
  await new Promise(r => setTimeout(r, 600));

  console.log('=== BADSSL LIVE INTEGRATION MATRIX ===');
  for (const tc of testCases) {
    const url = 'https://' + tc.host;
    const start = performance.now();
    try {
      const res = await syfetch(url, {
        proxy: 'ws://127.0.0.1:18097/ws',
        timeout: 8000,
      });
      const dur = (performance.now() - start).toFixed(0);
      console.log(`[PASS] ${tc.desc} (${url}) -> HTTP ${res.status} in ${dur}ms`);
    } catch (err) {
      const dur = (performance.now() - start).toFixed(0);
      const isCertErr = err instanceof SyfetchCertValidationError;
      const isTlsErr = err instanceof SyfetchTlsError;
      const isProxyErr = err instanceof ProxyConnectionError;
      console.log(`[CAUGHT] ${tc.desc} (${url}) -> ${err.constructor.name} [CertErr: ${isCertErr}, TlsErr: ${isTlsErr}, ProxyErr: ${isProxyErr}]: ${err.message.slice(0, 70)} (${dur}ms)`);
    }
  }

  proc.kill();
}
main();
