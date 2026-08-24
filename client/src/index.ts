/**
 * syfetch - Privacy-Preserving Zero-Knowledge CORS Proxy Fetch Client
 * Powered by Rustls WebAssembly TLS 1.3/1.2 engine with Mozilla root trust validation.
 */

import { syfetch } from './fetch.js';

export {
  syfetch,
  setDefaultProxyUrl,
  getDefaultProxyUrl,
  setDefaultToken,
  patchGlobalFetch,
  unpatchGlobalFetch,
} from './fetch.js';
export { SyHeaders } from './headers.js';
export { SyRequest, type SyRequestInit } from './request.js';
export { SyResponse, type SyResponseInit } from './response.js';
export { BlindSocketTunnel, type BlindSocketTunnelOptions } from './tunnel.js';
export {
  validateProxyPrivacy,
  clearProxyValidationCache,
  getProxyPrivacyUrl,
  type ProxyPrivacyMetadata,
} from './privacy.js';
export { TlsRunner, type TlsRunnerOptions } from './tls.js';
export { ChunkBufferReader, parseHttpResponseHeaders, serializeHttpRequest } from './http.js';
export {
  SyfetchError,
  SyfetchConfigurationError,
  SyfetchTlsError,
  SyfetchCertValidationError,
  ProxyConnectionError,
  HttpProtocolError,
  SyfetchResponseSizeLimitError,
  TlsHandshakeError,
  CertValidationError,
} from './errors.js';
export {
  initWasm,
  initWasmSync,
  ensureWasmInitialized,
  isWasmInitialized,
  TlsClientSession,
} from './wasm-loader.js';

export default syfetch;
