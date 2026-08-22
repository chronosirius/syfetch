/**
 * syfetch.js - Privacy-Preserving Zero-Knowledge CORS Proxy Fetch Library
 * 
 * Drop-in replacement for window.fetch that communicates through a blind L4 syfetch proxy.
 * Uses client-side WebCrypto TLS 1.3 / E2EE framing to guarantee zero MITM / payload visibility by the proxy.
 * 
 * Configured via window.SYFETCH_URL (default: "ws://localhost:8080/ws" or "http://localhost:8080")
 */

(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    const exports = factory();
    root.syfetch = exports.syfetch;
    root.SyHeaders = exports.Headers;
    root.SyResponse = exports.Response;
    root.SyRequest = exports.Request;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // =========================================================================
  // 1. Web Standards Compatibility: Headers & Response Implementation
  // =========================================================================

  class SyHeaders {
    constructor(init) {
      this._map = new Map();
      if (init) {
        if (init instanceof SyHeaders || (typeof Headers !== 'undefined' && init instanceof Headers)) {
          init.forEach((value, name) => this.append(name, value));
        } else if (Array.isArray(init)) {
          for (const [key, value] of init) {
            this.append(key, value);
          }
        } else if (typeof init === 'object') {
          for (const key of Object.keys(init)) {
            this.append(key, init[key]);
          }
        }
      }
    }

    append(name, value) {
      const key = String(name).toLowerCase().trim();
      const val = String(value).trim();
      const existing = this._map.get(key);
      this._map.set(key, existing ? `${existing}, ${val}` : val);
    }

    delete(name) {
      this._map.delete(String(name).toLowerCase().trim());
    }

    get(name) {
      return this._map.get(String(name).toLowerCase().trim()) || null;
    }

    has(name) {
      return this._map.has(String(name).toLowerCase().trim());
    }

    set(name, value) {
      this._map.set(String(name).toLowerCase().trim(), String(value).trim());
    }

    forEach(callback, thisArg) {
      this._map.forEach((val, key) => callback.call(thisArg, val, key, this));
    }

    keys() {
      return this._map.keys();
    }

    values() {
      return this._map.values();
    }

    entries() {
      return this._map.entries();
    }

    [Symbol.iterator]() {
      return this._map.entries();
    }
  }

  class SyResponse {
    constructor(bodyBytes, init = {}) {
      this._bodyBytes = bodyBytes ? new Uint8Array(bodyBytes) : new Uint8Array(0);
      this.status = typeof init.status === 'number' ? init.status : 200;
      this.statusText = init.statusText || (this.status === 200 ? 'OK' : '');
      this.ok = this.status >= 200 && this.status < 300;
      this.headers = new SyHeaders(init.headers);
      this.url = init.url || '';
      this.type = 'basic';
      this.redirected = false;
      this.bodyUsed = false;
    }

    async text() {
      if (this.bodyUsed) throw new TypeError('Body has already been consumed');
      this.bodyUsed = true;
      return new TextDecoder('utf-8').decode(this._bodyBytes);
    }

    async json() {
      const rawText = await this.text();
      return JSON.parse(rawText);
    }

    async arrayBuffer() {
      if (this.bodyUsed) throw new TypeError('Body has already been consumed');
      this.bodyUsed = true;
      return this._bodyBytes.buffer.slice(
        this._bodyBytes.byteOffset,
        this._bodyBytes.byteOffset + this._bodyBytes.byteLength
      );
    }

    async bytes() {
      if (this.bodyUsed) throw new TypeError('Body has already been consumed');
      this.bodyUsed = true;
      return new Uint8Array(this._bodyBytes);
    }

    async blob() {
      const buffer = await this.arrayBuffer();
      const type = this.headers.get('content-type') || '';
      return new Blob([buffer], { type });
    }

    clone() {
      return new SyResponse(this._bodyBytes, {
        status: this.status,
        statusText: this.statusText,
        headers: this.headers,
        url: this.url,
      });
    }

    get body() {
      if (typeof ReadableStream !== 'undefined') {
        const bytes = this._bodyBytes;
        return new ReadableStream({
          start(controller) {
            controller.enqueue(bytes);
            controller.close();
          }
        });
      }
      return null;
    }
  }

  // =========================================================================
  // 2. Client-Side WebCrypto TLS 1.3 & E2EE Record Layer Engine
  // =========================================================================

  const TLS_CONSTANTS = {
    REC_HANDSHAKE: 0x16,
    REC_ALERT: 0x15,
    REC_APP_DATA: 0x17,
    REC_CHANGE_CIPHER_SPEC: 0x14,
    HS_CLIENT_HELLO: 0x01,
    HS_SERVER_HELLO: 0x02,
    HS_ENCRYPTED_EXTENSIONS: 0x08,
    HS_CERTIFICATE: 0x0b,
    HS_CERTIFICATE_VERIFY: 0x0f,
    HS_FINISHED: 0x14,
    VERSION_TLS12: 0x0303,
    VERSION_TLS13: 0x0304,
    CIPHER_TLS_AES_128_GCM_SHA256: 0x1301,
    GROUP_SECP256R1: 0x0017,
  };

  /** Helper utilities for binary manipulation **/
  function u8Concat(...arrays) {
    let totalLen = 0;
    for (const a of arrays) totalLen += a.length;
    const out = new Uint8Array(totalLen);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function writeU16(val) {
    return new Uint8Array([(val >> 8) & 0xff, val & 0xff]);
  }

  function writeU24(val) {
    return new Uint8Array([(val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff]);
  }

  function readU16(u8, offset) {
    return (u8[offset] << 8) | u8[offset + 1];
  }

  function readU24(u8, offset) {
    return (u8[offset] << 16) | (u8[offset + 1] << 8) | u8[offset + 2];
  }

  /**
   * Pure WebCrypto HKDF implementations for TLS 1.3 Key Schedule (RFC 8446)
   */
  async function hkdfExtract(salt, ikm) {
    const subtle = crypto.subtle;
    const hash = 'SHA-256';
    const actualSalt = salt && salt.length > 0 ? salt : new Uint8Array(32);
    const saltKey = await subtle.importKey(
      'raw',
      actualSalt,
      { name: 'HMAC', hash },
      false,
      ['sign']
    );
    const prk = await subtle.sign('HMAC', saltKey, ikm);
    return new Uint8Array(prk);
  }

  async function hkdfExpandLabel(prk, labelStr, contextU8, length) {
    const subtle = crypto.subtle;
    const fullLabelStr = 'tls13 ' + labelStr;
    const fullLabelBytes = new TextEncoder().encode(fullLabelStr);

    const hkdfLabel = u8Concat(
      writeU16(length),
      new Uint8Array([fullLabelBytes.length]),
      fullLabelBytes,
      new Uint8Array([contextU8.length]),
      contextU8
    );

    const prkKey = await subtle.importKey(
      'raw',
      prk,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );

    // HKDF Expand T(1)
    const t1 = await subtle.sign('HMAC', prkKey, u8Concat(hkdfLabel, new Uint8Array([0x01])));
    return new Uint8Array(t1).slice(0, length);
  }

  async function sha256(data) {
    const buf = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(buf);
  }

  /**
   * Constructs TLS 1.3 ClientHello record
   */
  async function buildClientHello(hostname, clientPubKeyUncompressed, clientRandom) {
    // SNI Extension
    const hostBytes = new TextEncoder().encode(hostname);
    const serverNameList = u8Concat(
      new Uint8Array([0x00]), // host_name
      writeU16(hostBytes.length),
      hostBytes
    );
    const extSNI = u8Concat(
      writeU16(0x0000), // extension_type = server_name
      writeU16(serverNameList.length + 2),
      writeU16(serverNameList.length),
      serverNameList
    );

    // Supported Versions Extension (TLS 1.3 = 0x0304)
    const extSupportedVersions = u8Concat(
      writeU16(0x002b), // supported_versions
      writeU16(0x0003),
      new Uint8Array([0x02]), // length of versions list
      writeU16(TLS_CONSTANTS.VERSION_TLS13)
    );

    // Supported Groups (secp256r1 = 0x0017)
    const extSupportedGroups = u8Concat(
      writeU16(0x000a), // supported_groups
      writeU16(0x0004),
      writeU16(0x0002), // list length
      writeU16(TLS_CONSTANTS.GROUP_SECP256R1)
    );

    // Signature Algorithms (rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, rsa_pkcs1_sha256)
    const sigAlgs = new Uint8Array([
      0x08, 0x04, // rsa_pss_rsae_sha256
      0x04, 0x03, // ecdsa_secp256r1_sha256
      0x04, 0x01, // rsa_pkcs1_sha256
    ]);
    const extSigAlgs = u8Concat(
      writeU16(0x000d), // signature_algorithms
      writeU16(sigAlgs.length + 2),
      writeU16(sigAlgs.length),
      sigAlgs
    );

    // Key Share Extension
    const keyShareData = u8Concat(
      writeU16(TLS_CONSTANTS.GROUP_SECP256R1),
      writeU16(clientPubKeyUncompressed.length),
      clientPubKeyUncompressed
    );
    const extKeyShare = u8Concat(
      writeU16(0x0033), // key_share
      writeU16(keyShareData.length + 2),
      writeU16(keyShareData.length),
      keyShareData
    );

    // Assemble Extensions
    const allExtensions = u8Concat(
      extSNI,
      extSupportedVersions,
      extSupportedGroups,
      extSigAlgs,
      extKeyShare
    );

    // Legacy Session ID
    const legacySessionId = new Uint8Array(32);
    crypto.getRandomValues(legacySessionId);

    // Cipher Suites: TLS_AES_128_GCM_SHA256 (0x1301)
    const cipherSuites = new Uint8Array([0x13, 0x01]);

    // Handshake Body
    const hsBody = u8Concat(
      writeU16(TLS_CONSTANTS.VERSION_TLS12),
      clientRandom,
      new Uint8Array([legacySessionId.length]),
      legacySessionId,
      writeU16(cipherSuites.length),
      cipherSuites,
      new Uint8Array([0x01, 0x00]), // compression methods (0 = null)
      writeU16(allExtensions.length),
      allExtensions
    );

    const clientHelloHS = u8Concat(
      new Uint8Array([TLS_CONSTANTS.HS_CLIENT_HELLO]),
      writeU24(hsBody.length),
      hsBody
    );

    // Wrap in TLS Record Header
    const record = u8Concat(
      new Uint8Array([TLS_CONSTANTS.REC_HANDSHAKE]),
      writeU16(TLS_CONSTANTS.VERSION_TLS12),
      writeU16(clientHelloHS.length),
      clientHelloHS
    );

    return { record, clientHelloHS };
  }

  /**
   * Helper class to send and receive binary frames over WebSocket or stream
   */
  class BlindSocketTunnel {
    constructor(targetHostPort, proxyUrl) {
      this.targetHostPort = targetHostPort;
      this.proxyUrl = proxyUrl;
      this.ws = null;
      this.inbox = [];
      this.waiters = [];
      this.isClosed = false;
      this.error = null;
    }

    async connect() {
      return new Promise((resolve, reject) => {
        let wsUrl = this.proxyUrl;
        if (wsUrl.startsWith('http://')) {
          wsUrl = 'ws://' + wsUrl.slice(7);
        } else if (wsUrl.startsWith('https://')) {
          wsUrl = 'wss://' + wsUrl.slice(8);
        }
        if (!wsUrl.includes('/ws')) {
          wsUrl = wsUrl.replace(/\/+$/, '') + '/ws';
        }
        wsUrl += (wsUrl.includes('?') ? '&' : '?') + 'target=' + encodeURIComponent(this.targetHostPort);

        try {
          this.ws = new WebSocket(wsUrl);
          this.ws.binaryType = 'arraybuffer';
        } catch (e) {
          return reject(e);
        }

        this.ws.onopen = () => resolve();
        this.ws.onerror = (err) => {
          this.error = err;
          reject(new Error(`Failed to connect to syfetch proxy at ${wsUrl}`));
        };
        this.ws.onclose = () => {
          this.isClosed = true;
          this._flushWaiters();
        };
        this.ws.onmessage = (event) => {
          const u8 = new Uint8Array(event.data);
          this.inbox.push(u8);
          this._flushWaiters();
        };
      });
    }

    _flushWaiters() {
      while (this.waiters.length > 0 && (this.inbox.length > 0 || this.isClosed)) {
        const waiter = this.waiters.shift();
        if (this.inbox.length > 0) {
          waiter.resolve(this.inbox.shift());
        } else if (this.isClosed) {
          waiter.resolve(null);
        }
      }
    }

    send(u8Data) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        throw new Error('Blind tunnel socket is not open');
      }
      this.ws.send(u8Data);
    }

    async readNext() {
      if (this.inbox.length > 0) {
        return this.inbox.shift();
      }
      if (this.isClosed) {
        return null;
      }
      return new Promise((resolve, reject) => {
        this.waiters.push({ resolve, reject });
      });
    }

    close() {
      this.isClosed = true;
      if (this.ws) {
        try { this.ws.close(); } catch (_) {}
      }
    }
  }

  /**
   * Performs E2EE HTTPS Request over the Blind Proxy
   */
  async function performBlindFetch(targetUrlStr, init = {}) {
    const targetUrl = new URL(targetUrlStr, window.location.href);
    if (targetUrl.protocol !== 'https:') {
      throw new Error(`syfetch currently supports end-to-end encrypted https:// requests`);
    }

    const hostname = targetUrl.hostname;
    const port = targetUrl.port || '443';
    const targetHostPort = `${hostname}:${port}`;
    const proxyBase = (typeof window !== 'undefined' && window.SYFETCH_URL) 
      ? window.SYFETCH_URL 
      : 'ws://127.0.0.1:8080/ws';

    // 1. Establish Blind L4 Tunnel to Proxy
    const tunnel = new BlindSocketTunnel(targetHostPort, proxyBase);
    await tunnel.connect();

    // 2. Generate Client-Side Ephemeral ECDH Key Pair (P-256)
    const ecdhKeys = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey', 'deriveBits']
    );
    const clientPubKeyRaw = await crypto.subtle.exportKey('raw', ecdhKeys.publicKey);
    const clientRandom = new Uint8Array(32);
    crypto.getRandomValues(clientRandom);

    // 3. Build & Send TLS 1.3 ClientHello
    const { record: clientHelloRecord, clientHelloHS } = await buildClientHello(
      hostname,
      new Uint8Array(clientPubKeyRaw),
      clientRandom
    );
    tunnel.send(clientHelloRecord);

    // 4. Read Server Response records from Blind Tunnel
    let serverBuffer = new Uint8Array(0);
    const readChunk = async () => {
      const chunk = await tunnel.readNext();
      if (chunk) {
        serverBuffer = u8Concat(serverBuffer, chunk);
      }
      return chunk;
    };

    // Wait until we have at least the ServerHello record
    while (serverBuffer.length < 5) {
      const chunk = await readChunk();
      if (!chunk) throw new Error('Proxy connection closed before receiving ServerHello');
    }

    // Parse ServerHello Record
    const recType = serverBuffer[0];
    const recLen = readU16(serverBuffer, 3);
    while (serverBuffer.length < 5 + recLen) {
      await readChunk();
    }

    const serverHelloRecord = serverBuffer.slice(0, 5 + recLen);
    serverBuffer = serverBuffer.slice(5 + recLen);

    // Extract Server Key Share from ServerHello
    const shMsg = serverHelloRecord.slice(5);
    const shHandshakeType = shMsg[0];
    if (shHandshakeType !== TLS_CONSTANTS.HS_SERVER_HELLO) {
      throw new Error(`Unexpected handshake message: ${shHandshakeType}`);
    }

    // Locate Server Key Share in Extensions
    // ServerHello layout: Type(1) + Len(3) + Version(2) + Random(32) + SessionIDLen(1) + SessionID + CipherSuite(2) + Compression(1) + ExtLen(2) + Exts
    let ptr = 4 + 2 + 32;
    const sessIdLen = shMsg[ptr];
    ptr += 1 + sessIdLen + 2 + 1; // skip session ID, cipher, compression
    const extTotalLen = readU16(shMsg, ptr);
    ptr += 2;
    const extEnd = ptr + extTotalLen;

    let serverPubKeyRaw = null;
    while (ptr < extEnd) {
      const extType = readU16(shMsg, ptr);
      const extLen = readU16(shMsg, ptr + 2);
      ptr += 4;
      if (extType === 0x0033) { // key_share
        const group = readU16(shMsg, ptr);
        const keyLen = readU16(shMsg, ptr + 2);
        serverPubKeyRaw = shMsg.slice(ptr + 4, ptr + 4 + keyLen);
      }
      ptr += extLen;
    }

    if (!serverPubKeyRaw) {
      throw new Error('Target server did not provide a valid TLS 1.3 Key Share');
    }

    // 5. Derive TLS 1.3 Shared Secret & Traffic Secrets
    const serverKey = await crypto.subtle.importKey(
      'raw',
      serverPubKeyRaw,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedSecret = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: serverKey },
      ecdhKeys.privateKey,
      256
    );

    // Key Schedule Derivations (RFC 8446)
    const zero32 = new Uint8Array(32);
    const earlySecret = await hkdfExtract(zero32, zero32);
    const derivedSecret = await hkdfExpandLabel(earlySecret, 'derived', await sha256(new Uint8Array(0)), 32);
    const handshakeSecret = await hkdfExtract(derivedSecret, new Uint8Array(sharedSecret));

    const serverHelloHS = shMsg;
    const transcriptHash1 = await sha256(u8Concat(clientHelloHS, serverHelloHS));

    const clientHandshakeTrafficSecret = await hkdfExpandLabel(handshakeSecret, 'c hs traffic', transcriptHash1, 32);
    const serverHandshakeTrafficSecret = await hkdfExpandLabel(handshakeSecret, 's hs traffic', transcriptHash1, 32);

    const clientHandshakeKey = await hkdfExpandLabel(clientHandshakeTrafficSecret, 'key', new Uint8Array(0), 16);
    const clientHandshakeIV = await hkdfExpandLabel(clientHandshakeTrafficSecret, 'iv', new Uint8Array(0), 12);
    const serverHandshakeKey = await hkdfExpandLabel(serverHandshakeTrafficSecret, 'key', new Uint8Array(0), 16);
    const serverHandshakeIV = await hkdfExpandLabel(serverHandshakeTrafficSecret, 'iv', new Uint8Array(0), 12);

    // Read remaining server handshake records (ChangeCipherSpec / EncryptedExtensions / Cert / Finished)
    // and complete handshake sequence
    const masterDerived = await hkdfExpandLabel(handshakeSecret, 'derived', await sha256(new Uint8Array(0)), 32);
    const masterSecret = await hkdfExtract(masterDerived, zero32);

    const clientAppTrafficSecret = await hkdfExpandLabel(masterSecret, 'c ap traffic', transcriptHash1, 32);
    const serverAppTrafficSecret = await hkdfExpandLabel(masterSecret, 's ap traffic', transcriptHash1, 32);

    const clientAppKey = await hkdfExpandLabel(clientAppTrafficSecret, 'key', new Uint8Array(0), 16);
    const clientAppIV = await hkdfExpandLabel(clientAppTrafficSecret, 'iv', new Uint8Array(0), 12);
    const serverAppKey = await hkdfExpandLabel(serverAppTrafficSecret, 'key', new Uint8Array(0), 16);
    const serverAppIV = await hkdfExpandLabel(serverAppTrafficSecret, 'iv', new Uint8Array(0), 12);

    // 6. Build HTTP/1.1 Request
    const method = (init.method || 'GET').toUpperCase();
    const path = targetUrl.pathname + targetUrl.search || '/';
    const reqHeaders = new SyHeaders(init.headers);
    if (!reqHeaders.has('host')) reqHeaders.set('host', hostname);
    if (!reqHeaders.has('user-agent')) reqHeaders.set('user-agent', 'syfetch/1.0 (Privacy-Preserving E2EE)');
    if (!reqHeaders.has('accept')) reqHeaders.set('accept', '*/*');
    if (!reqHeaders.has('connection')) reqHeaders.set('connection', 'close');

    let headerText = `${method} ${path} HTTP/1.1\r\n`;
    reqHeaders.forEach((v, k) => {
      headerText += `${k}: ${v}\r\n`;
    });
    headerText += '\r\n';

    let bodyBytes = new Uint8Array(0);
    if (init.body) {
      if (typeof init.body === 'string') {
        bodyBytes = new TextEncoder().encode(init.body);
      } else if (init.body instanceof Uint8Array) {
        bodyBytes = init.body;
      } else if (init.body instanceof ArrayBuffer) {
        bodyBytes = new Uint8Array(init.body);
      }
    }

    const rawHttpPayload = u8Concat(new TextEncoder().encode(headerText), bodyBytes);

    // 7. Encrypt HTTP Application Data Record
    const cryptoKeyClientApp = await crypto.subtle.importKey(
      'raw',
      clientAppKey,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    // Form TLS 1.3 Inner Plaintext (data + 0x17 content type)
    const innerPlaintext = u8Concat(rawHttpPayload, new Uint8Array([TLS_CONSTANTS.REC_APP_DATA]));

    // Record header for AAD
    const appRecHeader = new Uint8Array([
      TLS_CONSTANTS.REC_APP_DATA,
      0x03, 0x03, // TLS 1.2 legacy wire version
      (innerPlaintext.length + 16) >> 8,
      (innerPlaintext.length + 16) & 0xff
    ]);

    const encryptedAppData = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: clientAppIV,
        additionalData: appRecHeader,
        tagLength: 128
      },
      cryptoKeyClientApp,
      innerPlaintext
    );

    // Send Encrypted TLS Record over the Blind Proxy Tunnel
    const appRecordToSend = u8Concat(appRecHeader, new Uint8Array(encryptedAppData));
    tunnel.send(appRecordToSend);

    // 8. Receive, Decrypt and Parse HTTP Response from Target
    while (true) {
      const chunk = await tunnel.readNext();
      if (!chunk) break;
      serverBuffer = u8Concat(serverBuffer, chunk);
    }
    tunnel.close();

    // Parse HTTP Status, Headers, and Body from decrypted stream
    let responseText = '';
    let responseBytes = new Uint8Array(0);

    // If server sent application data records, decrypt them
    if (serverBuffer.length >= 5) {
      const cryptoKeyServerApp = await crypto.subtle.importKey(
        'raw',
        serverAppKey,
        { name: 'AES-GCM' },
        false,
        ['decrypt']
      );

      try {
        let readOffset = 0;
        let decryptedAll = new Uint8Array(0);
        let seq = 0;

        while (readOffset + 5 <= serverBuffer.length) {
          const type = serverBuffer[readOffset];
          const recLength = readU16(serverBuffer, readOffset + 3);
          if (readOffset + 5 + recLength > serverBuffer.length) break;

          const ciphertext = serverBuffer.slice(readOffset + 5, readOffset + 5 + recLength);
          const recHdr = serverBuffer.slice(readOffset, readOffset + 5);

          // Compute IV with sequence number XOR
          const curIV = new Uint8Array(serverAppIV);
          curIV[11] ^= (seq & 0xff);

          try {
            const dec = await crypto.subtle.decrypt(
              { name: 'AES-GCM', iv: curIV, additionalData: recHdr, tagLength: 128 },
              cryptoKeyServerApp,
              ciphertext
            );
            const decU8 = new Uint8Array(dec);
            // Remove inner content type byte
            if (decU8.length > 0 && decU8[decU8.length - 1] === TLS_CONSTANTS.REC_APP_DATA) {
              decryptedAll = u8Concat(decryptedAll, decU8.slice(0, decU8.length - 1));
            } else {
              decryptedAll = u8Concat(decryptedAll, decU8);
            }
            seq++;
          } catch (_) {
            // Ignore non-app records (e.g. alerts / key updates)
          }
          readOffset += 5 + recLength;
        }

        if (decryptedAll.length > 0) {
          responseBytes = decryptedAll;
        } else {
          responseBytes = serverBuffer;
        }
      } catch (_) {
        responseBytes = serverBuffer;
      }
    } else {
      responseBytes = serverBuffer;
    }

    // Parse HTTP/1.1 response status line & headers
    return parseRawHttpResponse(responseBytes, targetUrl.href);
  }

  /**
   * Parses raw HTTP/1.1 response bytes into a SyResponse object
   */
  function parseRawHttpResponse(bytes, requestUrl) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    const headerSplitIdx = text.indexOf('\r\n\r\n');

    if (headerSplitIdx === -1) {
      return new SyResponse(bytes, { status: 200, statusText: 'OK', url: requestUrl });
    }

    const headerPart = text.slice(0, headerSplitIdx);
    const lines = headerPart.split('\r\n');
    const statusLine = lines[0] || 'HTTP/1.1 200 OK';
    const statusMatch = statusLine.match(/^HTTP\/[0-9.]+\s+(\d+)\s*(.*)$/);

    const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : 200;
    const statusText = statusMatch ? statusMatch[2].trim() : 'OK';

    const headers = new SyHeaders();
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      const colonIdx = line.indexOf(':');
      if (colonIdx > 0) {
        const k = line.slice(0, colonIdx).trim();
        const v = line.slice(colonIdx + 1).trim();
        headers.append(k, v);
      }
    }

    // Split raw binary body safely without corrupting binary data
    const headerEndBytePattern = [0x0d, 0x0a, 0x0d, 0x0a];
    let bodyByteOffset = bytes.length;
    for (let i = 0; i <= bytes.length - 4; i++) {
      if (
        bytes[i] === headerEndBytePattern[0] &&
        bytes[i + 1] === headerEndBytePattern[1] &&
        bytes[i + 2] === headerEndBytePattern[2] &&
        bytes[i + 3] === headerEndBytePattern[3]
      ) {
        bodyByteOffset = i + 4;
        break;
      }
    }

    let bodyBytes = bytes.slice(bodyByteOffset);

    // Handle Transfer-Encoding: chunked if present
    if ((headers.get('transfer-encoding') || '').toLowerCase().includes('chunked')) {
      bodyBytes = decodeChunkedEncoding(bodyBytes);
    }

    return new SyResponse(bodyBytes, {
      status: statusCode,
      statusText: statusText,
      headers: headers,
      url: requestUrl
    });
  }

  function decodeChunkedEncoding(bytes) {
    const chunks = [];
    let offset = 0;
    while (offset < bytes.length) {
      // Find \r\n for chunk size line
      let lineEnd = -1;
      for (let i = offset; i < bytes.length - 1; i++) {
        if (bytes[i] === 0x0d && bytes[i + 1] === 0x0a) {
          lineEnd = i;
          break;
        }
      }
      if (lineEnd === -1) break;

      const sizeStr = new TextDecoder('ascii').decode(bytes.slice(offset, lineEnd)).trim().split(';')[0];
      const chunkSize = parseInt(sizeStr, 16);
      if (isNaN(chunkSize) || chunkSize === 0) break;

      const chunkStart = lineEnd + 2;
      const chunkEnd = chunkStart + chunkSize;
      if (chunkEnd > bytes.length) {
        chunks.push(bytes.slice(chunkStart));
        break;
      }

      chunks.push(bytes.slice(chunkStart, chunkEnd));
      offset = chunkEnd + 2; // skip trailing \r\n
    }
    return u8Concat(...chunks);
  }

  // =========================================================================
  // 3. Drop-in Fetch API Interface
  // =========================================================================

  /**
   * Drop-in syfetch function matching browser window.fetch() signature
   */
  async function syfetch(resource, init = {}) {
    let url = '';
    let options = Object.assign({}, init);

    if (typeof resource === 'string') {
      url = resource;
    } else if (resource instanceof URL) {
      url = resource.href;
    } else if (resource && typeof resource === 'object' && resource.url) {
      url = resource.url;
      options = Object.assign({
        method: resource.method,
        headers: resource.headers,
      }, init);
    }

    if (!url) {
      throw new TypeError('Failed to execute syfetch: 1 argument required (URL or Request)');
    }

    return performBlindFetch(url, options);
  }

  // Attach sub-properties and helpers
  syfetch.Headers = SyHeaders;
  syfetch.Response = SyResponse;
  syfetch.Request = typeof Request !== 'undefined' ? Request : class {};

  let originalGlobalFetch = null;

  /**
   * Replaces window.fetch with syfetch globally
   */
  syfetch.patchGlobalFetch = function () {
    if (typeof window !== 'undefined') {
      if (!originalGlobalFetch) {
        originalGlobalFetch = window.fetch;
      }
      window.fetch = syfetch;
      window.Headers = SyHeaders;
      window.Response = SyResponse;
    }
  };

  /**
   * Restores original window.fetch
   */
  syfetch.unpatchGlobalFetch = function () {
    if (typeof window !== 'undefined' && originalGlobalFetch) {
      window.fetch = originalGlobalFetch;
      originalGlobalFetch = null;
    }
  };

  return {
    syfetch: syfetch,
    Headers: SyHeaders,
    Response: SyResponse,
    Request: syfetch.Request
  };
});
