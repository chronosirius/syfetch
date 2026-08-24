import { SyHeaders } from './headers.js';

export interface SyResponseInit extends ResponseInit {
  url?: string;
  tlsVersion?: string;
  cipherSuite?: string;
  alpn?: string;
}

/**
 * Streaming Response object implementing the Web Response interface.
 * Exposes a true ReadableStream<Uint8Array> for zero-copy streaming downloads.
 */
export class SyResponse implements Response {
  readonly status: number;
  readonly statusText: string;
  readonly headers: SyHeaders;
  readonly ok: boolean;
  readonly url: string;
  readonly type: ResponseType = 'basic';
  readonly redirected: boolean = false;
  readonly body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  readonly tlsVersion?: string;
  readonly cipherSuite?: string;
  readonly alpn?: string;

  private _bodyStream: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  private _consumed = false;

  constructor(bodyStream: ReadableStream<Uint8Array<ArrayBuffer>> | null, init: SyResponseInit = {}) {
    this.status = init.status ?? 200;
    this.statusText = init.statusText ?? (this.status === 200 ? 'OK' : '');
    this.ok = this.status >= 200 && this.status < 300;
    this.headers = new SyHeaders(init.headers);
    this.url = init.url ?? '';
    this.tlsVersion = init.tlsVersion;
    this.cipherSuite = init.cipherSuite;
    this.alpn = init.alpn;
    this._bodyStream = bodyStream;
    this.body = bodyStream;
  }

  get bodyUsed(): boolean {
    return this._consumed || (this._bodyStream !== null && this._bodyStream.locked);
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    const bytes = await this.bytes();
    const copy = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(copy).set(bytes);
    return copy;
  }

  async bytes(): Promise<Uint8Array<ArrayBuffer>> {
    if (this._consumed) throw new TypeError('Body has already been consumed');
    this._consumed = true;
    if (!this._bodyStream) return new Uint8Array(new ArrayBuffer(0)) as Uint8Array<ArrayBuffer>;

    const reader = this._bodyStream.getReader();
    const chunks: Uint8Array<ArrayBuffer>[] = [];
    let totalLen = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          chunks.push(value as Uint8Array<ArrayBuffer>);
          totalLen += value.byteLength;
        }
      }
    } finally {
      reader.releaseLock();
    }

    const mergedBuffer = new ArrayBuffer(totalLen);
    const merged = new Uint8Array(mergedBuffer) as Uint8Array<ArrayBuffer>;
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  async text(): Promise<string> {
    const bytes = await this.bytes();
    return new TextDecoder('utf-8').decode(bytes);
  }

  async json(): Promise<any> {
    const raw = await this.text();
    return JSON.parse(raw);
  }

  async blob(): Promise<Blob> {
    const bytes = await this.bytes();
    const type = this.headers.get('content-type') ?? undefined;
    return new Blob([bytes], { type });
  }

  async formData(): Promise<FormData> {
    throw new Error('formData() is not currently supported in SyResponse');
  }

  clone(): Response {
    if (this._consumed || (this._bodyStream && this._bodyStream.locked)) {
      throw new TypeError('Cannot clone a consumed or locked response');
    }

    if (!this._bodyStream) {
      return new SyResponse(null, {
        status: this.status,
        statusText: this.statusText,
        headers: this.headers,
        url: this.url,
        tlsVersion: this.tlsVersion,
        cipherSuite: this.cipherSuite,
        alpn: this.alpn,
      });
    }

    const [stream1, stream2] = this._bodyStream.tee();
    this._bodyStream = stream1;
    (this as any).body = stream1;

    return new SyResponse(stream2, {
      status: this.status,
      statusText: this.statusText,
      headers: this.headers,
      url: this.url,
      tlsVersion: this.tlsVersion,
      cipherSuite: this.cipherSuite,
      alpn: this.alpn,
    });
  }

  static error(): SyResponse {
    return new SyResponse(null, { status: 0, statusText: '' });
  }

  static json(data: any, init?: ResponseInit): SyResponse {
    const bodyStr = JSON.stringify(data);
    const encoded = new TextEncoder().encode(bodyStr);
    const buf = new ArrayBuffer(encoded.byteLength);
    const bodyBytes = new Uint8Array(buf) as Uint8Array<ArrayBuffer>;
    bodyBytes.set(encoded);

    const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        controller.enqueue(bodyBytes);
        controller.close();
      },
    });

    const headers = new SyHeaders(init?.headers);
    if (!headers.has('content-type')) {
      headers.set('content-type', 'application/json');
    }

    return new SyResponse(stream, {
      ...init,
      headers,
    });
  }

  static redirect(url: string | URL, status: number = 302): SyResponse {
    if (![301, 302, 303, 307, 308].includes(status)) {
      throw new RangeError('Invalid redirect status code');
    }
    const headers = new SyHeaders();
    headers.set('location', typeof url === 'string' ? url : url.toString());
    return new SyResponse(null, { status, headers });
  }
}
