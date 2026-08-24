import { SyHeaders } from './headers.js';

export interface SyRequestInit {
  method?: string;
  headers?: HeadersInit;
  body?: BodyInit | null;
  signal?: AbortSignal | null;
  proxy?: string;
  token?: string;
  timeout?: number;
  maxResponseSize?: number;
  keepAlive?: boolean;
}

/**
 * Web-standard Request-compatible representation for syfetch requests.
 */
export class SyRequest {
  readonly url: string;
  readonly method: string;
  readonly headers: SyHeaders;
  readonly body: Uint8Array | null = null;
  readonly signal?: AbortSignal | null;
  readonly proxy?: string;
  readonly token?: string;
  readonly timeout?: number;
  readonly maxResponseSize?: number;
  private _bodyConsumed = false;

  constructor(input: string | URL | SyRequest, init?: SyRequestInit) {
    if (input instanceof SyRequest) {
      this.url = input.url;
      this.method = (init?.method ?? input.method).toUpperCase();
      this.headers = new SyHeaders(init?.headers ?? input.headers);
      this.signal = init?.signal ?? input.signal;
      this.proxy = init?.proxy ?? input.proxy;
      this.token = init?.token ?? input.token;
      this.timeout = init?.timeout ?? input.timeout;
      this.maxResponseSize = init?.maxResponseSize ?? input.maxResponseSize;
      this.body = input.body ? new Uint8Array(input.body) : null;
    } else {
      this.url = typeof input === 'string' ? input : input.toString();
      this.method = (init?.method ?? 'GET').toUpperCase();
      this.headers = new SyHeaders(init?.headers);
      this.signal = init?.signal;
      this.proxy = init?.proxy;
      this.token = init?.token;
      this.timeout = init?.timeout;
      this.maxResponseSize = init?.maxResponseSize;

      if (init?.body !== undefined && init?.body !== null) {
        if (typeof init.body === 'string') {
          this.body = new TextEncoder().encode(init.body);
        } else if (init.body instanceof Uint8Array) {
          this.body = init.body;
        } else if (init.body instanceof ArrayBuffer) {
          this.body = new Uint8Array(init.body);
        } else if (ArrayBuffer.isView(init.body)) {
          this.body = new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength);
        } else if (typeof (init.body as any).toString === 'function') {
          this.body = new TextEncoder().encode(String(init.body));
        }
      }
    }
  }

  get bodyUsed(): boolean {
    return this._bodyConsumed;
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    const bytes = await this.bytes();
    const copy = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(copy).set(bytes);
    return copy;
  }

  async bytes(): Promise<Uint8Array> {
    if (this._bodyConsumed) throw new TypeError('Body already consumed');
    this._bodyConsumed = true;
    return this.body ? new Uint8Array(this.body) : new Uint8Array(0);
  }

  async text(): Promise<string> {
    const bytes = await this.bytes();
    return new TextDecoder('utf-8').decode(bytes);
  }

  async json(): Promise<any> {
    const raw = await this.text();
    return JSON.parse(raw);
  }

  clone(): SyRequest {
    return new SyRequest(this);
  }
}
