import { ProxyConnectionError } from './errors.js';
import { validateProxyPrivacy } from './privacy.js';

export interface BlindSocketTunnelOptions {
  proxyUrl: string;
  targetHost: string;
  targetPort?: number;
  token?: string;
  connectTimeoutMs?: number;
  readTimeoutMs?: number;
}

/**
 * Blind Layer 4 byte relay tunnel over WebSocket or raw stream.
 * Encapsulates raw TLS records in binary frames without terminating TLS.
 */
export class BlindSocketTunnel {
  private ws: any = null;
  private inbox: Uint8Array[] = [];
  private waiters: Array<{
    resolve: (chunk: Uint8Array | null) => void;
    reject: (err: Error) => void;
    timer?: any;
  }> = [];
  private closed = false;
  private connected = false;
  private error: Error | null = null;

  readonly options: BlindSocketTunnelOptions;
  readonly fullProxyUrl: string;

  constructor(options: BlindSocketTunnelOptions) {
    this.options = {
      connectTimeoutMs: 15000,
      readTimeoutMs: 30000,
      targetPort: 443,
      ...options,
    };

    const targetPort = options.targetPort ?? 443;
    const target = `${options.targetHost}:${targetPort}`;

    let base = options.proxyUrl.trim();
    // Convert http/https proxy URLs to ws/wss if needed
    if (base.startsWith('http://')) {
      base = 'ws://' + base.slice(7);
    } else if (base.startsWith('https://')) {
      base = 'wss://' + base.slice(8);
    }

    const sep = base.includes('?') ? '&' : '?';
    let url = `${base}${sep}target=${encodeURIComponent(target)}`;
    if (options.token) {
      url += `&token=${encodeURIComponent(options.token)}`;
    }
    this.fullProxyUrl = url;
  }

  /**
   * Establishes the WebSocket connection to the proxy server with timeout protection.
   */
  async connect(): Promise<void> {
    if (this.connected) return;
    if (this.closed) throw new ProxyConnectionError('Cannot connect a closed tunnel');

    // Verify proxy transparency metadata before connecting
    await validateProxyPrivacy(this.options.proxyUrl);

    return new Promise<void>((resolve, reject) => {
      const timeoutMs = this.options.connectTimeoutMs ?? 15000;
      let timer: any = null;

      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          this.close();
          reject(new ProxyConnectionError(`Proxy connection timed out after ${timeoutMs}ms (${this.fullProxyUrl})`));
        }, timeoutMs);
      }

      try {
        const WSClass = typeof WebSocket !== 'undefined'
          ? WebSocket
          : (globalThis as any).WebSocket;

        if (!WSClass) {
          throw new ProxyConnectionError(
            'WebSocket implementation not found in global environment. In Node.js, ensure globalThis.WebSocket or ws is available.'
          );
        }

        this.ws = new WSClass(this.fullProxyUrl);
        this.ws.binaryType = 'arraybuffer';

        this.ws.onopen = () => {
          if (timer) clearTimeout(timer);
          this.connected = true;
          resolve();
        };

        this.ws.onmessage = (event: any) => {
          let data: Uint8Array;
          if (event.data instanceof ArrayBuffer) {
            data = new Uint8Array(event.data);
          } else if (ArrayBuffer.isView(event.data)) {
            data = new Uint8Array(event.data.buffer, event.data.byteOffset, event.data.byteLength);
          } else if (typeof event.data === 'string') {
            data = new TextEncoder().encode(event.data);
          } else {
            return;
          }

          if (this.waiters.length > 0) {
            const waiter = this.waiters.shift()!;
            if (waiter.timer) clearTimeout(waiter.timer);
            waiter.resolve(data);
          } else {
            this.inbox.push(data);
          }
        };

        this.ws.onerror = (event: any) => {
          const errMsg = event.message || event.error?.message || 'WebSocket proxy connection error';
          this.error = new ProxyConnectionError(`Tunnel error: ${errMsg}`);
          if (!this.connected) {
            if (timer) clearTimeout(timer);
            reject(this.error);
          }
          this.notifyWaitersError(this.error);
        };

        this.ws.onclose = (event: any) => {
          if (timer) clearTimeout(timer);
          this.closed = true;
          this.connected = false;
          if (event && event.code && event.code !== 1000 && !this.error) {
            this.error = new ProxyConnectionError(
              `Proxy closed connection unexpectedly: code ${event.code} (${event.reason || 'no reason'})`
            );
          }
          this.notifyWaitersClosed();
        };
      } catch (err: any) {
        if (timer) clearTimeout(timer);
        this.close();
        reject(new ProxyConnectionError(`Failed to initialize WebSocket tunnel: ${err.message}`));
      }
    });
  }

  /**
   * Transmits raw binary data (e.g. TLS records) through the tunnel to the proxy.
   */
  async send(data: Uint8Array): Promise<void> {
    if (!this.connected || !this.ws) {
      throw new ProxyConnectionError('Cannot send on disconnected tunnel');
    }
    if (this.ws.readyState !== 1) { // 1 = OPEN
      throw new ProxyConnectionError(`WebSocket is not open (readyState: ${this.ws.readyState})`);
    }

    try {
      this.ws.send(data);
    } catch (err: any) {
      throw new ProxyConnectionError(`Failed to send data through proxy tunnel: ${err.message}`);
    }
  }

  /**
   * Reads the next available incoming binary chunk received from the proxy.
   * Returns null when the tunnel is cleanly closed and all queued data is drained.
   */
  async readNext(customTimeoutMs?: number): Promise<Uint8Array | null> {
    if (this.inbox.length > 0) {
      return this.inbox.shift()!;
    }

    if (this.closed) {
      if (this.error) throw this.error;
      return null;
    }

    return new Promise<Uint8Array | null>((resolve, reject) => {
      const timeoutMs = customTimeoutMs ?? this.options.readTimeoutMs ?? 30000;
      let timer: any = null;

      const waiter: {
        resolve: (chunk: Uint8Array | null) => void;
        reject: (err: Error) => void;
        timer?: any;
      } = {
        resolve,
        reject,
      };

      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.waiters.indexOf(waiter);
          if (idx !== -1) {
            this.waiters.splice(idx, 1);
          }
          reject(new ProxyConnectionError(`Read from proxy timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        waiter.timer = timer;
      }

      this.waiters.push(waiter);
    });
  }

  /**
   * Closes the tunnel and terminates the underlying WebSocket.
   */
  close(): void {
    this.closed = true;
    this.connected = false;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.notifyWaitersClosed();
  }

  get isConnected(): boolean {
    return this.connected && this.ws !== null && this.ws.readyState === 1;
  }

  private notifyWaitersClosed(): void {
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
      if (waiter.timer) clearTimeout(waiter.timer);
      if (this.error) {
        waiter.reject(this.error);
      } else {
        waiter.resolve(null);
      }
    }
  }

  private notifyWaitersError(err: Error): void {
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.reject(err);
    }
  }
}
