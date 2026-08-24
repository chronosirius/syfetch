/**
 * Spec-compliant SyHeaders implementation.
 */
export class SyHeaders implements Headers {
  private map: Map<string, string> = new Map();

  constructor(init?: HeadersInit) {
    if (!init) return;
    if (init instanceof SyHeaders || (typeof Headers !== 'undefined' && init instanceof Headers)) {
      init.forEach((val, key) => this.append(key, val));
    } else if (Array.isArray(init)) {
      for (const [key, val] of init) {
        this.append(key, val);
      }
    } else if (typeof init === 'object') {
      for (const [key, val] of Object.entries(init)) {
        this.append(key, String(val));
      }
    }
  }

  append(name: string, value: string): void {
    const key = name.toLowerCase().trim();
    const existing = this.map.get(key);
    this.map.set(key, existing ? `${existing}, ${value.trim()}` : value.trim());
  }

  delete(name: string): void {
    this.map.delete(name.toLowerCase().trim());
  }

  get(name: string): string | null {
    return this.map.get(name.toLowerCase().trim()) ?? null;
  }

  getSetCookie(): string[] {
    const val = this.get('set-cookie');
    return val ? [val] : [];
  }

  has(name: string): boolean {
    return this.map.has(name.toLowerCase().trim());
  }

  set(name: string, value: string): void {
    this.map.set(name.toLowerCase().trim(), value.trim());
  }

  forEach(callbackfn: (value: string, key: string, parent: Headers) => void): void {
    this.map.forEach((val, key) => callbackfn(val, key, this));
  }

  *entries(): IterableIterator<[string, string]> {
    yield* this.map.entries();
  }

  *keys(): IterableIterator<string> {
    yield* this.map.keys();
  }

  *values(): IterableIterator<string> {
    yield* this.map.values();
  }

  [Symbol.iterator](): IterableIterator<[string, string]> {
    return this.entries();
  }
}
