/**
 * Spec-compliant SyHeaders implementation.
 */

/**
 * RFC 9110 `token`: the only characters allowed in a header field name.
 * Anything else -- a space, a colon, a control character -- would change the framing of
 * the serialised request rather than the value of a header.
 */
const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * RFC 9110 `field-value`: visible ASCII, space, horizontal tab, and obs-text. Notably
 * this excludes CR, LF and NUL, which are what turn a value into injected headers or an
 * entire smuggled request.
 */
// eslint-disable-next-line no-control-regex
const FIELD_VALUE_RE = /^[\t\x20-\x7e\x80-\xff]*$/;

/**
 * Header names a caller may not set, because they determine message framing, connection
 * lifetime, or the identity of the peer that syfetch authenticated with TLS. This is the
 * Fetch standard's forbidden-request-header concept, narrowed to what matters here.
 */
export const FORBIDDEN_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  'connection',
  'content-length',
  'expect',
  'host',
  'keep-alive',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'via',
]);

function assertValidName(name: string): string {
  const key = String(name).toLowerCase();
  if (!TOKEN_RE.test(key)) {
    throw new TypeError(`Invalid header name: ${JSON.stringify(name)}`);
  }
  return key;
}

function assertValidValue(name: string, value: string): string {
  // Leading and trailing whitespace is stripped by the Fetch standard before validation.
  const trimmed = String(value).replace(/^[\t\x20]+|[\t\x20]+$/g, '');
  if (!FIELD_VALUE_RE.test(trimmed)) {
    throw new TypeError(
      `Invalid header value for ${JSON.stringify(name)}: values may not contain ` +
        `CR, LF, NUL or other control characters`
    );
  }
  return trimmed;
}

export class SyHeaders implements Headers {
  /** Lower-cased name -> ordered list of values, preserving duplicates. */
  private map: Map<string, string[]> = new Map();

  constructor(init?: HeadersInit) {
    if (!init) return;
    if (init instanceof SyHeaders) {
      for (const [key, val] of init.entriesRaw()) this.append(key, val);
    } else if (typeof Headers !== 'undefined' && init instanceof Headers) {
      init.forEach((val, key) => this.append(key, val));
    } else if (Array.isArray(init)) {
      for (const pair of init) {
        if (!Array.isArray(pair) || pair.length !== 2) {
          throw new TypeError('Header init sequence entries must be [name, value] pairs');
        }
        this.append(pair[0], pair[1]);
      }
    } else if (typeof init === 'object') {
      for (const [key, val] of Object.entries(init)) {
        this.append(key, String(val));
      }
    }
  }

  append(name: string, value: string): void {
    const key = assertValidName(name);
    const val = assertValidValue(name, value);
    const existing = this.map.get(key);
    if (existing) existing.push(val);
    else this.map.set(key, [val]);
  }

  delete(name: string): void {
    this.map.delete(assertValidName(name));
  }

  get(name: string): string | null {
    const values = this.map.get(assertValidName(name));
    if (!values || values.length === 0) return null;
    // The Fetch standard combines duplicates with ", " for `get`. Callers that need the
    // individual values must use getAll (or getSetCookie for Set-Cookie).
    return values.join(', ');
  }

  /** All values for a header, in the order they were received. */
  getAll(name: string): string[] {
    return [...(this.map.get(assertValidName(name)) ?? [])];
  }

  getSetCookie(): string[] {
    return this.getAll('set-cookie');
  }

  has(name: string): boolean {
    return this.map.has(assertValidName(name));
  }

  set(name: string, value: string): void {
    const key = assertValidName(name);
    this.map.set(key, [assertValidValue(name, value)]);
  }

  forEach(callbackfn: (value: string, key: string, parent: Headers) => void): void {
    for (const [key] of this.map) {
      callbackfn(this.get(key)!, key, this);
    }
  }

  /** Iterates one entry per value, so duplicates survive a round trip. */
  *entriesRaw(): IterableIterator<[string, string]> {
    for (const [key, values] of this.map) {
      for (const value of values) yield [key, value];
    }
  }

  *entries(): IterableIterator<[string, string]> {
    for (const [key] of this.map) yield [key, this.get(key)!];
  }

  *keys(): IterableIterator<string> {
    yield* this.map.keys();
  }

  *values(): IterableIterator<string> {
    for (const [key] of this.map) yield this.get(key)!;
  }

  [Symbol.iterator](): IterableIterator<[string, string]> {
    return this.entries();
  }
}
