/**
 * Regression tests for HTTP request injection and smuggling through the client.
 *
 * Each case below was a working exploit before the header/method/framing validation
 * landed; the comments record what the serialised request used to look like on the wire,
 * so the reason each assertion exists stays legible.
 */
import { describe, it, expect } from 'vitest';
import { SyHeaders } from '../src/headers.js';
import { serializeHttpRequest } from '../src/http.js';

const dec = (u8: Uint8Array) => new TextDecoder('latin1').decode(u8);
const enc = (s: string) => new TextEncoder().encode(s);
const URL_ = new URL('https://victim.example/');

describe('[AUDIT] request injection through caller-supplied values', () => {
  it('SMUG-1 a CRLF in a header value cannot smuggle a second request', () => {
    const h = new SyHeaders();
    // An application forwarding a semi-trusted value into a header, e.g. a request id,
    // a filename, a locale, or a user-supplied API key.
    //
    // Previously this produced two request lines inside one authenticated TLS session,
    // the second reaching /internal/admin with a forged X-Forwarded-For.
    expect(() =>
      h.set(
        'x-request-id',
        'abc\r\n' +
          'X-Forwarded-For: 127.0.0.1\r\n' +
          'Content-Length: 0\r\n' +
          '\r\n' +
          'GET /internal/admin HTTP/1.1\r\n' +
          'Host: victim.example\r\n' +
          'X-Ignore: '
      )
    ).toThrow(TypeError);
  });

  it('SMUG-2 the request method cannot be injected', () => {
    // Previously emitted `GET /A HTTP/1.1` followed by the attacker's own header lines.
    expect(() =>
      serializeHttpRequest(
        'GET /a HTTP/1.1\r\nHost: victim.example\r\nX-Evil: 1\r\nGET',
        URL_,
        new SyHeaders()
      )
    ).toThrow(TypeError);
  });

  it('SMUG-3 a caller-supplied Content-Length cannot disagree with the body', () => {
    const h = new SyHeaders();
    h.set('content-length', '5');
    // Previously declared 5 while sending 42 bytes, leaving 37 bytes to be parsed by the
    // target as a pipelined request.
    expect(() =>
      serializeHttpRequest('POST', URL_, h, enc('helloGET /admin HTTP/1.1\r\nHost: v\r\n\r\n'))
    ).toThrow(TypeError);
  });

  it('SMUG-4 a caller-supplied Host cannot diverge from the verified hostname', () => {
    const h = new SyHeaders();
    h.set('host', 'admin.internal');
    // Previously TLS authenticated victim.example while the target saw
    // `Host: admin.internal`, which is virtual-host confusion by construction.
    expect(() => serializeHttpRequest('GET', URL_, h)).toThrow(TypeError);
  });

  it('SMUG-5 the framing syfetch emits is exactly one well-formed request', () => {
    const h = new SyHeaders();
    h.set('x-request-id', 'abc-123');
    h.set('authorization', 'Bearer token');
    const wire = dec(serializeHttpRequest('POST', URL_, h, enc('hello')));

    const [head, ...rest] = wire.split('\r\n\r\n');
    const lines = head.split('\r\n');

    expect(lines[0]).toBe('POST / HTTP/1.1');
    expect(lines.filter((l) => / HTTP\/1\.1$/.test(l))).toHaveLength(1);
    expect(lines.filter((l) => /^Host:/i.test(l))).toEqual(['Host: victim.example']);
    expect(lines.filter((l) => /^Content-Length:/i.test(l))).toEqual(['Content-Length: 5']);
    expect(lines.filter((l) => /^Connection:/i.test(l))).toEqual(['Connection: close']);
    expect(rest.join('\r\n\r\n')).toBe('hello');
  });
});
