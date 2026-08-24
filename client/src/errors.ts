/**
 * Standardized Syfetch Error Hierarchy
 */

export class SyfetchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SyfetchError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class SyfetchConfigurationError extends SyfetchError {
  constructor(message: string) {
    super(message);
    this.name = 'SyfetchConfigurationError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class SyfetchTlsError extends SyfetchError {
  constructor(message: string) {
    super(message);
    this.name = 'SyfetchTlsError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class SyfetchCertValidationError extends SyfetchTlsError {
  readonly hostname: string;
  readonly reason: string;

  constructor(hostname: string, reason: string) {
    super(`Certificate validation failed for '${hostname}': ${reason}`);
    this.name = 'SyfetchCertValidationError';
    this.hostname = hostname;
    this.reason = reason;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class ProxyConnectionError extends SyfetchError {
  constructor(message: string) {
    super(message);
    this.name = 'ProxyConnectionError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class HttpProtocolError extends SyfetchError {
  constructor(message: string) {
    super(message);
    this.name = 'HttpProtocolError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class SyfetchResponseSizeLimitError extends SyfetchError {
  readonly bytesRead: number;
  readonly limit: number;

  constructor(bytesRead: number, limit: number) {
    super(`Response size exceeded limit: read ${bytesRead} bytes, limit is ${limit} bytes`);
    this.name = 'SyfetchResponseSizeLimitError';
    this.bytesRead = bytesRead;
    this.limit = limit;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

// Aliases for backwards compatibility
export const TlsHandshakeError = SyfetchTlsError;
export type TlsHandshakeError = SyfetchTlsError;
export const CertValidationError = SyfetchCertValidationError;
export type CertValidationError = SyfetchCertValidationError;
