import { initSync, TlsClientSession, type InitOutput, type SyncInitInput } from './wasm-pkg/syfetch_wasm_tls.js';
import { WASM_BASE64 } from './wasm-binary.js';

let initialized = false;
let initPromise: Promise<void> | null = null;

function base64ToUint8Array(base64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(base64, 'base64'));
  }
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

/**
 * Initializes the Rustls WebAssembly TLS engine.
 * If no custom module or buffer is provided, initializes using the inline base64 WASM binary.
 */
export async function initWasm(moduleOrBytes?: SyncInitInput): Promise<InitOutput> {
  if (initialized) {
    return (initSync as any);
  }

  if (moduleOrBytes) {
    const out = initSync({ module: moduleOrBytes as any });
    initialized = true;
    return out;
  }

  const wasmBytes = base64ToUint8Array(WASM_BASE64);
  const out = initSync({ module: wasmBytes });
  initialized = true;
  return out;
}

/**
 * Ensures that the WASM module is initialized before performing cryptographic TLS operations.
 */
export async function ensureWasmInitialized(): Promise<void> {
  if (initialized) return;
  if (!initPromise) {
    initPromise = (async () => {
      await initWasm();
    })();
  }
  await initPromise;
}

/**
 * Synchronous initialization using embedded WASM binary.
 */
export function initWasmSync(): void {
  if (initialized) return;
  const wasmBytes = base64ToUint8Array(WASM_BASE64);
  initSync({ module: wasmBytes });
  initialized = true;
}

export function isWasmInitialized(): boolean {
  return initialized;
}

export { TlsClientSession };
