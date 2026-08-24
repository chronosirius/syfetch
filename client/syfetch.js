/**
 * syfetch - Privacy-Preserving Zero-Knowledge CORS Proxy Fetch Library
 * Compatibility shim pointing to the compiled distribution bundle.
 */

if (typeof module !== 'undefined' && module.exports) {
  module.exports = require('./dist/index.cjs');
}
