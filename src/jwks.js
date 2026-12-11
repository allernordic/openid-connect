import { createRemoteJWKSet, customFetch } from 'jose';

/** @type {Map<Function | undefined, Map<string, ReturnType<typeof createRemoteJWKSet>>>} */
const caches = new Map();

/**
 * Get a remote JWKS resolver for a JWKS URI, shared across callers so keys are not refetched on every verification
 * @param {string | URL} jwksUri
 * @param {object} [options]
 * @param {string} [options.userAgent] User-Agent header for the key requests
 * @param {number} [options.timeout] timeout in milliseconds for the key requests
 * @param {import('types').ConfigParams['customFetch']} [options.fetch] custom fetch method for the key requests
 * @returns {ReturnType<typeof createRemoteJWKSet>}
 */
export function getRemoteJWKSet(jwksUri, { userAgent, timeout, fetch } = {}) {
  let cache = caches.get(fetch);
  if (!cache) {
    cache = new Map();
    caches.set(fetch, cache);
  }

  const key = JSON.stringify([jwksUri, userAgent, timeout]);
  let jwks = cache.get(key);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(jwksUri), {
      ...(userAgent && { headers: { 'user-agent': userAgent } }),
      ...(timeout && { timeoutDuration: Math.ceil(timeout) }),
      ...(fetch && { [customFetch]: fetch }),
    });
    cache.set(key, jwks);
  }
  return jwks;
}
