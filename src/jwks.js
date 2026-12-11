import { createRemoteJWKSet } from 'jose';

const cache = new Map();

/**
 * Get a remote JWKS resolver for a JWKS URI, shared across callers so keys are not refetched on every verification
 * @param {string | URL} jwksUri
 * @param {string} [userAgent] User-Agent header for the key requests
 * @returns {ReturnType<typeof createRemoteJWKSet>}
 */
export function getRemoteJWKSet(jwksUri, userAgent) {
  const key = JSON.stringify([jwksUri, userAgent]);
  let jwks = cache.get(key);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(jwksUri), userAgent && { headers: { 'user-agent': userAgent } });
    cache.set(key, jwks);
  }
  return jwks;
}
