import { jwtVerify } from 'jose';

import { Debug } from '../debug.js';
import { ServiceUnavailableError, UnauthorizedError } from '../errors.js';
import { getRemoteJWKSet } from '../jwks.js';

const debug = Debug('requiresBearerAuth');

/**
 * Key lookup errors caused by the token, any other is a failure to get the keys from the issuer
 */
const TOKEN_KEY_ERRORS = ['ERR_JWKS_NO_MATCHING_KEY', 'ERR_JWKS_MULTIPLE_MATCHING_KEYS', 'ERR_JOSE_NOT_SUPPORTED'];

/**
 * Protect JSON API routes with an OAuth2 bearer access token (JWT) issued by the issuer for `audience`,
 * e.g. for cross-origin AJAX callers or other services.
 *
 * The verified token is exposed as `req.bearerAuth = { payload, protectedHeader, token }`, and the
 * `requiresAuth` family can be chained after this middleware to authorize on its claims. A missing or
 * invalid token is rejected with an `UnauthorizedError` (401) whose `headers` carry the `WWW-Authenticate`
 * challenge to apply to the response. If the issuer is unavailable, so that the token cannot be verified, the
 * request fails with a `ServiceUnavailableError` (503). With `fallthrough: true` a request without a token continues unauthenticated.
 *
 * @param {import('types').BearerAuthParams} params
 * @returns {import('express').RequestHandler}
 */
export function requiresBearerAuth(params) {
  const { issuerBaseURL, audience, clockTolerance = 60, httpTimeout = 5000, fallthrough = false } = params || {};
  if (!issuerBaseURL) throw new TypeError('"issuerBaseURL" is required');
  if (!audience) throw new TypeError('"audience" is required');
  if (!Number.isInteger(httpTimeout) || httpTimeout < 500) throw new TypeError('"httpTimeout" must be an integer of at least 500');

  // the base must end with a slash, or relative resolution drops its last path segment
  const discoveryUrl = new URL('.well-known/openid-configuration', issuerBaseURL.endsWith('/') ? issuerBaseURL : `${issuerBaseURL}/`);

  /** @type {ReturnType<typeof discoverIssuer> | undefined} */
  let verifier;

  return async function bearerAuthMiddleware(req, _res, next) {
    const match = /^Bearer +(\S+)$/i.exec(req.get('authorization') || '');
    if (!match) {
      if (fallthrough) {
        debug('no bearer token presented, falling through to the next handler');
        return next();
      }
      debug('no bearer token presented');
      return next(new UnauthorizedError('A bearer token is required for this route.', { 'WWW-Authenticate': 'Bearer' }));
    }
    const token = match[1];

    try {
      verifier = verifier || discoverIssuer(discoveryUrl, httpTimeout);
      const { issuer, jwks } = await verifier.catch((err) => {
        verifier = undefined;
        throw new ServiceUnavailableError('Issuer is unavailable.', { cause: err });
      });
      const { payload, protectedHeader } = await jwtVerify(token, jwks, { issuer, audience, clockTolerance });
      req.bearerAuth = { payload, protectedHeader, token };
    } catch (/** @type {any} */ err) {
      if (err instanceof ServiceUnavailableError) {
        debug('bearer token could not be verified: %o', err.cause);
        return next(err);
      }
      debug('bearer token rejected: %s', err.message);
      return next(new UnauthorizedError('Invalid bearer token.', { 'WWW-Authenticate': 'Bearer error="invalid_token"' }));
    }
    next();
  };
}

/**
 * Resolve the issuer identifier and JWKS from the OIDC discovery document
 * @param {URL} discoveryUrl
 * @param {number} timeout milliseconds
 */
async function discoverIssuer(discoveryUrl, timeout) {
  const response = await fetch(discoveryUrl, { signal: AbortSignal.timeout(timeout) });
  if (!response.ok) {
    throw new Error(`Discovery request to ${discoveryUrl} failed with status ${response.status}`);
  }
  const metadata = /** @type {{issuer?: string, jwks_uri?: string}} */ (await response.json());
  if (!metadata.issuer || !metadata.jwks_uri) {
    throw new Error('No issuer or JWKS URI found in issuer metadata');
  }

  const remoteJWKSet = getRemoteJWKSet(metadata.jwks_uri);
  return {
    issuer: metadata.issuer,
    /** @type {import('jose').JWTVerifyGetKey} */
    async jwks(...args) {
      try {
        return await remoteJWKSet(...args);
      } catch (/** @type {any} */ err) {
        if (TOKEN_KEY_ERRORS.includes(err.code)) throw err;
        throw new ServiceUnavailableError('Issuer is unavailable.', { cause: err });
      }
    },
  };
}
