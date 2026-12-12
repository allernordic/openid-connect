import { parseCookie } from 'cookie';

import { COOKIES, SESSION, SESSION_STORE } from './constants.js';
import { isLoggedOut } from './hooks/backchannelLogout/isLoggedOut.js';

/**
 * Load the session of a request from its cookies and expose it as `req[config.session.name]`.
 * Rejects if the custom session store fails
 * @param {import('./cookie-store.js').DefaultCookieStore} store
 * @param {import('types').OidcRequestState} req
 * @param {string | undefined} cookieHeader the request `Cookie` header
 * @param {string} sessionName
 */
export async function loadSession(store, req, cookieHeader, sessionName) {
  req[COOKIES] = parseCookie(cookieHeader || '');

  await store.getSession(req);

  attachSessionObject(req, sessionName);

  const cookieApi = (req[SESSION_STORE] = store.api(req));

  await cookieApi.setSessionCookie();
}

/**
 * End the session of an authenticated request that was logged out by Back-Channel Logout since the login
 * @param {import('types').ConfigParams} config
 * @param {import('types').OidcRequestState} req
 */
export async function endLoggedOutSession(config, req) {
  if (!req.oidc.isAuthenticated()) return;

  // @ts-ignore
  const isLoggedOutFn = config.backchannelLogout.isLoggedOut || isLoggedOut;
  if (await isLoggedOutFn(req, config)) {
    req[SESSION] = undefined;
  }
}

/**
 * Ensure a route path starts with a slash
 * @param {string} path endpoint path
 * @returns {string} endpoint path with leading slash
 */
export function enforceLeadingSlash(path) {
  return path.split('')[0] === '/' ? path : '/' + path;
}

/**
 * Whether a route path matches a request path, case insensitively and with an optional trailing slash
 * @param {string} path route path
 * @param {string} pathname request path
 */
export function matchPath(path, pathname) {
  const normalize = (/** @type {string} */ value) => (value.length > 1 ? value.replace(/\/$/, '') : value).toLowerCase();
  return normalize(path) === normalize(pathname);
}

/**
 * Get a copy of the configuration that is safe to log
 * @param {import('types').ConfigParams} config
 */
export function redact(config) {
  const copy = /** @type {Record<string, any>} */ ({ ...config });
  for (const name of ['secret', 'clientSecret', 'clientAssertionSigningKey']) {
    if (copy[name]) copy[name] = '[redacted]';
  }
  // a store may hold the credentials of its database client
  for (const name of ['session', 'backchannelLogout']) {
    if (copy[name]?.store) copy[name] = { ...copy[name], store: '[redacted]' };
  }
  return copy;
}

/**
 * Expose session data on the request as `req[sessionName]`
 * @param {import('types').OidcRequestState} req
 * @param {string} sessionName
 */
function attachSessionObject(req, sessionName) {
  Object.defineProperty(req, sessionName, {
    enumerable: true,
    get() {
      return this[SESSION]?.getSessionData();
    },
    set(arg) {
      if (arg === null || arg === undefined) {
        this[SESSION] = undefined;
      } else {
        throw new TypeError('session object cannot be reassigned');
      }
    },
  });
}
