import { FetchAuth } from './fetch.js';
import { checkAccess, claimCheckGuard, claimEqualsGuard, claimIncludesGuard, LOGIN, requiresAuthGuard } from './guards.js';

export { ForbiddenError, OpenIDConnectBadRequest, OpenIDConnectError, ServiceUnavailableError, UnauthorizedError } from './errors.js';
export { FetchContext } from './fetch.js';
export { Store } from './store.js';

/**
 * @typedef {import('types').FetchConfigParams} FetchConfigParams configuration of `auth()`
 * @typedef {import('types').OidcEnv} OidcEnv Hono environment with the auth context as `c.var.oidc`
 * @typedef {import('types').OidcRequest} OidcRequest request that hooks and claim checks receive
 */

/**
 * OpenID Connect authentication middleware for Hono: manages the session, answers the login, logout and callback
 * routes, and protects the routes after it unless `authRequired` is `false`. The auth context is available as
 * `c.var.oidc`. Errors, e.g. a failed callback or an `UnauthorizedError`, are thrown for `app.onError` to answer
 * @param {Partial<import('types').FetchConfigParams>} [params] configuration
 * @returns {import('hono').MiddlewareHandler<import('types').OidcEnv>}
 */
export function auth(params) {
  const core = new FetchAuth(params);
  const required = core.config.authRequired ? requiresAuthGuard() : undefined;
  const silent = core.config.attemptSilentLogin;

  return async function oidcMiddleware(c, next) {
    const request = c.req.raw;
    const oidc = await core.load(request);
    c.set('oidc', oidc);

    let response;
    try {
      response = await core.route(oidc);
      if (!response && required) response = await enforce(required, request, oidc);
      if (!response && silent) response = await oidc.silentLogin();
    } catch (err) {
      for (const cookie of await core.commit(oidc)) c.header('set-cookie', cookie, { append: true });
      throw err;
    }

    if (response) {
      for (const cookie of await core.commit(oidc)) response.headers.append('set-cookie', cookie);
      return response;
    }

    await next();

    for (const cookie of await core.commit(oidc)) c.header('set-cookie', cookie, { append: true });
  };
}

/**
 * Require an authenticated end-user. Anonymous requests are sent to login, or rejected with an `UnauthorizedError` (401)
 * @param {((req: import('types').OidcRequest) => boolean) | import('types').RequiresAuthOptions} [requiresLoginCheck] custom check returning `true` when login is required, or options
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function requiresAuth(requiresLoginCheck, options) {
  return honoGuard(requiresAuthGuard(requiresLoginCheck, options));
}

/**
 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
 * @param {string} claim
 * @param {string|number|boolean|null} expected
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimEquals(claim, expected, options) {
  return honoGuard(claimEqualsGuard(claim, expected, options));
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include every value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 */
export function claimIncludes(claim, ...args) {
  return honoGuard(claimIncludesGuard('every', claim, args));
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include at least one value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 */
export function claimIncludesAny(claim, ...args) {
  return honoGuard(claimIncludesGuard('some', claim, args));
}

/**
 * Authorize an authenticated request with a custom check. Return a truthy value to allow
 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
 * @param {(req: import('types').OidcRequest, claims: import('types').IdTokenClaims) => unknown} func
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimCheck(func, options) {
  return honoGuard(claimCheckGuard(func, options));
}

/**
 * Attempt a login without user interaction, once per browser session, for anonymous requests that accept HTML
 * @returns {import('hono').MiddlewareHandler<import('types').OidcEnv>}
 */
export function attemptSilentLogin() {
  return async function silentLoginMiddleware(c, next) {
    const oidc = c.get('oidc');
    if (!oidc) throw new Error('c.var.oidc is not found, did you include the auth middleware?');
    const response = await oidc.silentLogin();
    if (response) return response;
    await next();
  };
}

/**
 * Hono middleware enforcing a guard
 * @param {import('types').Guard} guard
 * @returns {import('hono').MiddlewareHandler<import('types').OidcEnv>}
 */
function honoGuard(guard) {
  return async function requiresLoginMiddleware(c, next) {
    const response = await enforce(guard, c.req.raw, c.get('oidc'));
    if (response) return response;
    await next();
  };
}

/**
 * Enforce a guard on a request. Resolves to the login response when the request is sent to login, rejects when it is refused
 * @param {import('types').Guard} guard
 * @param {Request} request
 * @param {import('./fetch.js').FetchContext} [oidc]
 * @returns {Promise<Response | undefined>}
 */
async function enforce(guard, request, oidc) {
  const login = oidc && { errorOnRequiredAuth: oidc.errorOnRequiredAuth, acceptsHtml: () => oidc.acceptsHtml() };
  const outcome = checkAccess(guard, /** @type {import('types').OidcRequest} */ (request), login);
  if (outcome === LOGIN) return await oidc.login();
  if (outcome) throw outcome;
}
