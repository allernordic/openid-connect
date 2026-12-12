import { checkAccess, claimCheckGuard, claimEqualsGuard, claimIncludesGuard, LOGIN, requiresAuthGuard } from '../guards.js';

/**
 * Require an authenticated end-user, by session or by `requiresBearerAuth()`. Anonymous requests are sent to login,
 * or rejected with an `UnauthorizedError` (401)
 * @param {((req: import('express').Request) => boolean) | import('types').RequiresAuthOptions} [requiresLoginCheck] custom check returning `true` when login is required, or options
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function requiresAuth(requiresLoginCheck, options) {
  return expressGuard(requiresAuthGuard(requiresLoginCheck, options));
}

/**
 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
 * @param {string} claim
 * @param {string|number|boolean|null} expected
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimEquals(claim, expected, options) {
  return expressGuard(claimEqualsGuard(claim, expected, options));
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include every value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 */
export function claimIncludes(claim, ...args) {
  return expressGuard(claimIncludesGuard('every', claim, args));
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include at least one value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 */
export function claimIncludesAny(claim, ...args) {
  return expressGuard(claimIncludesGuard('some', claim, args));
}

/**
 * Authorize an authenticated request with a custom check. Return a truthy value to allow
 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
 * @param {(req: import('express').Request, claims: import('types').IdTokenClaims) => unknown} func
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimCheck(func, options) {
  return expressGuard(claimCheckGuard(func, options));
}

/**
 * Express middleware enforcing a guard
 * @param {import('types').Guard} guard
 * @returns {import('express').RequestHandler}
 */
function expressGuard(guard) {
  return function requiresLoginMiddleware(req, res, next) {
    const login = res.oidc && { errorOnRequiredAuth: res.oidc.errorOnRequiredAuth, acceptsHtml: () => !!req.accepts('html') };
    const outcome = checkAccess(guard, req, login);
    if (outcome === LOGIN) {
      res.oidc.login();
      return;
    }
    next(outcome);
  };
}
