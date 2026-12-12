import { Debug } from './debug.js';
import { ForbiddenError, UnauthorizedError } from './errors.js';

const debug = Debug('requiresAuth');

/**
 * Login is required, and the request accepts being sent to login
 */
export const LOGIN = Symbol('login');

/**
 * Check a request against a guard of the `requiresAuth` family. Anonymous requests are sent to login when `login`
 * allows it, else rejected with an `UnauthorizedError` (401); unauthorized requests are rejected with a `ForbiddenError` (403)
 * @param {import('types').Guard} guard
 * @param {import('types').OidcRequestState} req request with `oidc` or `bearerAuth`
 * @param {{errorOnRequiredAuth: boolean, acceptsHtml: () => boolean}} [login] how the session based auth handles anonymous requests, absent without it
 * @returns {typeof LOGIN | Error | undefined} `undefined` when the request may continue
 */
export function checkAccess(guard, req, login) {
  if (!req.oidc && !req.bearerAuth) {
    return new Error('req.oidc is not found, did you include the auth middleware?');
  }

  if (guard.requiresLogin(req)) {
    const errorOnRequiredAuth = guard.options.errorOnRequiredAuth ?? login?.errorOnRequiredAuth;
    if (login && !errorOnRequiredAuth && login.acceptsHtml()) {
      debug('authentication requirements not met with errorOnRequiredAuth() returning false, sending to login');
      return LOGIN;
    }
    debug('authentication requirements not met, rejecting with an Unauthorized error');
    return new UnauthorizedError('Authentication is required for this route.');
  }

  const forbidden = guard.authorize?.(req);
  if (forbidden) {
    debug('authorization requirements not met, rejecting with a Forbidden error: %s', forbidden.message);
    return forbidden;
  }

  debug('authentication requirements met');
}

/**
 * Require an authenticated end-user
 * @param {((req: any) => boolean) | import('types').RequiresAuthOptions} [requiresLoginCheck] custom check returning `true` when login is required, or options
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function requiresAuthGuard(requiresLoginCheck = defaultRequiresLogin, options) {
  if (typeof requiresLoginCheck !== 'function') {
    options = requiresLoginCheck;
    requiresLoginCheck = defaultRequiresLogin;
  }
  return guard(requiresLoginCheck, undefined, options);
}

/**
 * Require a claim of the authenticated identity to equal a value
 * @param {string} claim
 * @param {string|number|boolean|null} expected
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimEqualsGuard(claim, expected, options) {
  if (typeof claim !== 'string') {
    throw new TypeError('"claim" must be a string');
  }
  checkJSONprimitive(expected);

  /**
   * @param {import('types').OidcRequestState} req
   */
  function authorize(req) {
    const claims = authenticatedClaims(req);
    if (!(claim in claims)) {
      return new ForbiddenError(`Missing claim "${claim}"`, { claim, expected, actual: undefined });
    }
    const actual = claims[claim];
    if (fold(actual, options) !== fold(expected, options)) {
      return new ForbiddenError(`Insufficient claim "${claim}"`, { claim, expected, actual });
    }
  }

  return guard(defaultRequiresLogin, authorize, options);
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include every (`mode` `every`) or at least one (`mode` `some`) of the values. Pass options as the last argument.
 * @param {'every'|'some'} mode
 * @param {string} claim
 * @param {(string|number|boolean|null|import('types').RequiresAuthOptions)[]} args
 */
export function claimIncludesGuard(mode, claim, args) {
  if (typeof claim !== 'string') {
    throw new TypeError('"claim" must be a string');
  }
  /** @type {import('types').RequiresAuthOptions} */
  let options = {};
  const last = args[args.length - 1];
  if (typeof last === 'object' && last !== null && !Array.isArray(last)) {
    options = last;
    args = args.slice(0, -1);
  }
  const expected = /** @type {(string|number|boolean|null)[]} */ (args);
  expected.forEach(checkJSONprimitive);
  // every value of an empty list is included in any claim
  if (mode === 'every' && !expected.length) {
    throw new TypeError('"claimIncludes" expects at least one value');
  }

  /**
   * @param {import('types').OidcRequestState} req
   */
  function authorize(req) {
    const claims = authenticatedClaims(req);
    if (!(claim in claims)) {
      return new ForbiddenError(`Missing claim "${claim}"`, { claim, expected, actual: undefined });
    }

    const actual = claims[claim];
    let actualList;
    if (typeof actual === 'string') {
      actualList = options.trim ? actual.trim().split(/\s+/) : actual.split(' ');
    } else if (Array.isArray(actual)) {
      actualList = actual;
    } else {
      debug('unexpected claim type. expected array or string, got %o', typeof actual);
      return new ForbiddenError(`Insufficient claim "${claim}"`, { claim, expected, actual });
    }

    const actualSet = new Set(actualList.map((value) => fold(value, options)));
    if (!expected[mode]((value) => actualSet.has(fold(value, options)))) {
      return new ForbiddenError(`Insufficient claim "${claim}"`, { claim, expected, actual });
    }
  }

  return guard(defaultRequiresLogin, authorize, options);
}

/**
 * Authorize an authenticated request with a custom check. Return a truthy value to allow
 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
 * @param {(req: any, claims: import('types').IdTokenClaims) => unknown} func
 * @param {import('types').RequiresAuthOptions} [options]
 */
export function claimCheckGuard(func, options) {
  if (typeof func !== 'function' || func.constructor.name !== 'Function') {
    throw new TypeError('"claimCheck" expects a function');
  }

  /**
   * @param {import('types').OidcRequestState} req
   */
  function authorize(req) {
    const result = func(req, authenticatedClaims(req));
    if (result instanceof Error) {
      return /** @type {ForbiddenError} */ (result);
    }
    if (typeof (/** @type {any} */ (result)?.then) === 'function') {
      return /** @type {any} */ (new TypeError('"claimCheck" function must be synchronous, it returned a promise'));
    }
    if (!result) {
      return new ForbiddenError('Insufficient claims');
    }
  }

  return guard(defaultRequiresLogin, authorize, options);
}

/**
 * @param {(req: import('types').OidcRequestState) => boolean} requiresLogin returns `true` when the request is not authenticated
 * @param {((req: import('types').OidcRequestState) => Error | void) | undefined} authorize returns an error when the authenticated request is not authorized
 * @param {import('types').RequiresAuthOptions} [options]
 * @returns {import('types').Guard}
 */
function guard(requiresLogin, authorize, options) {
  return { requiresLogin, authorize, options: options ?? {} };
}

/**
 * Whether the request lacks an authenticated end-user
 * @param {import('types').OidcRequestState} req
 */
function defaultRequiresLogin(req) {
  if (req.bearerAuth) {
    return false;
  }
  return !req.oidc.isAuthenticated();
}

/**
 * Claims of the authenticated identity
 * @param {import('types').OidcRequestState} req
 */
function authenticatedClaims(req) {
  return req.bearerAuth ? req.bearerAuth.payload : req.oidc.idTokenClaims;
}

/**
 * Normalize a value for comparison according to the `trim` and `ignoreCase` options
 * @param {unknown} value
 * @param {import('types').RequiresAuthOptions} [options]
 */
function fold(value, options) {
  if (typeof value !== 'string') return value;
  let result = value;
  if (options?.trim) result = result.trim();
  if (options?.ignoreCase) result = result.toLowerCase();
  return result;
}

/**
 * Assert that a value is a JSON primitive
 * @param {string|number|boolean|null} value
 */
function checkJSONprimitive(value) {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean' && value !== null) {
    throw new TypeError('"expected" must be a string, number, boolean or null');
  }
}
