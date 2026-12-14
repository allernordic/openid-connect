import { answerError, enforce, FetchAuth, finish } from './fetch.js';
import { claimCheckGuard, claimEqualsGuard, claimIncludesGuard, requiresAuthGuard } from './guards.js';

export { ForbiddenError, OpenIDConnectBadRequest, OpenIDConnectError, ServiceUnavailableError, UnauthorizedError } from './errors.js';
export { FetchContext } from './fetch.js';
export { Store } from './store.js';

/**
 * @typedef {import('types').FetchConfigParams} FetchConfigParams configuration of `auth()`
 * @typedef {import('types').OidcRequest} OidcRequest request that hooks and claim checks receive
 * @typedef {import('types').Guard} Guard access requirement from `requiresAuth()` and the claim checks
 * @typedef {import('types').FetchHandlerOptions} FetchHandlerOptions options of `handler()`
 */

/**
 * OpenID Connect auth for servers that answer a Fetch API `Request` with a `Response`, e.g. `Bun.serve()`,
 * `Deno.serve()`, or Node.js `http` with a conversion. Create it once and wrap the app with `handler()`
 * @param {Partial<FetchConfigParams>} [params] configuration
 */
export function auth(params) {
  return new FetchOidc(params);
}

/**
 * Require an authenticated end-user. Anonymous requests are sent to login, or rejected with an `UnauthorizedError` (401)
 * @param {((req: OidcRequest) => boolean) | import('types').RequiresAuthOptions} [requiresLoginCheck] custom check returning `true` when login is required, or options
 * @param {import('types').RequiresAuthOptions} [options]
 * @returns {Guard}
 */
export function requiresAuth(requiresLoginCheck, options) {
  return requiresAuthGuard(requiresLoginCheck, options);
}

/**
 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
 * @param {string} claim
 * @param {string|number|boolean|null} expected
 * @param {import('types').RequiresAuthOptions} [options]
 * @returns {Guard}
 */
export function claimEquals(claim, expected, options) {
  return claimEqualsGuard(claim, expected, options);
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include every value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 * @returns {Guard}
 */
export function claimIncludes(claim, ...args) {
  return claimIncludesGuard('every', claim, args);
}

/**
 * Require a claim of the authenticated identity, an array or a space separated string,
 * to include at least one value. Pass options as the last argument.
 * @param {string} claim
 * @param  {...(string|number|boolean|null|import('types').RequiresAuthOptions)} args
 * @returns {Guard}
 */
export function claimIncludesAny(claim, ...args) {
  return claimIncludesGuard('some', claim, args);
}

/**
 * Authorize an authenticated request with a custom check. Return a truthy value to allow
 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
 * @param {(req: OidcRequest, claims: import('types').IdTokenClaims) => unknown} func
 * @param {import('types').RequiresAuthOptions} [options]
 * @returns {Guard}
 */
export function claimCheck(func, options) {
  return claimCheckGuard(func, options);
}

export class FetchOidc {
  #core;
  #required;
  #silent;

  /**
   * @param {Partial<FetchConfigParams>} [params] configuration
   */
  constructor(params) {
    this.#core = new FetchAuth(params);
    this.#required = this.#core.config.authRequired ? requiresAuthGuard() : undefined;
    this.#silent = this.#core.config.attemptSilentLogin;
  }

  /**
   * Request handler: answers the login, logout and callback routes, enforces the guard, or `authRequired`, and
   * passes other requests to `app` with the auth context as `oidc`. Changes to the session, e.g. a refreshed access
   * token, are saved. Errors are answered by `options.onError`, or as JSON with their `statusCode`; others reject
   * @param {(request: Request, context: {oidc: import('./fetch.js').FetchContext}) => Response | Promise<Response>} app
   * @param {FetchHandlerOptions} [options]
   * @returns {(request: Request) => Promise<Response>}
   */
  handler(app, options) {
    const core = this.#core;
    const required = this.#required;
    const silent = this.#silent;

    return async function oidcHandler(request) {
      let oidc;
      try {
        oidc = await core.load(request);
      } catch (err) {
        return answerError(err, request, options);
      }

      let response;
      try {
        response = await core.route(oidc);
        const guard = (typeof options?.guard === 'function' ? options.guard(request) : options?.guard) ?? required;
        if (!response && guard) response = await enforce(guard, request, oidc);
        if (!response && silent) response = await oidc.silentLogin();
        response ??= await app(request, { oidc });
      } catch (err) {
        response = await answerError(err, request, options);
      }

      return finish(response, await core.commit(oidc), request);
    };
  }

  /**
   * Auth context of a request, for an app that reads the session without owning it, e.g. a Worker in front of the
   * app that logs users in. No cookie is set: the session is not renewed and changes to it are not saved. A session
   * logged out by Back-Channel Logout is ended. The request is left as it is, so it can still go to `handler()`.
   * Rejects if the custom session store fails
   * @param {Request} request
   * @returns {Promise<import('./fetch.js').FetchContext>}
   */
  getContext(request) {
    return this.#core.read(request);
  }
}
