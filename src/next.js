import { parseCookie, parseSetCookie, stringifyCookie } from 'cookie';

import { FetchAuth } from './fetch.js';
import { checkAccess, claimCheckGuard, claimEqualsGuard, claimIncludesGuard, LOGIN, requiresAuthGuard } from './guards.js';
import { continueWith } from './http/next.js';

export { ForbiddenError, OpenIDConnectBadRequest, OpenIDConnectError, ServiceUnavailableError, UnauthorizedError } from './errors.js';
export { FetchContext } from './fetch.js';
export { Store } from './store.js';

/**
 * @typedef {import('types').FetchConfigParams} FetchConfigParams configuration of `auth()`
 * @typedef {import('types').OidcRequest} OidcRequest request that hooks and claim checks receive
 * @typedef {import('types').Guard} Guard access requirement from `requiresAuth()` and the claim checks
 * @typedef {import('types').NextHandlerOptions} NextHandlerOptions options of `proxy()` and `withAuth()`
 */

/**
 * OpenID Connect auth for the Next.js App Router. Create it once, e.g. in `lib/auth.js`, and use it in `proxy.js`,
 * which answers the login, logout and callback routes and protects pages, in Route Handlers with `withAuth()`, and
 * in Server Components with `getContext()`
 * @param {Partial<FetchConfigParams>} [params] configuration
 */
export function auth(params) {
  return new NextOidc(params);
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

export class NextOidc {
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
   * Next.js proxy: answers the auth routes, enforces the guard, or `authRequired`, and renews the session cookie.
   * Pages and Route Handlers of the same request see the renewed session cookies
   * @param {Request} request
   * @param {NextHandlerOptions} [options]
   * @returns {Promise<Response>}
   */
  async proxy(request, options) {
    const core = this.#core;
    const oidc = await core.load(request);

    let response;
    try {
      response = await core.route(oidc);
      const guard = options?.guard ?? this.#required;
      if (!response && guard) response = await enforce(guard, request, oidc);
      if (!response && this.#silent) response = await oidc.silentLogin();
    } catch (err) {
      response = await answerError(err, request, options);
    }

    const cookies = await core.commit(oidc);
    if (response) return finish(response, cookies, request);

    const headers = new Headers(request.headers);
    const cookieHeader = applyCookies(request.headers.get('cookie'), cookies);
    if (cookieHeader) headers.set('cookie', cookieHeader);
    else headers.delete('cookie');
    return finish(continueWith(headers), cookies, request);
  }

  /**
   * Wrap a Route Handler: the auth context is passed as `oidc` in its second argument, the guard is enforced and
   * changes to the session, e.g. a refreshed access token, are saved
   * @template {Record<string, any>} [Context=Record<string, any>] the second argument that Next.js passes, e.g. `{ params }`
   * @param {(request: Request, context: Context & {oidc: import('./fetch.js').FetchContext}) => Response | Promise<Response>} handler
   * @param {NextHandlerOptions} [options]
   * @returns {(request: Request, context?: Context) => Promise<Response>}
   */
  withAuth(handler, options) {
    const core = this.#core;
    return async function routeHandler(request, context) {
      const oidc = await core.load(request);

      let response;
      try {
        if (options?.guard) response = await enforce(options.guard, request, oidc);
        response ??= await handler(request, { ...context, oidc });
      } catch (err) {
        response = await answerError(err, request, options);
      }

      return finish(response, await core.commit(oidc), request);
    };
  }

  /**
   * Auth context for a Server Component or a Server Action, from the request headers, e.g. `await headers()`
   * from `next/headers`. Changes to the session are not saved, change it in a Route Handler with `withAuth()`
   * @param {Headers} headers request headers
   * @returns {Promise<import('./fetch.js').FetchContext>}
   */
  getContext(headers) {
    const { baseURL } = this.#core.config;
    const origin = baseURL === 'autodetect' ? `http://${headers.get('host')}` : baseURL;
    return this.#core.load(new Request(origin, { headers }));
  }
}

/**
 * Enforce a guard on a request. Resolves to the login response when the request is sent to login, rejects when it is refused
 * @param {Guard} guard
 * @param {Request} request
 * @param {import('./fetch.js').FetchContext} oidc
 * @returns {Promise<Response | undefined>}
 */
async function enforce(guard, request, oidc) {
  const login = { errorOnRequiredAuth: oidc.errorOnRequiredAuth, acceptsHtml: () => oidc.acceptsHtml() };
  const outcome = checkAccess(guard, /** @type {OidcRequest} */ (request), login);
  if (outcome === LOGIN) return await oidc.login();
  if (outcome) throw outcome;
}

/**
 * Answer an error with `options.onError`, or as JSON if it has a `statusCode`. Rejects with other errors
 * @param {any} err
 * @param {Request} request
 * @param {NextHandlerOptions} [options]
 * @returns {Promise<Response>}
 */
async function answerError(err, request, options) {
  if (options?.onError) return await options.onError(err, request);
  if (!err?.statusCode) throw err;
  return Response.json({ error: err.error, message: err.message }, { status: err.statusCode, headers: err.headers });
}

/**
 * Add `Set-Cookie` headers to a response, and resolve a relative redirect against the request URL since Next.js
 * rejects a relative `Location` from the proxy
 * @param {Response} response
 * @param {string[]} cookies `Set-Cookie` header values
 * @param {Request} request
 */
function finish(response, cookies, request) {
  const location = response.headers.get('location');
  if (!cookies.length && !location) return response;
  const result = new Response(response.body, response);
  for (const cookie of cookies) result.headers.append('set-cookie', cookie);
  if (location) result.headers.set('location', new URL(location, request.url).toString());
  return result;
}

/**
 * Apply `Set-Cookie` header values to a `Cookie` request header
 * @param {string | null} cookieHeader
 * @param {string[]} cookies `Set-Cookie` header values
 * @returns {string} the updated `Cookie` header, empty when no cookies remain
 */
function applyCookies(cookieHeader, cookies) {
  const jar = parseCookie(cookieHeader || '');
  for (const setCookie of cookies) {
    const { name, value, expires } = parseSetCookie(setCookie);
    if (expires && expires.getTime() <= Date.now()) delete jar[name];
    else jar[name] = value;
  }
  return stringifyCookie(jar);
}
