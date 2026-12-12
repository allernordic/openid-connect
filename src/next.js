import { parseCookie, parseSetCookie, stringifyCookie } from 'cookie';

import { answerError, enforce, FetchAuth, finish } from './fetch.js';
import { requiresAuthGuard } from './guards.js';
import { continueWith } from './http/next.js';

export { claimCheck, claimEquals, claimIncludes, claimIncludesAny, requiresAuth } from './fetch-api.js';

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
