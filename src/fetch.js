import { getConfig } from './config.js';
import { RequestContext, ResponseContext } from './context.js';
import { CustomCookieStore, DefaultCookieStore } from './cookie-store.js';
import { Debug } from './debug.js';
import { checkAccess, LOGIN } from './guards.js';
import { FetchResponseState, fetchExchange } from './http/fetch.js';
import { endLoggedOutSession, enforceLeadingSlash, loadSession, matchPath, redact } from './lifecycle.js';
import { TransientCookieHandler } from './transientHandler.js';

const debug = Debug('fetch');

const kExchange = Symbol('exchange');

/**
 * OpenID Connect auth for Fetch API requests, the base of the adapters for Fetch based frameworks such as Hono.
 * A request is handled in three steps: `load` its session, `route` it to the auth routes, and `commit` the session
 * once the response is ready
 */
export class FetchAuth {
  #store;
  #transient;
  /** @type {{method: string, path: string, handle: (oidc: FetchContext) => Promise<Response | undefined>}[]} */
  #routes = [];

  /**
   * @param {Partial<import('types').FetchConfigParams>} [params] configuration
   */
  constructor(params) {
    const config = (this.config = getConfig(/** @type {any} */ (params)));
    debug('configuration object processed, resulting configuration: %O', redact(config));
    this.#store = config.session.store ? new CustomCookieStore(config) : new DefaultCookieStore(config);
    this.#transient = new TransientCookieHandler(config);

    const { login, logout, callback, backchannelLogout } = config.routes;
    if (login) this.#route('GET', login, (oidc) => oidc.login({ returnTo: '/' }));
    if (logout) this.#route('GET', logout, (oidc) => oidc.logout());
    if (callback) {
      this.#route('GET', callback, (oidc) => oidc.callback());
      this.#route('POST', callback, (oidc) => oidc.callback());
    }
    if (config.backchannelLogout) this.#route('POST', backchannelLogout, (oidc) => oidc.backchannelLogout());
  }

  /**
   * Load the session of a request and attach the auth context as `request.oidc`. Rejects if the custom session store fails
   * @param {Request} request
   * @returns {Promise<FetchContext>}
   */
  async load(request) {
    const config = this.config;
    const req = /** @type {import('types').OidcRequest} */ (request);
    if (req.oidc) {
      throw new Error('request.oidc is already set, did you run the auth middleware twice?');
    }
    const oidc = new FetchContext(config, fetchExchange(req, new FetchResponseState()), this.#transient);
    req.oidc = oidc;
    await loadSession(this.#store, req, request.headers.get('cookie'), config.session.name);
    return oidc;
  }

  /**
   * Load the session of a request to read it: the request is left as it is, and a session that was logged out by
   * Back-Channel Logout is ended. Changes to the session are not saved. Rejects if the custom session store fails
   * @param {Request} request
   * @returns {Promise<FetchContext>}
   */
  async read(request) {
    const oidc = await this.load(new Request(request.url, { headers: request.headers }));
    await this.#endLoggedOutSession(oidc);
    return oidc;
  }

  /**
   * Answer the login, logout, callback and Back-Channel Logout routes, and end a session that was logged out by
   * Back-Channel Logout. Resolves to the response of an auth route, else `undefined` for the app to answer the request
   * @param {FetchContext} oidc context from `load`
   * @returns {Promise<Response | undefined>}
   */
  async route(oidc) {
    const ex = oidc[kExchange];
    const { pathname } = new URL(ex.req.url);
    const route = this.#routes.find(({ method, path }) => method === ex.method && matchPath(path, pathname));
    if (route) return route.handle(oidc);

    await this.#endLoggedOutSession(oidc);
  }

  /**
   * Save the session, to the custom store if one is configured. Resolves to the `Set-Cookie` header values for the response
   * @param {FetchContext} oidc context from `load`
   * @returns {Promise<string[]>}
   */
  async commit(oidc) {
    const { req, res } = oidc[kExchange];
    if (this.config.session.store) await this.#store.set(req);
    this.#store.setCookie(req, res);
    return res.cookies.splice(0);
  }

  /**
   * @param {FetchContext} oidc
   */
  async #endLoggedOutSession(oidc) {
    // @ts-ignore
    if (this.config.backchannelLogout && this.config.backchannelLogout.isLoggedOut !== false) {
      await endLoggedOutSession(this.config, oidc[kExchange].req);
    }
  }

  /**
   * @param {string} method
   * @param {string} path
   * @param {(oidc: FetchContext) => Promise<Response | undefined>} handle
   */
  #route(method, path, handle) {
    debug(`adding ${method} ${enforceLeadingSlash(path)} route`);
    this.#routes.push({ method, path: enforceLeadingSlash(path), handle });
  }
}

/**
 * Auth context of a Fetch API request: the session, as `req.oidc` in Express, and the login, logout and callback
 * actions, as `res.oidc` in Express. The actions resolve to the `Response` to answer with, or `undefined` when
 * the request should continue to the app, e.g. when a silent login is not attempted
 */
export class FetchContext extends RequestContext {
  #response;
  #ex;
  /**
   * @param {import('types').ConfigParams} config
   * @param {import('types').HttpExchange} ex
   * @param {TransientCookieHandler} transient
   */
  constructor(config, ex, transient) {
    super(config, ex);
    this.#ex = ex;
    this.#response = new ResponseContext(config, ex, transient);
  }

  /** @internal */
  get [kExchange]() {
    return this.#ex;
  }

  /**
   * Whether an unauthenticated request to a protected route fails instead of starting a login
   */
  get errorOnRequiredAuth() {
    return this.#response.errorOnRequiredAuth;
  }

  /**
   * Whether the request accepts an HTML response, i.e. comes from a browser that can be sent to login
   */
  acceptsHtml() {
    return this.#ex.acceptsHtml();
  }

  /**
   * Start a login at the issuer
   * @param {import('types').LoginOptions} [options]
   * @returns {Promise<Response | undefined>}
   */
  login(options) {
    return this.#response.login(options);
  }

  /**
   * End the session, and at the issuer when `idpLogout` is enabled
   * @param {import('types').LogoutOptions} [options]
   * @returns {Promise<Response>}
   */
  logout(options) {
    return this.#response.logout(options);
  }

  /**
   * Complete a login when the issuer calls back
   * @param {import('types').CallbackOptions} [options]
   * @returns {Promise<Response>}
   */
  callback(options) {
    return this.#response.callback(options);
  }

  /**
   * Answer a Back-Channel Logout request from the issuer
   * @returns {Promise<Response>}
   */
  backchannelLogout() {
    return this.#response.backchannelLogout();
  }

  /**
   * Attempt a login without user interaction, once per browser session, for an anonymous request that accepts HTML.
   * Resolves to `undefined` when no attempt is made
   * @param {import('types').LoginOptions} [options]
   * @returns {Promise<Response | undefined>}
   */
  async silentLogin(options) {
    return await this.#response.silentLogin(options);
  }
}

/**
 * Enforce a guard on a request. Resolves to the login response when the request is sent to login, rejects when it is refused
 * @param {import('types').Guard} guard
 * @param {Request} request
 * @param {FetchContext} [oidc] absent when the auth middleware did not run
 * @returns {Promise<Response | undefined>}
 */
export async function enforce(guard, request, oidc) {
  const login = oidc && { errorOnRequiredAuth: oidc.errorOnRequiredAuth, acceptsHtml: () => oidc.acceptsHtml() };
  const outcome = checkAccess(guard, /** @type {import('types').OidcRequest} */ (request), login);
  if (outcome === LOGIN) return await oidc.login();
  if (outcome) throw outcome;
}

/**
 * Answer an error with `options.onError`, or as JSON if it has a `statusCode`. Rejects with other errors
 * @param {any} err
 * @param {Request} request
 * @param {{onError?: (err: any, request: Request) => Response | Promise<Response>}} [options]
 * @returns {Promise<Response>}
 */
export async function answerError(err, request, options) {
  if (options?.onError) return await options.onError(err, request);
  if (!err?.statusCode) throw err;
  return Response.json({ error: err.error, message: err.message }, { status: err.statusCode, headers: err.headers });
}

/**
 * Add `Set-Cookie` headers to a response, and resolve a relative redirect against the request URL, which Next.js
 * requires from its proxy
 * @param {Response} response
 * @param {string[]} cookies `Set-Cookie` header values
 * @param {Request} request
 */
export function finish(response, cookies, request) {
  const location = response.headers.get('location');
  if (!cookies.length && !location) return response;
  const result = new Response(response.body, response);
  for (const cookie of cookies) result.headers.append('set-cookie', cookie);
  if (location) result.headers.set('location', new URL(location, request.url).toString());
  return result;
}
