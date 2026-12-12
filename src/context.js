import { strict } from 'node:assert';

import { decodeJwt, jwtVerify } from 'jose';
import { randomNonce, randomPKCECodeVerifier, calculatePKCECodeChallenge } from 'openid-client';

import { encodeState, decodeState } from '../src/hooks/getLoginState.js';

import { AccessToken } from './access-token.js';
import { getClient } from './client.js';
import { SESSION, SESSION_STORE, COOKIES, SKIP_SILENT_LOGIN_COOKIE_NAME, BASE_URL_AUTODETECT } from './constants.js';
import { Debug } from './debug.js';
import { OpenIDConnectBadRequest, OpenIDConnectError } from './errors.js';
import { onLogIn as onLogin } from './hooks/backchannelLogout/onLogIn.js';
import { onLogoutToken } from './hooks/backchannelLogout/onLogoutToken.js';
import { getRemoteJWKSet } from './jwks.js';
import { enforceLeadingSlash, matchPath } from './lifecycle.js';
import { Session, TokenSetSession } from './session.js';

const debug = Debug('context');
const validResponseTypes = ['id_token', 'code id_token', 'code'];

export class RequestContext {
  #config;
  #ex;
  /**
   * @param {import('types').ConfigParams} config
   * @param {import('types').HttpExchange} ex
   */
  constructor(config, ex) {
    this.#config = config;
    this.#ex = ex;
  }

  /** @type {import('./session.js').Session} */
  get session() {
    return this.#ex.req[SESSION];
  }

  get idToken() {
    // @ts-ignore
    return this.session?.id_token;
  }

  get refreshToken() {
    // @ts-ignore
    return this.session?.refresh_token;
  }

  get accessToken() {
    if (!this.session?.access_token) {
      return undefined;
    }

    return new AccessToken(this.#config, this.#ex);
  }

  get idTokenClaims() {
    if (!this.idToken) return undefined;
    return this.session.getClaims();
  }

  get user() {
    const claims = this.idTokenClaims;
    if (!claims || !this.#config.identityClaimFilter?.length) return claims;

    this.#config.identityClaimFilter?.forEach((claim) => {
      delete claims[claim];
    });

    return claims;
  }

  isAuthenticated() {
    return !!this.idTokenClaims;
  }

  async fetchUserInfo() {
    const { client } = await getClient(this.#config);

    const accessToken = this.accessToken;
    if (!accessToken) {
      throw new OpenIDConnectBadRequest('No access token available');
    }

    const expectedSubject = this.idTokenClaims?.sub;

    return await client.userinfo(accessToken.access_token, { expectedSubject });
  }
}

export class ResponseContext {
  /** @type {import('types').ConfigParams} config */
  #config;
  /** @type {import('types').HttpExchange} */
  #ex;
  /** @type {import('./transientHandler.js').TransientCookieHandler} */
  #transient;
  /**
   * @param {import('types').ConfigParams} config
   * @param {import('types').HttpExchange} ex
   * @param {import('./transientHandler.js').TransientCookieHandler} transient transient cookie handler
   */
  constructor(config, ex, transient) {
    this.#config = config;
    this.#ex = ex;
    this.#transient = transient;
  }

  /** @type {import('./session.js').Session} */
  get session() {
    return this.#ex.req[SESSION];
  }

  set session(value) {
    this.#ex.req[SESSION] = value;
  }

  get hasBackchannelLogout() {
    return !!this.#config.backchannelLogout;
  }

  /** @type {ReturnType<import('./cookie-store.js').DefaultCookieStore['api']>} */
  get cookieApi() {
    return this.#ex.req[SESSION_STORE];
  }

  get baseURL() {
    const base = this.#config.baseURL;
    if (base !== BASE_URL_AUTODETECT) return base;

    return this.#ex.origin();
  }

  /**
   * Backchannel logout options, undefined when backchannel logout is disabled
   * @type {import('types').BackchannelLogoutOptions}
   */
  get backchannelLogoutOptions() {
    return /** @type {import('types').BackchannelLogoutOptions} */ (this.#config.backchannelLogout);
  }

  get errorOnRequiredAuth() {
    return this.#config.errorOnRequiredAuth;
  }

  /**
   * @param {import('types').LoginOptions} [options]
   */
  silentLogin(options) {
    const ex = this.#ex;
    // cookies are always parsed when the session is loaded, before the contexts are attached
    const silentLoginAttempted = !!ex.req[COOKIES][SKIP_SILENT_LOGIN_COOKIE_NAME];

    if (silentLoginAttempted || ex.req.oidc.isAuthenticated() || !ex.acceptsHtml()) {
      return ex.next();
    }

    debug('Attempting silent login');
    this.cancelSilentLogin();

    return this.login({
      ...options,
      silent: true,
      authorizationParams: { ...options?.authorizationParams, prompt: 'none' },
    });
  }

  /**
   * Provided by default via the `/login` route. Call this to override or have other
   * login routes with custom {@link ConfigParams.authorizationParams authorizationParams} or returnTo
   *
   * ```js
   * app.get('/admin-login', (req, res) => {
   *   res.oidc.login({
   *     returnTo: '/admin',
   *     authorizationParams: {
   *       scope: 'openid profile email admin:user',
   *     }
   *   });
   * });
   * ```
   * @param {import('types').LoginOptions} [options]
   */
  async login(options) {
    const config = this.#config;
    const ex = this.#ex;
    const transient = this.#transient;
    try {
      const { client } = await getClient(config);

      let returnTo = '/';

      if (options?.returnTo) {
        returnTo = options.returnTo;
        debug('req.oidc.login() called with returnTo: %s', returnTo);
      } else if (ex.method === 'GET' && ex.originalUrl) {
        // Collapse any leading slashes to a single slash to prevent Open Redirects
        returnTo = ex.originalUrl.replace(/^\/+/, '/');
        debug('req.oidc.login() without returnTo, using: %s', returnTo);
      }

      /** @type {Record<string, any> & {authorizationParams: import('types').AuthorizationParameters}} */
      const authOptions = {
        ...options,
        authorizationParams: {
          redirect_uri: this.getRedirectUri(),
          ...config.authorizationParams,
          ...options?.authorizationParams,
        },
        returnTo,
      };

      const stateValue = await config.getLoginState(ex.req, authOptions);
      if (typeof stateValue !== 'object') {
        return ex.next(new Error('Custom state value must be an object.'));
      }

      if (authOptions.silent) {
        stateValue.attemptingSilentLogin = true;
      }

      const { response_type, scope, max_age, response_mode } = authOptions.authorizationParams;

      strict(validResponseTypes.includes(response_type), `response_type should be one of ${validResponseTypes.join(', ')}`);
      strict(/\bopenid\b/.test(scope), 'scope should contain "openid"');

      /**
       * Transaction cookie payload
       * @type {Record<string, any>}
       */
      const authVerification = {
        nonce: randomNonce(),
        state: encodeState(stateValue),
        ...(max_age !== undefined && max_age !== null && { max_age }),
      };

      /** @type {Record<string, any>} */
      const authParams = {
        ...authOptions.authorizationParams,
        ...authVerification,
      };

      if (response_type.includes('code')) {
        debug('response_type includes code, the authorization request will use PKCE');
        // the verifier is a secret that must not be part of the authorization request, only its challenge
        authVerification.code_verifier = randomPKCECodeVerifier();
        authParams.code_challenge_method = 'S256';
        authParams.code_challenge = await calculatePKCECodeChallenge(authVerification.code_verifier);
      }

      await transient.setTransactionCookie(ex.res, JSON.stringify(authVerification), {
        sameSite: response_mode === 'form_post' ? 'none' : config.transactionCookie.sameSite,
      });

      let authorizationUrl;
      try {
        authorizationUrl = await client.authorizationUrl(authParams);
      } catch (err) {
        if (!authOptions.silent) throw err;
        debug('silent login failed, continuing as anonymous: %o', err);
        return ex.next();
      }

      debug('redirecting to %s', authorizationUrl);
      ex.setHeader('cache-control', 'no-store');
      return ex.redirect(authorizationUrl.toString());
    } catch (err) {
      return ex.next(err);
    }
  }

  /**
   * Provided by default via the `/logout` route. Call this to override or have other
   * logout routes with custom returnTo
   *
   * ```js
   * app.get('/admin-logout', (req, res) => {
   *   res.oidc.logout({ returnTo: '/admin-welcome' })
   * });
   * ```
   * @param {import('types').LogoutOptions} [options]
   */
  async logout(options) {
    const config = this.#config;
    const ex = this.#ex;

    try {
      // returning to the logout route would log out over and over again, the callback fails without a login
      const authRoutes = [config.routes.logout, config.routes.callback];
      let returnUrl = config.routes.postLogoutRedirect;
      if (options?.returnTo && isReturnTarget(options.returnTo, this.baseURL, authRoutes)) {
        returnUrl = options.returnTo;
      } else if (options?.returnTo) {
        debug('req.oidc.logout() refused returnTo %s on another origin or to an auth route', options.returnTo);
      }
      if (isAuthRoute(returnUrl, this.baseURL, authRoutes)) {
        debug('req.oidc.logout() refused postLogoutRedirect %s to an auth route', returnUrl);
        returnUrl = '';
      }
      debug('req.oidc.logout() with return url: %s', returnUrl);

      if (new URL(returnUrl, 'http://__nohost').origin === 'http://__nohost') {
        returnUrl = new URL(returnUrl, this.baseURL).toString();
      }

      this.cancelSilentLogin();

      if (!ex.req.oidc.isAuthenticated()) {
        debug('end-user already logged out, redirecting to %s', returnUrl);

        return ex.redirect(await this.getLogoutUrl(returnUrl, undefined, options?.logoutParams));
      }

      const idToken = ex.req.oidc.idToken;

      this.session = undefined;

      returnUrl = await this.getLogoutUrl(returnUrl, idToken, options?.logoutParams);

      debug('logging out of identity provider, redirecting to %s', returnUrl.split('?')[0]);
      return ex.redirect(returnUrl);
    } catch (err) {
      return ex.next(err);
    }
  }

  /**
   * Provided by default via the `/callback` route. Call this to override or have other
   * callback routes
   *
   * ```js
   * app.get('/callback', (req, res) => {
   *  res.oidc.callback({ redirectUri: 'https://example.com/callback' });
   * });
   * ```
   * @param {import('types').CallbackOptions & {params?: Record<string, any>}} [options]
   */
  async callback(options) {
    const config = this.#config;
    const ex = this.#ex;
    const transient = this.#transient;

    ex.setHeader('cache-control', 'no-store');

    let state;
    let sessionChanged = false;
    /** @type {import('./session.js').Session} */
    let previousSession;
    try {
      const authVerification = await transient.getTransactionCookie(ex.req);

      // without the transaction there is nothing to verify the response against, accepting it would allow login CSRF
      if (!authVerification) {
        transient.clearTransactionCookie(ex.res);

        if (ex.req.oidc.isAuthenticated()) {
          debug('callback without transaction cookie, user is already authenticated, redirecting to %s', this.baseURL);
          return ex.redirect(this.baseURL);
        }

        throw new OpenIDConnectBadRequest(
          `"${config.transactionCookie.name}" cookie not found or invalid. The login must be started by this app in the same browser`
        );
      }

      const checks = JSON.parse(authVerification);
      state = decodeState(checks.state);

      const callbackParams = ex.method === 'POST' ? await ex.form() : ex.query;

      // the cookie is kept, it belongs to another login that may still complete, e.g. in another tab
      if ((callbackParams?.code || callbackParams?.error) && callbackParams.state !== checks.state) {
        throw new OpenIDConnectBadRequest(
          `The state in the ${callbackParams.error ? 'error ' : ''}response does not match the login transaction`
        );
      }

      transient.clearTransactionCookie(ex.res);

      const { client, issuer } = await getClient(config);
      const redirectUri = options?.redirectUri || this.getRedirectUri();

      const tokenSet = await client.callback(redirectUri, callbackParams, checks, {
        exchangeBody: {
          ...config?.tokenEndpointParams,
          ...options?.tokenEndpointParams,
        },
        clientAssertionPayload: {
          aud: issuer.issuer,
        },
        isFormPost: ex.method === 'POST',
      });

      const currentSession = (previousSession = this.session);
      const currentSub = currentSession?.sub;
      const newSession = new TokenSetSession(tokenSet);
      const newSub = newSession.sub;

      sessionChanged = true;
      if (currentSub && newSub !== currentSub) {
        await this.cookieApi.replaceSession(newSession);
      } else if (currentSession && !currentSub && newSub) {
        const mergedSession = new Session(structuredClone(currentSession.getSessionData()), currentSession.headers);
        await this.cookieApi.replaceSession(mergedSession.update(newSession));
      } else {
        this.session = newSession;
      }

      if (config.afterCallback) {
        const updatedSession = await config.afterCallback(ex.req, ex.res, this.session.getSessionData(), state);
        this.session.decorate(updatedSession);
      }

      if (ex.req.oidc.isAuthenticated() && this.hasBackchannelLogout && this.backchannelLogoutOptions.onLogin !== false) {
        await (this.backchannelLogoutOptions.onLogin || onLogin)(ex.req, config);
      }

      await this.cookieApi.setSessionCookie();

      // last, a failed login that resumes silent login would be attempted over and over again
      this.resumeSilentLogin();
    } catch (err) {
      if (!state?.attemptingSilentLogin) {
        // a login rejected after its session was assigned, e.g. by afterCallback, must not stay logged in
        if (sessionChanged) this.session = undefined;
        if (err instanceof OpenIDConnectError) err.state = state;
        return ex.next(err);
      }

      if (sessionChanged) await this.cookieApi.restoreSession(previousSession);
    }

    const returnTo = state?.returnTo;
    // returning to the login route would log in over and over again while the user has a session at the issuer
    const { login, logout, callback } = config.routes;
    if (returnTo && isReturnTarget(returnTo, this.baseURL, [login, logout, callback])) return ex.redirect(returnTo);
    if (returnTo) debug('refused returnTo %s on another origin or to an auth route, redirecting to %s', returnTo, this.baseURL);
    return ex.redirect(this.baseURL);
  }

  async backchannelLogout() {
    const config = this.#config;
    const ex = this.#ex;

    ex.setHeader('cache-control', 'no-store');

    const logoutToken = (await ex.form())?.logout_token;
    if (!logoutToken) {
      return ex.reply(400, {
        error: 'invalid_request',
        error_description: 'Missing logout_token',
      });
    }

    if (this.hasBackchannelLogout && this.backchannelLogoutOptions?.isInsecure) {
      debug('Using insecure backchannel logout mode - DO NOT USE IN PRODUCTION');
      const token = decodeJwt(logoutToken);
      const onToken = this.backchannelLogoutOptions.onLogoutToken || onLogoutToken;
      try {
        await onToken(token, config);
        return ex.reply(200);
      } catch (/** @type {any} */ e) {
        debug('req.oidc.backchannelLogout() failed with: %s', e.message);
        return ex.reply(400, {
          error: 'application_error',
          error_description: 'The application failed to invalidate the session.',
        });
      }
    }

    try {
      const { issuer } = await getClient(config);
      let verifiedToken;
      try {
        const jwksUri = issuer.jwks_uri;
        if (!jwksUri) {
          throw new Error('No JWKS URI found in issuer metadata');
        }

        const jwks = getRemoteJWKSet(jwksUri, {
          userAgent: config.httpUserAgent,
          timeout: config.httpTimeout,
          fetch: config.customFetch,
        });

        const { payload, protectedHeader } = await jwtVerify(logoutToken, jwks, {
          issuer: issuer.issuer,
          audience: config.clientID,
          clockTolerance: config.clockTolerance,
          requiredClaims: ['iat'],
        });

        verifiedToken = payload;

        // typ is optional, https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation
        if (protectedHeader.typ && protectedHeader.typ !== 'logout+jwt') {
          throw new Error(`Invalid token type: expected 'logout+jwt', got '${protectedHeader.typ}'`);
        }

        // @ts-ignore
        if (!verifiedToken.events?.['http://schemas.openid.net/event/backchannel-logout']) {
          throw new Error('Invalid logout token: missing backchannel logout event');
        }

        if (!verifiedToken.sid && !verifiedToken.sub) {
          throw new Error('Invalid logout token: missing sid or sub claim');
        }

        // a nonce is prohibited, so that an id token cannot be used as logout token
        if ('nonce' in verifiedToken) {
          throw new Error('Invalid logout token: unexpected nonce claim');
        }

        debug('Logout token verified successfully');
      } catch (/** @type {any} */ verificationError) {
        debug('Logout token verification failed: %s', verificationError.message);
        return ex.reply(400, {
          error: 'invalid_token',
          error_description: 'Invalid logout token',
        });
      }

      const onToken = this.backchannelLogoutOptions?.onLogoutToken || onLogoutToken;
      try {
        await onToken(verifiedToken, config);
        return ex.reply(200);
      } catch (/** @type {any} */ e) {
        debug('req.oidc.backchannelLogout() failed with: %s', e.message);
        return ex.reply(400, {
          error: 'application_error',
          error_description: 'The application failed to invalidate the session.',
        });
      }
    } catch (err) {
      debug('Backchannel logout error', err);
      return ex.reply(500, {
        error: 'server_error',
        error_description: 'Internal server error processing logout token',
      });
    }
  }

  getRedirectUri() {
    const config = this.#config;
    if (config.routes.callback) {
      return new URL(config.routes.callback, this.baseURL).toString();
    }
  }

  /**
   * Stop further silent login attempts
   */
  cancelSilentLogin() {
    const { secure, domain, path, sameSite } = this.#config.session.cookie;
    this.#ex.res.cookie(SKIP_SILENT_LOGIN_COOKIE_NAME, true, {
      httpOnly: true,
      secure,
      domain,
      path,
      sameSite,
    });
  }

  resumeSilentLogin() {
    const { secure, domain, path, sameSite } = this.#config.session.cookie;
    this.#ex.res.clearCookie(SKIP_SILENT_LOGIN_COOKIE_NAME, {
      httpOnly: true,
      secure,
      domain,
      path,
      sameSite,
    });
  }

  /**
   * Get the URL to redirect the user to on logout, at the issuer when `idpLogout` is enabled
   * @param {string} returnUrl End session post logout redirect URI
   * @param {string} [idTokenHint] The ID token hint to be used for the logout request.
   * @param {Record<string, any>} [logoutParams] Override end session url params
   * @returns The URL to redirect the user to for logout.
   */
  async getLogoutUrl(returnUrl, idTokenHint, logoutParams) {
    const config = this.#config;

    if (!config.idpLogout) {
      debug('performing a local only logout, redirecting to %s', returnUrl);
      return returnUrl;
    }

    const { client } = await getClient(config);

    return client.endSessionUrl({
      ...config?.logoutParams,
      ...(idTokenHint && { id_token_hint: idTokenHint }),
      post_logout_redirect_uri: returnUrl,
      ...logoutParams,
    });
  }
}

/**
 * Whether the user may be redirected to a target: it stays on the origin of the app, so that it cannot send the user
 * to another site, and it is none of the given auth routes
 * @param {string} url absolute, or relative to `baseURL`
 * @param {string} baseURL
 * @param {(string | false)[]} routes auth route paths, `false` for a route that is not mounted
 */
function isReturnTarget(url, baseURL, routes) {
  return isSameOrigin(url, baseURL) && !isAuthRoute(url, baseURL, routes);
}

/**
 * Whether a redirect target stays on the origin of the app, so that it cannot send the user to another site
 * @param {string} url absolute, or relative to `baseURL`
 * @param {string} baseURL
 */
function isSameOrigin(url, baseURL) {
  try {
    return new URL(url, baseURL).origin === new URL(baseURL).origin;
  } catch {
    return false;
  }
}

/**
 * Whether a redirect target on the origin of the app is one of the given auth routes, matched as the routes are
 * @param {string} url absolute, or relative to `baseURL`
 * @param {string} baseURL
 * @param {(string | false)[]} routes auth route paths, `false` for a route that is not mounted
 */
function isAuthRoute(url, baseURL, routes) {
  if (!isSameOrigin(url, baseURL)) return false;
  const { pathname } = new URL(url, baseURL);
  return routes.some((route) => typeof route === 'string' && matchPath(enforceLeadingSlash(route), pathname));
}
