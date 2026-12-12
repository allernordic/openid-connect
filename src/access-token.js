import { getClient } from './client.js';
import { SESSION, SESSION_STORE } from './constants.js';
import { OpenIDConnectBadRequest } from './errors.js';
import { TokenSetSession } from './session.js';

export class AccessToken {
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

  /**
   * Token type
   * @type {import('./session.js').Session}
   */
  get #session() {
    return this.#ex.req[SESSION];
  }

  /** @type {ReturnType<import('./cookie-store.js').DefaultCookieStore['api']>} */
  get #cookieApi() {
    return this.#ex.req[SESSION_STORE];
  }

  /**
   * Access token
   */
  get access_token() {
    return this.#session?.access_token;
  }

  /**
   * Token type
   */
  get token_type() {
    return this.#session?.token_type;
  }

  /**
   * Access token expires in seconds
   */
  get expires_in() {
    const expiresAt = this.#session?.expires_at;
    return expiresAt ? Math.max(0, Number(expiresAt) - Math.floor(Date.now() / 1000)) : undefined;
  }

  isExpired() {
    const session = this.#session;
    if (!session?.expires_at) return false;
    return Date.now() >= Number(this.#session.expires_at) * 1000;
  }

  /**
   * Refresh access token
   * @param {Partial<import('types').CallbackOptions>} param0
   * @returns {Promise<AccessToken>}
   */
  async refresh({ tokenEndpointParams } = {}) {
    const config = this.#config;
    const { client } = await getClient(config);
    const session = this.#session;

    if (!session?.refresh_token) {
      throw new OpenIDConnectBadRequest('No refresh token available');
    }

    /** @type {Record<string, any>} */
    let parameters = {};
    if (config.tokenEndpointParams || tokenEndpointParams) {
      parameters = { ...config.tokenEndpointParams, ...tokenEndpointParams };
    }

    const newTokenSet = await client.refresh(session.refresh_token, parameters);

    const refreshed = new TokenSetSession(newTokenSet);
    if (session.sub && refreshed.sub && refreshed.sub !== session.sub) {
      throw new OpenIDConnectBadRequest('The refreshed ID token was issued for another user');
    }

    session.update(refreshed);

    if (config.afterCallback) {
      const ex = this.#ex;
      const updatedSession = await config.afterCallback(ex.req, ex.res, session.getSessionData(), {
        returnTo: ex.query.return_to,
      });
      session.decorate(updatedSession);
    }

    await this.#cookieApi.setSessionCookie();

    // @ts-ignore
    return new this.constructor(config, this.#ex);
  }

  toJSON() {
    const session = this.#session;
    if (!session) return;

    return {
      access_token: session.access_token,
      token_type: session.token_type,
      expires_in: this.expires_in,
    };
  }
}
