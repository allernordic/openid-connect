import { AssertionError } from 'node:assert';
import { isDeepStrictEqual } from 'node:util';

import { stringifySetCookie } from 'cookie';

import {
  COOKIES,
  SESSION,
  SET_SESSION_COOKIE,
  SESSION_ID,
  STORED_SESSION,
  STORED_SESSION_ID,
  SESSION_ENDED,
  REGENERATED_SESSION_ID,
  MAX_COOKIE_SIZE,
} from './constants.js';
import { getEncryptionKeyStore, getSigningKeyStore, verifyCookie, signCookie, encrypt, decrypt } from './crypto.js';
import { Debug } from './debug.js';
import { StoredSession } from './session.js';

const debug = Debug('cookie-store');

export class DefaultCookieStore {
  /** @type {[Buffer, Buffer[]]} */
  #encryptionKeys;
  /** @type {[Buffer, Buffer[]]} */
  #signingKeys;
  /**
   * @param {import('types').ConfigParams} config
   */
  constructor(config) {
    this.config = config;
    const sessionName = (this.sessionName = config.session.name);
    this.cookieNamePattern = new RegExp(`^${sessionName}(?:\\.\\d+)?$`);

    const { transient, ...cookieOptions } = (this.cookieConfig = config.session.cookie);

    const emptyCookie = stringifySetCookie({
      name: `${this.sessionName}.0`,
      value: '',
      ...cookieOptions,
      expires: transient ? new Date(0) : new Date(),
      path: cookieOptions.path || '/',
    });

    /**
     * Cookie chunk size
     * @type {number}
     */
    this.cookieChunkSize = MAX_COOKIE_SIZE - emptyCookie.length;
  }

  get encryptionKeys() {
    if (this.#encryptionKeys) {
      return this.#encryptionKeys;
    }
    this.#encryptionKeys = getEncryptionKeyStore(this.config.secret);
    return this.#encryptionKeys;
  }
  get signingKeys() {
    if (this.#signingKeys) {
      return this.#signingKeys;
    }
    this.#signingKeys = getSigningKeyStore(this.config.secret);
    return this.#signingKeys;
  }

  get encryptKey() {
    return this.encryptionKeys[0];
  }
  get decryptKeys() {
    return this.encryptionKeys[1];
  }

  get signingKey() {
    return this.signingKeys[0];
  }
  get verifyKeys() {
    return this.signingKeys[1];
  }

  /**
   * @param {string} sessionCookieValue
   * @returns {Promise<{sessionId: string, header: import('types').SessionHeaders, data: import('types').Session}>}
   */
  async get(sessionCookieValue) {
    const { payload, header } = await decrypt(this.decryptKeys, sessionCookieValue);

    return {
      sessionId: sessionCookieValue,
      header: /** @type {import('types').SessionHeaders} */ (/** @type {unknown} */ (header)),
      data: JSON.parse(payload),
    };
  }

  /**
   * Get session from request cookies
   * @param {import('types').OidcRequestState} req
   * @returns {Promise<import('./session.js').Session>}
   */
  async getSession(req) {
    const sessionCookieValue = await this.getCookie(req);
    if (!sessionCookieValue) return;

    if (sessionCookieValue) {
      try {
        const sessionData = await this.get(sessionCookieValue);
        const storedSession = new StoredSession(sessionData.data, sessionData.header);
        storedSession.assertExpired(this.config.session.rollingDuration, Number(this.config.session.absoluteDuration));
        req[SESSION] = storedSession;
        return storedSession;
      } catch (err) {
        if (err instanceof AssertionError) {
          debug('existing session was rejected because', err.message);
        } else {
          debug('unexpected error handling session', err);
        }
      }
    }
  }

  /**
   * Store session from request
   * @param {import('types').OidcRequestState} req
   */
  set(req) {
    const session = req[SESSION];
    if (session) session.headers.uat = epoch();
    return Promise.resolve();
  }

  /**
   * Get session cookie from request
   * @param {import('types').OidcRequestState} req
   * @returns session cookie value, if any
   */
  getCookie(req) {
    const sessionName = this.sessionName;
    const cookies = req[COOKIES];
    if (sessionName in cookies) {
      return cookies[this.sessionName];
    } else if (`${sessionName}.0` in cookies) {
      return Object.entries(cookies)
        .map(([cookie, value]) => {
          const match = cookie.match(`^${sessionName}\\.(\\d+)$`);
          if (match) {
            return [match[1], value];
          }
        })
        .filter(Boolean)
        .sort(([a], [b]) => {
          return parseInt(a, 10) - parseInt(b, 10);
        })
        .map(([i, chunk]) => {
          debug('reading session chunk from %s.%d cookie', sessionName, i);
          return chunk;
        })
        .join('');
    }
  }

  /**
   * @param {string} name
   * @param {import('types').CookieWriter} res
   */
  clearCookie(name, res) {
    const { domain, path, sameSite, secure } = this.cookieConfig;
    res.clearCookie(name, {
      domain,
      path,
      sameSite,
      secure,
    });
  }

  /**
   * Clear session cookie[s]
   * @param {import('types').OidcRequestState} req
   * @param {import('types').CookieWriter} res
   */
  clearSessionCookies(req, res) {
    const { domain, path, sameSite, secure } = this.cookieConfig;
    for (const cookieName of Object.keys(req[COOKIES])) {
      if (cookieName.match(this.cookieNamePattern)) {
        res.clearCookie(cookieName, {
          domain,
          path,
          sameSite,
          secure,
        });
      }
    }
  }

  /**
   * @param {import('types').OidcRequestState} req
   * @param {import('types').CookieWriter} res
   * @param {object} options
   * @param {number} [options.uat]
   * @param {number} [options.iat]
   * @param {number} [options.exp]
   */
  setCookie(req, res) {
    const session = req[SESSION];
    const sessionCookieValue = req[SET_SESSION_COOKIE];

    if (!session || !sessionCookieValue) {
      debug('session was deleted or is empty, clearing all matching session cookies');
      return this.clearSessionCookies(req, res);
    }

    const { iat, uat } = session.getSessionHeaders();

    const cookies = req[COOKIES];
    const sessionName = this.sessionName;
    const { transient, ...cookieOptions } = this.cookieConfig;

    const options = {
      ...cookieOptions,
      ...(!transient && { expires: new Date(this.calculateExp(iat, uat) * 1000) }),
    };

    debug('found session, creating signed session cookie(s) with name %o(.i)', sessionName);

    const chunkCount = Math.ceil(sessionCookieValue.length / this.cookieChunkSize);

    if (chunkCount === 1) {
      res.cookie(sessionName, sessionCookieValue, options);
      for (const cookieName of Object.keys(cookies)) {
        debug('replacing chunked cookies with non chunked cookies');
        if (cookieName.match(`^${sessionName}\\.\\d+$`)) {
          this.clearCookie(cookieName, res);
        }
      }
      return;
    }

    debug('cookie size greater than %d, chunking', this.cookieChunkSize);
    for (let i = 0; i < chunkCount; i++) {
      const chunkValue = sessionCookieValue.slice(i * this.cookieChunkSize, (i + 1) * this.cookieChunkSize);
      res.cookie(`${sessionName}.${i}`, chunkValue, options);
    }
    for (const cookieName of Object.keys(cookies)) {
      const chunk = cookieName.match(`^${sessionName}\\.(\\d+)$`);
      if (chunk && Number(chunk[1]) >= chunkCount) {
        debug('clearing left over session chunk %s', cookieName);
        this.clearCookie(cookieName, res);
      }
    }
    if (sessionName in cookies) {
      debug('replacing non chunked cookie with chunked cookies');
      this.clearCookie(sessionName, res);
    }
  }

  /**
   * Generate session cookie value
   * @param {import('types').OidcRequestState} req
   */
  async #generateSessionCookie(req) {
    /** @type {import('./session.js').Session} */
    const session = req[SESSION];
    if (!session) {
      req[SET_SESSION_COOKIE] = undefined;
      return;
    }

    session.headers.uat = epoch();
    const { iat, uat } = session.getSessionHeaders();
    req[SET_SESSION_COOKIE] = await encrypt(this.encryptKey, JSON.stringify(session.getSessionData() || {}), {
      iat,
      uat,
      exp: this.calculateExp(iat, uat),
    });
  }

  /**
   * @param {number} iat
   * @param {number} uat
   */
  calculateExp(iat, uat) {
    const { rolling, absoluteDuration, rollingDuration } = this.config.session;
    const duration = Number(absoluteDuration);
    if (!rolling) {
      return iat + duration;
    }

    if (!duration) {
      return uat + rollingDuration;
    }

    return Math.min(uat + rollingDuration, iat + duration);
  }
  /**
   * @param {import('types').OidcRequestState} req
   */
  api(req) {
    const self = this;
    return {
      /**
       * Set session cookie value
       */
      async setSessionCookie() {
        await self.#generateSessionCookie(req);
      },
      /**
       * Replace session
       * @param {import('./session.js').Session} session
       */
      replaceSession(session) {
        req[SESSION] = session;
        return Promise.resolve();
      },
      /**
       * Undo a login, the request continues with the session it had before
       * @param {import('./session.js').Session} [session] session before the login, if any
       */
      async restoreSession(session) {
        req[SESSION] = session;
        await self.#generateSessionCookie(req);
      },
    };
  }
}

export class CustomCookieStore extends DefaultCookieStore {
  /**
   * @param {import('types').ConfigParams} config
   */
  constructor(config) {
    super(config);
    this.store = config.session.store;
  }

  /**
   * Get session from request cookies
   * @param {import('types').OidcRequestState} req
   * @returns {Promise<import('./session.js').Session>}
   */
  async getSession(req) {
    const storedSession = await this.#readSession(req);
    if (storedSession) {
      req[SESSION_ID] = req[STORED_SESSION_ID];
      req[SESSION] = storedSession;
      return storedSession;
    }

    // never reuse the id from a cookie without a valid session, it may be planted to get access to the session after login
    req[SESSION_ID] = await this.config.session.genid(/** @type {any} */ (req));
  }

  /**
   * Read the session that the request cookie refers to
   * @param {import('types').OidcRequestState} req
   * @returns {Promise<import('./session.js').Session | undefined>}
   */
  async #readSession(req) {
    const sessionCookieValue = this.getCookie(req);
    if (!sessionCookieValue) return;

    const sessionData = await this.get(sessionCookieValue);
    // the store may be shared, e.g. with backchannel logout entries
    if (!sessionData?.data) return;

    try {
      req[STORED_SESSION_ID] = sessionData.sessionId;
      const storedSession = new StoredSession(sessionData.data, sessionData.header);
      storedSession.assertExpired(this.config.session.rollingDuration, Number(this.config.session.absoluteDuration));
      req[STORED_SESSION] = { session: storedSession, data: structuredClone(storedSession.getSessionData()) };
      return storedSession;
    } catch (err) {
      if (err instanceof AssertionError) {
        debug('existing session was rejected because', err.message);
      } else {
        debug('unexpected error handling session', err);
      }
    }
  }

  /**
   * Get an entry from the store. Rejects if the store fails, a missing entry is not a failure
   * @param {string} id
   */
  async #readStore(id) {
    try {
      return await this.store.get(id);
    } catch (/** @type {any} */ err) {
      // file based express-session stores fail with ENOENT for a missing session
      if (err?.code !== 'ENOENT') throw err;
    }
  }

  /**
   * @param {string} id
   */
  async get(id) {
    const sessionName = this.sessionName;
    const { signSessionStoreCookie, requireSignedSessionStoreCookie } = this.config.session;

    let verifiedId = id;
    if (signSessionStoreCookie) {
      verifiedId = await verifyCookie(sessionName, id, this.verifyKeys);
      if (!verifiedId && !requireSignedSessionStoreCookie) {
        verifiedId = id;
      }
      if (!verifiedId) return;
    }

    const storedSession = await this.#readStore(verifiedId);
    return {
      sessionId: verifiedId,
      ...storedSession,
    };
  }

  /**
   * Store session from request. A session that was ended by another request in the meantime is not stored,
   * and changes made by other requests are kept unless this request changed the session as well
   * @param {import('types').OidcRequestState} req
   */
  async set(req) {
    const sessionId = req[REGENERATED_SESSION_ID] || req[SESSION_ID];
    const storedSessionId = req[STORED_SESSION_ID];

    /** @type {import('./session.js').Session} */
    const session = req[SESSION];

    const currentSessionData = session?.getSessionData();
    if (storedSessionId && (storedSessionId !== sessionId || !currentSessionData)) {
      await this.store.destroy(storedSessionId);
    }
    if (!currentSessionData) return;

    let data = currentSessionData;
    let { iat, uat } = session.getSessionHeaders();

    // a login stores a new session even if the previous one has ended
    const stored = req[STORED_SESSION];
    if (sessionId === storedSessionId && session === stored.session) {
      const latest = await this.#readStore(sessionId);
      if (!latest?.data) {
        debug('session was ended by another request, it is not stored');
        req[SESSION_ENDED] = true;
        return;
      }
      if (isDeepStrictEqual(currentSessionData, stored.data)) {
        data = latest.data;
        iat = latest.header.iat;
        uat = Math.max(uat, latest.header.uat);
      }
    }

    const exp = this.calculateExp(iat, uat);
    await this.store.set(sessionId, {
      header: { iat, uat, exp },
      data,
      cookie: {
        expires: exp * 1000,
        maxAge: exp * 1000 - Date.now(),
      },
    });
  }

  /**
   * Set or clear the session cookie. The cookie is left alone if another request ended the session,
   * since the browser may already have the cookie of a new session
   * @param {import('types').OidcRequestState} req
   * @param {import('types').CookieWriter} res
   */
  setCookie(req, res) {
    if (req[SESSION_ENDED]) return;
    super.setCookie(req, res);
  }

  /**
   * Generate session cookie value
   * @param {import('types').OidcRequestState} req
   */
  async #generateSessionCookie(req) {
    /** @type {import('./session.js').Session} */
    const session = req[SESSION];
    if (!session) {
      req[SET_SESSION_COOKIE] = undefined;
      return;
    }

    session.headers.uat = epoch();
    const sessionId = req[SESSION_ID];
    const sessionName = this.sessionName;
    const regenSessionId = req[REGENERATED_SESSION_ID];
    const value = regenSessionId || sessionId;
    req[SET_SESSION_COOKIE] = this.config.session.signSessionStoreCookie ? await signCookie(sessionName, value, this.signingKey) : value;
  }

  /**
   * @param {import('types').OidcRequestState} req
   */
  api(req) {
    const self = this;
    return {
      async setSessionCookie() {
        await self.#generateSessionCookie(req);
      },
      /**
       * @param {import('./session.js').Session} session
       */
      async replaceSession(session) {
        req[REGENERATED_SESSION_ID] = await self.config.session.genid(/** @type {any} */ (req));
        req[SESSION] = session;
      },
      /**
       * Undo a login, the request continues with the session it had before
       * @param {import('./session.js').Session} [session] session before the login, if any
       */
      async restoreSession(session) {
        req[REGENERATED_SESSION_ID] = undefined;
        req[SESSION] = session;
        await self.#generateSessionCookie(req);
      },
    };
  }
}

export function epoch() {
  return (Date.now() / 1000) | 0;
}
