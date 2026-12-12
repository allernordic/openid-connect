import { COOKIES } from './constants.js';
import { signCookie, verifyCookie, getSigningKeyStore } from './crypto.js';

/**
 * Handle the transaction cookie carried from login to callback
 */
export class TransientCookieHandler {
  #config;
  /**
   * @param {Partial<import('types').ConfigParams>} config
   */
  constructor(config) {
    this.#config = config;
    const [current, keystore] = getSigningKeyStore(config.secret);
    this.currentSigningKey = current;
    this.signingKeyStore = keystore;
    /** @type {Partial<import('types').CookieConfigParams>} */
    this.sessionCookieConfig = config.session?.cookie || {};
    this.legacySameSiteCookie = config.legacySameSiteCookie;
  }

  /**
   * Set the transaction cookie
   *
   * @param {import('types').CookieWriter} res response cookie writer.
   * @param {string} value Cookie value
   * @param {Object} [opts] Cookie options
   * @param {"lax"|"none"|"strict"|boolean} [opts.sameSite] SameSite attribute of "none," "lax," or "strict". Default is "none".
   * @param {Boolean} [opts.legacySameSiteCookie] Should a fallback cookie be set? Default is true.
   *
   * @return {Promise<string>} Cookie value that was set.
   */
  async setTransactionCookie(res, value, opts) {
    // @ts-ignore
    const isSameSiteNone = (opts?.sameSite?.toLowerCase() ?? 'none') === 'none';
    const { domain, path, secure } = this.sessionCookieConfig;
    const cookieName = this.#config.transactionCookie.name;
    const basicAttr = {
      httpOnly: true,
      secure,
      domain,
      path,
    };

    const cookieValue = await signCookie(cookieName, value, this.currentSigningKey);
    res.cookie(cookieName, cookieValue, {
      ...basicAttr,
      sameSite: opts?.sameSite ?? 'none',
      secure: isSameSiteNone ? true : basicAttr.secure,
    });

    if (isSameSiteNone && this.legacySameSiteCookie) {
      const cookieValue = await signCookie(`_${cookieName}`, value, this.currentSigningKey);
      res.cookie(`_${cookieName}`, cookieValue, basicAttr);
    }

    return value;
  }

  /**
   * Get the verified value of the transaction cookie
   *
   * @param {import('types').OidcRequestState} req request carrying the parsed cookies.
   *
   * @return {Promise<string|undefined>} Cookie value or undefined if the cookie was not found or is invalid.
   */
  async getTransactionCookie(req) {
    const cookies = req[COOKIES];
    if (!cookies) return undefined;

    const cookieName = this.#config.transactionCookie.name;
    const value = await verifyCookie(cookieName, cookies[cookieName], this.signingKeyStore);
    if (value || !this.legacySameSiteCookie) return value;

    const fallbackName = `_${cookieName}`;
    return verifyCookie(fallbackName, cookies[fallbackName], this.signingKeyStore);
  }

  /**
   * Clear the transaction cookie from the browser
   *
   * @param {import('types').CookieWriter} res response cookie writer.
   */
  clearTransactionCookie(res) {
    const { secure, sameSite } = this.sessionCookieConfig;
    const cookieName = this.#config.transactionCookie.name;
    this.deleteCookie(cookieName, res, { secure, sameSite });
    if (this.legacySameSiteCookie) this.deleteCookie(`_${cookieName}`, res);
  }

  /**
   * Clear a cookie from the browser
   *
   * @param {string} name Cookie name
   * @param {import('types').CookieWriter} res response cookie writer
   * @param {any} opts Optional SameSite and Secure cookie options for modern browsers
   */
  deleteCookie(name, res, opts = {}) {
    const { domain, path } = this.sessionCookieConfig;
    const { sameSite, secure } = opts;
    res.clearCookie(name, {
      domain,
      path,
      sameSite,
      secure,
    });
  }
}
