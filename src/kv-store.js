/**
 * KV entries must expire at least this many seconds from now
 */
const MIN_EXPIRATION_TTL = 60;

/**
 * @typedef {import('types').KVNamespaceLike} KVNamespaceLike the part of a KV namespace binding that `KVStore` uses
 */

/**
 * Session store on Cloudflare Workers KV, for `session.store` and `backchannelLogout.store`. Entries expire with
 * the session or the logout they hold, though no sooner than 60 seconds from now, as KV requires.
 *
 * KV is eventually consistent: a change can take up to 60 seconds to reach other locations, so a logout may not
 * end the session everywhere until then.
 */
export class KVStore {
  #namespace;
  #prefix;

  /**
   * @param {import('types').KVNamespaceLike} namespace the KV namespace binding, e.g. `env.SESSIONS`
   * @param {{prefix?: string}} [options] `prefix` is put before every key, to share a namespace with other data
   */
  constructor(namespace, options) {
    if (typeof namespace?.get !== 'function' || typeof namespace.put !== 'function' || typeof namespace.delete !== 'function') {
      throw new TypeError('"namespace" must be a KV namespace binding');
    }
    this.#namespace = namespace;
    this.#prefix = options?.prefix ?? '';
  }

  /**
   * Get an entry, `null` if there is none
   * @param {string} id
   * @returns {Promise<any>}
   */
  get(id) {
    return this.#namespace.get(this.#prefix + id, 'json');
  }

  /**
   * Store an entry until `payload.cookie.expires`, epoch milliseconds
   * @param {string} id
   * @param {{cookie?: {expires?: number}} & Record<string, any>} payload
   * @returns {Promise<void>}
   */
  set(id, payload) {
    const earliest = Math.floor(Date.now() / 1000) + MIN_EXPIRATION_TTL;
    const expires = payload.cookie?.expires;
    const options = expires ? { expiration: Math.max(Math.ceil(expires / 1000), earliest) } : undefined;
    return this.#namespace.put(this.#prefix + id, JSON.stringify(payload), options);
  }

  /**
   * Remove an entry
   * @param {string} id
   * @returns {Promise<void>}
   */
  destroy(id) {
    return this.#namespace.delete(this.#prefix + id);
  }
}
